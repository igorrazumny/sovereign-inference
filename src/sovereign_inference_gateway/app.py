"""FastAPI application for the sovereign-inference gateway.

Runs inside a Confidential VM (AMD SEV-SNP). Endpoints:

  GET  /health                  liveness
  GET  /health/models           per-model call counts, success rate, latency
  GET  /v1/attestation?nonce=   nonce-bound, third-party-verifiable SEV-SNP proof
  POST /v1/inference            single-model or multi-model debate inference
  GET  /v1/enclave-key          the enclave's attested X25519 public key
  POST /v1/session              establish an attested session (hand over a wrapped DEK)
  POST /v1/history              store one conversation turn, sealed
  GET  /v1/history              list the session's turns, opened in-enclave
  POST /v1/history/search       semantic search over the encrypted history

The ``/v1/history*`` and session endpoints are the confidential-history
subsystem (``history/``): the operator stores and syncs only ciphertext, and
plaintext exists only inside a live in-enclave session. See
``docs/encrypted-history.md``.

TLS is terminated by nginx inside the same enclave (see ``deploy/nginx.conf``);
the load balancer is a Layer-4 passthrough that only ever sees ciphertext, so
this app only ever handles data already inside the confidential boundary.
"""

from __future__ import annotations

import time

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from sovereign_inference_gateway.attestation import AttestationError, verify_attestation
from sovereign_inference_gateway.config import Settings, get_settings
from sovereign_inference_gateway.debate import run_debate
from sovereign_inference_gateway.history.api import build_history_router
from sovereign_inference_gateway.history.attested_channel import EnclaveChannel
from sovereign_inference_gateway.history.embeddings import embedder_for
from sovereign_inference_gateway.history.session import SessionStore
from sovereign_inference_gateway.history.store import make_backend
from sovereign_inference_gateway.observability import (
    METRICS,
    RequestContextMiddleware,
    setup_logging,
)
from sovereign_inference_gateway.providers import provider_for
from sovereign_inference_gateway.registry import resolve


class InferenceRequest(BaseModel):
    prompt: str = Field(..., description="The user prompt.")
    system_prompt: str = Field("You are a helpful assistant.", description="System prompt.")
    mode: str = Field("single", description='"single" or "debate".')
    model: str | None = Field(None, description="Canonical model name (single mode).")
    panel: list[str] | None = Field(None, description="Panel of models (debate mode).")
    moderator: str | None = Field(None, description="Moderator model (debate mode).")
    revision_rounds: int = Field(1, ge=0, le=5, description="Revision rounds (debate mode).")
    max_tokens: int = Field(4096, ge=1, le=32768)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the application. Settings are injectable for testing."""
    settings = settings or get_settings()
    setup_logging(settings.log_level)

    app = FastAPI(
        title="Sovereign Inference Gateway",
        description="Confidential-VM inference gateway with verifiable attestation "
        "and multi-model debate.",
        version="0.1.0",
    )
    app.add_middleware(RequestContextMiddleware)
    app.state.settings = settings

    # Confidential history + in-enclave search. The enclave X25519 key is
    # generated once per process (per boot); sessions and the DEKs they hold
    # live only in memory. The backend is the shared, ciphertext-only store.
    app.state.enclave = EnclaveChannel()
    app.state.sessions = SessionStore(ttl_seconds=settings.session_ttl_s)
    app.state.history_backend = make_backend(settings.history_backend, settings.history_path)
    app.state.embedder = embedder_for(settings)
    app.include_router(
        build_history_router(
            enclave=app.state.enclave,
            sessions=app.state.sessions,
            backend=app.state.history_backend,
            embedder=app.state.embedder,
        )
    )

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "sovereign-inference-gateway", "version": "0.1.0"}

    @app.get("/health/models")
    def health_models() -> dict:
        return METRICS.snapshot()

    @app.get("/v1/attestation")
    def attestation(
        nonce: str = Query(
            ...,
            min_length=8,
            max_length=32,
            description="Freshness nonce (UTF-8, 8..32 bytes).",
        ),
    ) -> dict:
        """Return a locally-verified, channel-bound SEV-SNP attestation verdict.

        Public — no auth. ``report_data`` commits to both the caller's nonce
        *and* this process's enclave X25519 public key (see
        ``channel_binding``). The response includes a nested ``evidence``
        bundle a third party re-checks offline. Do not trust the ``verified``
        field; verify the silicon yourself (see ``docs/verify-it-yourself.md``).
        Returns 503 on attestation failure so a monitor cannot mistake a broken
        enclave for a healthy one.
        """
        try:
            verdict = verify_attestation(
                nonce,
                settings,
                enclave_public_key=app.state.enclave.public_key,
            )
        except AttestationError as exc:
            raise HTTPException(status_code=503, detail=f"attestation unavailable: {exc}") from exc
        return {
            **verdict,
            "nonce": nonce,
            "enclave_public_key": app.state.enclave.public_key_b64(),
            "channel_binding": "sha256(nonce||pubkey||domain)||pubkey",
        }

    @app.post("/v1/inference")
    def inference(req: InferenceRequest) -> dict:
        if req.mode not in ("single", "debate"):
            raise HTTPException(status_code=400, detail='mode must be "single" or "debate"')

        start = time.time()

        if req.mode == "single":
            try:
                entry = resolve(req.model or settings.default_panel[0])
            except KeyError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            call_start = time.time()
            try:
                text = provider_for(entry, settings).complete(
                    entry, req.system_prompt, req.prompt, req.max_tokens
                )
            except Exception as exc:
                METRICS.record(entry.canonical, False, round(time.time() - call_start, 2))
                raise HTTPException(status_code=502, detail=f"inference failed: {exc}") from exc
            METRICS.record(entry.canonical, True, round(time.time() - call_start, 2))
            return {
                "mode": "single",
                "model": entry.canonical,
                "response": text,
                "elapsed_s": round(time.time() - start, 2),
            }

        # debate
        try:
            result = run_debate(
                system_prompt=req.system_prompt,
                query=req.prompt,
                panel=req.panel or settings.default_panel,
                moderator=req.moderator or settings.default_moderator,
                settings=settings,
                revision_rounds=req.revision_rounds,
                max_tokens=req.max_tokens,
            )
        except KeyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        result["mode"] = "debate"
        result["elapsed_s"] = round(time.time() - start, 2)
        return result

    return app


#: Module-level app for ``uvicorn sovereign_inference_gateway.app:app``.
app = create_app()


def main() -> None:
    """Console entry point (``sovereign-gateway``)."""
    import uvicorn

    settings = get_settings()
    uvicorn.run(app, host="127.0.0.1", port=8080, log_level=settings.log_level.lower())


if __name__ == "__main__":
    main()
