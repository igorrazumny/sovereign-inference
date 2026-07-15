"""Optional API-key authentication.

When ``SOVEREIGN_API_KEY`` is unset, the gateway is open (local / lab use).
When set, every ``/v1/*`` route except ``/v1/attestation`` requires
``Authorization: Bearer <key>`` (constant-time compare).

Attestation stays public so a third party can verify the enclave without
holding an operational key.
"""

from __future__ import annotations

import hmac

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from sovereign_inference_gateway.config import Settings


class ApiKeyMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, settings: Settings) -> None:
        super().__init__(app)
        self._settings = settings

    async def dispatch(self, request: Request, call_next) -> Response:
        expected = self._settings.api_key
        if expected is None:
            return await call_next(request)

        path = request.url.path
        # Public endpoints
        if path in ("/health", "/health/models", "/docs", "/openapi.json", "/redoc"):
            return await call_next(request)
        if path == "/v1/attestation" or path.startswith("/v1/attestation"):
            return await call_next(request)

        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return Response(
                content='{"detail":"missing bearer token"}',
                status_code=401,
                media_type="application/json",
            )
        token = auth[len("Bearer ") :]
        if not hmac.compare_digest(token, expected.get_secret_value()):
            return Response(
                content='{"detail":"invalid api key"}',
                status_code=401,
                media_type="application/json",
            )
        return await call_next(request)
