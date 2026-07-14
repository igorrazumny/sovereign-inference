"""Structured logging, request correlation, and per-model metrics.

Three small pieces:

* :func:`setup_logging` installs a JSON log formatter on the root logger.
* :class:`RequestContextMiddleware` assigns a request id, echoes it in the
  ``X-Request-ID`` header, and logs each request with its latency.
* :class:`ModelMetrics` keeps in-memory per-model call counts, success rate,
  and a rolling latency window, surfaced at ``GET /health/models``.

Nothing here persists anything or phones home — a confidential workload should
not be shipping telemetry off the box by default.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections import defaultdict, deque
from contextvars import ContextVar
from statistics import median
from threading import Lock

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_var.get(),
            "message": record.getMessage(),
        }
        for key, value in getattr(record, "extra_fields", {}).items():
            payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"))


def setup_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        token = request_id_var.set(rid)
        start = time.time()
        log = logging.getLogger("gateway.access")
        try:
            response: Response = await call_next(request)
        finally:
            elapsed_ms = round((time.time() - start) * 1000, 1)
            log.info(
                "request",
                extra={"extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "elapsed_ms": elapsed_ms,
                }},
            )
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = rid
        return response


class ModelMetrics:
    """Thread-safe, in-memory per-model call statistics."""

    def __init__(self, window: int = 128) -> None:
        self._window = window
        self._lock = Lock()
        self._calls: dict[str, int] = defaultdict(int)
        self._ok: dict[str, int] = defaultdict(int)
        self._latency: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=window))

    def record(self, model: str, ok: bool, elapsed_s: float) -> None:
        with self._lock:
            self._calls[model] += 1
            if ok:
                self._ok[model] += 1
            self._latency[model].append(elapsed_s)

    def snapshot(self) -> dict:
        with self._lock:
            models: dict[str, dict] = {}
            for model, calls in sorted(self._calls.items()):
                lat = list(self._latency[model])
                models[model] = {
                    "calls": calls,
                    "success_rate": round(self._ok[model] / calls, 3) if calls else None,
                    "latency_s": {
                        "p50": round(median(lat), 2) if lat else None,
                        "max": round(max(lat), 2) if lat else None,
                        "samples": len(lat),
                    },
                }
            degraded = [
                m for m, s in models.items()
                if s["success_rate"] is not None and s["success_rate"] < 0.8
            ]
            return {
                "models": models,
                "degraded": degraded,
                "status": "degraded" if degraded else "ok",
            }


#: Process-wide metrics registry (the gateway is a single process per CVM).
METRICS = ModelMetrics()
