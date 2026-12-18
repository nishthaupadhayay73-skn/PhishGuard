"""Small local web server (standard library only) for the PhishGuard dashboard and JSON API.

Hardening: loopback by default, size limits, JSON-only POST, same-origin check, static
file allow-list (no path traversal), strict security headers, safe error messages.

v1.1 additions:
- /api/analyze/url and /api/analyze/email now include an `ml` block from ml_engine.py.
- /api/ml_status endpoint reports whether the trained model is loaded.
- ML engine is loaded lazily on first request; if scikit-learn is absent it falls back to
  a heuristic so the app always runs without any extra install.
"""
from __future__ import annotations

import json
import logging
import threading
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from phishguard import __version__
from phishguard.analyzer import analyze
from phishguard.config import Settings, load_settings
from phishguard.samples import load_samples
from phishguard.validation import ValidationError

log = logging.getLogger("phishguard")

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
# default-src 'self' blocks inline script injection and external loads (XSS defence in depth).
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _get_ml(settings: Settings) -> object:
    """Lazy-load the ML model once; return the PhishModel singleton."""
    from pathlib import Path

    from phishguard.ml_engine import get_model
    data_dir = Path(settings.samples_dir).parent / "data"
    return get_model(data_dir)


class AppState:
    """In-memory scan history shared by all request threads."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.samples = load_samples(settings.samples_dir)
        self.history: deque[dict] = deque(maxlen=settings.history_size)
        self.counter = 0
        self.lock = threading.Lock()
        self._ml = None  # loaded on first request

    @property
    def ml(self):
        if self._ml is None:
            self._ml = _get_ml(self.settings)
        return self._ml

    def record(self, kind: str, value: str) -> dict:
        result = analyze(kind, value, self.settings.max_input_chars).to_dict()

        # Augment with ML prediction on the raw input text.
        try:
            ml_result = self.ml.predict(value)
        except Exception as exc:  # noqa: BLE001 – intentional; ML errors must never surface to callers
            log.debug("ML predict error: %s", exc)
            ml_result = {"label": "N/A", "confidence": 0.0, "ml_score": 0, "engine": "error"}

        result["ml"] = ml_result

        with self.lock:
            self.counter += 1
            entry = {
                "id": self.counter,
                "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "kind": kind,
                "target": result["target_defanged"][:120],
                "score": result["score"],
                "level": result["level"],
                "ml_score": ml_result.get("ml_score", 0),
                "ml_label": ml_result.get("label", "N/A"),
                # text_label is only produced for emails; empty string for URLs
                "text_label": result.get("text_label", ""),
                "result": result,
            }
            self.history.appendleft(entry)
        return entry

    def reset(self) -> None:
        with self.lock:
            self.history.clear()

    def snapshot(self) -> list[dict]:
        with self.lock:
            return list(self.history)


def make_handler(state: AppState):
    loopback_only = state.settings.host in LOOPBACK

    class Handler(BaseHTTPRequestHandler):
        server_version = "PhishGuard"
        sys_version = ""

        def log_message(self, fmt, *args):  # route access logs through logging, no raw bodies
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj) -> None:
            self._send(status, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

        def _host_ok(self) -> bool:
            if not loopback_only:
                return True
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return host in LOOPBACK  # blocks DNS-rebinding style requests

        def do_GET(self):
            if not self._host_ok():
                return self._json(403, {"error": "Host not allowed."})
            path = urlsplit(self.path).path
            if path in STATIC:
                name, ctype = STATIC[path]
                try:
                    return self._send(200, (state.settings.web_dir / name).read_bytes(), ctype)
                except OSError:
                    return self._json(500, {"error": "Web files are missing."})
            if path == "/api/health":
                return self._json(200, {"status": "ok", "version": __version__})
            if path == "/api/samples":
                return self._json(200, {"samples": state.samples})
            if path == "/api/history":
                return self._json(200, {"history": state.snapshot()})
            if path == "/api/ml_status":
                ml = state.ml
                return self._json(200, {
                    "has_sklearn": ml._has_sklearn,
                    "is_trained": ml.is_trained,
                    "engine": "ml" if ml.is_trained else "heuristic",
                })
            self._json(404, {"error": "Not found."})

        def do_POST(self):
            if not self._host_ok():
                return self._json(403, {"error": "Host not allowed."})
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc != self.headers.get("Host"):
                return self._json(403, {"error": "Cross-origin requests are not allowed."})
            if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                return self._json(415, {"error": "Send JSON (Content-Type: application/json)."})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._json(400, {"error": "Bad Content-Length."})
            if length > state.settings.max_body_bytes:
                return self._json(413, {"error": "Request is too large."})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError  # noqa: TRY004 – ValueError matches the JSON parse branch
            except (ValueError, UnicodeDecodeError):
                return self._json(400, {"error": "Body must be a JSON object."})
            path = urlsplit(self.path).path
            try:
                if path == "/api/analyze/url":
                    return self._json(200, state.record("url", data.get("url")))
                if path == "/api/analyze/email":
                    return self._json(200, state.record("email", data.get("text")))
                if path == "/api/demo":
                    sample = next((s for s in state.samples if s["name"] == data.get("name")), None)
                    if sample is None:
                        return self._json(404, {"error": "Unknown sample."})
                    return self._json(200, state.record(sample["kind"], sample["content"]))
                if path == "/api/reset":
                    state.reset()
                    return self._json(200, {"status": "cleared"})
            except ValidationError as exc:
                return self._json(400, {"error": str(exc)})
            except Exception:  # never leak internals to the client
                log.exception("unexpected error")
                return self._json(500, {"error": "Something went wrong while analysing the input."})
            self._json(404, {"error": "Not found."})

    return Handler


def create_server(settings: Settings, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    if host is not None:
        # Settings is frozen; rebuild with updated host.
        settings = Settings(**{**settings.__dict__, "host": host})
    state = AppState(settings)
    server = ThreadingHTTPServer((settings.host, settings.port if port is None else port), make_handler(state))
    server.daemon_threads = True
    server.state = state  # type: ignore[attr-defined]
    return server


def serve(settings: Settings | None = None, host: str | None = None, port: int | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = settings or load_settings()
    server = create_server(settings, host, port)
    h, p = server.server_address[:2]
    print(f"PhishGuard dashboard: http://{h}:{p}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    finally:
        server.server_close()
