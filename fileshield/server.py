"""The local dashboard: the React page and a small JSON API, on this computer only (127.0.0.1)."""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .monitor import Monitor
from .store import Store, iso

DIST = Path(__file__).resolve().parent.parent / "web" / "dist"


def handler_for(db_path: str):
    class Handler(BaseHTTPRequestHandler):
        def send(self, code, body: bytes, kind: str):
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'"), ("Cache-Control", "no-store")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path == "/api/status":
                store = Store(db_path)
                try:
                    return self.send(200, json.dumps(Monitor(store).status()).encode(), "application/json")
                finally:
                    store.db.close()
            file = (DIST / (path.lstrip("/") or "index.html")).resolve()
            if DIST in file.parents and file.is_file():
                return self.send(200, file.read_bytes(), mimetypes.guess_type(file.name)[0] or "application/octet-stream")
            self.send(404, b"Not found", "text/plain")

        def do_POST(self):  # noqa: N802
            # Acknowledging an alert. The custom header can't be sent by another website's form, so only this page can do it.
            if self.headers.get("X-FileShield") != "1" or not self.path.startswith("/api/alerts/") or not self.path.endswith("/ack"):
                return self.send(403, b"{}", "application/json")
            alert_id = self.path.split("/")[3]
            if not alert_id.isdigit():
                return self.send(400, b"{}", "application/json")
            store = Store(db_path)
            try:
                store.run("UPDATE alerts SET acknowledged = ? WHERE id = ? AND acknowledged IS NULL", iso(), int(alert_id))
            finally:
                store.db.close()
            self.send(200, b'{"ok": true}', "application/json")

        def log_message(self, *args):
            pass
    return Handler


def serve(db_path: str, port: int = 8766) -> None:
    print(f"FileShield dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), handler_for(db_path)).serve_forever()
