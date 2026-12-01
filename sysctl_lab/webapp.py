"""零依赖 Web 服务: http.server 提供页面 + JSON API。

  python -m sysctl_lab.cli web --port 8000
  GET /            控制台页面
  GET /api/data    全量仿真快照
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .report import build_snapshot

WEB_DIR = Path(__file__).parent / "web"


def _handler(snapshot: dict):
    payload = json.dumps(snapshot, ensure_ascii=False).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # 安静点
            pass

        def _send(self, code, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                self._send(200, (WEB_DIR / "index.html").read_bytes(),
                           "text/html; charset=utf-8")
            elif self.path == "/api/data":
                self._send(200, payload, "application/json; charset=utf-8")
            else:
                self._send(404, b"not found", "text/plain")

    return Handler


def serve(port: int = 8000) -> None:
    snapshot = build_snapshot()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), _handler(snapshot))
    print(f"sysctl_lab 控制台: http://127.0.0.1:{port}/")
    print(f"JSON API:         http://127.0.0.1:{port}/api/data")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
