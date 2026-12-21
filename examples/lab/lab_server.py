"""Minimal loopback-only vulnerable lab for trying MorphOOB safely in 10 seconds.

Covers 7 scenarios with zero external dependencies (Python stdlib only):
  1. GET  /fetch?url=...              (query SSRF, echoes response -> full_read)
  2. POST /preview                    (JSON SSRF -> blind_http)
  3. POST /proxy                      (HTML <form> SSRF -> full_read)
  4. GET  /avatar  (X-Avatar-Url)     (header SSRF -> blind_http)
  5. POST /api/webhooks -> /test      (two-step configure -> trigger)
  6. POST /xml/import                 (raw XML seed SSRF -> blind_http)
  7. GET  /safe/echo?name=...         (safe control -> no_callback)

Safety guardrail: the server only performs outbound requests to loopback
addresses (127.0.0.1 / localhost) so it cannot be misused as an open proxy.

Usage:
    python examples/lab/lab_server.py --port 8000
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_INDEX_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>MorphOOB Local Lab</title></head>
<body>
  <h1>MorphOOB Local Demo Lab (127.0.0.1 only)</h1>
  <form action="/proxy" method="post">
    <label>Target URL <input name="target_url" type="url" value="http://127.0.0.1:9/demo"></label>
    <button type="submit">Proxy</button>
  </form>
  <script>
    fetch("/preview", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({image_url: "http://127.0.0.1:9/pic.png"})});
    fetch("/fetch?url=http%3A%2F%2F127.0.0.1%3A9%2Fdata");
    fetch("/safe/echo?name=hello");
  </script>
</body></html>"""

_XML_URI_RE = re.compile(r"<uri>\s*([^<]+?)\s*</uri>", re.I | re.S)


def _loopback_fetch(raw_url: str) -> str:
    url = (raw_url or "").strip()
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() not in {"http", "https"} or host not in {"127.0.0.1", "localhost"}:
        return ""
    try:
        with urllib.request.urlopen(url, timeout=4) as resp:
            return resp.read(2048).decode("utf-8", errors="replace")
    except Exception:
        return ""


class LabHandler(BaseHTTPRequestHandler):
    hooks: dict[str, str] = {}

    def log_message(self, fmt: str, *args) -> None:
        return

    def _reply(self, code: int, content_type: str, text: str) -> None:
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        if parsed.path in {"/", "/index.html"}:
            self._reply(200, "text/html; charset=utf-8", _INDEX_HTML)
            return
        if parsed.path == "/fetch":
            body = _loopback_fetch(query.get("url", ""))
            self._reply(200, "text/plain; charset=utf-8", f"fetched:{body}" if body else "fetched")
            return
        if parsed.path == "/avatar":
            _loopback_fetch(self.headers.get("X-Avatar-Url", ""))
            self._reply(200, "application/json", '{"status":"ok"}')
            return
        if parsed.path == "/safe/echo":
            self._reply(200, "application/json", json.dumps({"echo": query.get("name", "")}))
            return
        self._reply(404, "application/json", '{"error":"not found"}')

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")

        if parsed.path == "/proxy":
            form = dict(urllib.parse.parse_qsl(raw, keep_blank_values=True))
            body = _loopback_fetch(form.get("target_url", ""))
            self._reply(200, "text/plain; charset=utf-8", f"proxied:{body}" if body else "proxied")
            return

        if parsed.path == "/preview":
            try:
                data = json.loads(raw or "{}")
            except ValueError:
                data = {}
            _loopback_fetch(str(data.get("image_url") or ""))
            self._reply(200, "application/json", '{"preview":"generated"}')
            return

        if parsed.path == "/api/webhooks":
            try:
                data = json.loads(raw or "{}")
            except ValueError:
                data = {}
            dest = str(data.get("destination") or "")
            hook_id = f"h{len(self.hooks) + 1}"
            self.hooks[hook_id] = dest
            self._reply(200, "application/json", json.dumps({"id": hook_id, "saved": True}))
            return

        if parsed.path == "/api/webhooks/test":
            try:
                data = json.loads(raw or "{}")
            except ValueError:
                data = {}
            hook_id = str(data.get("id") or "")
            if hook_id and hook_id in self.hooks:
                _loopback_fetch(self.hooks[hook_id])
            elif self.hooks:
                _loopback_fetch(list(self.hooks.values())[-1])
            self._reply(200, "application/json", '{"dispatched":true}')
            return

        if parsed.path == "/xml/import":
            m = _XML_URI_RE.search(raw)
            if m:
                _loopback_fetch(m.group(1))
            self._reply(200, "application/xml", "<result>ok</result>")
            return

        self._reply(404, "application/json", '{"error":"not found"}')


def main() -> None:
    parser = argparse.ArgumentParser(description="MorphOOB local loopback-only demo lab")
    parser.add_argument("--port", type=int, default=8000, help="bind port on 127.0.0.1 (default: 8000)")
    args = parser.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), LabHandler)
    host, port = srv.server_address
    print(f"MorphOOB demo lab listening on http://{host}:{port} (loopback fetches only)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
