"""Small reproducible SSRF planner+verification benchmark with recall/precision metrics.

The fixture exposes four vulnerable carriers (query, JSON, form, header) and one
safe control endpoint.  It is intentionally local/offline so metrics are
reproducible and do not depend on external targets or LLM providers.

Run:  python -m morphoob.benchmark
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .discover import DiscoverOptions, discover_surface
from .engine import ManagedEngine
from .models import ApiEndpoint, ParamSpec
from .orchestrator import Orchestrator, ScanOptions
from .planner import plan_carriers
from .protocol_seeds import select_seed_plans

_POSITIVE = {"full_read", "redirect_following", "blind_http", "dns_only"}
_INDEX_HTML = """<!doctype html><html><head><title>SSRF Bench</title></head><body>
<form action="/proxy" method="post"><input name="target_url"></form>
<script>
fetch("/preview", {method:"POST", body: JSON.stringify({image_url:"https://example.com/x.png"})});
$.ajax({method:"GET", url:"/fetch?url=https://example.com/x"});
</script></body></html>"""


def _fetch(url: str) -> None:
    if not url.lower().startswith(("http://", "https://")):
        return
    try:
        with urllib.request.urlopen(url, timeout=4) as resp:
            resp.read(1024)
    except Exception:
        pass


class _BenchHandler(BaseHTTPRequestHandler):
    things: dict[str, str] = {}

    def log_message(self, fmt, *args):
        return

    def _ok(self, body: str = "ok") -> None:
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        if u.path in {"/", "/index.html"}:
            self._html(_INDEX_HTML)
            return
        segs = [s for s in u.path.strip("/").split("/") if s]
        if len(segs) == 1 and segs[0] in self.things:
            _fetch(self.things[segs[0]])
            self._ok("triggered")
            return
        if len(segs) == 2 and segs[0] == "things" and segs[1] in self.things:
            _fetch(self.things[segs[1]])
            self._ok("triggered")
            return
        if u.path == "/fetch":
            _fetch(q.get("url", ""))
            self._ok("fetched")
            return
        if u.path == "/avatar":
            _fetch(self.headers.get("X-Base-URL", ""))
            self._ok("avatar")
            return
        self._ok("safe")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", errors="replace")
        if self.path.startswith("/api/things/"):
            name = self.path.rsplit("/", 1)[-1]
            try:
                data = json.loads(raw or "{}")
            except ValueError:
                data = {}
            self.things[name] = str(data.get("forward_url") or "")
            self._ok("stored")
            return
        if self.path == "/soap":
            import re as _re

            m = _re.search(r"<uri>([^<]+)</uri>", raw or "")
            if m:
                _fetch(m.group(1))
            self._ok("soap")
            return
        if self.path == "/preview":
            try:
                data = json.loads(raw or "{}")
            except ValueError:
                data = {}
            _fetch(str(data.get("image_url") or ""))
            self._ok("preview")
            return
        if self.path == "/proxy":
            form = dict(urllib.parse.parse_qsl(raw, keep_blank_values=True))
            _fetch(form.get("target_url", ""))
            self._ok("proxy")
            return
        self._ok("postsafe")


def _endpoints() -> list[ApiEndpoint]:
    return [
        ApiEndpoint(
            id="GET /fetch",
            method="GET",
            path="/fetch",
            parameters=[ParamSpec(name="url", location="query", path="url")],
        ),
        ApiEndpoint(
            id="POST /preview",
            method="POST",
            path="/preview",
            request_content_type="application/json",
            body_skeleton={"image_url": ""},
            parameters=[ParamSpec(name="image_url", location="body_json", path="image_url")],
        ),
        ApiEndpoint(
            id="POST /proxy",
            method="POST",
            path="/proxy",
            request_content_type="application/x-www-form-urlencoded",
            body_skeleton={"target_url": ""},
            parameters=[ParamSpec(name="target_url", location="body_form", path="target_url")],
        ),
        ApiEndpoint(
            id="GET /avatar",
            method="GET",
            path="/avatar",
            parameters=[ParamSpec(name="X-Base-URL", location="header", path="X-Base-URL")],
        ),
        ApiEndpoint(
            id="GET /safe",
            method="GET",
            path="/safe",
            parameters=[ParamSpec(name="url", location="query", path="url")],
        ),
        ApiEndpoint(
            id="POST /api/things/{thing}",
            method="POST",
            path="/api/things/{thing}",
            request_content_type="application/json",
            body_skeleton={"forward_url": ""},
            parameters=[ParamSpec(name="forward_url", location="body_json", path="forward_url")],
        ),
    ]


def run_benchmark() -> dict:
    _BenchHandler.things.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _BenchHandler)
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    started = time.monotonic()
    try:
        # Discovery-layer recall on a local MPA page with inline JS + a form.
        disc = discover_surface(
            DiscoverOptions(url=base + "/", use_browser=False, quiet=True, timeout=8)
        )
        discovered_ids = {e.id for e in disc.spec_bundle.endpoints}
        discovery_expected = {"GET /fetch", "POST /preview", "POST /proxy"}
        discovery_hits = sorted(discovery_expected & discovered_ids)
        eps = _endpoints()
        plans, warnings = plan_carriers(eps, use_llm=False)
        seed_plans, seed_warnings, _ = select_seed_plans(
            [
                {
                    "id": "bench-soap",
                    "match": {"always": True},
                    "requests": [
                        {
                            "method": "POST",
                            "path": "/soap",
                            "content_type": "text/xml",
                            "body": "<root><uri>{url}</uri></root>",
                        }
                    ],
                }
            ],
            base_url=base,
            title="",
            headers_text="",
            body="",
        )
        plans = plans + seed_plans
        warnings = warnings + seed_warnings
        with ManagedEngine(dns_listen="") as engine:
            report = Orchestrator(engine, None).execute(
                plans,
                ScanOptions(
                    base_url=base,
                    callback_wait=0.25,
                    workers=2,
                    redirect_check=False,
                    quiet=True,
                    adaptive_agent=False,
                ),
            )
    finally:
        srv.shutdown()
        srv.server_close()
    expected_positive = {
        "GET /fetch",
        "POST /preview",
        "POST /proxy",
        "GET /avatar",
        "POST /api/things/{thing}",
        "SEED:bench-soap:POST /soap",
    }
    positive_endpoints = {
        f.plan.endpoint_id for f in report.findings if f.classification in _POSITIVE
    }
    found_positive = expected_positive & positive_endpoints
    tp = len(found_positive)
    fn = len(expected_positive - found_positive)
    fp = len(positive_endpoints - expected_positive)
    tn = 0 if "GET /safe" in positive_endpoints else 1
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    return {
        "fixture": base,
        "endpoints": len(eps),
        "discovery_expected": sorted(discovery_expected),
        "discovery_found": discovery_hits,
        "discovery_recall": round(len(discovery_hits) / len(discovery_expected), 3),
        "plans": report.total_plans,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "recall": round(recall, 3),
        "precision": round(precision, 3),
        "elapsed_s": round(time.monotonic() - started, 2),
        "warnings": warnings[:5],
        "findings": [
            {
                "endpoint": f.plan.endpoint_id,
                "classification": f.classification,
                "field": f.plan.inject.path,
            }
            for f in report.findings
        ],
    }


if __name__ == "__main__":
    result = run_benchmark()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(0 if result["recall"] >= 1.0 and result["precision"] >= 1.0 else 2)
