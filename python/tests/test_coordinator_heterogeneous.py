from __future__ import annotations

import json
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from morphoob.cli import main as cli_main
from morphoob.coordinator import CampaignCoordinator, CoordinatorOptions
from morphoob.discover import DiscoverOptions, discover_surface
from morphoob.engine import LocalDeliverer, ManagedEngine, build_probe_url
from morphoob.investigator import BidirectionalInvestigator
from morphoob.models import ApiEndpoint, Attempt, CarrierPlan, InjectPoint, ParamSpec, Profile, StepPlan
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.planner import discover_and_plan_with_workspace
from morphoob.public_oob import WebhookSiteProvider
from morphoob.workspace import FrontendWorkspace


def _start_threaded(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = srv.server_address
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://{host}:{port}"


def _fetch_local(url: str) -> tuple[int, str]:
    import httpx

    with httpx.Client(timeout=4.0, trust_env=False, follow_redirects=False) as client:
        r = client.get(url)
        return r.status_code, r.text


class ScriptedLLM:
    available = True
    last_error = None

    def __init__(self, turns: list[dict[str, Any]]):
        self.turns = list(turns)
        self.calls = 0

    def chat_messages_json(self, messages: list[dict[str, str]], max_tokens: int = 2400) -> dict[str, Any] | None:
        idx = self.calls
        self.calls += 1
        return self.turns[idx] if idx < len(self.turns) else {"thought": "done", "tool": "finish_investigation", "args": {"summary": "done"}}

    def chat_json(self, system: str, user: str, max_tokens: int = 2400) -> dict[str, Any] | None:
        return self.chat_messages_json([{"role": "system", "content": system}, {"role": "user", "content": user}], max_tokens=max_tokens)


class HeterogeneousArchitectureTests(unittest.TestCase):
    def test_arch_a_locale_flood_plus_variable_body_cas_spa(self) -> None:
        seen_cas: list[dict[str, str]] = []

        class SpaCasHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/":
                    locales = "\n".join(
                        f'<script src="/static/js/locale/lang{i:02d}.js"></script>'
                        for i in range(40)
                    )
                    self._send(
                        200,
                        "text/html",
                        f"<!doctype html><html><body>{locales}<script src='/static/js/app.min.js'></script></body></html>",
                    )
                    return
                if self.path == "/static/js/app.min.js":
                    self._send(
                        200,
                        "application/javascript",
                        'd=(window.location.href,"/api");const ssoBody={validateurl:"",ticket:"1"};'
                        'r.a.post(d+"/home/sso/casCheck",c.a.stringify(ssoBody));',
                    )
                    return
                self._send(404, "text/plain", "not found")

            def do_POST(self):
                if self.path != "/api/home/sso/casCheck":
                    self._send(404, "text/plain", "not found")
                    return
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(n).decode("utf-8", errors="replace")
                ct = (self.headers.get("Content-Type") or "").lower()
                if "urlencoded" not in ct:
                    self._send(415, "application/json", '{"error":"expected form urlencoded"}')
                    return
                form = dict(parse_qsl(raw, keep_blank_values=True))
                seen_cas.append(form)
                u = form.get("validateurl", "")
                if u.startswith("http://127.0.0.1"):
                    try:
                        _fetch_local(u)
                    except Exception:
                        pass
                self._send(200, "application/json", '{"state":201,"msg":"ticket invalid"}')

        srv, base = _start_threaded(SpaCasHandler)
        try:
            disc = discover_surface(
                DiscoverOptions(url=base + "/", use_browser=False, max_js_files=5, quiet=True)
            )
            self.assertEqual(disc.stats["js_analyzed_total"], 1)
            self.assertIsNotNone(disc.workspace)
            assert disc.workspace is not None
            fake_llm = ScriptedLLM(
                [
                    {"thought": "search ssoBody", "tool": "grep_workspace", "args": {"pattern": "ssoBody"}},
                    {
                        "thought": "recovered validateurl",
                        "tool": "finish_planning",
                        "args": {
                            "discovered_endpoints": [
                                {
                                    "method": "POST",
                                    "path": "/api/home/sso/casCheck",
                                    "content_type": "application/x-www-form-urlencoded",
                                    "fields": [{"name": "validateurl", "location": "body_form"}],
                                }
                            ],
                            "plans": [
                                {
                                    "endpoint_id": "POST /api/home/sso/casCheck",
                                    "location": "form",
                                    "parameter_path": "validateurl",
                                    "carrier": "direct_url",
                                    "profile_kind": "text",
                                    "confidence": 0.92,
                                    "reason": "CAS serviceValidate form parameter",
                                }
                            ],
                        },
                    },
                ]
            )
            plans, _, enriched = discover_and_plan_with_workspace(
                disc.spec_bundle.endpoints,
                workspace=disc.workspace,
                llm=fake_llm,
                use_llm=True,
            )
            self.assertTrue(plans)
            with ManagedEngine() as engine:
                report = Orchestrator(engine, None).execute(
                    plans[:1],
                    ScanOptions(base_url=base, callback_wait=0.3, adaptive_agent=False, quiet=True),
                    surface_endpoints=enriched,
                    workspace=disc.workspace,
                )
            self.assertIn(report.findings[0].classification, {"blind_http", "redirect_following"})
            self.assertTrue(seen_cas and "validateurl" in seen_cas[0])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_arch_b_classic_mpa_forms_links_and_jquery_ajax_e2e(self) -> None:
        class MpaHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                parts = urlsplit(self.path)
                if parts.path == "/portal/":
                    self._send(
                        200,
                        "text/html",
                        """<!doctype html><html><body>
                        <form action="/portal/pageImport" method="post">
                          <input name="import_url" type="url">
                        </form>
                        <a href="/portal/proxy?target=https://example.invalid">Fetch</a>
                        <script src="/portal/static/notify.js"></script>
                        </body></html>""",
                    )
                    return
                if parts.path == "/portal/static/notify.js":
                    self._send(
                        200,
                        "application/javascript",
                        "$.ajax({ url: 'api/notify', type: 'POST', data: { webhook_url: val } });",
                    )
                    return
                if parts.path == "/portal/proxy":
                    q = dict(parse_qsl(parts.query))
                    u = q.get("target", "")
                    if u.startswith("http://127.0.0.1"):
                        try:
                            _fetch_local(u)
                        except Exception:
                            pass
                    self._send(200, "text/plain", "proxied")
                    return
                self._send(404, "text/plain", "not found")

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(n).decode("utf-8", errors="replace")
                if self.path == "/portal/pageImport":
                    form = dict(parse_qsl(raw, keep_blank_values=True))
                    u = form.get("import_url", "")
                    if u.startswith("http://127.0.0.1"):
                        _, body = _fetch_local(u)
                        self._send(200, "text/plain", "page:" + body)
                        return
                if self.path == "/portal/api/notify":
                    try:
                        data = json.loads(raw)
                    except Exception:
                        data = dict(parse_qsl(raw))
                    u = str((data or {}).get("webhook_url") or "")
                    if u.startswith("http://127.0.0.1"):
                        _fetch_local(u)
                    self._send(200, "application/json", '{"ok":true}')
                    return
                self._send(404, "text/plain", "not found")

        srv, base = _start_threaded(MpaHandler)
        try:
            with tempfile.TemporaryDirectory() as td:
                rc = cli_main(
                    [
                        "scan",
                        "--url",
                        base + "/portal/",
                        "--no-browser",
                        "--no-llm",
                        "--callback-wait",
                        "0.3",
                        "--redirect-check",
                        "--no-progress",
                        "--quiet",
                        "--out",
                        td,
                        "--format",
                        "json",
                    ]
                )
                self.assertEqual(rc, 0)
                report = json.loads((Path(td) / "morphoob-report.json").read_text(encoding="utf-8"))
                pos_eps = {
                    f["plan"]["endpoint_id"]: f["classification"]
                    for f in report["findings"]
                    if f["classification"] in {"full_read", "redirect_following", "blind_http"}
                }
                self.assertEqual(pos_eps.get("POST /portal/pageImport"), "full_read")
                self.assertIn("GET /portal/proxy", pos_eps)
                self.assertIn("POST /portal/api/notify", pos_eps)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_arch_c_subpath_404_prefix_backtracking_in_coordinator(self) -> None:
        class SubpathHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                if self.path == "/subapp/fetch":
                    n = int(self.headers.get("Content-Length") or "0")
                    body = json.loads(self.rfile.read(n).decode("utf-8"))
                    u = body.get("url", "")
                    _, txt = _fetch_local(u)
                    self._send(200, "application/json", json.dumps({"echo": txt}))
                    return
                self._send(404, "application/json", '{"error":"wrong subpath"}')

        srv, base = _start_threaded(SubpathHandler)
        try:
            ws = FrontendWorkspace(base_url=base, start_url=base + "/subapp/", app_base_path="/subapp")
            ws.add_asset(
                "html:/subapp/",
                kind="html",
                url=base + "/subapp/",
                content='<html><head><base href="/subapp/"></head><body><script>fetch("/subapp/fetch")</script></body></html>',
            )
            bad_ep = ApiEndpoint(
                id="POST /fetch",
                method="POST",
                path="/fetch",
                parameters=[ParamSpec(name="url", location="body_json", path="url")],
                request_content_type="application/json",
                body_skeleton={"url": ""},
            )
            bad_plan = CarrierPlan(
                id="P001",
                title="POST /fetch · url",
                endpoint_id="POST /fetch",
                steps=[StepPlan(name="main", method="POST", path="/fetch", content_type="application/json", body={"url": ""})],
                inject=InjectPoint(step_index=0, location="json", path="url", carrier="direct_url"),
                profile=Profile(kind="text"),
            )
            with ManagedEngine() as engine:
                coord = CampaignCoordinator(Orchestrator(engine, None))
                report = coord.run(
                    endpoints=[bad_ep],
                    plans=[bad_plan],
                    scan_options=ScanOptions(base_url=base, callback_wait=0.2, adaptive_agent=False, quiet=True),
                    coord_options=CoordinatorOptions(profile="quick"),
                    workspace=ws,
                )
            self.assertEqual(len(report.engine["campaign_waves"]), 2)
            full_hits = [f for f in report.findings if f.classification == "full_read"]
            self.assertEqual(len(full_hits), 1)
            self.assertEqual(full_hits[0].plan.endpoint_id, "POST /subapp/fetch")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_arch_d_investigator_revise_candidate_spec_grounded_vs_rejected(self) -> None:
        class WrongPrefixHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                if self.path == "/home/v2/preview":
                    n = int(self.headers.get("Content-Length") or "0")
                    body = json.loads(self.rfile.read(n).decode("utf-8"))
                    _, txt = _fetch_local(body.get("target_url", ""))
                    raw = txt.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

        srv, base = _start_threaded(WrongPrefixHandler)
        try:
            ws = FrontendWorkspace(base_url=base)
            ws.add_asset(
                "/assets/app.js",
                kind="js_app",
                url=base + "/assets/app.js",
                content='axios.post("/home/v2/preview", { target_url: val });',
            )
            bad_plan = CarrierPlan(
                id="P001",
                title="GET /api/wrong/preview",
                endpoint_id="GET /api/wrong/preview",
                steps=[StepPlan(name="main", method="GET", path="/api/wrong/preview", query={"url": ""})],
                inject=InjectPoint(step_index=0, location="query", path="url", carrier="direct_url"),
            )
            fake_llm = ScriptedLLM(
                [
                    {"thought": "grep preview", "tool": "grep_workspace", "args": {"pattern": "preview"}},
                    {"thought": "try ungrounded", "tool": "revise_candidate_spec", "args": {"method": "POST", "path": "/api/never_seen", "inject_location": "json", "inject_path": "target_url"}},
                    {"thought": "try destructive", "tool": "revise_candidate_spec", "args": {"method": "POST", "path": "/logout", "inject_location": "json", "inject_path": "target_url"}},
                    {
                        "thought": "revise to grounded POST /home/v2/preview",
                        "tool": "revise_candidate_spec",
                        "args": {
                            "method": "POST",
                            "path": "/home/v2/preview",
                            "content_type": "application/json",
                            "inject_location": "json",
                            "inject_path": "target_url",
                            "reason": "matched JS source axios.post('/home/v2/preview')",
                        },
                    },
                    {
                        "thought": "send request to revised target",
                        "tool": "send_target_request",
                        "args": {
                            "method": "POST",
                            "path": "/home/v2/preview",
                            "content_type": "application/json",
                            "body": {"target_url": "$CANARY_URL"},
                        },
                    },
                ]
            )
            with ManagedEngine() as engine:
                report = Orchestrator(engine, fake_llm).execute(
                    [bad_plan],
                    ScanOptions(base_url=base, callback_wait=0.2, max_agent_steps=8, quiet=True),
                    workspace=ws,
                )
            f = report.findings[0]
            self.assertEqual(f.classification, "full_read")
            self.assertEqual(f.plan.endpoint_id, "POST /home/v2/preview")
            rejected = [s for s in f.agent_trace if s.tool == "revise_candidate_spec" and not s.ok]
            self.assertEqual(len(rejected), 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_arch_e_auth_wall_stop_loss_in_thorough_mode(self) -> None:
        hit_count = 0

        class AuthWallHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                nonlocal hit_count
                hit_count += 1
                raw = b'{"error":"unauthorized"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv, base = _start_threaded(AuthWallHandler)
        try:
            ws = FrontendWorkspace(base_url=base)
            ws.add_asset("/app.js", kind="js_app", url=base + "/app.js", content='axios.post("/api/export", { source_url: u });')
            ep = ApiEndpoint(
                id="POST /api/export",
                method="POST",
                path="/api/export",
                parameters=[ParamSpec(name="source_url", location="body_json", path="source_url")],
                request_content_type="application/json",
                body_skeleton={"source_url": ""},
            )
            plan = CarrierPlan(
                id="P001",
                title="POST /api/export",
                endpoint_id="POST /api/export",
                steps=[StepPlan(name="main", method="POST", path="/api/export", content_type="application/json", body={"source_url": ""})],
                inject=InjectPoint(step_index=0, location="json", path="source_url", carrier="direct_url"),
            )
            with ManagedEngine() as engine:
                coord = CampaignCoordinator(Orchestrator(engine, None))
                report = coord.run(
                    endpoints=[ep],
                    plans=[plan],
                    scan_options=ScanOptions(base_url=base, callback_wait=0.05, adaptive_agent=False, quiet=True),
                    coord_options=CoordinatorOptions(profile="thorough", auth_wall_detected=True, auth_wall_reason="login gate"),
                    workspace=ws,
                )
            self.assertEqual(len(report.engine["campaign_waves"]), 1)
            self.assertEqual(hit_count, 1)
            self.assertTrue(any("auth stop-loss" in w for w in report.warnings))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_public_oob_capabilities_disable_morph_and_redirect(self) -> None:
        import httpx

        recorded_events: list[dict[str, Any]] = []

        class StubTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                u = str(request.url)
                if request.method == "POST" and "/token" in u:
                    return httpx.Response(201, json={"uuid": "wh-123"})
                if request.method == "GET" and "/requests" in u:
                    return httpx.Response(200, json={"data": list(recorded_events), "total": len(recorded_events)})
                return httpx.Response(404)

        prov = WebhookSiteProvider(http=httpx.Client(transport=StubTransport()))
        self.assertFalse(prov.supports_morph)
        self.assertFalse(prov.supports_redirect)

        deliv_calls = 0

        class CountingDeliverer:
            def deliver_one(self, req: dict[str, Any]) -> dict[str, Any]:
                nonlocal deliv_calls
                deliv_calls += 1
                probe_id = str(req.get("probe_id") or "p1")
                recorded_events.append(
                    {
                        "uuid": f"ev-{deliv_calls}",
                        "method": "GET",
                        "url": f"https://webhook.site/wh-123/c/{probe_id}",
                        "ip": "1.2.3.4",
                        "headers": {"user-agent": ["Java/17"]},
                    }
                )
                return {"ok": True, "status": 200, "headers": {}, "body": "ok", "elapsed_ms": 5, "dispatched_at_ms": 1}

        plan = CarrierPlan(
            id="P001",
            title="GET /fetch",
            endpoint_id="GET /fetch",
            steps=[StepPlan(name="main", method="GET", path="/fetch", query={"url": ""})],
            inject=InjectPoint(step_index=0, location="query", path="url", carrier="direct_url"),
        )
        # Orchestrator must NOT issue a second /r/ redirect_check pass when supports_redirect=False.
        report = Orchestrator(prov, None, deliverer=CountingDeliverer()).execute(  # type: ignore[arg-type]
            [plan],
            ScanOptions(base_url="http://127.0.0.1:9999", callback_wait=0.0, redirect_check=True, adaptive_agent=False, quiet=True),
        )
        self.assertEqual(deliv_calls, 1)
        self.assertEqual(report.findings[0].classification, "blind_http")

        # Investigator cleanly rejects morph_probe_response when supports_morph=False.
        llm = ScriptedLLM(
            [
                {"thought": "try morph", "tool": "morph_probe_response", "args": {"kind": "png"}},
                {"thought": "finish", "tool": "finish_investigation", "args": {"summary": "no morph"}},
            ]
        )
        inv = BidirectionalInvestigator(prov, llm, deliverer=CountingDeliverer())  # type: ignore[arg-type]
        res = inv.investigate(
            plan=plan,
            probe_id="p1",
            oob_base="https://webhook.site/wh-123",
            canary_token="tok",
            profile=Profile(kind="text"),
            suffix="",
            base_url="http://127.0.0.1:9999",
            extra_headers={},
            request_timeout_ms=2000,
            insecure_tls=False,
            attempts=[],
            initial_events=[],
            surface_endpoints=[],
            trigger_reason="test",
            max_steps=3,
        )
        self.assertFalse(res.trace[0].ok)
        self.assertIn("read-only", res.trace[0].observation)

    def test_coordinator_reports_llm_model_cleanly_in_thorough_mode(self) -> None:
        from types import SimpleNamespace

        class CleanTargetHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or "0")).decode("utf-8")
                u = json.loads(raw).get("url", "")
                _, txt = _fetch_local(u)
                out = txt.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        fake_llm = ScriptedLLM([])
        fake_llm.settings = SimpleNamespace(model="test-chat-model")  # type: ignore[attr-defined]

        srv, base = _start_threaded(CleanTargetHandler)
        try:
            ws = FrontendWorkspace(base_url=base)
            ws.add_asset("/app.js", kind="js_app", url=base + "/app.js", content='axios.post("/fetch", { url: x });')
            ep = ApiEndpoint(
                id="POST /fetch",
                method="POST",
                path="/fetch",
                parameters=[ParamSpec(name="url", location="body_json", path="url")],
                request_content_type="application/json",
                body_skeleton={"url": ""},
            )
            plan = CarrierPlan(
                id="P001",
                title="POST /fetch · url",
                endpoint_id="POST /fetch",
                steps=[StepPlan(name="main", method="POST", path="/fetch", content_type="application/json", body={"url": ""})],
                inject=InjectPoint(step_index=0, location="json", path="url", carrier="direct_url"),
            )
            with ManagedEngine() as engine:
                report = CampaignCoordinator(Orchestrator(engine, fake_llm)).run(  # type: ignore[arg-type]
                    endpoints=[ep],
                    plans=[plan],
                    scan_options=ScanOptions(base_url=base, callback_wait=0.2, adaptive_agent=True, quiet=True),
                    coord_options=CoordinatorOptions(profile="thorough"),
                    workspace=ws,
                )
            self.assertEqual(report.llm_model, "test-chat-model")
            self.assertEqual(report.findings[0].classification, "full_read")
            self.assertEqual(report.findings[0].investigation_mode, "early_exit")
            self.assertEqual(len(report.engine["campaign_waves"]), 1)
            # Only 1 triage summary call (no investigator / Wave-2 planner overhead).
            self.assertEqual(fake_llm.calls, 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
