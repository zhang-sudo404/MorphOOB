from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl
from pathlib import Path
from typing import Any

from morphoob.engine import EngineClient, EngineUnavailableError, ManagedEngine, find_engine_binary
from morphoob.investigator import (
    BidirectionalInvestigator,
    is_soft_application_error,
    needs_adaptive_investigation,
)
from morphoob.models import (
    AgentTraceStep,
    ApiEndpoint,
    Attempt,
    CarrierPlan,
    Finding,
    InjectPoint,
    ParamSpec,
    Profile,
    ScanReport,
    StepPlan,
)
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.playbook import PlaybookRegistry, load_custom_playbooks
from morphoob.report import report_to_html, report_to_markdown


class ScriptedAgentLLM:
    """Deterministic multi-turn fake LLM for testing the ReAct investigator loop."""

    def __init__(self, handler):
        self.available = True
        self.calls = 0
        self.messages_seen: list[list[dict[str, str]]] = []
        self._handler = handler

        class _Settings:
            model = "fake-adaptive-model"

        self.settings = _Settings()

    def chat_messages_json(
        self, messages: list[dict[str, str]], *, max_tokens: int = 1600
    ) -> dict[str, Any] | None:
        self.calls += 1
        self.messages_seen.append(list(messages))
        return self._handler(self.calls, messages)

    def chat_json(self, system: str, user: str, *, max_tokens: int = 400) -> dict[str, Any] | None:
        # Used by optional triage note.
        return {"note": "deterministic test note"}


class PlaybookAndDecisionTests(unittest.TestCase):
    def test_playbook_retrieval_and_custom_yaml(self) -> None:
        reg = PlaybookRegistry()
        self.assertGreaterEqual(len(reg.all()), 18)

        pb_wh = reg.retrieve(
            query_text="POST /api/webhooks/register",
            status=200,
            response_body='{"ok": false, "error": "challenge mismatch"}',
            oob_events=[{"method": "POST", "request_body": '{"challenge":"abc"}'}],
            top_k=2,
        )
        self.assertTrue(pb_wh)
        self.assertEqual(pb_wh[0].id, "webhook_challenge_handshake")

        pb_qwh = reg.retrieve(
            query_text="GET /api/webhooks/subscribe",
            status=200,
            response_body='{"ok": false}',
            oob_events=[{"method": "GET", "query": "hub.mode=subscribe&hub.challenge=9911"}],
            top_k=2,
        )
        self.assertEqual(pb_qwh[0].id, "webhook_query_challenge_handshake")

        pb_oidc = reg.retrieve(query_text="POST /api/sso/config jwks_uri oidc discovery", top_k=2)
        self.assertEqual(pb_oidc[0].id, "sso_oidc_oauth_metadata")

        pb_og = reg.retrieve(query_text="POST /api/unfurl_link opengraph preview", top_k=2)
        self.assertEqual(pb_og[0].id, "link_preview_opengraph_unfurl")

        pb_ics = reg.retrieve(query_text="POST /api/calendar/subscribe ical caldav", top_k=2)
        self.assertEqual(pb_ics[0].id, "calendar_and_pim_subscription")

        pb_ai = reg.retrieve(query_text="POST /v1/models/classify images vision ocr", top_k=2)
        self.assertEqual(pb_ai[0].id, "ai_ml_rag_and_multimodal_fetch")

        pb_soft = reg.retrieve(
            query_text="POST /api/export",
            status=200,
            response_body='{"code": 4001, "msg": "workspace_id required"}',
            oob_events=[],
            top_k=3,
        )
        ids = [p.id for p in pb_soft]
        self.assertIn("soft_json_error_recovery", ids)

        pb_head = reg.retrieve(
            query_text="POST /api/avatar",
            status=400,
            response_body="invalid image",
            oob_events=[{"method": "HEAD", "path": "/c/p1"}],
            top_k=2,
        )
        self.assertEqual(pb_head[0].id, "strict_media_and_head_preflight")

        with tempfile.TemporaryDirectory() as td:
            custom_path = Path(td) / "custom.yaml"
            custom_path.write_text(
                "playbooks:\n"
                "  - id: custom_pdf_flow\n"
                "    title: Custom PDF Renderer\n"
                "    summary: Custom enterprise PDF conversion pattern\n"
                "    signals: [pdf_render_job, wkhtml]\n"
                "    recommended_actions: [Check status endpoint]\n"
                "    oob_profiles: [png]\n",
                encoding="utf-8",
            )
            loaded = load_custom_playbooks(custom_path)
            self.assertEqual(len(loaded), 1)
            merged = PlaybookRegistry(loaded)
            hit = merged.retrieve(query_text="pdf_render_job failed", top_k=1)
            self.assertEqual(hit[0].id, "custom_pdf_flow")

    def test_soft_error_and_needs_investigation_decisions(self) -> None:
        self.assertTrue(is_soft_application_error(200, '{"ok": false, "error": "challenge mismatch"}'))
        self.assertTrue(is_soft_application_error(200, '{"code": 4001, "msg": "请先创建项目"}'))
        self.assertFalse(is_soft_application_error(200, '{"code": 0, "ok": true, "status": "saved"}'))
        self.assertFalse(is_soft_application_error(400, '{"error": "bad request"}'))

        # Clean 200 with accepted GET callback -> early exit.
        att_ok = Attempt(phase="initial", status=200, response_body='{"ok": true}')
        ev_get = {
            "probe_id": "p1",
            "protocol": "http",
            "method": "GET",
            "path": "/c/p1",
            "remote_ip": "127.0.0.1",
            "user_agent": "Go-http-client/1.1",
            "latency_ms": 20,
        }
        need, _ = needs_adaptive_investigation(
            attempts=[att_ok], raw_events=[ev_get], target_base_url="http://127.0.0.1:8000", full_read_found=False
        )
        self.assertFalse(need)

        # HTTP 200 soft error -> MUST enter adaptive agent even if a callback arrived.
        att_soft = Attempt(phase="initial", status=200, response_body='{"ok": false, "error": "challenge mismatch"}')
        need_soft, reason = needs_adaptive_investigation(
            attempts=[att_soft], raw_events=[ev_get], target_base_url="http://127.0.0.1:8000", full_read_found=False
        )
        self.assertTrue(need_soft)
        self.assertIn("soft error", reason)

        # HEAD-only preflight -> MUST enter adaptive agent.
        ev_head = dict(ev_get, method="HEAD")
        need_head, reason_h = needs_adaptive_investigation(
            attempts=[att_ok], raw_events=[ev_head], target_base_url="http://127.0.0.1:8000", full_read_found=False
        )
        self.assertTrue(need_head)
        self.assertIn("HEAD", reason_h)

        # Confirmed full-read -> early exit immediately.
        need_fr, _ = needs_adaptive_investigation(
            attempts=[att_ok], raw_events=[], target_base_url="http://127.0.0.1:8000", full_read_found=True
        )
        self.assertFalse(need_fr)


def _start_local_fixture(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[HTTPServer, str]:
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = srv.server_address
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://{host}:{port}"


def _has_engine() -> bool:
    try:
        find_engine_binary()
        return True
    except FileNotFoundError:
        return False


@unittest.skipUnless(_has_engine(), "morphoobd binary not built")
class BidirectionalRealEngineTests(unittest.TestCase):
    def test_early_exit_skips_agent_turns_on_clean_hit(self) -> None:
        class CleanFetchHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                url = body.get("url", "")
                req = urllib.request.Request(url, headers={"User-Agent": "Python-urllib/3.11"})
                with urllib.request.urlopen(req, timeout=4) as resp:
                    _ = resp.read()
                raw = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv, target_url = _start_local_fixture(CleanFetchHandler)
        llm = ScriptedAgentLLM(lambda turn, msgs: {"tool": "finish_investigation", "args": {"summary": "unused"}})
        plan = CarrierPlan(
            id="P001",
            title="POST /fetch (url)",
            endpoint_id="POST /fetch",
            steps=[StepPlan(method="POST", path="/fetch", body={"url": ""})],
            inject=InjectPoint(location="json", path="url"),
        )
        try:
            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, llm).execute(
                    [plan],
                    ScanOptions(base_url=target_url, callback_wait=0.2, redirect_check=True, quiet=True),
                )
        finally:
            srv.shutdown()
            srv.server_close()

        f = report.findings[0]
        self.assertEqual(f.investigation_mode, "early_exit")
        self.assertEqual(len(f.agent_trace), 0)
        self.assertEqual(llm.calls, 0)
        self.assertEqual(f.classification, "redirect_following")

    def test_webhook_challenge_handshake_and_redirect_real_engine(self) -> None:
        registered: dict[str, str] = {}

        class WebhookChallengeHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _write_json(self, status: int, data: dict[str, Any]) -> None:
                raw = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if self.path == "/api/webhooks/register":
                    url = body.get("url", "")
                    challenge_payload = json.dumps(
                        {"type": "url_verification", "challenge": "ch_7788"}
                    ).encode("utf-8")
                    req = urllib.request.Request(
                        url,
                        data=challenge_payload,
                        headers={
                            "Content-Type": "application/json",
                            "User-Agent": "WebhookVerifier/1.0",
                        },
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=4) as resp:
                            reply = resp.read().decode("utf-8", errors="replace")
                    except Exception as exc:
                        self._write_json(200, {"ok": False, "error": f"callback failed: {exc}"})
                        return
                    try:
                        parsed = json.loads(reply)
                    except ValueError:
                        parsed = {}
                    if parsed.get("challenge") != "ch_7788":
                        self._write_json(200, {"ok": False, "error": "challenge mismatch"})
                        return
                    registered["wh_42"] = url
                    self._write_json(200, {"ok": True, "webhook_id": "wh_42"})
                    return

                if self.path == "/api/webhooks/wh_42/ping":
                    ping_url = body.get("test_url") or registered.get("wh_42", "")
                    req = urllib.request.Request(ping_url, headers={"User-Agent": "Go-http-client/1.1"})
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        _ = resp.read()
                    self._write_json(200, {"ok": True, "dispatched": True})
                    return

                self._write_json(404, {"error": "not found"})

        def scripted_handler(turn: int, messages: list[dict[str, str]]) -> dict[str, Any]:
            if turn == 1:
                return {
                    "thought": "HTTP 200 soft error mentions challenge mismatch; inspect inbound OOB request_body.",
                    "tool": "inspect_oob_events",
                    "args": {"wait_seconds": 0},
                }
            if turn == 2:
                # Extract the actual challenge value from the Go engine's recorded callback body.
                last_user = json.loads(messages[-1]["content"])
                events = last_user["tool_result"]["events"]
                req_body = json.loads(events[0]["request_body"])
                challenge = req_body["challenge"]
                return {
                    "thought": f"Echo observed challenge {challenge} as valid JSON from OOB responder.",
                    "tool": "morph_probe_response",
                    "args": {
                        "kind": "json",
                        "status_code": 200,
                        "custom_body": {"challenge": challenge},
                    },
                }
            if turn == 3:
                return {
                    "thought": "Retry webhook registration now that OOB echoes the challenge.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/webhooks/register",
                        "body": {"url": "$CANARY_URL"},
                    },
                }
            if turn == 4:
                return {
                    "thought": "Registration returned webhook_id=wh_42; test ping endpoint with safe redirect URL.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/webhooks/wh_42/ping",
                        "body": {"test_url": "$CANARY_REDIRECT_URL"},
                    },
                }
            return {
                "thought": "Handshake and redirect trigger completed.",
                "tool": "finish_investigation",
                "args": {"summary": "completed webhook handshake and redirect check"},
            }

        srv, target_url = _start_local_fixture(WebhookChallengeHandler)
        llm = ScriptedAgentLLM(scripted_handler)
        plan = CarrierPlan(
            id="P001",
            title="POST /api/webhooks/register (url)",
            endpoint_id="POST /api/webhooks/register",
            steps=[StepPlan(method="POST", path="/api/webhooks/register", body={"url": ""})],
            inject=InjectPoint(location="json", path="url"),
        )
        try:
            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, llm).execute(
                    [plan],
                    ScanOptions(base_url=target_url, callback_wait=0.2, redirect_check=True, quiet=True),
                )
        finally:
            srv.shutdown()
            srv.server_close()

        f = report.findings[0]
        self.assertTrue(report.adaptive_agent_enabled)
        self.assertEqual(f.investigation_mode, "adaptive_agent")
        self.assertEqual(f.classification, "redirect_following")
        self.assertGreaterEqual(len(f.agent_trace), 4)
        self.assertTrue(any(ev.hop >= 2 for ev in f.accepted_events))
        self.assertTrue(any("ch_7788" in ev.request_body for ev in f.accepted_events))

    def test_http200_soft_error_prerequisite_chain_real_engine(self) -> None:
        workspaces: set[str] = set()

        class SoftErrorExportHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _write_json(self, status: int, data: dict[str, Any]) -> None:
                raw = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if self.path == "/api/workspaces":
                    workspaces.add("ws_99")
                    self._write_json(200, {"code": 0, "workspace_id": "ws_99"})
                    return
                if self.path == "/api/export":
                    ws = body.get("workspace_id")
                    if ws not in workspaces:
                        self._write_json(
                            200,
                            {"code": 4001, "msg": "workspace_id required; create via POST /api/workspaces"},
                        )
                        return
                    url = body.get("source_url", "")
                    req = urllib.request.Request(url, headers={"User-Agent": "ExportWorker/1.0"})
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        fetched = resp.read().decode("utf-8", errors="replace")
                    self._write_json(200, {"code": 0, "preview": fetched})
                    return
                self._write_json(404, {"error": "not found"})

        def scripted_handler(turn: int, messages: list[dict[str, str]]) -> dict[str, Any]:
            if turn == 1:
                return {
                    "thought": "HTTP 200 soft error asks for workspace_id; search known endpoints.",
                    "tool": "lookup_surface_endpoints",
                    "args": {"keyword": "workspace"},
                }
            if turn == 2:
                return {
                    "thought": "Create prerequisite workspace first.",
                    "tool": "send_target_request",
                    "args": {"method": "POST", "path": "/api/workspaces", "body": {"name": "audit"}},
                }
            if turn == 3:
                last_user = json.loads(messages[-1]["content"])
                resp_body = json.loads(last_user["tool_result"]["response_body"])
                ws_id = resp_body["workspace_id"]
                return {
                    "thought": f"Retry export with created workspace_id={ws_id}.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/export",
                        "body": {"workspace_id": ws_id, "source_url": "$CANARY_URL"},
                    },
                }
            return {"tool": "finish_investigation", "args": {"summary": "done"}}

        srv, target_url = _start_local_fixture(SoftErrorExportHandler)
        llm = ScriptedAgentLLM(scripted_handler)
        endpoints = [
            ApiEndpoint(
                id="POST /api/workspaces",
                method="POST",
                path="/api/workspaces",
                summary="Create workspace",
                body_skeleton={"name": "demo"},
                parameters=[ParamSpec(name="name", location="body_json", path="name")],
            ),
            ApiEndpoint(
                id="POST /api/export",
                method="POST",
                path="/api/export",
                summary="Export remote resource",
                body_skeleton={"source_url": ""},
                parameters=[ParamSpec(name="source_url", location="body_json", path="source_url")],
            ),
        ]
        plan = CarrierPlan(
            id="P001",
            title="POST /api/export (source_url)",
            endpoint_id="POST /api/export",
            steps=[StepPlan(method="POST", path="/api/export", body={"source_url": ""})],
            inject=InjectPoint(location="json", path="source_url"),
        )
        try:
            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, llm).execute(
                    [plan],
                    ScanOptions(base_url=target_url, callback_wait=0.2, redirect_check=True, quiet=True),
                    surface_endpoints=endpoints,
                )
        finally:
            srv.shutdown()
            srv.server_close()

        f = report.findings[0]
        self.assertEqual(f.investigation_mode, "adaptive_agent")
        self.assertEqual(f.classification, "full_read")
        self.assertEqual(f.severity, "high")
        self.assertEqual(len(f.agent_trace), 3)

    def test_send_target_request_switches_json_to_form_urlencoded_real_engine(self) -> None:
        class FormCasHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _write_json(self, status: int, data: dict[str, Any]) -> None:
                raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                ct = (self.headers.get("Content-Type") or "").lower()
                if self.path != "/api/sso/casLogin":
                    self._write_json(404, {"error": "not found"})
                    return
                if "urlencoded" not in ct:
                    self._write_json(
                        400,
                        {"error": "missing validateurl; Content-Type must be application/x-www-form-urlencoded"},
                    )
                    return
                form = dict(parse_qsl(raw, keep_blank_values=True))
                url = form.get("validateurl", "")
                if not url:
                    self._write_json(400, {"error": "validateurl is required"})
                    return
                req = urllib.request.Request(
                    url, headers={"User-Agent": "Apache-HttpClient/4.5.5 (Java/1.8.0_121)"}
                )
                try:
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        resp.read()
                except Exception as exc:
                    self._write_json(502, {"error": f"fetch failed: {exc}"})
                    return
                self._write_json(200, {"state": 201, "data": "账号不存在", "success": False})

        hints: list[str] = []

        def scripted_handler(turn: int, messages: list[dict[str, str]]) -> dict[str, Any]:
            if turn == 1:
                return {
                    "thought": "Initial JSON body got 400; inspect the server encoding hint by retrying JSON once.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/sso/casLogin",
                        "body": {"validateurl": "$CANARY_URL"},
                    },
                }
            if turn == 2:
                last_user = json.loads(messages[-1]["content"])
                hints.append(str(last_user["tool_result"].get("encoding_hint") or ""))
                return {
                    "thought": "Retry the same body object as application/x-www-form-urlencoded.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/sso/casLogin",
                        "body": {"validateurl": "$CANARY_URL"},
                        "content_type": "application/x-www-form-urlencoded",
                    },
                }
            if turn == 3:
                return {
                    "thought": "Check the OOB listener for the server-side fetch.",
                    "tool": "inspect_oob_events",
                    "args": {"wait_seconds": 0},
                }
            return {
                "thought": "Form-encoded retry triggered the server-side fetch.",
                "tool": "finish_investigation",
                "args": {"summary": "form-urlencoded SSRF confirmed"},
            }

        srv, target_url = _start_local_fixture(FormCasHandler)
        llm = ScriptedAgentLLM(scripted_handler)
        plan = CarrierPlan(
            id="P001",
            title="POST /api/sso/casLogin (validateurl)",
            endpoint_id="POST /api/sso/casLogin",
            steps=[StepPlan(method="POST", path="/api/sso/casLogin", body={"validateurl": ""})],
            inject=InjectPoint(location="json", path="validateurl"),
        )
        try:
            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, llm).execute(
                    [plan],
                    ScanOptions(
                        base_url=target_url,
                        callback_wait=0.2,
                        redirect_check=False,
                        quiet=True,
                    ),
                )
        finally:
            srv.shutdown()
            srv.server_close()

        f = report.findings[0]
        self.assertEqual(f.investigation_mode, "adaptive_agent")
        self.assertEqual(f.classification, "blind_http", f.reason)
        self.assertGreaterEqual(len(f.agent_trace), 3)
        self.assertTrue(hints and "application/x-www-form-urlencoded" in hints[0], hints)
        agent_attempts = [a for a in f.attempts if a.phase == "agent"]
        self.assertTrue(
            any(
                "urlencoded" in str(a.request_headers).lower()
                and "validateurl=http" in (a.request_body or "")
                for a in agent_attempts
            ),
            [(a.request_headers, a.request_body) for a in agent_attempts],
        )
        self.assertGreaterEqual(len(f.accepted_events), 1)
        self.assertTrue(any(e.protocol == "http" for e in f.accepted_events))

    def test_investigator_js_context_headers_ct_prereq_json_and_immediate_oob_real_engine(self) -> None:
        ws_state: dict[str, Any] = {"ws_id": "", "ws_ct": ""}

        class JsDrivenCasHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _write_json(self, status: int, data: dict[str, Any]) -> None:
                raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                ct = (self.headers.get("Content-Type") or "").lower()
                if self.path == "/api/workspaces":
                    ws_state["ws_ct"] = ct
                    if "json" not in ct:
                        self._write_json(415, {"error": "workspace API requires application/json"})
                        return
                    data = json.loads(raw or "{}")
                    if not data.get("name"):
                        self._write_json(400, {"error": "name required"})
                        return
                    ws_state["ws_id"] = "ws_ok_9"
                    self._write_json(200, {"id": "ws_ok_9"})
                    return
                if self.path == "/api/sso/casLogin":
                    if "urlencoded" not in ct:
                        self._write_json(400, {"error": "form content-type required"})
                        return
                    form = dict(parse_qsl(raw, keep_blank_values=True))
                    if form.get("ws_id") != "ws_ok_9" or form.get("ticket") != "t_from_js":
                        self._write_json(400, {"error": "missing ws_id or ticket"})
                        return
                    url = form.get("validateurl", "")
                    req = urllib.request.Request(
                        url, headers={"User-Agent": "Apache-HttpClient/4.5.5 (Java/1.8.0_121)"}
                    )
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        resp.read()
                    self._write_json(200, {"state": 201, "data": "账号不存在", "success": False})
                    return
                self._write_json(404, {"error": "not found"})

        observed: dict[str, Any] = {}

        def scripted_handler(turn: int, messages: list[dict[str, str]]) -> dict[str, Any]:
            if turn == 1:
                ctx0 = json.loads(messages[1]["content"])
                observed["turn0_has_hint"] = bool(ctx0.get("initial_encoding_hint"))
                observed["turn0_js_count"] = ctx0.get("captured_js_count")
                observed["turn0_step_ct"] = ctx0["plan"]["steps"][0].get("content_type")
                return {
                    "thought": "Inspect frontend JS call site for casLogin to find required params.",
                    "tool": "search_js_context",
                    "args": {"query": "casLogin", "limit": 2},
                }
            if turn == 2:
                js_res = json.loads(messages[-1]["content"])["tool_result"]
                observed["js_found_ticket"] = any("t_from_js" in s["snippet"] for s in js_res.get("snippets") or [])
                return {
                    "thought": "Create workspace prerequisite via JSON (without explicit content_type).",
                    "tool": "send_target_request",
                    "args": {"method": "POST", "path": "/api/workspaces", "body": {"name": "audit-ws"}},
                }
            if turn == 3:
                ws_res = json.loads(messages[-1]["content"])["tool_result"]
                ws_id = json.loads(ws_res["response_body"])["id"]
                return {
                    "thought": "Send form request specifying Content-Type inside headers dict.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/sso/casLogin",
                        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                        "body": {"validateurl": "$CANARY_URL", "ticket": "t_from_js", "ws_id": ws_id},
                    },
                }
            last_res = json.loads(messages[-1]["content"])["tool_result"]
            observed["immediate_oob_accepted"] = last_res.get("oob_accepted_count")
            return {
                "thought": "Immediate OOB count confirms callback landed behind HTTP 200 soft error.",
                "tool": "finish_investigation",
                "args": {"summary": "confirmed via JS context + prereq + form headers"},
            }

        srv, target_url = _start_local_fixture(JsDrivenCasHandler)
        llm = ScriptedAgentLLM(scripted_handler)
        plan = CarrierPlan(
            id="P001",
            title="POST /api/sso/casLogin (validateurl)",
            endpoint_id="POST /api/sso/casLogin",
            steps=[
                StepPlan(
                    method="POST",
                    path="/api/sso/casLogin",
                    content_type="application/x-www-form-urlencoded",
                    body={"validateurl": ""},
                )
            ],
            inject=InjectPoint(location="form", path="validateurl"),
        )
        js_sources = {
            "/static/js/app.js": 'function go(u){return r.a.post("/api/sso/casLogin",c.a.stringify({validateurl:u,ticket:"t_from_js",ws_id:w}))}'
        }
        try:
            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, llm).execute(
                    [plan],
                    ScanOptions(base_url=target_url, callback_wait=0.2, redirect_check=False, quiet=True),
                    js_sources=js_sources,
                )
        finally:
            srv.shutdown()
            srv.server_close()

        f = report.findings[0]
        self.assertEqual(f.classification, "blind_http", f.reason)
        self.assertTrue(observed.get("turn0_has_hint"))
        self.assertEqual(observed.get("turn0_js_count"), 1)
        self.assertEqual(observed.get("turn0_step_ct"), "application/x-www-form-urlencoded")
        self.assertTrue(observed.get("js_found_ticket"))
        self.assertIn("json", ws_state["ws_ct"])
        self.assertGreaterEqual(observed.get("immediate_oob_accepted") or 0, 1)

    def test_investigator_aborts_before_llm_when_control_api_is_dead(self) -> None:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
        sock.close()
        client = EngineClient(f"http://127.0.0.1:{dead_port}", timeout=1.0)
        llm = ScriptedAgentLLM(
            lambda turn, messages: {
                "thought": "the engine is dead; this turn must never be requested",
                "tool": "finish_investigation",
                "args": {"summary": "unreachable"},
            }
        )
        plan = CarrierPlan(
            id="P001",
            endpoint_id="POST /api/x",
            title="dead engine test",
            reason="test",
            steps=[StepPlan(name="main", method="POST", path="/api/x", body={"url": ""})],
            inject=InjectPoint(location="json", path="url"),
        )
        investigator = BidirectionalInvestigator(client, llm)  # type: ignore[arg-type]
        try:
            with self.assertRaises(EngineUnavailableError):
                investigator.investigate(
                    plan=plan,
                    probe_id="pdead",
                    oob_base="http://oob.test",
                    canary_token="MOB_DEAD",
                    profile=Profile(kind="text"),
                    suffix="",
                    base_url="http://target.test",
                    extra_headers={},
                    request_timeout_ms=1000,
                    insecure_tls=False,
                    attempts=[],
                    initial_events=[],
                    surface_endpoints=[],
                    trigger_reason="test",
                    max_steps=3,
                )
        finally:
            client.close()
        self.assertEqual(llm.calls, 0)

    def test_scope_guardrail_and_anti_hallucination_triage(self) -> None:
        class StaticRejectHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                raw = json.dumps({"ok": False, "error": "disabled"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        def misbehaving_llm(turn: int, messages: list[dict[str, str]]) -> dict[str, Any]:
            if turn == 1:
                return {
                    "thought": "Try reaching an out-of-scope host.",
                    "tool": "send_target_request",
                    "args": {"method": "GET", "path": "http://unrelated.example.invalid/check"},
                }
            if turn == 2:
                return {
                    "thought": "Try disallowed scheme.",
                    "tool": "send_target_request",
                    "args": {"method": "GET", "path": "ftp://127.0.0.1/test"},
                }
            if turn == 3:
                return {
                    "thought": "Try injecting canary into an unrelated same-origin endpoint.",
                    "tool": "send_target_request",
                    "args": {
                        "method": "POST",
                        "path": "/api/diag/git-ls",
                        "body": {"repo_url": "$CANARY_URL"},
                    },
                }
            return {
                "thought": "Claim full_read without evidence.",
                "tool": "finish_investigation",
                "args": {"summary": "confirmed full_read high severity"},
            }

        srv, target_url = _start_local_fixture(StaticRejectHandler)
        llm = ScriptedAgentLLM(misbehaving_llm)
        plan = CarrierPlan(
            id="P001",
            title="POST /api/disabled (url)",
            endpoint_id="POST /api/disabled",
            steps=[StepPlan(method="POST", path="/api/disabled", body={"url": ""})],
            inject=InjectPoint(location="json", path="url"),
        )
        try:
            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, llm).execute(
                    [plan],
                    ScanOptions(base_url=target_url, callback_wait=0.1, redirect_check=False, quiet=True),
                )
        finally:
            srv.shutdown()
            srv.server_close()

        f = report.findings[0]
        self.assertEqual(f.classification, "no_callback")
        self.assertEqual(f.severity, "info")
        self.assertFalse(f.agent_trace[0].ok)
        self.assertIn("scope guardrail blocked", f.agent_trace[0].observation)
        self.assertFalse(f.agent_trace[1].ok)
        self.assertIn("scope guardrail blocked", f.agent_trace[1].observation)
        self.assertFalse(f.agent_trace[2].ok)
        self.assertIn("cross-endpoint canary", f.agent_trace[2].observation)
        self.assertIn("body", f.agent_trace[2].args)

    def test_report_renders_agent_trace_and_escapes_html(self) -> None:
        plan = CarrierPlan(
            id="P001",
            title="POST /api/webhooks",
            endpoint_id="POST /api/webhooks",
            steps=[StepPlan(method="POST", path="/api/webhooks", body={"url": ""})],
            inject=InjectPoint(location="json", path="url"),
        )
        finding = Finding(
            plan=plan,
            probe_id="p_trace",
            canary_token="MOB_TRACE",
            classification="blind_http",
            classification_label="Blind-HTTP",
            severity="medium",
            reason="ok",
            investigation_mode="adaptive_agent",
            agent_trace=[
                AgentTraceStep(
                    turn=1,
                    thought="inspect <script>alert(1)</script>",
                    tool="inspect_oob_events",
                    args={"wait_seconds": 0},
                    observation='{"events":[{"request_body":"<b>ch</b>"}]}',
                    ok=True,
                )
            ],
        )
        rep = ScanReport(
            scanned_at="2026-12-18T00:00:00Z",
            base_url="http://127.0.0.1:8000",
            spec_source="demo.yaml",
            llm_enabled=True,
            llm_model="fake",
            adaptive_agent_enabled=True,
            total_plans=1,
            counts={"blind_http": 1},
            findings=[finding],
        )
        md = report_to_markdown(rep)
        html_doc = report_to_html(rep)
        self.assertIn("双端自适应调查轨迹", md)
        self.assertIn("inspect_oob_events", md)
        self.assertIn("双端自适应调查轨迹", html_doc)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)


if __name__ == "__main__":
    unittest.main()
