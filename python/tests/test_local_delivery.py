from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from morphoob.engine import LocalDeliverer, ManagedEngine, find_engine_binary
from morphoob.investigator import BidirectionalInvestigator
from morphoob.models import (
    Attempt,
    CarrierPlan,
    InjectPoint,
    Profile,
    StepPlan,
)
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.planner import plan_carriers
from morphoob.spec import load_spec

try:
    _ENGINE_BIN = find_engine_binary()
except FileNotFoundError:
    _ENGINE_BIN = None


class _FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # keep test output quiet
        return

    def _read_body(self) -> str:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return ""
        return self.rfile.read(length).decode("utf-8", "replace")

    def _send(self, status: int, body: bytes = b"", extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def _dispatch(self) -> None:
        body = self._read_body()
        self.server.records.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k: v for k, v in self.headers.items()},
                "body": body,
            }
        )
        path = self.path.split("?", 1)[0]
        if path == "/redir":
            self._send(302, b"", {"Location": "/ok"})
        elif path == "/slow":
            time.sleep(1.5)
            self._send(200, b"late")
        elif path == "/big":
            self._send(200, b"x" * (LocalDeliverer.MAX_BODY_BYTES + 1))
        else:
            self._send(200, b"hello", {"X-Echo": "hi"})

    do_GET = _dispatch
    do_POST = _dispatch
    do_PUT = _dispatch


class _MarkEngine:
    """Engine stub exposing only what LocalDeliverer needs."""

    def __init__(self) -> None:
        self.marked: list[str] = []

    def mark_dispatched(self, probe_id: str) -> dict[str, Any]:
        self.marked.append(probe_id)
        return {"id": probe_id, "dispatched_at_ms": 1_700_000_123_000}


class LocalDelivererTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        cls.server.records = []
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.server.records.clear()

    def test_posts_from_local_host_and_marks_dispatched(self) -> None:
        engine = _MarkEngine()
        deliverer = LocalDeliverer(engine)
        try:
            res = deliverer.deliver_one(
                {
                    "probe_id": "p42",
                    "method": "POST",
                    "url": self.base + "/ok",
                    "headers": {
                        "Content-Type": "application/x-www-form-urlencoded",
                        "X-Test": "yes",
                        "Host": "canary.example",
                    },
                    "body": "a=1&b=2",
                    "timeout_ms": 3000,
                }
            )
        finally:
            deliverer.close()

        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["body"], "hello")
        self.assertEqual(res["headers"].get("x-echo"), "hi")
        self.assertEqual(engine.marked, ["p42"])
        self.assertEqual(res["dispatched_at_ms"], 1_700_000_123_000)

        rec = self.server.records[-1]
        self.assertEqual(rec["method"], "POST")
        self.assertEqual(rec["path"], "/ok")
        self.assertEqual(rec["body"], "a=1&b=2")
        self.assertEqual(rec["headers"].get("X-Test"), "yes")
        self.assertEqual(rec["headers"].get("Content-Type"), "application/x-www-form-urlencoded")
        self.assertEqual(rec["headers"].get("Host"), "canary.example")

    def test_redirect_is_captured_not_followed(self) -> None:
        deliverer = LocalDeliverer()
        try:
            res = deliverer.deliver_one({"method": "GET", "url": self.base + "/redir"})
        finally:
            deliverer.close()
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], 302)
        self.assertEqual(res["headers"].get("location"), "/ok")
        self.assertEqual([r["path"] for r in self.server.records], ["/redir"])

    def test_rejects_non_http_scheme_without_sending(self) -> None:
        deliverer = LocalDeliverer()
        try:
            res = deliverer.deliver_one({"url": "file:///etc/passwd"})
        finally:
            deliverer.close()
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], 0)
        self.assertIn("unsupported url scheme", res["error"])
        self.assertEqual(self.server.records, [])

    def test_timeout_surfaces_as_error_result(self) -> None:
        deliverer = LocalDeliverer()
        started = time.monotonic()
        try:
            res = deliverer.deliver_one(
                {"method": "GET", "url": self.base + "/slow", "timeout_ms": 500}
            )
        finally:
            deliverer.close()
        elapsed = time.monotonic() - started
        self.assertFalse(res["ok"])
        self.assertTrue(res["error"])
        self.assertLess(elapsed, 1.4)
        self.assertGreaterEqual(res["elapsed_ms"], 400)

    def test_large_body_is_truncated_to_go_limit(self) -> None:
        deliverer = LocalDeliverer()
        try:
            res = deliverer.deliver_one({"method": "GET", "url": self.base + "/big"})
        finally:
            deliverer.close()
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("body_truncated"))
        self.assertEqual(len(res["body"]), LocalDeliverer.MAX_BODY_BYTES)

    def test_batch_deliver_preserves_order_and_indexes(self) -> None:
        deliverer = LocalDeliverer()
        try:
            results = deliverer.deliver(
                [
                    {"method": "GET", "url": self.base + "/ok"},
                    {"method": "GET", "url": self.base + "/redir"},
                ],
                concurrency=2,
            )
        finally:
            deliverer.close()
        self.assertEqual([r["index"] for r in results], [0, 1])
        self.assertEqual([r["status"] for r in results], [200, 302])


# ---------------------------------------------------------------------------
# Wiring: Orchestrator / BidirectionalInvestigator must route requests through
# the injected deliverer and never call engine.deliver_one when one is supplied.
# ---------------------------------------------------------------------------


class _EngineStub:
    def __init__(self) -> None:
        self._n = 0
        self.events_list: list[dict[str, Any]] = []

    def register_probe(
        self, *, endpoint: str = "", carrier: str = "", field: str = "", profile=None, probe_id=None
    ) -> dict[str, Any]:
        self._n += 1
        pid = probe_id or f"p{self._n}"
        prof = profile.model_dump() if hasattr(profile, "model_dump") else dict(profile or {"kind": "text"})
        prof.setdefault("kind", "text")
        prof["canary_token"] = "MOB_LOCALTEST"
        return {
            "id": pid,
            "probe": {"id": pid, "profile": prof},
            "url": f"http://oob.test/c/{pid}",
            "redirect_url": f"http://oob.test/r/{pid}",
        }

    def morph_probe(self, probe_id: str, profile) -> dict[str, Any]:
        prof = profile.model_dump() if hasattr(profile, "model_dump") else dict(profile)
        prof["canary_token"] = prof.get("canary_token") or "MOB_LOCALTEST"
        return {"id": probe_id, "probe": {"id": probe_id, "profile": prof}}

    def events(self, probe_id=None, protocol=None, since_ms=None, limit=1000):
        return [e for e in self.events_list if not probe_id or e.get("probe_id") == probe_id]

    def deliver_one(self, req):
        raise AssertionError("engine deliverer must not be used when a local deliverer is injected")


class _SpyDeliverer:
    def __init__(self, status: int = 200, body: str = '{"success": true}') -> None:
        self.calls: list[dict[str, Any]] = []
        self.status = status
        self.body = body

    def deliver_one(self, req: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(dict(req))
        return {
            "index": 0,
            "probe_id": req.get("probe_id", ""),
            "ok": True,
            "status": self.status,
            "headers": {"content-type": "application/json"},
            "body": self.body,
            "elapsed_ms": 3,
            "dispatched_at_ms": 0,
        }


def _avatar_plan() -> CarrierPlan:
    return CarrierPlan(
        id="P001",
        endpoint_id="POST /api/avatar",
        title="POST /api/avatar · avatar_source",
        reason="test plan",
        confidence=0.82,
        steps=[
            StepPlan(
                name="main",
                method="POST",
                path="/api/avatar",
                content_type="application/json",
                body={"user_id": "u1", "avatar_source": "https://example.com/"},
            )
        ],
        inject=InjectPoint(
            location="json", path="avatar_source", carrier="direct_url", template="{url}"
        ),
        profile=Profile(kind="text"),
    )


class _ScriptedLLM:
    """One send_target_request turn then finish_investigation."""

    def __init__(self) -> None:
        self.available = True
        self.turns = 0

        class _Settings:
            model = "fake-local-delivery"

        self.settings = _Settings()

    def chat_messages_json(self, messages, *, max_tokens: int = 1600):
        self.turns += 1
        if self.turns == 1:
            return {
                "thought": "retry the plan endpoint with the canary",
                "tool": "send_target_request",
                "args": {
                    "method": "POST",
                    "path": "/api/avatar",
                    "content_type": "application/json",
                    "body": {"avatar_source": "$CANARY_URL"},
                },
            }
        return {"thought": "done", "tool": "finish_investigation", "args": {"summary": "done"}}

    def chat_json(self, system: str, user: str, *, max_tokens: int = 400):
        return None


class DelivererWiringTests(unittest.TestCase):
    def test_orchestrator_routes_through_injected_deliverer(self) -> None:
        engine = _EngineStub()
        spy = _SpyDeliverer()
        options = ScanOptions(
            base_url="http://target.test",
            callback_wait=0,
            redirect_check=False,
            quiet=True,
            workers=1,
        )
        report = Orchestrator(engine, None, deliverer=spy).execute([_avatar_plan()], options)
        self.assertEqual(len(spy.calls), 1)
        self.assertEqual(spy.calls[0]["url"], "http://target.test/api/avatar")
        self.assertIn("http://oob.test/c/", spy.calls[0]["body"])
        self.assertEqual(report.findings[0].classification, "no_callback")

    def test_investigator_send_target_request_uses_injected_deliverer(self) -> None:
        engine = _EngineStub()
        spy = _SpyDeliverer(body='{"ok": true}')
        llm = _ScriptedLLM()
        investigator = BidirectionalInvestigator(engine, llm, deliverer=spy)
        inv = investigator.investigate(
            plan=_avatar_plan(),
            probe_id="p1",
            oob_base="http://oob.test",
            canary_token="MOB_LOCALTEST",
            profile=Profile(kind="text"),
            suffix="",
            base_url="http://target.test",
            extra_headers={},
            request_timeout_ms=3000,
            insecure_tls=False,
            attempts=[
                Attempt(
                    phase="initial",
                    status=200,
                    method="POST",
                    url="http://target.test/api/avatar",
                    request_body='{"avatar_source": "https://example.com/"}',
                )
            ],
            initial_events=[],
            surface_endpoints=[],
            trigger_reason="test",
            js_sources={},
            max_steps=2,
        )
        self.assertEqual(len(spy.calls), 1)
        self.assertEqual(spy.calls[0]["url"], "http://target.test/api/avatar")
        self.assertIn("http://oob.test/c/p1", spy.calls[0]["body"])
        self.assertTrue(any(step.tool == "send_target_request" and step.ok for step in inv.trace))


@unittest.skipUnless(_ENGINE_BIN is not None, "morphoobd binary is not built yet")
class LocalDeliveryRealEngineTests(unittest.TestCase):
    """End-to-end: real morphoobd (OOB + events) + LocalDeliverer (target request)."""

    def test_local_deliverer_with_real_engine_callbacks(self) -> None:
        class FetchHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence fixture logs
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    body = {}
                url = str(body.get("avatar_source") or "")
                try:
                    with urllib.request.urlopen(url, timeout=3) as resp:
                        resp.read(16)
                    status, payload = 200, {"ok": True}
                except Exception as exc:  # unreachable canary
                    status, payload = 422, {"ok": False, "error": str(exc)}
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FetchHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "local delivery fixture", "version": "1"},
            "servers": [{"url": base}],
            "paths": {
                "/fetch": {
                    "post": {
                        "summary": "抓取远程头像地址",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["avatar_source"],
                                        "properties": {
                                            "avatar_source": {
                                                "type": "string",
                                                "format": "uri",
                                                "description": "头像图片地址，服务端会抓取该 URL",
                                            }
                                        },
                                    }
                                }
                            }
                        },
                    }
                }
            },
        }
        root = Path(__file__).resolve().parents[2]
        try:
            bundle = load_spec(text=json.dumps(spec), base_url=base, source_name="<local-delivery-fixture>")
            plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
            self.assertEqual(len(plans), 1, "fixture spec should yield exactly one carrier plan")
            plan = plans[0]
            plan.profile = Profile(kind="text")
            plan.url_suffix = ""
            with ManagedEngine(
                binary=_ENGINE_BIN, log_path=root / "out" / "engine-local-delivery-test.log"
            ) as engine:
                deliverer = LocalDeliverer(engine)
                try:
                    options = ScanOptions(
                        base_url=base,
                        callback_wait=0.5,
                        workers=1,
                        redirect_check=False,
                        quiet=True,
                        request_timeout_ms=5000,
                    )
                    report = Orchestrator(engine, None, deliverer=deliverer).execute(
                        [plan],
                        options,
                        spec_source=bundle.source,
                        engine_info={**engine.health(), "deliver_from": "local"},
                    )
                finally:
                    deliverer.close()
            finding = report.findings[0]
            self.assertEqual(finding.classification, "blind_http", finding.reason)
            self.assertEqual(finding.attempts[0].status, 200)
            # LocalDeliverer must still stamp dispatch time through the engine control API
            # so callback latency stays coherent in telemetry/triage.
            self.assertGreater(finding.attempts[0].dispatched_at_ms, 0)
            self.assertGreaterEqual(len(finding.accepted_events), 1)
            event = finding.accepted_events[0]
            self.assertEqual(event.protocol, "http")
            self.assertEqual(event.hop, 1)
        finally:
            server.shutdown()
            server.server_close()


class DeliverFromCliTests(unittest.TestCase):
    def test_scan_parser_exposes_deliver_from(self) -> None:
        from morphoob.cli import build_parser

        parser = build_parser()
        default = parser.parse_args(["scan", "--url", "https://target.test"])
        self.assertEqual(default.deliver_from, "engine")
        local = parser.parse_args(["scan", "--url", "https://target.test", "--deliver-from", "local"])
        self.assertEqual(local.deliver_from, "local")

    def test_report_surfaces_delivery_mode(self) -> None:
        from morphoob.models import ScanReport
        from morphoob.report import report_to_html, report_to_markdown

        rep = ScanReport(
            scanned_at="2026-01-01T00:00:00+00:00",
            base_url="http://target.test",
            spec_source="spec",
            engine={"deliver_from": "local"},
        )
        self.assertIn("投递出口：`local`", report_to_markdown(rep))
        self.assertIn("投递：<code>local</code>", report_to_html(rep))


if __name__ == "__main__":
    unittest.main()
