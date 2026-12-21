import json
import unittest
from urllib.parse import urlsplit

from morphoob.engine import EngineClient, EngineUnavailableError
from morphoob.models import CarrierPlan, InjectPoint, Profile, StepPlan
from morphoob.orchestrator import Orchestrator, ScanOptions


def make_event(probe_id, **kwargs):
    ev = {
        "probe_id": probe_id,
        "protocol": "http",
        "method": "GET",
        "path": f"/c/{probe_id}",
        "remote_ip": "10.0.0.9",
        "user_agent": "okhttp/4.12",
        "latency_ms": 12,
        "hop": 1,
        "served_kind": "text",
        "received_at_ms": 1_700_000_000_000,
        "headers": {},
    }
    ev.update(kwargs)
    return ev


class FakeEngine:
    def __init__(self, handler):
        self.handler = handler
        self.probes = {}
        self.morphs = []
        self.calls = []
        self.event_list = []
        self._n = 0

    def register_probe(self, *, endpoint="", carrier="", field="", profile=None, probe_id=None):
        self._n += 1
        pid = probe_id or f"p{self._n}"
        if hasattr(profile, "model_dump"):
            prof = profile.model_dump()
        elif isinstance(profile, dict):
            prof = dict(profile)
        else:
            prof = {"kind": "text"}
        prof.setdefault("kind", "text")
        prof["canary_token"] = prof.get("canary_token") or f"MOB_FAKE{self._n:04d}"
        self.probes[pid] = {
            "id": pid,
            "probe": {"id": pid, "surface": "", "profile": prof, "morph_history": [prof["kind"]]},
            "url": f"http://oob.test/c/{pid}",
            "redirect_url": f"http://oob.test/r/{pid}",
        }
        return self.probes[pid]

    def morph_probe(self, probe_id, profile):
        prof = profile.model_dump() if hasattr(profile, "model_dump") else dict(profile)
        prof["canary_token"] = prof.get("canary_token") or self.probes[probe_id]["probe"]["profile"]["canary_token"]
        self.probes[probe_id]["probe"]["profile"] = prof
        self.morphs.append((probe_id, prof["kind"]))
        return self.probes[probe_id]

    def deliver_one(self, req):
        self.calls.append(req)
        pid = req.get("probe_id")
        prof = self.probes.get(pid, {}).get("probe", {}).get("profile", {}) if pid else {}
        res = self.handler(self, req, prof)
        base = {
            "index": 0, "probe_id": pid, "ok": True, "status": None, "headers": {},
            "body": "", "elapsed_ms": 5, "dispatched_at_ms": 1, "error": None,
        }
        base.update(res)
        return base

    def events(self, probe_id=None, protocol=None, since_ms=None, limit=1000):
        return [dict(e) for e in self.event_list if not probe_id or e.get("probe_id") == probe_id]

    def health(self):
        return {"status": "ok", "base_url": "http://oob.test"}


def strict_handler(engine, req, prof):
    try:
        body = json.loads(req.get("body") or "{}")
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    val = str(body.get("avatar_source", ""))
    if not val.endswith(".png"):
        return {"status": 400, "body": '{"error":"invalid image format, expected PNG"}'}
    if prof.get("kind") != "png":
        return {"status": 422, "body": '{"error":"response is not a valid PNG image"}'}
    engine.event_list.append(
        make_event(req["probe_id"], path=f"/c/{req['probe_id']}.png", served_kind="png")
    )
    return {"status": 200, "body": '{"ok":true,"stored":true}'}


def avatar_plan():
    return CarrierPlan(
        id="P001",
        endpoint_id="POST /api/avatar",
        title="POST /api/avatar · avatar_source",
        reason="test plan",
        confidence=0.82,
        steps=[
            StepPlan(
                name="main", method="POST", path="/api/avatar", content_type="application/json",
                body={"user_id": "u1", "avatar_source": "https://example.com/"},
            )
        ],
        inject=InjectPoint(location="json", path="avatar_source", carrier="direct_url", template="{url}"),
        profile=Profile(kind="text"),
    )


def base_options(**kwargs):
    opts = dict(
        base_url="http://target.test", callback_wait=0, max_repair_rounds=2, workers=1,
        redirect_check=False, quiet=True,
    )
    opts.update(kwargs)
    return ScanOptions(**opts)


class StrictPngLoopTests(unittest.TestCase):
    def test_repair_morph_and_retry(self):
        engine = FakeEngine(strict_handler)
        report = Orchestrator(engine, None).execute(
            [avatar_plan()], base_options(extra_headers={"Authorization": "Bearer topsecret"})
        )
        f = report.findings[0]
        self.assertEqual(f.classification, "blind_http")
        self.assertEqual(f.severity, "medium")
        self.assertEqual(f.repair_rounds, 1)
        self.assertEqual([a.status for a in f.attempts], [400, 200])
        self.assertEqual([a.phase for a in f.attempts], ["initial", "repair"])
        self.assertTrue(str(f.attempts[-1].request_body).find(".png") >= 0)
        self.assertIn(("p1", "png"), engine.morphs)
        self.assertEqual(len(f.accepted_events), 1)
        self.assertEqual(f.accepted_events[0].served_kind, "png")
        self.assertTrue(f.injected_url.endswith(".png"))
        self.assertIn("safe_fetch", f.remediation_code)
        # Extra headers reach the engine but are redacted in attempt records.
        self.assertEqual(engine.calls[0]["headers"]["Authorization"], "Bearer topsecret")
        self.assertEqual(f.attempts[0].request_headers.get("Authorization"), "***")
        self.assertEqual(report.counts, {"blind_http": 1})
        self.assertEqual(report.filtered_callback_count, 0)


class TwoStepChainTests(unittest.TestCase):
    def test_runtime_id_and_trigger_repair(self):
        saved = {}

        def handler(engine, req, prof):
            path = urlsplit(req["url"]).path
            try:
                body = json.loads(req.get("body") or "{}")
            except ValueError:
                body = {}
            if path == "/api/webhooks" and req["method"] == "POST":
                saved["url"] = body.get("destination")
                return {"status": 201, "body": '{"id": 42}'}
            if path == "/api/webhooks/42/test":
                if "event_type" not in body:
                    return {
                        "status": 422,
                        "body": json.dumps(
                            {"detail": [{"type": "missing", "loc": ["body", "event_type"], "msg": "Field required"}]}
                        ),
                    }
                if saved.get("url"):
                    engine.event_list.append(make_event(req["probe_id"]))
                return {"status": 200, "body": '{"ok":true}'}
            return {"status": 404, "body": '{"error":"not found"}'}

        plan = CarrierPlan(
            id="P002",
            endpoint_id="POST /api/webhooks",
            steps=[
                StepPlan(
                    name="configure", method="POST", path="/api/webhooks",
                    content_type="application/json",
                    body={"destination": "https://example.com/", "event_types": ["user.created"]},
                ),
                StepPlan(
                    name="trigger", method="POST", path="/api/webhooks/{id}/test",
                    content_type="application/json", body={},
                ),
            ],
            inject=InjectPoint(step_index=0, location="json", path="destination", carrier="direct_url", template="{url}"),
            profile=Profile(kind="text"),
        )
        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([plan], base_options())
        f = report.findings[0]
        self.assertEqual(f.classification, "blind_http")
        self.assertEqual(f.repair_rounds, 1)
        self.assertEqual(len(f.attempts), 3)
        self.assertEqual(f.attempts[0].status, 201)
        self.assertTrue(f.attempts[1].url.endswith("/api/webhooks/42/test"))
        self.assertEqual(f.attempts[1].status, 422)
        self.assertTrue(f.attempts[2].url.endswith("/api/webhooks/42/test"))
        self.assertIn("event_type", str(f.attempts[2].request_body))
        self.assertEqual(f.attempts[2].status, 200)
        self.assertEqual(sum(1 for a in f.attempts if a.step_index == 0), 1)
        self.assertEqual(len(engine.calls), 3)


class EvidenceClassificationTests(unittest.TestCase):
    def test_full_read_skips_redirect_check(self):
        def handler(engine, req, prof):
            token = engine.probes[req["probe_id"]]["probe"]["profile"]["canary_token"]
            return {"status": 200, "body": f'{{"debug":"fetched morphoob-canary:{token}"}}'}

        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([avatar_plan()], base_options(redirect_check=True))
        f = report.findings[0]
        self.assertEqual(f.classification, "full_read")
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.repair_rounds, 0)
        self.assertEqual(len(f.attempts), 1)
        self.assertFalse(any(kind == "redirect" for _, kind in engine.morphs))
        self.assertIn(f.canary_token, f.evidence_snippet)

    def test_redirect_following_via_safe_hop2(self):
        def handler(engine, req, prof):
            try:
                body = json.loads(req.get("body") or "{}")
            except ValueError:
                body = {}
            val = str(body.get("target", ""))
            if "/r/" in val:
                engine.event_list.append(make_event(req["probe_id"], hop=2, path=f"/h2/{req['probe_id']}"))
            elif "/c/" in val:
                engine.event_list.append(make_event(req["probe_id"]))
            return {"status": 200, "body": "ok"}

        plan = CarrierPlan(
            id="P003", endpoint_id="POST /api/fetch",
            steps=[StepPlan(name="main", method="POST", path="/api/fetch", content_type="application/json", body={"target": ""})],
            inject=InjectPoint(location="json", path="target", carrier="direct_url", template="{url}"),
            profile=Profile(kind="text"),
        )
        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([plan], base_options(redirect_check=True))
        f = report.findings[0]
        self.assertEqual(f.classification, "redirect_following")
        self.assertEqual(len(f.accepted_events), 2)
        self.assertTrue(any(ev.hop == 2 for ev in f.accepted_events))
        self.assertTrue(any("/r/" in str(c["body"]) for c in engine.calls))
        self.assertFalse(any(kind == "redirect" for _, kind in engine.morphs))
        self.assertEqual(f.repair_rounds, 0)

    def test_failed_401_skips_redirect_check(self):
        def handler(engine, req, prof):
            return {"status": 401, "body": '{"error":"unauthorized"}'}

        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([avatar_plan()], base_options(redirect_check=True))
        f = report.findings[0]
        self.assertEqual(f.classification, "no_callback")
        self.assertEqual(len(engine.calls), 1)
        self.assertFalse(any(a.redirect_mode for a in f.attempts))

    def test_har_auth_headers_redacted_in_finding_plan_and_events(self):
        def handler(engine, req, prof):
            engine.event_list.append(
                make_event(
                    req["probe_id"],
                    headers={"Authorization": "Bearer leaked-cb", "User-Agent": "okhttp/4.12"},
                )
            )
            return {"status": 200, "body": "ok"}

        plan = avatar_plan()
        plan.steps[0].headers["Authorization"] = "Bearer har-secret"
        plan.steps[0].headers["Cookie"] = "sid=rawcookie"
        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([plan], base_options())
        f = report.findings[0]
        self.assertEqual(engine.calls[0]["headers"]["Authorization"], "Bearer har-secret")
        self.assertEqual(f.plan.steps[0].headers["Authorization"], "***")
        self.assertEqual(f.plan.steps[0].headers["Cookie"], "***")
        self.assertEqual(f.accepted_events[0].headers["Authorization"], "***")

    def test_full_read_detected_past_8kb_truncation(self):
        def handler(engine, req, prof):
            token = engine.probes[req["probe_id"]]["probe"]["profile"]["canary_token"]
            return {"status": 200, "body": ("A" * 9000) + f" echo:{token}"}

        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([avatar_plan()], base_options(redirect_check=True))
        f = report.findings[0]
        self.assertEqual(f.classification, "full_read")
        self.assertIn(f.canary_token, f.evidence_snippet)
        self.assertEqual(len(engine.calls), 1)

    def test_fake_preview_callback_is_filtered(self):
        def handler(engine, req, prof):
            if not engine.event_list:
                engine.event_list.append(
                    make_event(req["probe_id"], user_agent="Slackbot-LinkExpanding 1.0")
                )
            return {"status": 200, "body": "ok"}

        engine = FakeEngine(handler)
        report = Orchestrator(engine, None).execute([avatar_plan()], base_options())
        f = report.findings[0]
        self.assertEqual(f.classification, "false_positive_filtered")
        self.assertEqual(len(f.accepted_events), 0)
        self.assertEqual(len(f.filtered_events), 1)
        self.assertEqual(f.filtered_events[0].fake_score, 80)
        self.assertEqual(f.remediation_code, "")
        self.assertEqual(report.filtered_callback_count, 1)


class ReadOnlyGuardTests(unittest.TestCase):
    def test_read_only_skips_mutating_business_post_plan(self):
        engine = FakeEngine(lambda e, req, prof: {"status": 200, "body": "ok"})
        plan = CarrierPlan(
            id="P001",
            endpoint_id="POST /api/comment/addComment",
            title="addComment content",
            reason="test",
            steps=[
                StepPlan(
                    name="main",
                    method="POST",
                    path="/api/comment/addComment",
                    content_type="application/json",
                    body={"content": "x"},
                )
            ],
            inject=InjectPoint(location="json", path="content", carrier="direct_url"),
        )
        report = Orchestrator(engine, None).execute([plan], base_options(read_only=True))
        f = report.findings[0]
        self.assertEqual(f.classification, "error")
        self.assertIn("read-only", f.reason)
        self.assertEqual(engine.calls, [])

    def test_read_only_still_allows_auth_style_post(self):
        engine = FakeEngine(lambda e, req, prof: {"status": 200, "body": "ok"})
        plan = CarrierPlan(
            id="P001",
            endpoint_id="POST /api/sso/casLogin",
            title="CAS login",
            reason="test",
            steps=[
                StepPlan(
                    name="main",
                    method="POST",
                    path="/api/sso/casLogin",
                    content_type="application/x-www-form-urlencoded",
                    body={"validateurl": ""},
                )
            ],
            inject=InjectPoint(location="form", path="validateurl", carrier="direct_url"),
        )
        report = Orchestrator(engine, None).execute([plan], base_options(read_only=True))
        self.assertEqual(report.findings[0].classification, "no_callback")
        self.assertEqual(len(engine.calls), 1)


class EngineResilienceTests(unittest.TestCase):
    def test_transport_error_from_control_api_is_engine_unavailable(self):
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
        sock.close()
        client = EngineClient(f"http://127.0.0.1:{dead_port}", timeout=1.0)
        try:
            with self.assertRaises(EngineUnavailableError):
                client.health()
        finally:
            client.close()

    def test_final_event_poll_engine_loss_is_error_not_false_no_callback(self):
        class DyingEventsEngine(FakeEngine):
            def events(self, probe_id=None, protocol=None, since_ms=None, limit=1000):
                raise EngineUnavailableError("GET /api/events failed: connection refused")

        def handler(engine, req, prof):
            # Target returns a clean 200 with no canary echo; under the old code
            # the failed final poll silently became "no_callback".
            return {"status": 200, "body": '{"ok":true}'}

        engine = DyingEventsEngine(handler)
        orchestrator = Orchestrator(engine, None)
        report = orchestrator.execute([avatar_plan()], base_options())
        f = report.findings[0]
        self.assertEqual(f.classification, "error")
        self.assertIn("证据不完整", f.reason)
        self.assertIn("控制 API 不可达", f.reason)
        self.assertIsNotNone(orchestrator.engine_unavailable_reason)


if __name__ == "__main__":
    unittest.main()
