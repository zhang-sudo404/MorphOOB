import unittest

from morphoob.models import Attempt, CarrierPlan, InjectPoint, StepPlan
from morphoob.triage import detect_stack, score_event, triage


def make_plan():
    return CarrierPlan(
        endpoint_id="POST /api/proxy",
        steps=[StepPlan(method="POST", path="/api/proxy", content_type="application/json", body={})],
        inject=InjectPoint(location="json", path="url", carrier="direct_url", template="{url}"),
    )


def make_event(**kwargs):
    base = {
        "event_id": "ev_1",
        "probe_id": "p1",
        "protocol": "http",
        "method": "GET",
        "path": "/c/p1",
        "remote_ip": "203.0.113.9",
        "user_agent": "Go-http-client/1.1",
        "latency_ms": 25,
        "hop": 1,
        "served_kind": "text",
    }
    base.update(kwargs)
    return base


def make_attempt(**kwargs):
    base = {
        "phase": "initial",
        "round": 0,
        "step_index": 0,
        "step_name": "main",
        "method": "POST",
        "url": "http://target.test/api/proxy",
        "status": 200,
        "response_body": '{"ok":true}',
        "response_headers": {},
        "elapsed_ms": 15,
    }
    base.update(kwargs)
    return Attempt(**base)


class FakeLLM:
    available = True
    last_error = None

    def __init__(self, note="LLM 复核：UA 为 Slack 预览机器人，判定假回调。"):
        self.note = note
        self.calls = 0

    def chat_json(self, system, user, max_tokens=400):
        self.calls += 1
        return {"note": self.note}


class FakeScoreTests(unittest.TestCase):
    def test_preview_ua_is_fake(self):
        ev = score_event(make_event(user_agent="Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"))
        self.assertTrue(ev.is_fake)
        self.assertGreaterEqual(ev.fake_score, 80)

    def test_gateway_ua_is_fake(self):
        ev = score_event(make_event(user_agent="Mozilla/5.0 urlscan.io"))
        self.assertTrue(ev.is_fake)

    def test_browser_ua_alone_is_suspicious_not_fake(self):
        ev = score_event(make_event(user_agent="Mozilla/5.0 (Windows NT 10.0) Chrome/124.0 Safari/537.36"))
        self.assertFalse(ev.is_fake)
        self.assertEqual(ev.fake_score, 35)

    def test_browser_ua_plus_latency_outlier_is_fake(self):
        ev = score_event(
            make_event(
                user_agent="Mozilla/5.0 (Windows NT 10.0) Chrome/124.0 Safari/537.36",
                latency_ms=120_000,
            )
        )
        self.assertTrue(ev.is_fake)
        self.assertTrue(any("latency" in r for r in ev.fake_reasons))

    def test_server_client_ua_is_accepted(self):
        for ua in ("Go-http-client/1.1", "python-requests/2.32", "axios/1.7", "okhttp/4.12", "Java/17"):
            ev = score_event(make_event(user_agent=ua))
            self.assertFalse(ev.is_fake, ua)
            self.assertEqual(ev.fake_score, 0)

    def test_latency_outlier_alone_is_not_fake(self):
        ev = score_event(make_event(latency_ms=90_000))
        self.assertFalse(ev.is_fake)
        self.assertGreater(ev.fake_score, 0)

    def test_configured_scanner_netblock_is_fake(self):
        from unittest.mock import patch

        with patch.dict("os.environ", {"MORPHOOB_FAKE_CB_CIDRS": "203.0.113.0/24"}):
            ev = score_event(make_event(remote_ip="203.0.113.9"))
        self.assertTrue(ev.is_fake)
        self.assertTrue(any("netblock" in r for r in ev.fake_reasons))
        with patch.dict("os.environ", {"MORPHOOB_FAKE_CB_CIDRS": ""}):
            ev2 = score_event(make_event(remote_ip="203.0.113.9"))
        self.assertFalse(ev2.is_fake)

    def test_loopback_source_mismatch_adds_signal(self):
        ev = score_event(make_event(remote_ip="198.51.100.7"), target_base_url="http://127.0.0.1:8000")
        self.assertEqual(ev.fake_score, 20)
        self.assertFalse(ev.is_fake)
        ok = score_event(make_event(remote_ip="127.0.0.1"), target_base_url="http://127.0.0.1:8000")
        self.assertEqual(ok.fake_score, 0)
        docker_bridge = score_event(make_event(remote_ip="172.17.0.1"), target_base_url="http://127.0.0.1:8000")
        self.assertEqual(docker_bridge.fake_score, 0)


class TriageTests(unittest.TestCase):
    def run_triage(self, attempts, events, llm=None, stack="auto"):
        return triage(
            plan=make_plan(),
            probe_id="p1",
            canary_token="MOB_TEST1234",
            attempts=attempts,
            raw_events=events,
            llm=llm,
            stack=stack,
        )

    def test_full_read_with_canary_echo(self):
        result = self.run_triage(
            [make_attempt(response_body="saved. fetched body: morphoob-canary:MOB_TEST1234")],
            [make_event(user_agent="Slackbot-LinkExpanding")],
        )
        self.assertEqual(result.classification, "full_read")
        self.assertEqual(result.severity, "high")
        self.assertIn("MOB_TEST1234", result.evidence_snippet)
        self.assertEqual(len(result.accepted_events), 0)
        self.assertEqual(len(result.filtered_events), 1)

    def test_full_read_evidence_in_header(self):
        result = self.run_triage(
            [make_attempt(response_headers={"X-Echo": "MOB_TEST1234"})],
            [],
        )
        self.assertEqual(result.classification, "full_read")

    def test_redirect_following(self):
        result = self.run_triage(
            [make_attempt()],
            [make_event(hop=1), make_event(hop=2, path="/h2/p1", event_id="ev_2")],
        )
        self.assertEqual(result.classification, "redirect_following")
        self.assertEqual(result.severity, "medium")
        self.assertEqual(len(result.accepted_events), 2)

    def test_blind_http(self):
        result = self.run_triage([make_attempt()], [make_event()])
        self.assertEqual(result.classification, "blind_http")
        self.assertEqual(result.severity, "medium")

    def test_dns_only(self):
        dns_event = make_event(protocol="dns", method="", path="", query_name="p1.oob.test", query_type="A", user_agent="")
        result = self.run_triage([make_attempt()], [dns_event])
        self.assertEqual(result.classification, "dns_only")
        self.assertEqual(result.severity, "low")

    def test_false_positive_filtered(self):
        result = self.run_triage(
            [make_attempt()],
            [make_event(user_agent="Slackbot-LinkExpanding 1.0", event_id="ev_fake")],
        )
        self.assertEqual(result.classification, "false_positive_filtered")
        self.assertEqual(result.severity, "info")
        self.assertEqual(len(result.accepted_events), 0)
        self.assertEqual(len(result.filtered_events), 1)

    def test_no_callback_after_422(self):
        result = self.run_triage(
            [make_attempt(status=422, response_body='{"detail":"invalid image"}')], []
        )
        self.assertEqual(result.classification, "no_callback")
        self.assertIn("422", result.reason)

    def test_error_when_transport_failed(self):
        result = self.run_triage([make_attempt(status=None, error="dial tcp: connection refused")], [])
        self.assertEqual(result.classification, "error")
        # Two-step chain: step 0 returned 201, step 1 failed at transport layer.
        partial = self.run_triage(
            [
                make_attempt(step_index=0, status=201),
                make_attempt(step_index=1, status=None, error="dial tcp: connection refused"),
            ],
            [],
        )
        self.assertEqual(partial.classification, "error")

    def test_llm_note_does_not_change_classification(self):
        fake = FakeLLM()
        result = self.run_triage(
            [make_attempt()],
            [make_event(user_agent="Slackbot-LinkExpanding", event_id="ev_fake")],
            llm=fake,
        )
        self.assertEqual(fake.calls, 1)
        self.assertEqual(result.classification, "false_positive_filtered")
        self.assertEqual(result.triage_source, "rules+llm")
        self.assertIn("Slack", result.llm_note)

    def test_no_events_no_llm_call(self):
        fake = FakeLLM()
        result = self.run_triage([make_attempt()], [], llm=fake)
        self.assertEqual(fake.calls, 0)
        self.assertEqual(result.classification, "no_callback")

    def test_detect_stack(self):
        attempts = [make_attempt(response_headers={"Server": "nginx", "X-Powered-By": "Express"})]
        self.assertEqual(detect_stack(attempts), "node")
        attempts = [make_attempt(response_headers={"Server": "Apache-Coyote/1.1", "X-Powered-By": "Servlet"})]
        self.assertEqual(detect_stack(attempts), "java")
        self.assertEqual(detect_stack(attempts, override="go"), "go")
        self.assertEqual(detect_stack([make_attempt()]), "python")
        # CDN Via header containing "edge-node" must not misclassify as node.js.
        cdn_attempts = [make_attempt(response_headers={"Server": "gunicorn", "Via": "1.1 edge-node-03"})]
        self.assertEqual(detect_stack(cdn_attempts), "python")


if __name__ == "__main__":
    unittest.main()
