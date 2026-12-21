import json
import unittest

from morphoob.models import CarrierPlan, InjectPoint, Profile, StepPlan
from morphoob.repair import RepairAgent, _extract_missing_fields


def make_plan():
    return CarrierPlan(
        endpoint_id="POST /api/webhooks/test",
        steps=[StepPlan(name="main", method="POST", path="/api/webhooks/test", content_type="application/json", body={})],
        inject=InjectPoint(location="json", path="event_type", carrier="direct_url", template="{url}"),
    )


class FakeLLM:
    available = True
    last_error = None

    def __init__(self, response):
        self.response = response
        self.calls = 0

    def chat_json(self, system, user, max_tokens=1200):
        self.calls += 1
        return self.response


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan()
        self.agent = RepairAgent(None)
        self.probe_url = "http://127.0.0.1:9091/c/p1"

    def decide(self, body, status=422, profile=None, suffix="", agent=None):
        agent = agent or self.agent
        profile = profile or Profile(kind="text")
        return agent.decide(
            plan=self.plan,
            step_index=0,
            step=self.plan.steps[0],
            current_body={},
            current_query={},
            current_headers={},
            response={"status": status, "body": body, "headers": {}},
            profile=profile,
            suffix=suffix,
            probe_url=self.probe_url,
            round_no=1,
        )

    def test_extract_fastapi_missing_fields(self):
        body = json.dumps(
            {"detail": [{"type": "missing", "loc": ["body", "event_type"], "msg": "Field required"}]}
        )
        self.assertEqual(_extract_missing_fields(body), ["event_type"])
        nested = json.dumps(
            {"detail": [{"loc": ["body", "config", "callback_url"], "msg": "Field required"}]}
        )
        self.assertEqual(_extract_missing_fields(nested), ["config.callback_url"])

    def test_fills_missing_event_type(self):
        body = json.dumps({"detail": [{"loc": ["body", "event_type"], "msg": "Field required"}]})
        decision = self.decide(body)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.body_patch.get("event_type"), "test")
        self.assertIsNone(decision.profile)
        self.assertIsNone(decision.url_suffix)
        self.assertEqual(decision.step_index, 0)

    def test_fills_nested_url_field_with_canary(self):
        body = json.dumps({"detail": [{"loc": ["body", "config", "callback_url"], "msg": "missing"}]})
        decision = self.decide(body)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.body_patch["config"]["callback_url"], self.probe_url)

    def test_fills_missing_format_for_png_profile(self):
        decision = self.decide(
            json.dumps({"error": "missing field: format"}), status=400, profile=Profile(kind="png"), suffix=".png"
        )
        self.assertIsNotNone(decision)
        self.assertEqual(decision.body_patch.get("format"), "png")

    def test_png_validation_wall(self):
        decision = self.decide("invalid image format, expected PNG", status=400)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.profile.kind, "png")
        self.assertIsNone(decision.profile.content_type)
        self.assertEqual(decision.url_suffix, ".png")

    def test_json_validation_wall(self):
        decision = self.decide("response is not valid JSON", status=422)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.profile.kind, "json")
        self.assertEqual(decision.url_suffix, ".json")

    def test_extension_only_error(self):
        decision = self.decide("URL must end with .jpg", status=400)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.profile.kind, "jpeg")
        self.assertEqual(decision.url_suffix, ".jpg")

    def test_unknown_error_returns_none_without_llm(self):
        self.assertIsNone(self.decide("upstream rejected payload", status=400))

    def test_llm_fallback_repair(self):
        fake = FakeLLM(
            {
                "give_up": False,
                "profile_kind": "json",
                "url_suffix": "json",
                "body_patch": {"meta": {"source": "$CANARY_URL"}, "event_type": "test"},
                "query_patch": {"debug": "1"},
                "headers_patch": {"X-Test": "1"},
                "reason": "need JSON response and metadata",
            }
        )
        agent = RepairAgent(fake)
        decision = self.decide("upstream rejected payload", status=400, agent=agent)
        self.assertIsNotNone(decision)
        self.assertEqual(fake.calls, 1)
        self.assertEqual(decision.profile.kind, "json")
        self.assertEqual(decision.url_suffix, ".json")
        self.assertEqual(decision.body_patch["meta"]["source"], self.probe_url + ".json")
        self.assertEqual(decision.body_patch["event_type"], "test")
        self.assertEqual(decision.query_patch, {"debug": "1"})
        self.assertEqual(decision.headers_patch, {"X-Test": "1"})

    def test_request_json_syntax_error_does_not_morph_to_json(self):
        self.assertIsNone(self.decide("Invalid JSON body: unexpected character", status=400))
        self.assertIsNone(self.decide("JSON decode error: Expecting value", status=400))

    def test_missing_query_field_routes_to_query_patch(self):
        body = json.dumps({"detail": [{"loc": ["query", "token"], "msg": "Field required"}]})
        decision = self.decide(body, status=422)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.query_patch.get("token"), "test")
        self.assertEqual(decision.body_patch, {})

    def test_llm_repair_redacts_sensitive_headers(self):
        captured = {}

        class SpyLLM(FakeLLM):
            def chat_json(self, system, user, max_tokens=1200):
                captured["user"] = user
                return super().chat_json(system, user, max_tokens=max_tokens)

        spy = SpyLLM({"give_up": True, "reason": "stop"})
        RepairAgent(spy).decide(
            plan=self.plan,
            step_index=0,
            step=self.plan.steps[0],
            current_body={},
            current_query={},
            current_headers={"Authorization": "Bearer supersecret", "X-Normal": "ok"},
            response={"status": 400, "body": "unknown rejection", "headers": {"Set-Cookie": "sid=topsecret"}},
            profile=Profile(kind="text"),
            suffix="",
            probe_url=self.probe_url,
            round_no=1,
        )
        self.assertNotIn("supersecret", captured["user"])
        self.assertNotIn("topsecret", captured["user"])
        self.assertIn("***", captured["user"])

    def test_llm_give_up(self):
        fake = FakeLLM({"give_up": True, "reason": "auth wall"})
        decision = self.decide("unauthorized role", status=400, agent=RepairAgent(fake))
        self.assertIsNotNone(decision)
        self.assertTrue(decision.give_up)
        self.assertFalse(decision.has_changes())


if __name__ == "__main__":
    unittest.main()
