"""Unit tests for conservative vs explore LLM mode and preserved hard safety invariants."""

from __future__ import annotations

import json
import unittest
from typing import Any

from morphoob.cli import build_parser
from morphoob.coordinator import CampaignCoordinator, CoordinatorOptions
from morphoob.discover_static import _llm_extract_js_endpoints
from morphoob.investigator import BidirectionalInvestigator
from morphoob.models import ApiEndpoint, Attempt, CarrierPlan, Finding, InjectPoint, ParamSpec, Profile, ScanReport, StepPlan
from morphoob.orchestrator import ScanOptions
from morphoob.planner import discover_and_plan_with_workspace
from morphoob.workspace import FrontendWorkspace


class _ScriptedLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.available = True
        self.calls = 0
        self.last_error: str | None = None
        self.settings = type("S", (), {"model": "scripted-test"})()

    def _next(self) -> dict[str, Any] | None:
        self.calls += 1
        if not self._responses:
            return None
        return self._responses.pop(0)

    def chat_json(self, system: str, user: str, *, max_tokens: int = 2000) -> dict[str, Any] | None:
        return self._next()

    def chat_messages_json(self, messages: list[dict[str, str]], *, max_tokens: int = 2000) -> dict[str, Any] | None:
        return self._next()

    def usage_snapshot(self) -> dict[str, int]:
        return {"calls": self.calls, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}


class _FakeEngine:
    supports_morph = True
    supports_redirect = True

    def health(self) -> dict[str, Any]:
        return {"status": "ok"}

    def events(self, probe_id: str | None = None, **kwargs: Any) -> list[dict[str, Any]]:
        return []

    def morph_probe(self, probe_id: str, profile: Any) -> dict[str, Any]:
        return {"probe": {"id": probe_id, "profile": profile.public_dict() if hasattr(profile, "public_dict") else profile}}

    def deliver_one(self, req: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "status": 200, "headers": {}, "body": "ok", "elapsed_ms": 5}


class TestExploreMode(unittest.TestCase):
    def test_static_js_review_conservative_drops_vs_explore_keeps_hypothesis(self) -> None:
        sources = [("app.js", 'fetch("/api/real/ping");')]
        payload = {
            "endpoints": [
                {"method": "POST", "path": "/api/hidden/obfuscated", "body_fields": ["targetUrl"], "reason": "decoded b64"},
                {"method": "GET", "path": "https://evil.example/offsite", "query_fields": ["url"], "reason": "offsite"},
            ]
        }
        notes_c: list[str] = []
        eps_c = _llm_extract_js_endpoints(
            sources, base_url="http://127.0.0.1:8000", llm=_ScriptedLLM([payload]), notify=notes_c.append, llm_mode="conservative"
        )
        self.assertEqual(eps_c, [])
        self.assertTrue(any("dropped ungrounded" in n for n in notes_c))

        notes_e: list[str] = []
        eps_e = _llm_extract_js_endpoints(
            sources, base_url="http://127.0.0.1:8000", llm=_ScriptedLLM([payload]), notify=notes_e.append, llm_mode="explore"
        )
        self.assertEqual([e.path for e in eps_e], ["/api/hidden/obfuscated"])
        self.assertIn("discovered:llm_hypothesis", eps_e[0].tags)
        self.assertTrue(any("kept hypothesis" in n for n in notes_e))

    def test_planner_explore_keeps_ungrounded_as_lower_priority_hypothesis(self) -> None:
        ws = FrontendWorkspace(base_url="http://127.0.0.1:8000", start_url="http://127.0.0.1:8000/")
        ws.add_asset("app.js", kind="js", url="http://127.0.0.1:8000/app.js", content='fetch("/api/real/fetch")')
        ep_real = ApiEndpoint(
            id="GET /api/real/fetch",
            method="GET",
            path="/api/real/fetch",
            parameters=[ParamSpec(name="url", location="query", path="url", type="string")],
            query_example={"url": "http://example.invalid"},
            tags=["discovered:openapi"],
        )
        finish = {
            "tool": "finish_planning",
            "args": {
                "discovered_endpoints": [
                    {"method": "POST", "path": "/api/secret/import", "fields": ["remoteUrl"]},
                ],
                "plans": [
                    {
                        "endpoint_id": "POST /api/secret/import",
                        "location": "json",
                        "parameter_path": "remoteUrl",
                        "carrier": "direct_url",
                        "confidence": 0.92,
                        "reason": "decoded hidden route",
                    }
                ],
            },
        }
        plans_c, warns_c, _ = discover_and_plan_with_workspace(
            [ep_real], workspace=ws, llm=_ScriptedLLM([finish]), max_candidates=10, use_llm=True, llm_mode="conservative"
        )
        self.assertFalse(any(p.endpoint_id == "POST /api/secret/import" for p in plans_c))
        self.assertTrue(any("ungrounded" in w for w in warns_c))

        plans_e, _, _ = discover_and_plan_with_workspace(
            [ep_real], workspace=ws, llm=_ScriptedLLM([finish]), max_candidates=10, use_llm=True, llm_mode="explore"
        )
        hyp = [p for p in plans_e if p.endpoint_id == "POST /api/secret/import"]
        self.assertEqual(len(hyp), 1)
        self.assertEqual(hyp[0].source, "llm_hypothesis")
        self.assertLessEqual(hyp[0].confidence, 0.62)
        self.assertEqual(plans_e[0].endpoint_id, "GET /api/real/fetch")

    def test_investigator_explore_allows_ungrounded_and_more_revisions_but_keeps_hard_locks(self) -> None:
        ws = FrontendWorkspace(base_url="http://127.0.0.1:8000", start_url="http://127.0.0.1:8000/")
        ws.add_asset("app.js", kind="js", url="http://127.0.0.1:8000/app.js", content='console.log("ok")')
        base_plan = CarrierPlan(
            id="P001",
            endpoint_id="POST /api/start",
            steps=[StepPlan(method="POST", path="/api/start", content_type="application/json", body={"url": ""})],
            inject=InjectPoint(location="json", path="url"),
        )
        actions = [
            # 1. Ungrounded same-origin revision -> allowed in explore, rejected in conservative
            {"tool": "revise_candidate_spec", "args": {"method": "POST", "path": "/api/hidden1", "inject_location": "json", "inject_path": "remote_uri", "reason": "h1"}},
            # 2. Second & third revisions -> allowed in explore (>2 cap!)
            {"tool": "revise_candidate_spec", "args": {"method": "POST", "path": "/api/hidden2", "inject_location": "json", "inject_path": "remote_uri", "reason": "h2"}},
            {"tool": "revise_candidate_spec", "args": {"method": "POST", "path": "/api/hidden3", "inject_location": "json", "inject_path": "remote_uri", "reason": "h3"}},
            # 3. Hard lock: off-origin request MUST still be blocked!
            {"tool": "send_target_request", "args": {"method": "GET", "path": "https://other.example/steal"}},
            # 4. Hard lock: destructive path STILL blocked unless allow_destructive_paths=True
            {"tool": "revise_candidate_spec", "args": {"method": "POST", "path": "/api/delete", "inject_location": "json", "inject_path": "remote_uri", "reason": "del"}},
            # 5. Hard lock: anti-cross-talk canary injection on unrelated path blocked
            {"tool": "send_target_request", "args": {"method": "POST", "path": "/api/other", "body": {"x": "$CANARY_URL"}}},
            {"tool": "finish_investigation", "args": {"summary": "done"}},
        ]
        inv_e = BidirectionalInvestigator(_FakeEngine(), _ScriptedLLM(actions))
        res_e = inv_e.investigate(
            plan=base_plan,
            probe_id="p123",
            oob_base="http://127.0.0.1:9091",
            canary_token="MOB_TEST",
            profile=Profile(kind="text"),
            suffix="",
            base_url="http://127.0.0.1:8000",
            extra_headers={},
            request_timeout_ms=2000,
            insecure_tls=False,
            attempts=[Attempt(method="POST", url="http://127.0.0.1:8000/api/start", status=404)],
            initial_events=[],
            surface_endpoints=[],
            workspace=ws,
            trigger_reason="http 404",
            max_steps=10,
            llm_mode="explore",
        )
        self.assertTrue(res_e.trace[0].ok)
        self.assertTrue(res_e.trace[1].ok)
        self.assertTrue(res_e.trace[2].ok)
        self.assertEqual(res_e.revised_plan.source, "llm_hypothesis")
        self.assertEqual(res_e.revised_plan.endpoint_id, "POST /api/hidden3")
        self.assertFalse(res_e.trace[3].ok)
        self.assertIn("out-of-scope", res_e.trace[3].observation)
        self.assertFalse(res_e.trace[4].ok)
        self.assertIn("destructive", res_e.trace[4].observation)
        self.assertFalse(res_e.trace[5].ok)
        self.assertIn("cross-endpoint", res_e.trace[5].observation)

        # Conservative mode still rejects the ungrounded revision.
        inv_c = BidirectionalInvestigator(
            _FakeEngine(),
            _ScriptedLLM([actions[0], {"tool": "finish_investigation", "args": {"summary": "done"}}]),
        )
        res_c = inv_c.investigate(
            plan=base_plan,
            probe_id="p123",
            oob_base="http://127.0.0.1:9091",
            canary_token="MOB_TEST",
            profile=Profile(kind="text"),
            suffix="",
            base_url="http://127.0.0.1:8000",
            extra_headers={},
            request_timeout_ms=2000,
            insecure_tls=False,
            attempts=[Attempt(method="POST", url="http://127.0.0.1:8000/api/start", status=404)],
            initial_events=[],
            surface_endpoints=[],
            workspace=ws,
            trigger_reason="http 404",
            max_steps=6,
            llm_mode="conservative",
        )
        self.assertFalse(res_c.trace[0].ok)
        self.assertIn("ungrounded", res_c.trace[0].observation)

        # Explicit --allow-destructive-paths opt-in unlocks destructive path on authorized origin.
        inv_d = BidirectionalInvestigator(
            _FakeEngine(),
            _ScriptedLLM([actions[4], {"tool": "finish_investigation", "args": {"summary": "done"}}]),
        )
        res_d = inv_d.investigate(
            plan=base_plan,
            probe_id="p123",
            oob_base="http://127.0.0.1:9091",
            canary_token="MOB_TEST",
            profile=Profile(kind="text"),
            suffix="",
            base_url="http://127.0.0.1:8000",
            extra_headers={},
            request_timeout_ms=2000,
            insecure_tls=False,
            attempts=[Attempt(method="POST", url="http://127.0.0.1:8000/api/start", status=404)],
            initial_events=[],
            surface_endpoints=[],
            workspace=ws,
            trigger_reason="http 404",
            max_steps=6,
            llm_mode="explore",
            allow_destructive_paths=True,
        )
        self.assertTrue(res_d.trace[0].ok)

    def test_coordinator_runs_grounded_wave_before_hypothesis_wave(self) -> None:
        waves: list[list[str]] = []

        class FakeOrch:
            llm = None
            engine_unavailable_reason = None

            def _log(self, msg: str, quiet: bool = False) -> None:
                return

            def execute(self, batch, options, **kwargs) -> ScanReport:
                waves.append([p.endpoint_id for p in batch])
                findings = [
                    Finding(
                        plan=p,
                        classification="no_callback",
                        classification_label="未触发回调",
                        severity="info",
                        attempts=[Attempt(method="GET", url=options.base_url + p.steps[0].path, status=200)],
                    )
                    for p in batch
                ]
                return ScanReport(
                    base_url=options.base_url,
                    total_plans=len(findings),
                    counts={"no_callback": len(findings)},
                    findings=findings,
                )

        p_ground = CarrierPlan(
            id="P001", endpoint_id="GET /api/real", source="heuristic",
            steps=[StepPlan(method="GET", path="/api/real")],
            inject=InjectPoint(location="query", path="url"),
        )
        p_hyp = CarrierPlan(
            id="P002", endpoint_id="POST /api/hyp", source="llm_hypothesis",
            steps=[StepPlan(method="POST", path="/api/hyp")],
            inject=InjectPoint(location="json", path="url"),
        )
        report = CampaignCoordinator(FakeOrch()).run(
            endpoints=[],
            plans=[p_hyp, p_ground],
            scan_options=ScanOptions(base_url="http://127.0.0.1:8000", llm_mode="explore", quiet=True),
            coord_options=CoordinatorOptions(profile="quick"),
        )
        self.assertEqual(waves, [["GET /api/real"], ["POST /api/hyp"]])
        self.assertEqual(report.llm_mode, "explore")

    def test_cli_parser_accepts_llm_mode_and_destructive_flag(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["scan", "--spec", "a.yaml", "--llm-mode", "explore", "--allow-destructive-paths"])
        self.assertEqual(args.llm_mode, "explore")
        self.assertTrue(args.allow_destructive_paths)

        args_plan = parser.parse_args(["plan", "--spec", "a.yaml", "--llm-mode", "explore"])
        self.assertEqual(args_plan.llm_mode, "explore")


if __name__ == "__main__":
    unittest.main()
