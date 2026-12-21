import json
import shutil
import unittest
from pathlib import Path

from morphoob.models import (
    Attempt,
    CallbackEventModel,
    CarrierPlan,
    Finding,
    InjectPoint,
    ScanReport,
    StepPlan,
)
from morphoob.report import (
    report_to_html,
    report_to_json,
    report_to_markdown,
    report_to_sarif,
    write_reports,
)

ROOT = Path(__file__).resolve().parents[2]


def sample_report():
    plan = CarrierPlan(
        id="P001",
        title="POST /api/avatar · avatar_source · direct_url",
        endpoint_id="POST /api/avatar",
        reason="字段 avatar_source 命中 URL 语义",
        confidence=0.9,
        steps=[
            StepPlan(
                method="POST", path="/api/avatar", content_type="application/json",
                body={"user_id": "u1", "avatar_source": "https://oob/c/p1.png"},
            )
        ],
        inject=InjectPoint(location="json", path="avatar_source", carrier="direct_url", template="{url}"),
    )
    attempt = Attempt(
        phase="repair", round=1, step_index=0, step_name="main", method="POST",
        url="http://target.test/api/avatar", status=200, elapsed_ms=21,
        request_body='{"user_id":"u1","avatar_source":"http://oob/c/p1.png"}',
        response_body='{"ok":true}', profile_kind="png", url_suffix=".png",
        repair_reason="error suggests the OOB response must be valid PNG; add .png suffix",
    )
    accepted = CallbackEventModel(
        event_id="ev_1", probe_id="p1", protocol="http", method="GET", path="/c/p1.png",
        remote_ip="10.0.0.9", user_agent="okhttp/4.12", latency_ms=18, hop=1, served_kind="png",
        received_at_ms=1, fake_score=0, is_fake=False,
    )
    filtered = CallbackEventModel(
        event_id="ev_fake", probe_id="p1", protocol="http", method="GET", path="/c/p1",
        remote_ip="198.51.100.7", user_agent="Slackbot-LinkExpanding 1.0", latency_ms=30,
        hop=1, served_kind="text", received_at_ms=2, fake_score=80,
        fake_reasons=["preview/link-bot User-Agent"], is_fake=True,
    )
    finding = Finding(
        plan=plan, probe_id="p1", injected_url="http://oob/c/p1.png", canary_token="MOB_TEST1234",
        classification="full_read", classification_label="Full-Read（响应回显金丝雀内容）",
        severity="high", confidence=0.98, reason="响应回显金丝雀 token",
        evidence_snippet="debug: morphoob-canary:MOB_TEST1234", accepted_events=[accepted],
        filtered_events=[filtered], attempts=[attempt], repair_rounds=1,
        triage_source="rules+llm", llm_note="LLM 复核说明", recommended_stack="python",
        remediation_code="def safe_fetch(url):\n    return b''",
    )
    no_cb = Finding(
        plan=plan.model_copy(deep=True),
        classification="no_callback", classification_label="未触发回调", severity="info",
        confidence=0.7, reason="2xx 但无回调", attempts=[attempt],
    )
    return ScanReport(
        scanned_at="2026-01-01T00:00:00+00:00",
        base_url="http://target.test",
        spec_source="demo.yaml",
        business_hint="头像导入",
        llm_enabled=True,
        llm_model="deepseek-chat",
        total_plans=2,
        counts={"full_read": 1, "no_callback": 1},
        findings=[finding, no_cb],
        warnings=["sample warning"],
        filtered_callback_count=1,
    )


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.report = sample_report()

    def test_json_round_trip(self):
        data = json.loads(report_to_json(self.report))
        self.assertEqual(data["tool"], "MorphOOB")
        self.assertEqual(data["counts"]["full_read"], 1)
        self.assertEqual(data["findings"][0]["classification"], "full_read")
        self.assertEqual(data["findings"][0]["attempts"][0]["phase"], "repair")

    def test_markdown_contents(self):
        md = report_to_markdown(self.report)
        self.assertIn("# MorphOOB SSRF 审计报告", md)
        self.assertIn("Full-Read", md)
        self.assertIn("被过滤的假回调", md)
        self.assertIn("Slackbot-LinkExpanding", md)
        self.assertIn("def safe_fetch", md)
        self.assertIn("LLM 复核说明", md)
        self.assertIn("sample warning", md)

    def test_html_contents(self):
        html = report_to_html(self.report)
        self.assertTrue(html.startswith("<!doctype html>"))
        self.assertIn("MorphOOB · SSRF 审计报告", html)
        self.assertIn("MOB_TEST1234", html)
        self.assertIn("Slackbot-LinkExpanding", html)
        self.assertIn("safe_fetch", html)

    def test_html_escapes_untrusted_markup(self):
        rep = sample_report()
        rep.findings[0].reason = '<script>alert("xss")</script>'
        rep.findings[0].accepted_events[0].user_agent = '"><img src=x onerror=alert(1)>'
        rendered = report_to_html(rep)
        self.assertNotIn("<script>alert", rendered)
        self.assertNotIn("<img src=x onerror", rendered)
        self.assertIn("&lt;script&gt;alert", rendered)

    def test_sarif_structure(self):
        sarif = json.loads(report_to_sarif(self.report))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "MorphOOB")
        self.assertEqual(len(run["results"]), 1)
        result = run["results"][0]
        self.assertEqual(result["ruleId"], "morphoob/full-read")
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["properties"]["filtered_callbacks"], 1)
        self.assertIn("morphoob://endpoint/", result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertIn("morphoob/blind-http", rule_ids)

    def test_write_reports(self):
        out = ROOT / "out" / "test-reports"
        if out.exists():
            shutil.rmtree(out)
        try:
            written = write_reports(self.report, out)
            self.assertEqual(set(written), {"json", "md", "html", "sarif"})
            for path in written.values():
                self.assertTrue(Path(path).is_file())
            self.assertGreater((out / "morphoob-report.html").stat().st_size, 1000)
        finally:
            if out.exists():
                shutil.rmtree(out)


if __name__ == "__main__":
    unittest.main()
