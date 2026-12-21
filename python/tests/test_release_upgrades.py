"""Tests for multipart/form-data carriers, session-expiry stop-loss, and telemetry."""

from __future__ import annotations

import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from urllib.request import urlopen

from morphoob.coordinator import CampaignCoordinator, CoordinatorOptions
from morphoob.engine import ManagedEngine
from morphoob.llm import LLMClient, LLMSettings
from morphoob.models import (
    Attempt,
    CarrierPlan,
    Finding,
    InjectPoint,
    ScanReport,
    StepPlan,
)
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.planner import heuristic_plans
from morphoob.report import report_to_html, report_to_markdown, report_to_sarif
from morphoob.spec import parse_openapi
from morphoob.utils import encode_multipart


class _FakeUsageLLM:
    def __init__(self) -> None:
        self.available = True
        self.settings = SimpleNamespace(model="fake-model")
        self._calls = 0
        self._prompt = 0
        self._completion = 0

    def usage_snapshot(self) -> dict[str, int]:
        return {
            "calls": self._calls,
            "prompt_tokens": self._prompt,
            "completion_tokens": self._completion,
            "total_tokens": self._prompt + self._completion,
        }

    def bump(self, prompt: int, completion: int) -> None:
        self._calls += 1
        self._prompt += prompt
        self._completion += completion


class ReleaseUpgradesTests(unittest.TestCase):
    def test_encode_multipart_and_openapi_hybrid_end_to_end(self) -> None:
        ct, body = encode_multipart(
            {
                "file": {"__morphoob_file__": 'evil"\r\nname.txt'},
                "remote_url": "http://127.0.0.1:1/c/p1",
            },
            boundary="testbnd",
        )
        self.assertEqual(ct, "multipart/form-data; boundary=testbnd")
        self.assertIn('filename="evil_name.txt"', body)
        self.assertNotIn('evil"\r\n', body)
        self.assertIn("morphoob-sample", body)
        self.assertIn("http://127.0.0.1:1/c/p1", body)

        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Hybrid", "version": "1.0"},
            "paths": {
                "/api/import": {
                    "post": {
                        "summary": "Upload template and fetch remote asset URL",
                        "requestBody": {
                            "required": True,
                            "content": {
                                "multipart/form-data": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["file", "remote_url"],
                                        "properties": {
                                            "file": {"type": "string", "format": "binary"},
                                            "remote_url": {"type": "string", "format": "uri"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        seen_headers: list[str] = []

        class MultipartHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                ctype = self.headers.get("Content-Type", "")
                seen_headers.append(ctype)
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                if "multipart/form-data" not in ctype or "boundary=" not in ctype or 'filename="file.txt"' not in raw:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b"bad multipart")
                    return
                m = re.search(r"http://127\.0\.0\.1:\d+/c/[A-Za-z0-9_.-]+", raw)
                fetched = ""
                if m:
                    with urlopen(m.group(0), timeout=5) as resp:
                        fetched = resp.read().decode("utf-8", errors="replace")
                payload = json.dumps({"ok": True, "echo": fetched}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = HTTPServer(("127.0.0.1", 0), MultipartHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            bundle = parse_openapi(doc, base_url=base)
            self.assertEqual(len(bundle.endpoints), 1)
            ep = bundle.endpoints[0]
            self.assertEqual(ep.request_content_type, "multipart/form-data")
            self.assertEqual(ep.body_skeleton.get("file"), {"__morphoob_file__": "file.txt"})
            plans = heuristic_plans(bundle.endpoints)
            self.assertEqual(len(plans), 1)
            self.assertEqual(plans[0].inject.location, "multipart")
            self.assertEqual(plans[0].inject.path, "remote_url")

            with ManagedEngine() as engine:
                report = Orchestrator(engine, None).execute(
                    plans,
                    ScanOptions(base_url=base, callback_wait=0.2, adaptive_agent=False, quiet=True),
                    spec_source="unit-multipart",
                )
            self.assertEqual(report.counts.get("full_read"), 1)
            self.assertTrue(any("boundary=" in h for h in seen_headers))
            self.assertIn("execute_ms", report.phase_timings_ms)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_coordinator_mid_scan_session_expiry_stop_loss(self) -> None:
        llm = _FakeUsageLLM()

        class FakeOrchestrator:
            def __init__(self) -> None:
                self.llm = llm
                self.engine_unavailable_reason = None
                self.waves = 0

            def _log(self, msg: str, quiet: bool = False) -> None:
                return

            def execute(self, batch, options, **kwargs) -> ScanReport:
                self.waves += 1
                llm.bump(100, 25)
                findings = [
                    Finding(
                        plan=p,
                        classification="no_callback",
                        classification_label="未触发回调",
                        severity="info",
                        attempts=[
                            Attempt(
                                method=p.steps[0].method,
                                url=options.base_url + p.steps[0].path,
                                status=401,
                            )
                        ],
                    )
                    for p in batch
                ]
                return ScanReport(
                    base_url=options.base_url,
                    total_plans=len(findings),
                    counts={"no_callback": len(findings)},
                    findings=findings,
                )

        plans = [
            CarrierPlan(
                id=f"P{i}",
                endpoint_id=f"GET /api/a{i}",
                steps=[StepPlan(method="GET", path=f"/api/a{i}")],
                inject=InjectPoint(location="query", path="url"),
            )
            for i in (1, 2)
        ]
        fake = FakeOrchestrator()
        coord = CampaignCoordinator(fake)  # type: ignore[arg-type]
        report = coord.run(
            endpoints=[],
            plans=plans,
            scan_options=ScanOptions(
                base_url="http://127.0.0.1:9999",
                extra_headers={"Authorization": "Bearer expired-token"},
                quiet=True,
            ),
            coord_options=CoordinatorOptions(profile="thorough"),
        )
        self.assertEqual(fake.waves, 1)
        self.assertTrue(any("session-expiry stop-loss" in w for w in report.warnings))
        self.assertEqual(
            report.llm_usage,
            {"calls": 1, "prompt_tokens": 100, "completion_tokens": 25, "total_tokens": 125},
        )
        self.assertIn("wave_1_ms", report.phase_timings_ms)
        self.assertIn("total_ms", report.phase_timings_ms)

        md = report_to_markdown(report)
        html = report_to_html(report)
        sarif = json.loads(report_to_sarif(report))
        self.assertIn("total=125", md)
        self.assertIn("阶段耗时", md)
        self.assertIn("125 tokens", html)
        self.assertEqual(sarif["runs"][0]["properties"]["llm_usage"]["total_tokens"], 125)
        self.assertIn("total_ms", sarif["runs"][0]["properties"]["phase_timings_ms"])

    def test_llm_client_tracks_token_usage(self) -> None:
        settings = LLMSettings(enabled=True, model="mock-model", base_url="http://127.0.0.1:1/v1", api_key="k")
        client = LLMClient(settings)

        class _FakeCompletions:
            def create(self, **kwargs):
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
                    usage=SimpleNamespace(prompt_tokens=42, completion_tokens=8, total_tokens=50),
                )

        client._client = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
        res = client.chat_json("sys", "usr")
        self.assertEqual(res, {"ok": True})
        self.assertEqual(
            client.usage_snapshot(),
            {"calls": 1, "prompt_tokens": 42, "completion_tokens": 8, "total_tokens": 50},
        )


if __name__ == "__main__":
    unittest.main()
