"""Unit tests for subfinder-style Console formatting, verbosity levels, and CLI flags."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from morphoob import __version__
from morphoob.cli import build_parser, main as cli_main
from morphoob.console import (
    BANNER_LINES,
    DEBUG,
    NORMAL,
    SILENT,
    VERBOSE,
    Console,
    format_ms,
    should_use_color,
    strip_ansi,
)
from morphoob.models import CarrierPlan, Finding, InjectPoint, StepPlan


def _sample_finding(
    cls: str = "full_read", severity: str = "high", pid: str = "P001"
) -> Finding:
    plan = CarrierPlan(
        id=pid,
        endpoint_id="POST /api/fetch",
        steps=[StepPlan(method="POST", path="/api/fetch")],
        inject=InjectPoint(location="json", path="url"),
    )
    return Finding(
        plan=plan,
        probe_id="prb12345",
        classification=cls,
        classification_label=cls,
        severity=severity,
    )


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class TestConsole(unittest.TestCase):
    def test_banner_is_pure_ascii_and_emitted_once_to_stderr(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        c = Console(verbosity=NORMAL, stdout=out, stderr=err, no_color=True)
        c.banner(__version__)
        c.banner(__version__)  # idempotent
        rendered = err.getvalue()
        self.assertEqual(out.getvalue(), "")
        self.assertTrue(all(ord(ch) < 128 for ch in "\n".join(BANNER_LINES)))
        self.assertIn(f"v{__version__}", rendered)
        self.assertEqual(rendered.count(f"v{__version__}"), 1)
        self.assertIn("Authorized security testing only", rendered)

    def test_banner_hidden_in_silent_or_no_banner(self) -> None:
        err1 = io.StringIO()
        Console(verbosity=SILENT, stderr=err1, no_color=True).banner(__version__)
        self.assertEqual(err1.getvalue(), "")

        err2 = io.StringIO()
        Console(verbosity=NORMAL, show_banner=False, stderr=err2, no_color=True).banner(__version__)
        self.assertEqual(err2.getvalue(), "")

    def test_should_use_color_respects_no_color_env_and_tty(self) -> None:
        non_tty = io.StringIO()
        self.assertFalse(should_use_color(non_tty))
        tty = _FakeTTY()
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            self.assertFalse(should_use_color(tty, force_color=True))
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}, clear=False):
            self.assertFalse(should_use_color(tty, no_color=True, force_color=True))
            self.assertTrue(should_use_color(tty, force_color=True))

    def test_verbosity_levels_gate_messages(self) -> None:
        cases = [
            (SILENT, False, False, False, True),
            (NORMAL, True, False, False, True),
            (VERBOSE, True, True, False, True),
            (DEBUG, True, True, True, True),
        ]
        for level, expect_inf, expect_vrb, expect_dbg, expect_err in cases:
            err = io.StringIO()
            c = Console(verbosity=level, stderr=err, no_color=True)
            c.inf("info-msg")
            c.vrb("vrb-msg")
            c.dbg("dbg-msg")
            c.error("err-msg")
            text = err.getvalue()
            self.assertEqual("info-msg" in text, expect_inf, level)
            self.assertEqual("vrb-msg" in text, expect_vrb, level)
            self.assertEqual("dbg-msg" in text, expect_dbg, level)
            self.assertEqual("err-msg" in text, expect_err, level)

    def test_route_log_classifies_subfinder_style_tags(self) -> None:
        err_norm = io.StringIO()
        c_norm = Console(verbosity=NORMAL, stderr=err_norm, no_color=True)
        c_norm.route_log("[P001] GET /api/fetch field=url carrier=direct_url conf=0.8")
        c_norm.route_log("[P002] => no_callback (info) mode=deterministic probe=abc")
        c_norm.route_log("[P003] => full_read (high) mode=deterministic probe=xyz")
        c_norm.route_log("[coordinator] auth stop-loss after wave 1: 2/2 returned 401")
        c_norm.route_log("[seed] fingerprint title='Demo' matched=- seed_plans=0")
        c_norm.route_log("[templates] mode=index title='Demo' tokens=[] library_templates=403 selected=[] plans=0")
        c_norm.route_log("[static] WARNING failed to fetch /app.js")
        norm_text = err_norm.getvalue()
        self.assertNotIn("field=url", norm_text)
        self.assertNotIn("no_callback", norm_text)
        self.assertNotIn("matched=-", norm_text)
        self.assertNotIn("selected=[]", norm_text)
        self.assertIn("[HIGH] [P003] full_read", norm_text)
        self.assertIn("[WRN] [coordinator] auth stop-loss", norm_text)
        self.assertIn("[WRN] [static] WARNING failed", norm_text)

        err_vrb = io.StringIO()
        c_vrb = Console(verbosity=VERBOSE, stderr=err_vrb, no_color=True)
        c_vrb.route_log("[P001] GET /api/fetch field=url carrier=direct_url conf=0.8")
        c_vrb.route_log("[P002] => no_callback (info) mode=deterministic probe=abc")
        c_vrb.route_log("[seed] fingerprint title='Demo' matched=- seed_plans=0")
        vrb_text = err_vrb.getvalue()
        self.assertIn("[VRB] [P001] GET /api/fetch", vrb_text)
        self.assertIn("[VRB] [P002] no_callback", vrb_text)
        self.assertIn("[VRB] [seed] fingerprint", vrb_text)

    def test_route_log_highlights_llm_and_agent_steps(self) -> None:
        err_norm = io.StringIO()
        c_norm = Console(verbosity=NORMAL, stderr=err_norm, force_color=True)
        c_norm.route_log("[static] llm js-review start: snippets=3 batches=1")
        c_norm.route_log("[static] llm js-review dropped ungrounded path /fake")
        c_norm.route_log("[W1P007] entering adaptive ReAct investigator (ambiguous_callback)")
        c_norm.route_log("[W1P007] agent#4 send_target_request ok=True: 已收到真实回连")
        c_norm.route_log("[W1P007] => redirect_following (medium) mode=adaptive_agent probe=abc")
        norm_raw = err_norm.getvalue()
        norm_plain = strip_ansi(norm_raw)
        self.assertIn("[LLM] [static] llm js-review start", norm_plain)
        self.assertNotIn("dropped ungrounded", norm_plain)
        self.assertIn("[AGT] [W1P007] entering adaptive ReAct investigator", norm_plain)
        self.assertNotIn("agent#4", norm_plain)
        self.assertIn("[MED] [W1P007] redirect_following", norm_plain)
        self.assertIn("\x1b[1;95mmode=adaptive_agent\x1b[0m", norm_raw)

        err_vrb = io.StringIO()
        c_vrb = Console(verbosity=VERBOSE, stderr=err_vrb, force_color=True)
        c_vrb.route_log("[static] llm js-review dropped ungrounded path /fake")
        c_vrb.route_log("[W1P007] agent#4 send_target_request ok=True: 已收到真实回连")
        c_vrb.route_log("[W1P007] agent#5 send_target_request ok=False: read-only guard")
        vrb_raw = err_vrb.getvalue()
        vrb_plain = strip_ansi(vrb_raw)
        self.assertIn("[LLM] [static] llm js-review dropped ungrounded", vrb_plain)
        self.assertIn("[AGT] [W1P007] agent#4 send_target_request ok=True:", vrb_plain)
        self.assertIn("[AGT] [W1P007] agent#5 send_target_request ok=False:", vrb_plain)
        self.assertIn("\x1b[92mok=True\x1b[0m", vrb_raw)
        self.assertIn("\x1b[1;93mok=False\x1b[0m", vrb_raw)
        self.assertIn("\x1b[96msend_target_request\x1b[0m", vrb_raw)

    def test_finding_alignment_with_and_without_ansi(self) -> None:
        f_hi = _sample_finding("full_read", "high", "P001")
        f_med = _sample_finding("blind_http", "medium", "P002")
        c_color = Console(verbosity=NORMAL, force_color=True)
        line_hi = c_color.format_finding(f_hi, for_stdout=True)
        line_med = c_color.format_finding(f_med, for_stdout=True)
        self.assertIn("\x1b[", line_hi)
        self.assertEqual(strip_ansi(line_hi).index("[P001]"), strip_ansi(line_med).index("[P002]"))

        c_silent = Console(verbosity=SILENT, force_color=True)
        self.assertNotIn("\x1b[", c_silent.format_finding(f_hi, for_stdout=True))

    def test_format_ms(self) -> None:
        self.assertEqual(format_ms(42), "42ms")
        self.assertEqual(format_ms(1720), "1.72s")


class TestCLIFlagsAndStreams(unittest.TestCase):
    def test_parser_accepts_output_flags_before_and_after_subcommand(self) -> None:
        parser = build_parser()
        a1 = parser.parse_args(["scan", "--spec", "a.yaml", "-vv", "-nc", "-nb", "--json"])
        self.assertEqual(a1.verbose, 2)
        self.assertTrue(a1.no_color)
        self.assertTrue(a1.no_banner)
        self.assertTrue(a1.json)

        a2 = parser.parse_args(["-s", "-nc", "plan", "--spec", "a.yaml"])
        self.assertTrue(a2.top_quiet)
        self.assertTrue(a2.top_no_color)

    def test_config_human_and_json_stream_separation(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli_main(["config", "--no-color"])
        self.assertEqual(rc, 0)
        self.assertIn("MorphOOB v", err.getvalue())
        self.assertIn("engine", out.getvalue())

        out_j, err_j = io.StringIO(), io.StringIO()
        with redirect_stdout(out_j), redirect_stderr(err_j):
            rc_j = cli_main(["config", "--json"])
        self.assertEqual(rc_j, 0)
        self.assertEqual(err_j.getvalue(), "")
        parsed = json.loads(out_j.getvalue())
        self.assertEqual(parsed["version"], __version__)

    def test_plan_honors_silent_and_banner_to_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spec_path = Path(td) / "api.json"
            spec_path.write_text(
                json.dumps(
                    {
                        "openapi": "3.0.3",
                        "info": {"title": "demo", "version": "1.0"},
                        "servers": [{"url": "http://127.0.0.1:9000"}],
                        "paths": {
                            "/api/fetch": {
                                "post": {
                                    "requestBody": {
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "properties": {"url": {"type": "string"}},
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli_main(["plan", "--spec", str(spec_path), "--no-llm", "--no-color"])
            self.assertEqual(rc, 0)
            self.assertIn("Authorized security testing only", err.getvalue())
            self.assertIn("/api/fetch", out.getvalue())

            out_s, err_s = io.StringIO(), io.StringIO()
            with redirect_stdout(out_s), redirect_stderr(err_s):
                rc_s = cli_main(["plan", "--spec", str(spec_path), "--no-llm", "-s"])
            self.assertEqual(rc_s, 0)
            self.assertEqual(err_s.getvalue(), "")
            self.assertIn("/api/fetch", out_s.getvalue())

            out_nb, err_nb = io.StringIO(), io.StringIO()
            with redirect_stdout(out_nb), redirect_stderr(err_nb):
                rc_nb = cli_main(["plan", "--spec", str(spec_path), "--no-llm", "-nb", "-nc"])
            self.assertEqual(rc_nb, 0)
            self.assertNotIn("Authorized security testing only", err_nb.getvalue())
            self.assertIn("[INF]", err_nb.getvalue())


if __name__ == "__main__":
    unittest.main()
