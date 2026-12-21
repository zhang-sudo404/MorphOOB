import asyncio
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HAS_MCP = importlib.util.find_spec("mcp") is not None


@unittest.skipUnless(HAS_MCP, "mcp package is not installed")
class McpServerTests(unittest.TestCase):
    def test_tool_registry(self):
        from morphoob.mcp_server import mcp

        tools = asyncio.run(mcp.list_tools())
        names = {t.name for t in tools}
        self.assertEqual(len(names), 8)
        for expected in (
            "morphoob_plan",
            "morphoob_engine_start",
            "morphoob_register_probe",
            "morphoob_morph_probe",
            "morphoob_deliver",
            "morphoob_callbacks",
            "morphoob_triage",
            "morphoob_scan",
        ):
            self.assertIn(expected, names)

    def test_plan_tool_direct_call(self):
        from morphoob.mcp_server import morphoob_plan

        out = morphoob_plan(
            spec_path=str(ROOT / "examples" / "demo-openapi.yaml"),
            base_url="http://127.0.0.1:8000",
            use_llm=False,
        )
        self.assertGreaterEqual(len(out["plans"]), 6)
        self.assertFalse(out["llm_enabled"])
        paths = {(p["inject"]["location"], p["inject"]["path"]) for p in out["plans"]}
        self.assertIn(("header", "X-Callback-Url"), paths)
        self.assertIn(("json", "profile.avatar_source"), paths)


if __name__ == "__main__":
    unittest.main()
