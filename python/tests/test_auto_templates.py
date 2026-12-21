from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from morphoob.auto_templates import (
    filter_strong_matches,
    index_supported_templates,
    load_bundled_template_index,
    select_templates,
    target_tokens,
)
from morphoob.protocol_seeds import load_nuclei_seed_profiles, select_seed_plans

_TPL_PULSE = """\
id: CVE-TEST-PULSE
info:
  name: Pulse Connect Secure SAML SSRF
  severity: high
  description: Pulse Connect Secure hidden SAML endpoint can fetch a remote URI.
http:
  - raw:
      - |
        POST /dana-ws/saml20.ws HTTP/1.1
        Host: {{Hostname}}
        Content-Type: text/xml

        <root><uri>http://{{interactsh-url}}/x</uri></root>
"""

_TPL_OTHER = """\
id: CVE-TEST-OTHER
info:
  name: Other Product XXE
  severity: high
  description: An unrelated product.
http:
  - raw:
      - |
        POST /other HTTP/1.1
        Host: {{Hostname}}
        Content-Type: text/xml

        <root><uri>http://{{interactsh-url}}/x</uri></root>
"""

_TPL_NON_OAST = """\
id: CVE-TEST-NOAST
info:
  name: Pulse Connect Secure plain check
  severity: info
http:
  - raw:
      - |
        GET /dana-ws/saml20.ws HTTP/1.1
        Host: {{Hostname}}
"""


class AutoTemplateTests(unittest.TestCase):
    def test_target_tokens_keep_product_name_and_drop_generic_words(self):
        tokens = target_tokens("Pulse Connect Secure", "Server: nginx", "")
        self.assertIn("pulse", tokens)
        self.assertNotIn("connect", tokens)
        self.assertNotIn("secure", tokens)
        self.assertNotIn("nginx", tokens)

    def test_fingerprint_selects_pulse_template_only(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "http" / "cves" / "2024"
            p.mkdir(parents=True)
            (p / "CVE-TEST-PULSE.yaml").write_text(_TPL_PULSE, encoding="utf-8")
            (p / "CVE-TEST-OTHER.yaml").write_text(_TPL_OTHER, encoding="utf-8")
            (p / "CVE-TEST-NOAST.yaml").write_text(_TPL_NON_OAST, encoding="utf-8")
            entries = index_supported_templates(root)
            self.assertEqual({e["id"] for e in entries}, {"CVE-TEST-PULSE", "CVE-TEST-OTHER"})
            selected = select_templates(entries, {"pulse"}, limit=12)
            self.assertEqual([e["id"] for e in selected], ["CVE-TEST-PULSE"])

    def test_strong_title_match_suppresses_body_only_noise(self):
        entries = [
            {"id": "pulse", "text": "pulse connect secure saml ssrf"},
            {"id": "noise", "text": "unrelated product uses acme widgets"},
        ]
        weights = {"pulse": 4, "acme": 1}
        filtered = filter_strong_matches(entries, weights)
        self.assertEqual([e["id"] for e in filtered], ["pulse"])
        selected = select_templates(filtered, weights)
        self.assertEqual([e["id"] for e in selected], ["pulse"])

    def test_bundled_index_selects_pulse_without_local_library(self):
        entries = load_bundled_template_index()
        self.assertGreaterEqual(len(entries), 300)
        selected = select_templates(entries, {"pulse"}, limit=5)
        self.assertIn("CVE-2024-21893", [e["id"] for e in selected])
        pulse = next(e for e in selected if e["id"] == "CVE-2024-21893")
        self.assertTrue(pulse["path"].startswith("http/cves/"))

    def test_selected_template_builds_supported_raw_seed_plan(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "http" / "cves" / "2024"
            p.mkdir(parents=True)
            tpl = p / "CVE-TEST-PULSE.yaml"
            tpl.write_text(_TPL_PULSE, encoding="utf-8")
            entries = index_supported_templates(root)
            selected = select_templates(entries, {"pulse"})
            profiles, warnings = load_nuclei_seed_profiles(selected[0]["path"])
            self.assertEqual(warnings, [])
            plans, warns, matched = select_seed_plans(
                profiles,
                base_url="https://pulse.example.test",
                title="Pulse Connect Secure",
                headers_text="",
                body="<title>Pulse Connect Secure</title>",
            )
            self.assertEqual(warns, [])
            self.assertEqual(matched, ["nuclei-CVE-TEST-PULSE"])
            self.assertEqual(plans[0].inject.location, "raw")
            self.assertIn("<uri>{url}/x</uri>", plans[0].steps[0].body)


if __name__ == "__main__":
    unittest.main()
