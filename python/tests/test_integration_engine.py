"""Real Go engine + local strict-PNG fixture (unit-level integration, not the lab)."""

import json
import shutil
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from morphoob.engine import ManagedEngine, find_engine_binary
from morphoob.models import Profile
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.planner import plan_carriers
from morphoob.spec import load_spec

ROOT = Path(__file__).resolve().parents[2]
try:
    ENGINE_BIN = find_engine_binary()
except FileNotFoundError:
    ENGINE_BIN = None


@unittest.skipUnless(ENGINE_BIN is not None, "morphoobd binary is not built yet")
class StrictPngEngineIntegrationTests(unittest.TestCase):
    def test_repair_morph_retry_with_real_engine(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence test server logs
                return

            def _json(self, status, payload):
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if self.path != "/strict-avatar":
                    self._json(404, {"error": "not found"})
                    return
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    body = {}
                url = str(body.get("avatar_source", ""))
                if not url.endswith(".png"):
                    self._json(400, {"error": "invalid image format, expected PNG"})
                    return
                try:
                    with urllib.request.urlopen(url, timeout=3) as resp:
                        content_type = resp.headers.get("Content-Type", "").split(";")[0]
                        head = resp.read(8)
                except Exception as exc:  # unreachable canary
                    self._json(422, {"error": f"fetch failed: {exc}"})
                    return
                if content_type != "image/png" or not head.startswith(b"\x89PNG\r\n\x1a\n"):
                    self._json(422, {"error": "response is not a valid PNG image"})
                    return
                self._json(200, {"ok": True})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "integration fixture", "version": "1"},
            "servers": [{"url": base}],
            "paths": {
                "/strict-avatar": {
                    "post": {
                        "summary": "上传头像（严格 PNG 校验）",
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
                                                "description": "头像图片地址，服务端必须取到合法 PNG",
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
        try:
            bundle = load_spec(text=json.dumps(spec), base_url=base, source_name="<fixture>")
            plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
            self.assertEqual(len(plans), 1)
            plan = plans[0]
            # Force a plain-text initial profile so the repair loop has to fix it.
            plan.profile = Profile(kind="text")
            plan.url_suffix = ""
            with ManagedEngine(
                binary=ENGINE_BIN, log_path=ROOT / "out" / "engine-integration.log"
            ) as engine:
                health = engine.health()
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health.get("dns_listen"))
                options = ScanOptions(
                    base_url=base,
                    callback_wait=0.5,
                    max_repair_rounds=2,
                    workers=1,
                    redirect_check=False,
                    quiet=True,
                    request_timeout_ms=5000,
                )
                report = Orchestrator(engine, None).execute(
                    [plan], options, spec_source=bundle.source, engine_info=health
                )
            finding = report.findings[0]
            self.assertEqual(finding.classification, "blind_http", finding.reason)
            self.assertEqual(finding.repair_rounds, 1)
            self.assertEqual([a.status for a in finding.attempts], [400, 200])
            self.assertTrue(finding.injected_url.endswith(".png"))
            self.assertGreaterEqual(len(finding.accepted_events), 1)
            event = finding.accepted_events[0]
            self.assertEqual(event.protocol, "http")
            self.assertEqual(event.served_kind, "png")
            self.assertEqual(event.hop, 1)
            self.assertIn("python", event.user_agent.lower())
            self.assertGreaterEqual(event.latency_ms, 0)
            self.assertIn("safe_fetch", finding.remediation_code)
            self.assertEqual(report.filtered_callback_count, 0)
        finally:
            server.shutdown()
            server.server_close()


@unittest.skipUnless(ENGINE_BIN is not None, "morphoobd binary is not built yet")
class RedirectCheckEngineIntegrationTests(unittest.TestCase):
    def test_real_hop2_redirect_following(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                parts = urlsplit(self.path)
                if parts.path != "/follow":
                    self.send_response(404)
                    self.end_headers()
                    return
                url = (parse_qs(parts.query).get("url") or [""])[0]
                try:
                    with urllib.request.urlopen(url, timeout=3) as resp:
                        resp.read(32)
                except Exception as exc:
                    body = f"fetch failed: {exc}".encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            spec = {
                "openapi": "3.0.3",
                "info": {"title": "redirect fixture", "version": "1"},
                "paths": {
                    "/follow": {
                        "get": {
                            "summary": "URL 抓取（会跟随重定向）",
                            "parameters": [
                                {
                                    "in": "query",
                                    "name": "url",
                                    "required": True,
                                    "schema": {"type": "string", "format": "uri"},
                                }
                            ],
                        }
                    }
                },
            }
            bundle = load_spec(text=json.dumps(spec), base_url=base, source_name="<fixture>")
            plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
            self.assertEqual(len(plans), 1)
            with ManagedEngine(
                binary=ENGINE_BIN, log_path=ROOT / "out" / "engine-redirect.log"
            ) as engine:
                options = ScanOptions(
                    base_url=base,
                    callback_wait=0.5,
                    max_repair_rounds=2,
                    workers=1,
                    redirect_check=True,
                    quiet=True,
                    request_timeout_ms=5000,
                )
                report = Orchestrator(engine, None).execute(
                    [plans[0]], options, spec_source="<fixture>", engine_info=engine.health()
                )
            finding = report.findings[0]
            self.assertEqual(finding.classification, "redirect_following", finding.reason)
            self.assertEqual(finding.repair_rounds, 0)
            self.assertTrue(any(a.redirect_mode for a in finding.attempts))
            self.assertTrue(any("/r/" in unquote(a.url) for a in finding.attempts if a.redirect_mode))
            self.assertTrue(any(e.hop == 2 for e in finding.accepted_events))
            self.assertTrue(any(e.hop == 1 for e in finding.accepted_events))
            self.assertIn("safe_fetch", finding.remediation_code)
        finally:
            server.shutdown()
            server.server_close()


@unittest.skipUnless(ENGINE_BIN is not None, "morphoobd binary is not built yet")
class CliEngineIntegrationTests(unittest.TestCase):
    def test_cli_scan_end_to_end(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                parts = urlsplit(self.path)
                if parts.path != "/fetch":
                    self.send_response(404)
                    self.end_headers()
                    return
                params = parse_qs(parts.query)
                url = (params.get("url") or [""])[0]
                try:
                    with urllib.request.urlopen(url, timeout=3) as resp:
                        resp.read(64)
                except Exception as exc:
                    body = f"fetch failed: {exc}".encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"fetched"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        out_dir = ROOT / "out" / "cli-smoke"
        spec_file = ROOT / "out" / "cli-smoke-spec.json"
        try:
            if out_dir.exists():
                shutil.rmtree(out_dir)
            out_dir.parent.mkdir(parents=True, exist_ok=True)
            spec = {
                "openapi": "3.0.3",
                "info": {"title": "cli smoke", "version": "1"},
                "paths": {
                    "/fetch": {
                        "get": {
                            "summary": "URL 抓取代理",
                            "parameters": [
                                {
                                    "in": "query",
                                    "name": "url",
                                    "required": True,
                                    "schema": {"type": "string", "format": "uri"},
                                }
                            ],
                        }
                    }
                },
            }
            spec_file.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
            from morphoob.cli import main as cli_main

            code = cli_main(
                [
                    "scan",
                    "--spec", str(spec_file),
                    "--base-url", base,
                    "--out", str(out_dir),
                    "--no-llm",
                    "--callback-wait", "0.4",
                    "--no-redirect-check",
                    "--workers", "1",
                    "--quiet",
                    "--format", "json",
                ]
            )
            self.assertEqual(code, 0)
            report_path = out_dir / "morphoob-report.json"
            self.assertTrue(report_path.is_file())
            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["counts"].get("blind_http"), 1)
            self.assertEqual(data["total_plans"], 1)
            self.assertEqual(data["findings"][0]["plan"]["inject"]["path"], "url")
            self.assertGreaterEqual(len(data["findings"][0]["accepted_events"]), 1)

            # Verify engine subcommand passes flags (like --version) straight through.
            self.assertEqual(cli_main(["engine", "--version"]), 0)
        finally:
            server.shutdown()
            server.server_close()
            if out_dir.exists():
                shutil.rmtree(out_dir)
            if spec_file.exists():
                spec_file.unlink()


if __name__ == "__main__":
    unittest.main()
