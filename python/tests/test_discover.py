from __future__ import annotations

import importlib.util
import json
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qsl

from morphoob.discover import DiscoverOptions, discover_surface, write_discovery_artifacts
from morphoob.discover_browser import (
    BrowserDiscoveryOptions,
    BrowserDiscoveryResult,
    _wait_networkidle,
    run_browser_discovery,
)
from morphoob.discover_static import (
    StaticDiscoveryResult,
    _llm_extract_js_endpoints,
    extract_endpoints_from_js,
    run_static_discovery,
)
from morphoob.engine import ManagedEngine, find_engine_binary
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.planner import plan_carriers
from morphoob.workspace import (
    FrontendWorkspace,
    asset_priority_score,
    extract_app_base_path,
    extract_endpoints_from_html,
    is_noise_js_url,
    is_vendor_js_asset,
)


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[HTTPServer, str]:
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = srv.server_address
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://{host}:{port}"


def _has_playwright() -> bool:
    return bool(importlib.util.find_spec("playwright"))


def _has_engine() -> bool:
    try:
        find_engine_binary()
        return True
    except FileNotFoundError:
        return False


class NetworkIdleHelperTests(unittest.TestCase):
    def test_timeout_falls_back_and_zero_disables_wait(self) -> None:
        calls: list[tuple[str, int]] = []

        class TimeoutPage:
            def wait_for_load_state(self, state: str, timeout: int) -> None:
                calls.append((state, timeout))
                raise RuntimeError("Timeout 1500ms exceeded")

        self.assertFalse(_wait_networkidle(TimeoutPage(), 1500))
        self.assertEqual(calls, [("networkidle", 1500)])
        self.assertTrue(_wait_networkidle(TimeoutPage(), 0))
        self.assertEqual(len(calls), 1)


class StaticDiscoveryTests(unittest.TestCase):
    def test_extract_endpoints_from_js_and_chunks(self) -> None:
        js = """
        const apiBaseUrl = "/api/v2";
        import("./assets/lazy-chunk.js");
        const offSite = "https://cdn.other.invalid/lib.js";
        async function saveHook(dest) {
            return fetch(apiBaseUrl + "/webhooks/save", {
                method: "POST",
                body: JSON.stringify({ destination: dest, event_type: "ping" })
            });
        }
        function importFeed(feedUrl) {
            return axios.post("/api/v2/feeds/import", { feed_url: feedUrl, format: "rss" });
        }
        """
        eps, chunks = extract_endpoints_from_js(
            js, base_url="http://127.0.0.1:8000", source_label="/assets/main.js"
        )
        by_id = {e.id: e for e in eps}
        self.assertIn("POST /api/v2/webhooks/save", by_id)
        self.assertIn("POST /api/v2/feeds/import", by_id)
        hook_fields = {p.name for p in by_id["POST /api/v2/webhooks/save"].parameters}
        self.assertIn("destination", hook_fields)
        feed_fields = {p.name for p in by_id["POST /api/v2/feeds/import"].parameters}
        self.assertIn("feed_url", feed_fields)
        self.assertEqual(chunks, ["http://127.0.0.1:8000/assets/lazy-chunk.js"])

    def test_static_cas_baseurl_wrappers_and_config_object(self) -> None:
        def extract(js: str) -> dict[str, Any]:
            eps, _ = extract_endpoints_from_js(
                js, base_url="http://127.0.0.1:8000", source_label="/assets/app.js"
            )
            return {e.id: e for e in eps}

        # axios.create({ baseURL }) prefix + instance method call.
        eps = extract(
            '''
            const http = axios.create({ baseURL: "/api", timeout: 5000 });
            http.post("/sso/casLogin", { service: form.service, redirect: form.redirect });
            '''
        )
        ep = eps["POST /api/sso/casLogin"]
        fields = {p.name for p in ep.parameters}
        self.assertTrue({"service", "redirect"} <= fields)
        self.assertNotIn("GET /api", eps)

        # baseURL referencing a string const + axios config-object call style.
        eps = extract(
            '''
            const apiBaseUrl = "/api";
            const request = axios.create({ baseURL: apiBaseUrl });
            request({ url: "/sso/casLogin2", method: "post", data: { next: form.next, return_url: form.returnUrl } });
            '''
        )
        ep = eps["POST /api/sso/casLogin2"]
        fields = {p.name for p in ep.parameters}
        self.assertTrue({"next", "return_url"} <= fields)
        self.assertNotIn("url", fields)

        # Prefix must not be duplicated when the path already includes it.
        eps = extract(
            '''
            const svc = axios.create({ baseURL: "/api/v2" });
            svc.get("/api/v2/users");
            svc.get("/home/user/whoami");
            '''
        )
        self.assertIn("GET /api/v2/users", eps)
        self.assertNotIn("GET /api/v2/api/v2/users", eps)
        self.assertIn("GET /api/v2/home/user/whoami", eps)

        # Bare custom wrapper function carries its method.
        eps = extract('function f(){ post("/api/sso/casLogin3", { cas_server: x }); }')
        self.assertIn("POST /api/sso/casLogin3", eps)

        # Global axios.defaults.baseURL applies to axios.post(...).
        eps = extract(
            '''
            axios.defaults.baseURL = "/gateway";
            axios.post("/sso/login", { cas_server: x });
            '''
        )
        self.assertIn("POST /gateway/sso/login", eps)

    def test_mapped_chunk_refs_and_relative_refs(self) -> None:
        js = '''
        const pre = "/assets/";
        var u = e => "/assets/" + ({7:"c0ffee", 8:"beef01"}[e] || e) + ".js";
        var named = e => "static/js/" + ({12:"vendors", 34:"admin"}[e] || e) + "." + {12:"a8f3c2", 34:"deadbeef"}[e] + ".chunk.js";
        import("chunks/extra-lazy.js");
        '''
        _, chunks = extract_endpoints_from_js(
            js, base_url="http://127.0.0.1:8000", source_label="/assets/runtime.js"
        )
        for expected in (
            "http://127.0.0.1:8000/assets/c0ffee.js",
            "http://127.0.0.1:8000/assets/7.c0ffee.js",
            "http://127.0.0.1:8000/static/js/vendors.a8f3c2.chunk.js",
            "http://127.0.0.1:8000/static/js/admin.deadbeef.chunk.js",
            "http://127.0.0.1:8000/chunks/extra-lazy.js",
        ):
            self.assertIn(expected, chunks)

        _, single = extract_endpoints_from_js(
            'var s = e => "/assets/one/" + ({5:"abc123"}[e] || e) + ".js";',
            base_url="http://127.0.0.1:8000",
            source_label="/assets/single.js",
        )
        self.assertIn("http://127.0.0.1:8000/assets/one/abc123.js", single)

    def test_webpack_named_chunks_prioritized_and_css_hex_ignored(self) -> None:
        # 1. CSS hex color objects near "/" without any .js suffix must NOT emit fake chunks.
        css_js = (
            'const root = "/"; '
            'const theme = { primary: "1890ff", danger: "ff4d4f", success: "52c41a", warn: "faad14" };'
        )
        _, css_chunks = extract_endpoints_from_js(
            css_js, base_url="http://127.0.0.1:8000", source_label="/assets/theme.js"
        )
        self.assertEqual(css_chunks, [])

        # 2. Large named Webpack runtimes must prioritize real name.hash.chunk.js ahead of fallbacks.
        names = ", ".join(f'{i}:"mod{i}"' for i in range(1, 36))
        hashes = ", ".join(f'{i}:"{i:08x}"' for i in range(1, 36))
        wp_js = (
            f'var p = "static/js/" + ({{{names}}}[e] || e) + "." + {{{hashes}}}[e] + ".chunk.js";'
        )
        _, wp_chunks = extract_endpoints_from_js(
            wp_js, base_url="http://127.0.0.1:8000", source_label="/static/runtime.js"
        )
        top35 = wp_chunks[:35]
        self.assertIn("http://127.0.0.1:8000/static/js/mod1.00000001.chunk.js", top35)
        self.assertIn("http://127.0.0.1:8000/static/js/mod35.00000023.chunk.js", top35)
        self.assertFalse(any(u.endswith("/mod1.chunk.js") or u.endswith("/1.chunk.js") for u in wp_chunks))

    def test_non_http_map_get_delete_filtered_and_cas_literal_defaults_post(self) -> None:
        js = """
        const m = new Map();
        const lang = m.get("/zh-CN");
        cache.delete("/tab/1");
        const casValidate = "/api/cas/validate";
        const okApi = r.get("/api/users");
        """
        eps, _ = extract_endpoints_from_js(
            js, base_url="http://127.0.0.1:8000", source_label="/assets/app.js"
        )
        ids = {e.id for e in eps}
        self.assertNotIn("GET /zh-CN", ids)
        self.assertNotIn("DELETE /tab/1", ids)
        self.assertIn("POST /api/cas/validate", ids)
        self.assertIn("GET /api/users", ids)

    def test_static_mapped_chunk_fetch_cas_fields_and_progress(self) -> None:
        class CasChunkHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/":
                    self._send(200, "text/html", '<html><script src="/static/runtime.js"></script></html>')
                elif self.path == "/static/runtime.js":
                    self._send(
                        200,
                        "application/javascript",
                        'var u = e => "static/js/" + ({12:"vendors", 34:"admin"}[e] || e) + "." + '
                        '{12:"a8f3c2", 34:"deadbeef"}[e] + ".chunk.js";',
                    )
                elif self.path == "/static/js/vendors.a8f3c2.chunk.js":
                    self._send(
                        200,
                        "application/javascript",
                        'const http = axios.create({ baseURL: "/api" }); '
                        'http.post("/sso/casLogin", { service: form.service, redirect: form.redirect });',
                    )
                else:
                    self._send(404, "text/plain", "not found")

        srv, base = _start_server(CasChunkHandler)
        progress: list[str] = []
        try:
            res = run_static_discovery(base, progress=progress.append)
        finally:
            srv.shutdown()
            srv.server_close()

        ids = {e.id: e for e in res.endpoints}
        self.assertIn("POST /api/sso/casLogin", ids)
        fields = {p.name for p in ids["POST /api/sso/casLogin"].parameters}
        self.assertTrue({"service", "redirect"} <= fields)

        joined = "\n".join(progress)
        self.assertIn("[static] js ", joined)
        self.assertIn("POST /api/sso/casLogin", joined)
        self.assertIn("fields=", joined)

        plans, _ = plan_carriers(res.endpoints, use_llm=False)
        self.assertTrue(
            any(
                p.endpoint_id == "POST /api/sso/casLogin" and p.inject.path == "service"
                for p in plans
            )
        )

    def test_zero_field_cas_endpoint_warns_planner_skips_it(self) -> None:
        class ZeroFieldHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/":
                    self._send(200, "text/html", '<html><script src="/static/app.js"></script></html>')
                elif self.path == "/static/app.js":
                    self._send(
                        200,
                        "application/javascript",
                        "function go(form){ post('/api/sso/casLogin', form); }",
                    )
                else:
                    self._send(404, "text/plain", "not found")

        srv, base = _start_server(ZeroFieldHandler)
        try:
            disc = discover_surface(DiscoverOptions(url=base + "/", use_browser=False, quiet=True))
        finally:
            srv.shutdown()
            srv.server_close()

        ids = {e.id: e for e in disc.spec_bundle.endpoints}
        ep = ids.get("POST /api/sso/casLogin")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.parameters, [])
        self.assertTrue(
            any("without request fields" in w and "casLogin" in w for w in disc.warnings)
        )
        plans, _ = plan_carriers(disc.spec_bundle.endpoints, use_llm=False)
        self.assertFalse(any(p.endpoint_id == "POST /api/sso/casLogin" for p in plans))

    def test_minified_comma_base_intermediate_var_multisegment_client_form(self) -> None:
        js = r'''
        d = (window.location.href, window.location.hostname, "/api");
        (function(t){
            var e = d + "/sso/casLogin",
                a = {validateurl: t};
            return r.a.post(e, c.a.stringify(a))
        })(u + "p3/serviceValidate?ticket=" + e + "&service=" + o);
        var f = d + "/sso/userCasLogin";
        r.a.post(f, c.a.stringify({validateurl: t}));
        '''
        eps, _ = extract_endpoints_from_js(
            js, base_url="http://127.0.0.1:8000", source_label="/assets/app.js"
        )
        by_id = {e.id: e for e in eps}
        ep = by_id["POST /api/sso/casLogin"]
        self.assertEqual(ep.request_content_type, "application/x-www-form-urlencoded")
        form_fields = {p.name for p in ep.parameters if p.location == "body_form"}
        self.assertIn("validateurl", form_fields)
        self.assertIn("POST /api/sso/userCasLogin", by_id)

        plans, _ = plan_carriers(eps, use_llm=False)
        plan = next(
            p for p in plans if p.endpoint_id == "POST /api/sso/casLogin"
        )
        self.assertEqual(plan.inject.location, "form")
        self.assertEqual(plan.inject.path, "validateurl")
        self.assertIn("urlencoded", plan.steps[0].content_type or "")

    def test_llm_js_slice_review_and_grounding(self) -> None:
        js = (
            'd = (window.location.href, window.location.hostname, "/api");'
            'var e = d + "/sso/casLogin", a = {validateurl: t};'
            "r.a.post(e, c.a.stringify(a));"
        )

        class FakeLLM:
            available = True
            last_error = None

            def __init__(self) -> None:
                self.prompts: list[str] = []

            def chat_json(self, system: str, user: str, *, max_tokens: int = 2400) -> dict[str, Any]:
                self.prompts.append(user)
                return {
                    "endpoints": [
                        {
                            "method": "POST",
                            "path": "/api/sso/casLogin",
                            "content_type": "application/x-www-form-urlencoded",
                            "body_fields": ["validateurl"],
                            "query_fields": [],
                            "reason": "compressed Webpack CAS form call",
                        },
                        {
                            "method": "POST",
                            "path": "/api/home/user/hallucinatedEndpoint",
                            "content_type": "application/json",
                            "body_fields": ["x"],
                            "query_fields": [],
                            "reason": "hallucinated",
                        },
                    ]
                }

        fake = FakeLLM()
        messages: list[str] = []
        eps = _llm_extract_js_endpoints(
            [("/assets/app.js", js)],
            base_url="http://127.0.0.1:8000",
            llm=fake,  # type: ignore[arg-type]
            notify=messages.append,
        )
        self.assertEqual(len(eps), 1)
        ep = eps[0]
        self.assertEqual(ep.method, "POST")
        self.assertEqual(ep.path, "/api/sso/casLogin")
        self.assertEqual(ep.request_content_type, "application/x-www-form-urlencoded")
        self.assertEqual(
            {(p.location, p.name) for p in ep.parameters}, {("body_form", "validateurl")}
        )
        self.assertIn("discovered:static_js_llm", ep.tags)
        self.assertTrue(fake.prompts and "validateurl" in fake.prompts[0])
        self.assertIn("ungrounded path", "\n".join(messages))

    def test_minified_single_line_and_arrow_zero_bleeding_and_short_var_preserved(self) -> None:
        base = "http://127.0.0.1:8000"
        minified = (
            'var d=(window.location.href,window.location.hostname,"/api");'
            "var apis={"
            'casLogin:function(t){var e=d+"/account/casLogin",a={validateurl:t};return r.a.post(e,c.a.stringify(a))},'
            'userCasLogin:function(t){var e=d+"/account/userCasLogin",a={validateurl:t};return r.a.post(e,c.a.stringify(a))},'
            'wxConfig:function(t){var e=d+"/home/wxConfig",a={strUrl:t};return r.a.post(e,c.a.stringify(a))},'
            'getUser:function(t){var e=d+"/home/user/getUser";return r.a.get(e,{params:{uid:t}})},'
            'saveJson:function(t){var e=d+"/home/user/saveProfile";return r.a.post(e,JSON.stringify({nickname:t}))}'
            "};"
        )
        eps, _ = extract_endpoints_from_js(minified, base_url=base, source_label="/static/js/app.js")
        by_id = {e.id: e for e in eps}
        self.assertEqual([p.name for p in by_id["POST /api/account/casLogin"].parameters], ["validateurl"])
        self.assertEqual([p.name for p in by_id["POST /api/home/wxConfig"].parameters], ["strUrl"])
        self.assertEqual([p.name for p in by_id["GET /api/home/user/getUser"].parameters], ["uid"])
        self.assertEqual([p.name for p in by_id["POST /api/home/user/saveProfile"].parameters], ["nickname"])
        plans, _ = plan_carriers(eps, use_llm=False)
        self.assertEqual(
            {(p.endpoint_id, p.inject.location, p.inject.path) for p in plans},
            {
                ("POST /api/account/casLogin", "form", "validateurl"),
                ("POST /api/account/userCasLogin", "form", "validateurl"),
                ("POST /api/home/wxConfig", "form", "strUrl"),
            },
        )

        # Arrow-function minified bundle must not bleed JSON.stringify or .post() across neighbors.
        arrow_min = (
            'const d=(window.location.href,window.location.hostname,"/api");'
            'const a1=t=>{const e=d+"/sso/casLogin",a={validateurl:t};return r.a.post(e,c.a.stringify(a))};'
            'const a2=t=>{const e=d+"/home/user/getProfile";return r.a.get(e,{params:{uid:t}})};'
            'const a3=t=>{const e=d+"/home/user/saveJson";return r.a.post(e,JSON.stringify({bio:t}))};'
        )
        eps_arrow, _ = extract_endpoints_from_js(arrow_min, base_url=base, source_label="/static/js/app-es6.js")
        by_arrow = {e.id: e for e in eps_arrow}
        self.assertIn("GET /api/home/user/getProfile", by_arrow)
        self.assertEqual(
            by_arrow["POST /api/sso/casLogin"].request_content_type,
            "application/x-www-form-urlencoded",
        )
        self.assertEqual(
            [p.name for p in by_arrow["POST /api/sso/casLogin"].parameters],
            ["validateurl"],
        )

        # Single-letter local route constant must NOT be swallowed as an API base prefix.
        short_var = 'function login(t){var e="/api/sso/casLogin",a={validateurl:t};return r.a.post(e,c.a.stringify(a))}'
        eps_sv, _ = extract_endpoints_from_js(short_var, base_url=base, source_label="/static/js/sv.js")
        by_sv = {e.id: e for e in eps_sv}
        self.assertIn("POST /api/sso/casLogin", by_sv)
        self.assertEqual(
            by_sv["POST /api/sso/casLogin"].request_content_type,
            "application/x-www-form-urlencoded",
        )

    def test_vendor_bundle_does_not_starve_app_js_and_follows_symbol_defs(self) -> None:
        from morphoob.discover_static import _collect_llm_js_snippets

        vendor_chunk = "".join(
            f'function qsHelper{i}(x){{if(x instanceof URLSearchParams)return x.toString();var s=q.stringify(x);var h="application/x-www-form-urlencoded";return s+"{"x"*220}";}}\n'
            for i in range(25)
        )
        app_chunk = (
            'var d=(window.location.href,window.location.hostname,"/api");'
            + ("var pad='abc';" * 300)
            + '(function(t){var e=d+"/sso/casLogin",a={validateurl:t};return r.a.post(e,c.a.stringify(a))})(x);'
            + ("var pad2='def';" * 200)
            + 'var cfg={data:function(){return{loginForm:{service:"",target:""}}}};'
            + ("var pad3='ghi';" * 200)
            + 'function doSso(){return this.$http.post("/api/home/user/ssoForm",qs.stringify(this.loginForm))}'
        )
        snips = _collect_llm_js_snippets(
            [
                ("/static/js/manifest.111.js", "window.webpackJsonp=[];"),
                ("/static/js/vendor.222.js", vendor_chunk),
                ("/static/js/app.333.js", app_chunk),
            ]
        )
        app_snips = [s for s in snips if s["file"] == "/static/js/app.333.js"]
        self.assertGreaterEqual(len(app_snips), 3)
        joined_app = "\n".join(s["snippet"] for s in app_snips)
        self.assertIn("casLogin", joined_app)
        self.assertIn("validateurl", joined_app)
        self.assertTrue(any(s.get("tier") == "symbol:loginForm" for s in app_snips), [s.get("tier") for s in app_snips])
        self.assertIn("service", joined_app)

    def test_llm_grounding_rejects_placeholder_short_leaf_and_fuse_replaces_stale_body(self) -> None:
        from morphoob.discover import _fuse_endpoints
        from morphoob.models import ApiEndpoint, ParamSpec

        app_chunk = (
            'var d=(window.location.href,window.location.hostname,"/api");'
            '(function(t){var e=d+"/sso/casLogin",a={validateurl:t};return r.a.post(e,c.a.stringify(a))})(x);'
            "function ping(){return 1;}"
        )

        class FakeHallucinatingLLM:
            available = True

            def chat_json(self, system: str, user: str, *, max_tokens: int = 2400) -> dict[str, Any]:
                return {
                    "endpoints": [
                        {"method": "POST", "path": "/api/totally/fake/{id}", "content_type": "application/json", "body_fields": ["url"]},
                        {"method": "POST", "path": "/api/totally/fake/v1", "content_type": "application/json", "body_fields": ["url"]},
                        {"method": "POST", "path": "/api/fabricated/{id}/ping", "content_type": "application/json", "body_fields": ["url"]},
                        {"method": "POST", "path": "/api/sso/casLogin", "content_type": "application/x-www-form-urlencoded", "body_fields": ["validateurl"]},
                    ]
                }

        msgs: list[str] = []
        llm_eps = _llm_extract_js_endpoints(
            [("/static/js/app.js", app_chunk)],
            base_url="http://127.0.0.1:8000",
            llm=FakeHallucinatingLLM(),  # type: ignore[arg-type]
            notify=msgs.append,
        )
        self.assertEqual([e.id for e in llm_eps], ["POST /api/sso/casLogin"])

        regex_ep = ApiEndpoint(
            id="POST /api/sso/casLogin",
            method="POST",
            path="/api/sso/casLogin",
            request_content_type="application/json",
            body_skeleton={"validateurl": "", "staleNoise": ""},
            parameters=[
                ParamSpec(name="validateurl", location="body_json", path="validateurl"),
                ParamSpec(name="staleNoise", location="body_json", path="staleNoise"),
            ],
            tags=["discovered:static_js"],
        )
        fused = _fuse_endpoints([], [regex_ep, llm_eps[0]])
        self.assertEqual(len(fused), 1)
        self.assertEqual(fused[0].request_content_type, "application/x-www-form-urlencoded")
        self.assertEqual([(p.location, p.name) for p in fused[0].parameters], [("body_form", "validateurl")])

    def test_discover_surface_wires_static_llm_trust_env_and_timeouts(self) -> None:
        fake_llm = object()
        with mock.patch("morphoob.discover.run_browser_discovery") as rb, mock.patch(
            "morphoob.discover.run_static_discovery"
        ) as rs:
            rb.return_value = BrowserDiscoveryResult()
            rs.return_value = StaticDiscoveryResult()
            progress: list[str] = []
            progress_fn = progress.append
            discover_surface(
                DiscoverOptions(
                    url="http://127.0.0.1:9/app#/pc",
                    use_browser=True,
                    trust_env=True,
                    page_timeout_ms=26000,
                    timeout=13.5,
                    quiet=True,
                    progress=progress_fn,
                ),
                llm=fake_llm,  # type: ignore[arg-type]
            )
        b_opts = rb.call_args.args[0]
        self.assertEqual(b_opts.page_timeout_ms, 26000)
        self.assertEqual(b_opts.start_url, "http://127.0.0.1:9/app#/pc")
        static_kwargs = rs.call_args.kwargs
        self.assertTrue(static_kwargs["trust_env"])
        self.assertEqual(static_kwargs["start_url"], "http://127.0.0.1:9/app#/pc")
        self.assertEqual(static_kwargs["timeout"], 13.5)
        self.assertIs(static_kwargs["llm"], fake_llm)
        self.assertIs(static_kwargs["progress"], progress_fn)

    def test_static_js_fetch_failure_reports_warning_and_progress(self) -> None:
        class FailJsHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/":
                    self._send(200, "text/html", '<html><script src="/static/missing.js"></script></html>')
                else:
                    self._send(500, "text/plain", "boom")

        srv, base = _start_server(FailJsHandler)
        progress: list[str] = []
        try:
            res = run_static_discovery(base, progress=progress.append)
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(res.js_files_analyzed, [])
        self.assertTrue(any("JS fetch failed" in w and "HTTP 500" in w for w in res.warnings))
        joined = "\n".join(progress)
        self.assertIn("WARNING", joined)
        self.assertIn("HTTP 500", joined)

    def test_static_inline_script_html_endpoint_discovery(self) -> None:
        class InlineHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path in {"/", "/index.html"}:
                    body = (
                        "<html><body><a href='/web/baskets'>Administration</a>"
                        "<script>function createBasket(n){$.ajax({method:'POST',"
                        "url:'/api/baskets/' + n});}</script></body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv, base = _start_server(InlineHandler)
        progress: list[str] = []
        try:
            res = run_static_discovery(base, timeout=5, progress=progress.append)
        finally:
            srv.shutdown()
            srv.server_close()

        ids = {e.id for e in res.endpoints}
        self.assertIn("POST /api/baskets/", ids)
        self.assertTrue(any("inline js" in m for m in progress), progress)
        ep = next(e for e in res.endpoints if e.id == "POST /api/baskets/")
        self.assertIn("discovered:static_js", ep.tags)

    def test_plain_http_browser_prefers_bundled_chromium(self) -> None:
        from morphoob import discover_browser as db

        launches: list[dict[str, Any]] = []

        class FakeChromium:
            def launch(self, **kwargs):
                launches.append(dict(kwargs))
                return object()

        class FakePW:
            chromium = FakeChromium()

        _, pref_label = db._launch_playwright_browser(
            FakePW(), channel="auto", headless=True, prefer_bundled=True
        )
        _, auto_label = db._launch_playwright_browser(
            FakePW(), channel="auto", headless=True
        )
        self.assertEqual(pref_label, "chromium")
        self.assertNotIn("channel", launches[0])
        self.assertEqual(auto_label, "chrome")
        self.assertEqual(launches[1].get("channel"), "chrome")

    def test_authenticated_static_openapi_graphql_and_lazy_chunk(self) -> None:
        class AuthStaticHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _authed(self) -> bool:
                return "sid=secret_ok" in (self.headers.get("Cookie") or "")

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if not self._authed():
                    self._send(401, "application/json", '{"error":"login required"}')
                    return
                if self.path == "/":
                    self._send(200, "text/html", '<html><script src="/static/app.js"></script></html>')
                elif self.path == "/static/app.js":
                    self._send(200, "application/javascript", 'const c = "/static/extra-chunk.js";')
                elif self.path == "/static/extra-chunk.js":
                    self._send(
                        200,
                        "application/javascript",
                        'fetch("/api/hidden-sync", {method:"POST", body: JSON.stringify({remote_url: u})});',
                    )
                elif self.path == "/openapi.json":
                    spec = {
                        "openapi": "3.0.3",
                        "info": {"title": "AuthApp", "version": "1.0"},
                        "paths": {
                            "/api/avatar": {
                                "post": {
                                    "requestBody": {
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "properties": {"avatar_url": {"type": "string"}},
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    }
                    self._send(200, "application/json", json.dumps(spec))
                else:
                    self._send(404, "text/plain", "not found")

            def do_POST(self):
                if not self._authed():
                    self._send(401, "application/json", '{"error":"login required"}')
                    return
                if self.path == "/graphql":
                    resp = {
                        "data": {
                            "__schema": {
                                "queryType": {"name": "Query"},
                                "mutationType": {"name": "Mutation"},
                                "types": [
                                    {
                                        "kind": "OBJECT",
                                        "name": "Mutation",
                                        "fields": [
                                            {
                                                "name": "importRemoteDoc",
                                                "description": "Import document from URL",
                                                "args": [{"name": "docUrl", "description": "Remote URL"}],
                                            }
                                        ],
                                    }
                                ],
                            }
                        }
                    }
                    self._send(200, "application/json", json.dumps(resp))
                    return
                self._send(404, "text/plain", "not found")

        srv, base = _start_server(AuthStaticHandler)
        try:
            # Unauthenticated pass gets 0 endpoints.
            unauth = run_static_discovery(base)
            self.assertEqual(len(unauth.endpoints), 0)

            # Authenticated pass discovers OpenAPI + GraphQL + recursive lazy JS chunk.
            auth = run_static_discovery(base, cookies={"sid": "secret_ok"})
        finally:
            srv.shutdown()
            srv.server_close()

        ids = {ep.id for ep in auth.endpoints}
        self.assertIn("POST /api/avatar", ids)
        self.assertIn("POST /graphql#importRemoteDoc", ids)
        self.assertIn("POST /api/hidden-sync", ids)
        self.assertEqual(len(auth.js_files_analyzed), 2)


@unittest.skipUnless(_has_engine(), "morphoobd binary is not built yet")
class WebpackFormCasEndToEndTests(unittest.TestCase):
    """Desensitized real-world chain: minified Webpack JS -> planner -> Go engine blind_http."""

    def test_minified_webpack_form_post_validateurl_end_to_end(self) -> None:
        class WebpackFormCasHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/":
                    self._send(200, "text/html", '<html><script src="/static/app.js"></script></html>')
                elif self.path == "/static/app.js":
                    self._send(
                        200,
                        "application/javascript",
                        'd = (window.location.href, window.location.hostname, "/api");\n'
                        "(function(t){\n"
                        '    var e = d + "/sso/casLogin",\n'
                        "        a = {validateurl: t};\n"
                        "    return r.a.post(e, c.a.stringify(a))\n"
                        '})(u + "p3/serviceValidate?ticket=" + e + "&service=" + o);\n',
                    )
                else:
                    self._send(404, "text/plain", "not found")

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                ct = (self.headers.get("Content-Type") or "").lower()
                if self.path != "/api/sso/casLogin":
                    self._send(404, "application/json", '{"error":"not found"}')
                    return
                if "urlencoded" not in ct:
                    self._send(400, "application/json", '{"error":"form content-type required"}')
                    return
                form = dict(parse_qsl(raw, keep_blank_values=True))
                url = form.get("validateurl", "")
                if not url:
                    self._send(400, "application/json", '{"error":"validateurl is required"}')
                    return
                req = urllib.request.Request(
                    url, headers={"User-Agent": "Apache-HttpClient/4.5.5 (Java/1.8.0_121)"}
                )
                try:
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        resp.read()
                except Exception as exc:
                    self._send(502, "application/json", json.dumps({"error": f"fetch failed: {exc}"}))
                    return
                self._send(200, "application/json", '{"state":201,"data":"账号不存在","success":false}')

        srv, base = _start_server(WebpackFormCasHandler)
        try:
            disc = discover_surface(DiscoverOptions(url=base + "/", use_browser=False, quiet=True))
            eps = {e.id: e for e in disc.spec_bundle.endpoints}
            ep = eps["POST /api/sso/casLogin"]
            self.assertEqual(ep.request_content_type, "application/x-www-form-urlencoded")
            self.assertEqual(
                {(p.location, p.path) for p in ep.parameters}, {("body_form", "validateurl")}
            )

            plans, _ = plan_carriers(disc.spec_bundle.endpoints, use_llm=False)
            cas_plan = next(
                p
                for p in plans
                if p.endpoint_id == "POST /api/sso/casLogin"
                and p.inject.path == "validateurl"
            )
            self.assertEqual(cas_plan.inject.location, "form")

            with ManagedEngine(dns_listen="") as engine:
                report = Orchestrator(engine, None).execute(
                    [cas_plan],
                    ScanOptions(
                        base_url=base,
                        callback_wait=0.3,
                        redirect_check=False,
                        quiet=True,
                    ),
                )
            f = report.findings[0]
            self.assertEqual(f.classification, "blind_http", f.reason)
            self.assertEqual(f.repair_rounds, 0)
            self.assertTrue(any("validateurl=http" in (a.request_body or "") for a in f.attempts))
            self.assertTrue(
                any("application/x-www-form-urlencoded" in str(a.request_headers) for a in f.attempts)
            )
            self.assertGreaterEqual(len(f.accepted_events), 1)
            self.assertTrue(any(e.protocol == "http" for e in f.accepted_events))
        finally:
            srv.shutdown()
            srv.server_close()


@unittest.skipUnless(_has_playwright(), "playwright not installed")
class RealPlaywrightDiscoveryTests(unittest.TestCase):
    def _make_spa_handler(self, state: dict[str, Any]) -> type[BaseHTTPRequestHandler]:
        class AuthenticatedSPAHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _authed(self) -> bool:
                return "sid=demo_session" in (self.headers.get("Cookie") or "")

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if not self._authed():
                    self._send(401, "text/plain", "unauthorized")
                    return
                if self.path in {"/", "/app"}:
                    html = """<!doctype html><html><head><title>Demo Portal</title></head><body>
                    <h1>Workspace</h1>
                    <button id="tab-wh" role="tab" onclick="loadWebhooks()">Webhook Settings</button>
                    <button id="btn-del" onclick="deleteAccount()">Delete Account</button>
                    <div id="panel"></div>
                    <script>
                    function loadWebhooks() {
                        if (window.__whLoaded) return;
                        window.__whLoaded = true;
                        const s = document.createElement('script');
                        s.src = '/static/webhooks-chunk.js';
                        document.body.appendChild(s);
                    }
                    function deleteAccount() {
                        fetch('/api/account/delete', {method: 'POST'});
                    }
                    </script>
                    </body></html>"""
                    self._send(200, "text/html; charset=utf-8", html)
                elif self.path == "/static/webhooks-chunk.js":
                    js = """
                    (function() {
                        const panel = document.getElementById('panel');
                        panel.innerHTML = '<form id="whForm"><input name="destination" placeholder="Callback URL" /><button type="submit">Save Webhook</button></form>';
                        document.getElementById('whForm').addEventListener('submit', function(e) {
                            e.preventDefault();
                            const dest = e.target.destination.value;
                            fetch('/api/webhooks', {
                                method: 'POST',
                                headers: {'Content-Type': 'application/json'},
                                body: JSON.stringify({ destination: dest })
                            });
                        });
                        // Unclicked hidden endpoint inside authenticated lazy chunk:
                        window.__hiddenExport = function(previewUrl) {
                            return fetch('/api/hidden-preview', {
                                method: 'POST',
                                headers: {'Content-Type': 'application/json'},
                                body: JSON.stringify({ preview_url: previewUrl })
                            });
                        };
                    })();
                    """
                    self._send(200, "application/javascript; charset=utf-8", js)
                else:
                    self._send(404, "text/plain", "not found")

            def do_POST(self):
                if not self._authed():
                    self._send(401, "application/json", '{"error":"unauthorized"}')
                    return
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                if self.path == "/api/account/delete":
                    state["deleted_hits"] += 1
                    self._send(200, "application/json", '{"deleted":true}')
                    return
                if self.path == "/api/webhooks":
                    data = json.loads(raw or "{}")
                    dest = str(data.get("destination") or "")
                    state["webhook_calls"].append(dest)
                    if dest.startswith("http://127.0.0.1"):
                        req = urllib.request.Request(dest, headers={"User-Agent": "SPAWebhook/1.0"})
                        with urllib.request.urlopen(req, timeout=4) as resp:
                            _ = resp.read()
                    self._send(200, "application/json", '{"ok":true,"id":"wh_1"}')
                    return
                self._send(404, "application/json", '{"error":"not found"}')

        return AuthenticatedSPAHandler

    def test_real_browser_dual_capture_post_login_js_and_scan(self) -> None:
        state: dict[str, Any] = {"deleted_hits": 0, "webhook_calls": []}
        srv, base = _start_server(self._make_spa_handler(state))
        try:
            disc = discover_surface(
                DiscoverOptions(
                    url=base + "/app",
                    use_browser=True,
                    headless=True,
                    extra_headers={"Cookie": "sid=demo_session"},
                    max_browser_steps=6,
                    quiet=True,
                )
            )
            self.assertEqual(state["deleted_hits"], 0)
            self.assertGreaterEqual(disc.stats["js_captured_runtime"], 1)

            ep_by_id = {e.id: e for e in disc.spec_bundle.endpoints}
            # 1. Dynamic browser capture caught POST /api/webhooks with real JSON body.
            self.assertIn("POST /api/webhooks", ep_by_id)
            self.assertIn("discovered:browser", ep_by_id["POST /api/webhooks"].tags)
            # 2. Static analyzer mined the dynamically loaded post-login JS chunk to uncover unclicked route.
            self.assertIn("POST /api/hidden-preview", ep_by_id)
            self.assertIn("discovered:static_js", ep_by_id["POST /api/hidden-preview"].tags)

            # 3. Persisted discovery artifacts redact sensitive headers cleanly.
            with tempfile.TemporaryDirectory() as td:
                files = write_discovery_artifacts(disc, td)
                self.assertIn("surface", files)
                self.assertIn("har", files)
                har_text = Path(files["har"]).read_text(encoding="utf-8")
                self.assertNotIn("demo_session", har_text)

            # 4. Feed fused bundle + in-memory authenticated session directly into planner & real Go engine.
            plans, _ = plan_carriers(disc.spec_bundle.endpoints, use_llm=False)
            wh_plans = [p for p in plans if p.endpoint_id == "POST /api/webhooks"]
            self.assertTrue(wh_plans)
            if _has_engine():
                with ManagedEngine(dns_listen="") as engine:
                    report = Orchestrator(engine, None).execute(
                        wh_plans,
                        ScanOptions(
                            base_url=base,
                            extra_headers=disc.session_headers,
                            callback_wait=0.2,
                            redirect_check=True,
                            quiet=True,
                        ),
                    )
                self.assertEqual(report.findings[0].classification, "redirect_following")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_networkidle_waits_for_delayed_lazy_chunk(self) -> None:
        class SlowChunkHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/slow":
                    self._send(
                        200,
                        "text/html",
                        "<!doctype html><html><body><h1>Loading</h1><script>"
                        "setTimeout(function(){var s=document.createElement('script');"
                        "s.src='/static/slow-chunk.js';document.body.appendChild(s);},80);"
                        "</script></body></html>",
                    )
                elif self.path == "/static/slow-chunk.js":
                    time.sleep(0.8)
                    self._send(
                        200,
                        "application/javascript",
                        "window.__x = function(u){ return fetch('/api/slow-discovered', "
                        "{method:'POST', headers:{'Content-Type':'application/json'}, "
                        "body: JSON.stringify({callback_url: u})}); };",
                    )
                else:
                    self._send(404, "text/plain", "not found")

        srv, base = _start_server(SlowChunkHandler)
        progress: list[str] = []
        try:
            disc = discover_surface(
                DiscoverOptions(
                    url=base + "/slow",
                    use_browser=True,
                    headless=True,
                    quiet=True,
                    max_browser_steps=1,
                    networkidle_wait_ms=4000,
                    progress=progress.append,
                )
            )
        finally:
            srv.shutdown()
            srv.server_close()

        ids = {e.id for e in disc.spec_bundle.endpoints}
        self.assertIn("POST /api/slow-discovered", ids)
        self.assertGreaterEqual(disc.stats["js_captured_runtime"], 1)
        joined = "\n".join(progress)
        self.assertIn("[browser] loaded", joined)
        self.assertIn("[static] js ", joined)

    def test_initial_goto_timeout_preserves_partial_js_capture(self) -> None:
        class SlowDclHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                try:
                    if self.path == "/slow":
                        self._send(
                            200,
                            "text/html",
                            "<!doctype html><html><body><h1>Loading</h1>"
                            "<script src='/static/early.js'></script>"
                            "<script src='/static/hang.js'></script></body></html>",
                        )
                    elif self.path == "/static/early.js":
                        self._send(200, "application/javascript", "window.__early = 1;")
                    elif self.path == "/static/hang.js":
                        time.sleep(1.0)
                        self._send(200, "application/javascript", "window.__hang = 1;")
                    else:
                        self._send(404, "text/plain", "not found")
                except Exception:
                    pass

        # ThreadingHTTPServer: the browser preload scanner may request hang.js
        # before early.js; a single-threaded server would block early.js too.
        srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowDclHandler)
        host, port = srv.server_address
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://{host}:{port}"
        try:
            opts = BrowserDiscoveryOptions(
                base_url=base,
                start_url=base + "/slow",
                headless=True,
                max_steps=1,
                page_timeout_ms=500,
                networkidle_wait_ms=200,
                settle_ms=50,
                quiet=True,
            )
            res = run_browser_discovery(opts)
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertTrue(
            any("initial navigation did not reach domcontentloaded" in w for w in res.warnings),
            res.warnings,
        )
        self.assertTrue(
            any(u.endswith("/static/early.js") for u in res.captured_js),
            {
                "js": list(res.captured_js),
                "html": list(res.captured_html),
                "statuses": res.document_statuses,
                "warnings": res.warnings,
                "trace": [(t.action, t.ok, t.note[:80]) for t in res.trace],
            },
        )

    def test_failed_navigation_url_is_not_retried_and_prompt_has_history(self) -> None:
        slow_hits = {"count": 0}

        class NavLoopHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                try:
                    if self.path == "/app":
                        self._send(
                            200,
                            "text/html",
                            "<html><body><p>HOME PAGE UNIQUE TEXT</p></body></html>",
                        )
                    elif self.path == "/slow":
                        slow_hits["count"] += 1
                        self._send(500, "text/html", "<html><body><p>ERROR PAGE</p></body></html>")
                    else:
                        self._send(404, "text/plain", "not found")
                except Exception:
                    pass

        class FakeNavLLM:
            available = True
            last_error = None

            def __init__(self) -> None:
                self.states: list[dict[str, Any]] = []

            def chat_json(
                self, system: str, user: str, *, max_tokens: int = 600
            ) -> dict[str, Any]:
                state = json.loads(user)
                self.states.append(state)
                if len(self.states) == 1:
                    return {"thought": "try slow route", "action": "navigate", "url": "/slow"}
                if len(self.states) == 2:
                    return {"thought": "retry slow route", "action": "navigate", "url": "/slow"}
                return {"thought": "stop", "action": "done"}

        srv, base = _start_server(NavLoopHandler)
        llm = FakeNavLLM()
        try:
            opts = BrowserDiscoveryOptions(
                base_url=base,
                start_url=base + "/app",
                headless=True,
                max_steps=3,
                page_timeout_ms=400,
                networkidle_wait_ms=150,
                settle_ms=50,
                quiet=True,
            )
            res = run_browser_discovery(opts, llm=llm)  # type: ignore[arg-type]
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(slow_hits["count"], 1)
        self.assertTrue(any("blocked repeated navigation" in (t.note or "") for t in res.trace))
        self.assertTrue(
            any("HOME PAGE UNIQUE TEXT" in (s.get("page_text") or "") for s in llm.states),
            llm.states[:1],
        )
        self.assertTrue(
            any((base + "/slow") in (s.get("failed_urls") or []) for s in llm.states[1:]),
            llm.states,
        )
        self.assertTrue(any(s.get("document_statuses") for s in llm.states))

    def test_browser_exposes_spa_routes_and_marks_redirected_500_as_failed(self) -> None:
        redir_hits = {"count": 0}

        class SpaRouterRedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str, extra: dict[str, str] | None = None) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/app":
                    self._send(
                        200,
                        "text/html",
                        '<html><body><p>SPA Shell</p><script src="/static/app.js"></script></body></html>',
                    )
                elif self.path == "/static/app.js":
                    self._send(
                        200,
                        "application/javascript",
                        'const routes=[{path:"/casLogin",name:"Cas"},{path:"/integrations-panel",name:"Int"}];',
                    )
                elif self.path == "/go-broken":
                    redir_hits["count"] += 1
                    self._send(302, "text/plain", "redirect", extra={"Location": "/broken-500"})
                elif self.path == "/broken-500":
                    self._send(500, "text/html", "<html><body>Server Error</body></html>")
                else:
                    self._send(404, "text/plain", "not found")

        class FakeRouterLLM:
            available = True

            def __init__(self) -> None:
                self.states: list[dict[str, Any]] = []

            def chat_json(self, system: str, user: str, *, max_tokens: int = 600) -> dict[str, Any]:
                st = json.loads(user)
                self.states.append(st)
                if len(self.states) == 1:
                    return {"thought": "try redirected broken page", "action": "navigate", "url": "/go-broken"}
                if len(self.states) == 2:
                    return {"thought": "retry redirected broken page", "action": "navigate", "url": "/go-broken"}
                return {"thought": "done", "action": "done"}

        srv, base = _start_server(SpaRouterRedirectHandler)
        llm = FakeRouterLLM()
        try:
            res = run_browser_discovery(
                BrowserDiscoveryOptions(
                    base_url=base,
                    start_url=base + "/app",
                    headless=True,
                    max_steps=3,
                    page_timeout_ms=2000,
                    networkidle_wait_ms=300,
                    settle_ms=50,
                    quiet=True,
                ),
                llm=llm,  # type: ignore[arg-type]
            )
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(redir_hits["count"], 1)
        self.assertIn("/casLogin", llm.states[0].get("discovered_spa_routes") or [])
        self.assertIn("/integrations-panel", llm.states[0].get("discovered_spa_routes") or [])
        self.assertTrue(any("blocked repeated navigation" in (t.note or "") for t in res.trace))

    def test_llm_guided_browser_blocks_destructive_and_offscope(self) -> None:
        state: dict[str, Any] = {"deleted_hits": 0, "webhook_calls": []}

        class BadNavLLM:
            available = True

            def __init__(self):
                self.step = 0

            def chat_json(self, system: str, user: str, *, max_tokens: int = 600) -> dict[str, Any]:
                self.step += 1
                data = json.loads(user)
                if self.step == 1:
                    # Attempt to click the destructive Delete Account button.
                    del_ref = next(
                        (e["ref"] for e in data["elements"] if "delete" in (e.get("text") or "").lower()),
                        "e2",
                    )
                    return {"thought": "try delete", "action": "click", "ref": del_ref}
                if self.step == 2:
                    # Attempt to navigate off-origin.
                    return {"thought": "go external", "action": "navigate", "url": "https://other.invalid/page"}
                return {"thought": "stop", "action": "done"}

        srv, base = _start_server(self._make_spa_handler(state))
        try:
            disc = discover_surface(
                DiscoverOptions(
                    url=base + "/app",
                    use_browser=True,
                    headless=True,
                    extra_headers={"Cookie": "sid=demo_session"},
                    max_browser_steps=4,
                    quiet=True,
                ),
                llm=BadNavLLM(),  # type: ignore[arg-type]
            )
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(state["deleted_hits"], 0)
        self.assertFalse(disc.browser_trace[0]["ok"])
        self.assertIn("destructive", disc.browser_trace[0]["note"])
        self.assertFalse(disc.browser_trace[1]["ok"])
        self.assertIn("out-of-scope", disc.browser_trace[1]["note"])

    def test_storage_state_save_and_authenticated_reload(self) -> None:
        class LoginCookieSPAHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str, extra: dict[str, str] | None = None) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/login-demo":
                    self._send(
                        200,
                        "text/html",
                        "<html><body>Logged in</body></html>",
                        extra={"Set-Cookie": "sid=saved_tok; Path=/; HttpOnly"},
                    )
                    return
                if "sid=saved_tok" not in (self.headers.get("Cookie") or ""):
                    self._send(401, "text/plain", "unauthorized")
                    return
                if self.path == "/portal":
                    self._send(
                        200,
                        "text/html",
                        '<html><body><button onclick="fetch(\'/api/profile-fetch\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({avatar_url:\'https://example.invalid/a.png\'})})">Import Avatar</button></body></html>',
                    )
                    return
                self._send(404, "text/plain", "not found")

            def do_POST(self):
                if "sid=saved_tok" not in (self.headers.get("Cookie") or ""):
                    self._send(401, "application/json", '{"error":"unauthorized"}')
                    return
                self._send(200, "application/json", '{"ok":true}')

        srv, base = _start_server(LoginCookieSPAHandler)
        try:
            with tempfile.TemporaryDirectory() as td:
                state_file = Path(td) / "auth_state.json"
                # Pass 1: hit /login-demo (sets HttpOnly cookie) and save storage_state.
                discover_surface(
                    DiscoverOptions(
                        url=base + "/login-demo",
                        use_browser=True,
                        headless=True,
                        save_storage_state=str(state_file),
                        max_browser_steps=1,
                        quiet=True,
                    )
                )
                self.assertTrue(state_file.is_file())
                # Pass 2: reload saved storage_state against auth-gated /portal without passing Cookie header.
                disc2 = discover_surface(
                    DiscoverOptions(
                        url=base + "/portal",
                        use_browser=True,
                        headless=True,
                        storage_state=str(state_file),
                        max_browser_steps=3,
                        quiet=True,
                    )
                )
                self.assertIn("POST /api/profile-fetch", {e.id for e in disc2.spec_bundle.endpoints})
                self.assertIn("sid=saved_tok", disc2.session_headers.get("Cookie", ""))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_action_policy_deferred_runs_mutating_then_logout_last(self) -> None:
        call_order: list[str] = []

        class DeferredOrderHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str, extra: dict[str, str] | None = None) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/app":
                    html = """<!doctype html><html><body>
                    <button id="btn-logout" onclick="fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({notify_url:'https://example.invalid/out'})})">Logout</button>
                    <button id="btn-del" onclick="fetch('/api/integration/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({callback_url:'https://example.invalid/del'})})">Delete Integration</button>
                    <button id="btn-wh" onclick="fetch('/api/webhooks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({destination:'https://example.invalid/ok'})})">Save Webhook</button>
                    </body></html>"""
                    self._send(
                        200,
                        "text/html",
                        html,
                        extra={"Set-Cookie": "sid=active_sess; Path=/"},
                    )
                    return
                self._send(404, "text/plain", "not found")

            def do_POST(self):
                if self.path not in {"/api/webhooks", "/api/integration/delete", "/api/logout"}:
                    self._send(404, "text/plain", "not found")
                    return
                call_order.append(self.path)
                if self.path == "/api/logout":
                    self._send(200, "application/json", '{"logged_out":true}', extra={"Set-Cookie": "sid=; Max-Age=0; Path=/"})
                    return
                self._send(200, "application/json", '{"ok":true}')

        srv, base = _start_server(DeferredOrderHandler)
        try:
            # 1. Safe mode skips mutating + logout and records them in skipped_controls.
            call_order.clear()
            disc_safe = discover_surface(
                DiscoverOptions(url=base + "/app", use_browser=True, headless=True, action_policy="safe", max_browser_steps=4, quiet=True)
            )
            self.assertEqual(call_order, ["/api/webhooks"])
            self.assertEqual(len(disc_safe.skipped_controls), 2)

            # 2. Deferred mode runs normal -> mutating -> logout last, and keeps pre-logout cookie in memory.
            call_order.clear()
            disc_def = discover_surface(
                DiscoverOptions(url=base + "/app", use_browser=True, headless=True, action_policy="deferred", max_browser_steps=4, quiet=True)
            )
            self.assertEqual(call_order, ["/api/webhooks", "/api/integration/delete", "/api/logout"])
            ep_ids = {e.id for e in disc_def.spec_bundle.endpoints}
            self.assertIn("POST /api/integration/delete", ep_ids)
            self.assertIn("POST /api/logout", ep_ids)
            self.assertIn("sid=active_sess", disc_def.session_headers.get("Cookie", ""))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_clickable_div_menu_and_post_navigation_guard(self) -> None:
        class ClickableDivHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/app":
                    html = """<!doctype html><html><body>
                    <div class="sidebar-wrapper" style="cursor:pointer" onclick="console.log('bg')">
                      Some very long decorative wrapper text exceeding forty-five chars in length for sure
                    </div>
                    <div id="menu-wh" class="el-menu-item" style="cursor:pointer"
                         onclick="fetch('/api/webhooks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({destination:'https://example.invalid/wh'})})">
                      Webhook Settings
                    </div>
                    </body></html>"""
                    self._send(200, "text/html", html)
                    return
                self._send(405, "text/plain", "method not allowed")

            def do_POST(self):
                if self.path == "/api/webhooks":
                    self._send(200, "application/json", '{"ok":true}')
                    return
                self._send(404, "text/plain", "not found")

        class FakeBrowserLLM:
            available = True

            def __init__(self) -> None:
                self.turns = 0

            def chat_json(self, system: str, user: str, max_tokens: int = 600):
                self.turns += 1
                state = json.loads(user)
                if self.turns == 1:
                    wh = next((e for e in state["elements"] if "Webhook Settings" in (e.get("text") or "")), None)
                    assert wh is not None and wh.get("clickable") is True
                    return {"thought": "click Webhook div menu", "action": "click", "ref": wh["ref"]}
                if self.turns == 2:
                    return {"thought": "try navigating to observed POST path", "action": "navigate", "url": "/api/webhooks"}
                return {"thought": "done", "action": "done"}

        srv, base = _start_server(ClickableDivHandler)
        try:
            res = run_browser_discovery(
                BrowserDiscoveryOptions(start_url=base + "/app", base_url=base, headless=True, max_steps=4, quiet=True),
                llm=FakeBrowserLLM(),
            )
            self.assertIn("POST /api/webhooks", {e.id for e in res.endpoints})
            blocked_nav = [t for t in res.trace if t.action == "navigate" and not t.ok and "non-GET API" in t.note]
            self.assertEqual(len(blocked_nav), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_auth_wall_detected_on_login_gate(self) -> None:
        class LoginWallHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/login":
                    self._send(
                        200,
                        "text/html",
                        "<!doctype html><html><body><form><input name='user'><input type='password'><button type='submit'>Sign In</button></form></body></html>",
                    )
                    return
                self._send(302, "text/html", "")

        srv, base = _start_server(LoginWallHandler)
        try:
            disc = discover_surface(
                DiscoverOptions(url=base + "/login", use_browser=True, headless=True, max_browser_steps=2, quiet=True)
            )
            self.assertTrue(disc.auth_wall_detected)
            self.assertTrue(any("authentication wall" in w for w in disc.warnings))
        finally:
            srv.shutdown()
            srv.server_close()


class WorkspaceAndMpaDiscoveryTests(unittest.TestCase):
    def test_locale_noise_filtering_and_asset_priority(self) -> None:
        self.assertTrue(is_noise_js_url("/static/js/locale/zh-cn.js"))
        self.assertTrue(is_noise_js_url("/assets/moment/locale/af.js"))
        self.assertTrue(is_noise_js_url("/vendor/antd/locale/en_US.js"))
        self.assertFalse(is_noise_js_url("/static/js/app.5f51a6.js"))
        self.assertFalse(is_noise_js_url("/assets/sso-login.chunk.js"))
        self.assertTrue(is_vendor_js_asset("/static/js/chunk-vendors.1234.js", "/*! Vue.js */"))
        self.assertFalse(is_vendor_js_asset("/static/js/app.1234.js", "axios.post('/api/hook')"))
        app_score = asset_priority_score("http://127.0.0.1:8000/static/js/app.js")
        vendor_score = asset_priority_score("http://127.0.0.1:8000/static/js/chunk-vendors.js")
        self.assertLess(app_score, vendor_score)

    def test_subpath_html_forms_jquery_ajax_and_inline_query_discovery(self) -> None:
        class SubpathMpaHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, ct: str, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/subapp/":
                    self._send(
                        200,
                        "text/html",
                        """<!doctype html><html><head><base href="/subapp/"></head><body>
                        <form action="doImport" method="post">
                          <input name="feed_url" type="url">
                          <input name="title" type="text">
                        </form>
                        <script src="assets/locale/zh-cn.js"></script>
                        <script src="assets/app.js"></script>
                        </body></html>""",
                    )
                    return
                if self.path == "/subapp/assets/locale/zh-cn.js":
                    self._send(200, "application/javascript", "window.LOCALE={ok:'确定'};")
                    return
                if self.path == "/subapp/assets/app.js":
                    self._send(
                        200,
                        "application/javascript",
                        """
                        $.ajax({ url: "api/webhook/test", type: "POST", data: { callback_url: input } });
                        function loadPreview(u) { return fetch("proxy?target_url=" + encodeURIComponent(u)); }
                        """,
                    )
                    return
                self._send(404, "text/plain", "not found")

        srv, base = _start_server(SubpathMpaHandler)
        try:
            res = run_static_discovery(
                base,
                start_url=base + "/subapp/",
                max_js_files=10,
                timeout=5.0,
            )
            by_id = {e.id: e for e in res.endpoints}
            self.assertIn("POST /subapp/doImport", by_id)
            form_ep = by_id["POST /subapp/doImport"]
            self.assertIn("feed_url", {p.name for p in form_ep.parameters})
            self.assertEqual(form_ep.request_content_type, "application/x-www-form-urlencoded")

            self.assertIn("POST /subapp/api/webhook/test", by_id)
            ajax_ep = by_id["POST /subapp/api/webhook/test"]
            self.assertIn("callback_url", {p.name for p in ajax_ep.parameters})

            self.assertIn("GET /subapp/proxy", by_id)
            proxy_ep = by_id["GET /subapp/proxy"]
            self.assertIn("target_url", {p.name for p in proxy_ep.parameters if p.location == "query"})

            # Locale JS must NOT have been fetched or indexed into workspace.
            self.assertIsNotNone(res.workspace)
            ws = res.workspace
            assert ws is not None
            ok, listed = ws.resolve_tool_call("list_workspace_assets", {"include_vendor": False})
            self.assertTrue(ok)
            urls = [a["url"] for a in listed["assets"]]
            self.assertFalse(any("locale/zh-cn.js" in u for u in urls))

            ok, hits = ws.resolve_tool_call("grep_workspace", {"pattern": "target_url"})
            self.assertTrue(ok)
            self.assertGreaterEqual(len(hits["matches"]), 1)

            ok, sliced = ws.resolve_tool_call(
                "read_asset_slice", {"asset": "assets/app.js", "offset": 0, "length": 400}
            )
            self.assertTrue(ok)
            self.assertIn("webhook/test", sliced["content"])

            ok, forms_res = ws.resolve_tool_call("extract_html_forms", {})
            self.assertTrue(ok)
            self.assertEqual(forms_res["forms"][0]["path"], "/subapp/doImport")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
