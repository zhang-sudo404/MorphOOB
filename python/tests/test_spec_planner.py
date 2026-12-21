import json
import unittest
from pathlib import Path

from morphoob.models import ApiEndpoint, Profile
from morphoob.planner import discover_and_plan_with_workspace, plan_carriers
from morphoob.spec import load_spec, parse_har, parse_openapi
from morphoob.workspace import FrontendWorkspace

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-openapi.yaml"


class FakeLLM:
    available = True
    last_error = None

    def __init__(self, response):
        self.response = response
        self.calls = 0

    def chat_json(self, system, user, max_tokens=2000):
        self.calls += 1
        return self.response


class SpecParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_spec(path=DEMO)
        cls.by_id = {e.id: e for e in cls.bundle.endpoints}

    def test_openapi_endpoints_and_schema(self):
        self.assertEqual(self.bundle.kind, "openapi")
        self.assertIn("POST /api/import/profile", self.by_id)
        ep = self.by_id["POST /api/import/profile"]
        paths = {(p.location, p.path) for p in ep.parameters}
        self.assertIn(("body_json", "profile.avatar_source"), paths)
        self.assertIn(("body_json", "profile.website"), paths)
        self.assertEqual(ep.body_skeleton["profile"]["display_name"], "test")
        self.assertEqual(ep.body_skeleton["profile"]["website"], "https://example.com/")

    def test_defaults_and_query_examples(self):
        hook = self.by_id["POST /api/webhooks"]
        self.assertEqual(hook.body_skeleton["event_types"], ["user.created"])
        self.assertEqual(hook.body_skeleton["active"], True)
        trig = self.by_id["POST /api/webhooks/test"]
        self.assertEqual(trig.body_skeleton["event_type"], "ping")
        proxy = self.by_id["GET /api/proxy"]
        self.assertEqual(proxy.query_example.get("url"), "https://example.com/")
        notify = self.by_id["POST /api/notify"]
        self.assertNotIn("X-Callback-Url", notify.headers_example)
        header_fields = [p for p in notify.parameters if p.location == "header"]
        self.assertEqual(header_fields[0].name, "X-Callback-Url")

    def test_relative_server_url_combines_with_base_url(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "relative", "version": "1"},
            "servers": [{"url": "/v2"}],
            "paths": {"/ping": {"get": {"summary": "ping"}}},
        }
        bundle = parse_openapi(spec, base_url="http://127.0.0.1:8000/")
        self.assertEqual(bundle.api_base, "http://127.0.0.1:8000/v2")

    def test_parse_har_body_fields(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://app.test/api/hook?dry=1",
                            "headers": [
                                {"name": "Content-Type", "value": "application/json"},
                                {"name": "Host", "value": "app.test"},
                                {"name": "Authorization", "value": "Bearer secret"},
                            ],
                            "queryString": [{"name": "dry", "value": "1"}],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps(
                                    {"config": {"callback_url": "https://example.com/x"}, "markdown": "hi"}
                                ),
                            },
                        }
                    }
                ]
            }
        }
        bundle = parse_har(har, base_url="http://127.0.0.1:9000")
        self.assertEqual(bundle.kind, "har")
        self.assertEqual(bundle.api_base, "http://127.0.0.1:9000")
        ep = bundle.endpoints[0]
        self.assertEqual(ep.full_url, "http://127.0.0.1:9000/api/hook?dry=1")
        self.assertNotIn("Host", ep.headers_example)
        self.assertEqual(ep.headers_example.get("Authorization"), "Bearer secret")
        paths = {p.path for p in ep.parameters if p.location == "body_json"}
        self.assertIn("config.callback_url", paths)
        plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
        self.assertTrue(
            any(p.inject.path == "config.callback_url" and p.inject.location == "json" for p in plans)
        )

    def test_har_multipart_and_broken_json_not_parsed_as_form(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://app.test/api/upload",
                            "postData": {
                                "mimeType": "multipart/form-data; boundary=---abc",
                                "text": '-----abc\r\nContent-Disposition: form-data; name="file"; filename="a.png"\r\n\r\nPNG',
                            },
                        }
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://app.test/api/broken",
                            "postData": {
                                "mimeType": "application/json",
                                "text": '{"url":"https://a.test/?x=1"',
                            },
                        }
                    },
                ]
            }
        }
        bundle = parse_har(har)
        for ep in bundle.endpoints:
            self.assertIsNone(ep.body_skeleton)
            self.assertFalse(any(p.location in {"body_json", "body_form"} for p in ep.parameters))

    def test_swagger2_formdata_not_duplicated_and_basepath_combined(self):
        spec = {
            "swagger": "2.0",
            "info": {"title": "s2", "version": "1"},
            "basePath": "/v1",
            "consumes": ["application/x-www-form-urlencoded"],
            "paths": {
                "/hook": {
                    "post": {
                        "parameters": [
                            {"name": "callback_url", "in": "formData", "type": "string", "required": True},
                            {"name": "avatar_file", "in": "formData", "type": "file"},
                        ]
                    }
                }
            },
        }
        bundle = parse_openapi(spec, base_url="http://127.0.0.1:8000")
        self.assertEqual(bundle.api_base, "http://127.0.0.1:8000/v1")
        form_names = [p.name for p in bundle.endpoints[0].parameters if p.location == "body_form"]
        self.assertEqual(form_names, ["callback_url"])


class PlannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bundle = load_spec(path=DEMO)
        cls.plans, cls.warnings = plan_carriers(bundle.endpoints, use_llm=False)

    def _find(self, endpoint_id, path, carrier=None, location=None):
        for p in self.plans:
            if p.endpoint_id != endpoint_id or p.inject.path != path:
                continue
            if carrier and p.inject.carrier != carrier:
                continue
            if location and p.inject.location != location:
                continue
            return p
        return None

    def test_hidden_nested_json_field(self):
        plan = self._find("POST /api/import/profile", "profile.avatar_source")
        self.assertIsNotNone(plan)
        self.assertEqual(plan.inject.location, "json")
        self.assertEqual(plan.inject.carrier, "direct_url")
        self.assertEqual(plan.profile.kind, "png")
        self.assertEqual(plan.url_suffix, ".png")

    def test_description_only_carrier(self):
        plan = self._find("POST /api/import/profile", "profile.website")
        self.assertIsNotNone(plan)
        self.assertTrue(plan.reason)

    def test_cas_sso_tokens_are_gated_by_auth_context(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "cas", "version": "1"},
            "paths": {
                "/api/sso/casLogin": {
                    "post": {
                        "summary": "CAS 登录",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "service": {"type": "string"},
                                            "redirect": {"type": "string"},
                                            "server": {"type": "string"},
                                            "next": {"type": "string"},
                                            "target_service": {"type": "string"},
                                            "RelayState": {"type": "string"},
                                            "ticket": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                    }
                },
                "/api/articles": {
                    "get": {
                        "summary": "文章列表",
                        "parameters": [
                            {
                                "in": "query",
                                "name": "next",
                                "schema": {"type": "string"},
                                "description": "下一页游标",
                            },
                            {
                                "in": "query",
                                "name": "service",
                                "schema": {"type": "string"},
                                "description": "排序方式",
                            },
                        ],
                    }
                },
                "/api/profile": {
                    "post": {
                        "summary": "更新资料",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "server": {"type": "string"},
                                            "next": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                    }
                },
            },
        }
        bundle = parse_openapi(spec, base_url="http://127.0.0.1:8000")
        plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
        cas_paths = {
            p.inject.path
            for p in plans
            if p.endpoint_id == "POST /api/sso/casLogin"
        }
        for name in ("service", "redirect", "server", "next", "target_service", "RelayState"):
            self.assertIn(name, cas_paths)
        self.assertNotIn("ticket", cas_paths)
        # The same tokens on non-auth endpoints must not become carriers.
        self.assertFalse(
            any(p.endpoint_id in {"GET /api/articles", "POST /api/profile"} for p in plans)
        )

        # Auth-mechanism metadata fields (loginType, ssoProvider, oauthProvider) on a login
        # route must NOT be misclassified as URL carriers, while `service` is kept.
        login_spec = {
            "openapi": "3.0.3",
            "info": {"title": "login form", "version": "1"},
            "paths": {
                "/api/login": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "username": {"type": "string"},
                                            "password": {"type": "string"},
                                            "loginType": {"type": "string"},
                                            "ssoProvider": {"type": "string"},
                                            "service": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            },
        }
        login_plans, _ = plan_carriers(parse_openapi(login_spec).endpoints, use_llm=False)
        login_fields = {p.inject.path for p in login_plans}
        self.assertEqual(login_fields, {"service"})

    def test_lowercase_concatenated_url_suffix_fields_on_form_endpoint(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "cas-form", "version": "1"},
            "paths": {
                "/api/sso/casLogin": {
                    "post": {
                        "summary": "CAS 登录（表单）",
                        "requestBody": {
                            "content": {
                                "application/x-www-form-urlencoded": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "validateurl": {"type": "string"},
                                            "callbackurl": {"type": "string"},
                                            "redirecturl": {"type": "string"},
                                            "strurl": {"type": "string"},
                                            "serviceurl": {"type": "string"},
                                            "imageurl": {"type": "string"},
                                            "curl": {"type": "string"},
                                            "hurl": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                    }
                }
            },
        }
        bundle = parse_openapi(spec, base_url="http://127.0.0.1:8000")
        plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
        cas_paths = {p.inject.path for p in plans}
        for name in (
            "validateurl",
            "callbackurl",
            "redirecturl",
            "strurl",
            "serviceurl",
            "imageurl",
        ):
            self.assertIn(name, cas_paths)
            plan = next(p for p in plans if p.inject.path == name)
            self.assertEqual(plan.inject.location, "form")
            self.assertIn("urlencoded", plan.steps[0].content_type or "")
        # Short accidental suffixes (curl/hurl) must not become URL carriers.
        self.assertNotIn("curl", cas_paths)
        self.assertNotIn("hurl", cas_paths)
        # Lowercase concatenated image URL fields inherit PNG profile + .png suffix.
        img_plan = next(p for p in plans if p.inject.path == "imageurl")
        self.assertEqual(img_plan.profile.kind, "png")
        self.assertEqual(img_plan.url_suffix, ".png")

    def test_llm_planner_ranks_high_signal_endpoints_and_overrides_static_js_encoding(self):
        from morphoob.models import ApiEndpoint, ParamSpec

        filler = [
            ApiEndpoint(id=f"GET /api/aaa/item{i:03d}", method="GET", path=f"/api/aaa/item{i:03d}")
            for i in range(95)
        ]
        static_cas = ApiEndpoint(
            id="POST /api/zzz/casLogin",
            method="POST",
            path="/api/zzz/casLogin",
            request_content_type="application/json",
            body_skeleton={"targetAddr": ""},
            parameters=[ParamSpec(name="targetAddr", location="body_json", path="targetAddr")],
            tags=["discovered:static_js"],
        )

        class CapturingLLM:
            available = True
            last_error = None

            def __init__(self):
                self.seen_ids = []

            def chat_json(self, system, user, max_tokens=3000):
                self.seen_ids = [
                    line for line in user.splitlines() if "POST /api/zzz/casLogin" in line
                ]
                return {
                    "plans": [
                        {
                            "endpoint_id": "POST /api/zzz/casLogin",
                            "location": "form",
                            "parameter_path": "targetAddr",
                            "carrier": "direct_url",
                            "profile_kind": "text",
                            "confidence": 0.85,
                            "reason": "Spring CAS 表单接口",
                        }
                    ]
                }

        fake = CapturingLLM()
        plans, warnings = plan_carriers(filler + [static_cas], llm=fake, use_llm=True)
        self.assertTrue(fake.seen_ids, "high-signal endpoint beyond index 80 must be ranked into LLM view")
        form_plan = next(
            (p for p in plans if p.endpoint_id == "POST /api/zzz/casLogin" and p.inject.location == "form"),
            None,
        )
        self.assertIsNotNone(form_plan, warnings)
        self.assertEqual(form_plan.steps[0].content_type, "application/x-www-form-urlencoded")

    def test_header_carrier(self):
        plan = self._find("POST /api/notify", "X-Callback-Url")
        self.assertIsNotNone(plan)
        self.assertEqual(plan.inject.location, "header")
        self.assertEqual(plan.inject.carrier, "direct_url")

    def test_markdown_carrier(self):
        plan = self._find("POST /api/documents/export", "markdown", carrier="markdown_image")
        self.assertIsNotNone(plan)
        self.assertIn("{url}", plan.inject.template)
        self.assertIn("![canary](", plan.inject.template)
        self.assertFalse(any(p.inject.path == "template" for p in self.plans))

    def test_two_step_chain(self):
        chains = [p for p in self.plans if len(p.steps) == 2]
        self.assertTrue(chains)
        chain = next(p for p in chains if p.steps[1].path == "/api/webhooks/test")
        self.assertEqual(chain.endpoint_id, "POST /api/webhooks")
        self.assertEqual(chain.steps[0].name, "configure")
        self.assertEqual(chain.steps[1].name, "trigger")
        self.assertEqual(chain.inject.step_index, 0)
        self.assertEqual(chain.inject.path, "destination")

    def test_generic_two_step_hidden_config_field_and_public_trigger(self):
        ws = FrontendWorkspace(base_url="http://target.test")
        ws.add_asset(
            "/web/baskets#inline-js-1",
            kind="js_inline",
            url="http://target.test/web/baskets",
            content=(
                "function renderBasket(config, basket){ var basketRow = $('<li>');"
                " basketRow.append('Forward URL: ' + config.forward_url);"
                " var base = window.location.origin; }"
            ),
        )
        ep = ApiEndpoint(
            id="POST /api/baskets/{basket}",
            method="POST",
            path="/api/baskets/{basket}",
            summary="",
            description="",
            parameters=[],
            request_content_type="application/json",
            body_skeleton={},
            tags=["discovered:static_js"],
        )
        plans, warns, eps = discover_and_plan_with_workspace(
            [ep], workspace=ws, llm=None, use_llm=False, max_candidates=20
        )
        self.assertTrue(any("forward_url" in w for w in warns), warns)
        enriched = next(e for e in eps if e.id == ep.id)
        self.assertIn(
            ("forward_url", "body_json"),
            {(p.name, p.location) for p in enriched.parameters},
        )
        direct = [
            p for p in plans if p.inject.path == "forward_url" and len(p.steps) == 1
        ]
        self.assertTrue(direct, [(p.inject.path, [(s.method, s.path) for s in p.steps]) for p in plans])
        synthetic = [
            p
            for p in plans
            if p.inject.path == "forward_url"
            and [(s.method, s.path) for s in p.steps]
            == [("POST", "/api/baskets/{basket}"), ("GET", "/{basket}")]
        ]
        self.assertEqual(len(synthetic), 1)
        chain = synthetic[0]
        self.assertEqual(chain.steps[0].name, "configure")
        self.assertEqual(chain.steps[1].name, "trigger")
        self.assertEqual(chain.inject.step_index, 0)
        self.assertEqual(chain.inject.location, "json")
        # Each synthetic plan gets a distinct resource name shared by both steps.
        self.assertTrue(chain.steps[0].path_params.get("basket"))
        self.assertEqual(
            chain.steps[0].path_params.get("basket"),
            chain.steps[1].path_params.get("basket"),
        )

    def test_ids_are_unique_and_sorted(self):
        ids = [p.id for p in self.plans]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(i.startswith("P") for i in ids))
        confidences = [p.confidence for p in self.plans]
        self.assertEqual(confidences, sorted(confidences, reverse=True))

    def test_llm_planner_validation(self):
        bundle = load_spec(path=DEMO)
        fake = FakeLLM(
            {
                "plans": [
                    {
                        "endpoint_id": "POST /api/avatar",
                        "location": "json",
                        "parameter_path": "avatar_source",
                        "carrier": "html_img",
                        "profile_kind": "text",
                        "confidence": 0.77,
                        "reason": "按 HTML 片段渲染",
                    },
                    {
                        "endpoint_id": "POST /api/avatar",
                        "location": "json",
                        "parameter_path": "no_such_field",
                        "carrier": "direct_url",
                        "confidence": 0.9,
                        "reason": "hallucinated",
                    },
                    {
                        "endpoint_id": "DELETE /nope",
                        "location": "json",
                        "parameter_path": "avatar_source",
                        "carrier": "direct_url",
                        "confidence": 0.9,
                    },
                    {
                        "endpoint_id": "POST /api/notify",
                        "location": "header",
                        "parameter_path": "X-Callback-Url",
                        "carrier": "html_img",
                        "confidence": 0.8,
                    },
                ]
            }
        )
        plans, warnings = plan_carriers(bundle.endpoints, llm=fake, use_llm=True)
        llm_plans = [p for p in plans if p.source == "llm"]
        self.assertEqual(len(llm_plans), 1)
        self.assertEqual(llm_plans[0].inject.carrier, "html_img")
        self.assertTrue(any("no_such_field" in w for w in warnings))
        self.assertTrue(any("unknown endpoint" in w for w in warnings))
        self.assertTrue(any("non-direct carrier" in w for w in warnings))

    def test_no_bogus_two_step_chain_across_generic_prefixes_or_triggers(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "chain guard", "version": "1"},
            "paths": {
                "/api/webhooks/test": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {"webhook_url": {"type": "string"}}}
                                }
                            }
                        }
                    }
                },
                "/api/auth/verify-token": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {"token": {"type": "string"}}}
                                }
                            }
                        }
                    }
                },
                "/api/diag/git-ls": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {"repo_url": {"type": "string"}}}
                                }
                            }
                        }
                    }
                },
                "/api/diag/ping": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {"host": {"type": "string"}}}
                                }
                            }
                        }
                    }
                },
            },
        }
        bundle = parse_openapi(spec)
        plans, _ = plan_carriers(bundle.endpoints, use_llm=False)
        chains = [p for p in plans if len(p.steps) == 2]
        self.assertEqual(chains, [])

    def test_dotenv_settings_loading(self):
        import tempfile
        from morphoob.llm import LLMSettings

        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env"
            env_file.write_text(
                'MORPHOOB_LLM_BASE_URL=https://example.invalid/v1\n'
                'MORPHOOB_LLM_MODEL="custom-chat"\n'
                'MORPHOOB_LLM_API_KEY=sk-dotenv-unit-test\n',
                encoding="utf-8",
            )
            s = LLMSettings.from_env(enabled=True, dotenv_path=env_file)
            self.assertTrue(s.enabled)
            self.assertEqual(s.api_key, "sk-dotenv-unit-test")
            self.assertEqual(s.model, "custom-chat")
            self.assertEqual(s.base_url, "https://example.invalid/v1")
            s_off = LLMSettings.from_env(enabled=False, dotenv_path=env_file)
            self.assertFalse(s_off.enabled)


class ScriptedWorkspaceLLM:
    available = True
    last_error = None

    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = 0
        self.messages_seen = []

    def chat_messages_json(self, messages, max_tokens=2000):
        idx = self.calls
        self.calls += 1
        self.messages_seen.append(list(messages))
        return self.turns[idx] if idx < len(self.turns) else None


class WorkspacePlannerTests(unittest.TestCase):
    def test_workspace_tool_loop_recovers_zero_field_endpoint_and_rejects_hallucinations(self):
        ws = FrontendWorkspace(base_url="http://127.0.0.1:8000")
        ws.add_asset(
            "/assets/app.js",
            kind="js_app",
            url="http://127.0.0.1:8000/assets/app.js",
            content=(
                "const ssoForm = { validateurl: '', ticket: '' };\n"
                "function doCasLogin(){ return axios.post('/sso/casLogin', Qs.stringify(ssoForm)); }\n"
            ),
        )
        ep_empty = ApiEndpoint(
            id="POST /sso/casLogin",
            method="POST",
            path="/sso/casLogin",
            summary="Static JS without resolved body fields",
            tags=["discovered:static_js"],
        )
        fake = ScriptedWorkspaceLLM(
            [
                {"thought": "search ssoForm definition", "tool": "grep_workspace", "args": {"pattern": "ssoForm"}},
                {
                    "thought": "recovered validateurl and qs.stringify encoding",
                    "tool": "finish_planning",
                    "args": {
                        "discovered_endpoints": [
                            {
                                "method": "POST",
                                "path": "/sso/casLogin",
                                "content_type": "application/x-www-form-urlencoded",
                                "fields": [
                                    {"name": "validateurl", "location": "body_form"},
                                    {"name": "imagined_url", "location": "body_form"},
                                ],
                            },
                            {
                                "method": "POST",
                                "path": "/api/never_existed",
                                "content_type": "application/json",
                                "fields": [{"name": "url", "location": "body_json"}],
                            },
                        ],
                        "plans": [
                            {
                                "endpoint_id": "POST /sso/casLogin",
                                "location": "form",
                                "parameter_path": "validateurl",
                                "carrier": "direct_url",
                                "profile_kind": "text",
                                "confidence": 0.9,
                                "reason": "CAS serviceValidate URL parameter",
                            },
                            {
                                "endpoint_id": "POST /sso/casLogin",
                                "location": "form",
                                "parameter_path": "imagined_url",
                                "carrier": "direct_url",
                                "confidence": 0.9,
                            },
                        ],
                    },
                },
            ]
        )
        plans, warnings, enriched = discover_and_plan_with_workspace(
            [ep_empty], workspace=ws, llm=fake, use_llm=True, business_hint="CAS SSO"
        )
        self.assertEqual(fake.calls, 2)
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0].endpoint_id, "POST /sso/casLogin")
        self.assertEqual(plans[0].inject.location, "form")
        self.assertEqual(plans[0].inject.path, "validateurl")
        ep_after = next(e for e in enriched if e.id == "POST /sso/casLogin")
        self.assertIn("validateurl", {p.name for p in ep_after.parameters})
        self.assertNotIn("imagined_url", {p.name for p in ep_after.parameters})
        self.assertTrue(any("ungrounded path" in w for w in warnings))
        self.assertTrue(any("imagined_url" in w for w in warnings))


if __name__ == "__main__":
    unittest.main()
