"""Carrier Planner: find hidden SSRF entry points and plan how to reach them.

The heuristic pass always runs and needs no LLM. When an LLM is configured it
reads the compact endpoint inventory + business hint and proposes additional
semantic carriers and two-step chains; proposals are validated against the
spec before they are accepted.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from .llm import LLMClient
from .models import (
    CARRIER_TEMPLATES,
    ApiEndpoint,
    CarrierPlan,
    InjectPoint,
    ParamSpec,
    Profile,
    StepPlan,
    apply_url_suffix,
)
from .spec import placeholder_for

URL_TOKENS = {
    "url", "uri", "link", "href", "src", "endpoint", "callback", "webhook",
    "avatar", "image", "images", "img", "imgurl", "icon", "favicon", "logo",
    "thumbnail", "thumb", "cover", "feed", "rss", "import", "fetch", "remote",
    "destination", "target", "proxy", "passthrough", "relay", "upstream",
    "backend", "embed", "oembed", "unfurl", "attachment", "media", "domain",
    "picture", "photo", "banner", "poster", "import_url", "preview",
    "website", "issuer", "jwks", "manifest", "caldav", "ical", "ics",
    "openid", "saml", "scim",
}
IMAGE_TOKENS = {
    "avatar", "image", "images", "img", "imgurl", "icon", "favicon", "logo",
    "thumbnail", "thumb", "cover", "photo", "picture", "banner", "poster",
}
RICH_TOKENS = {
    "content", "body", "html", "markdown", "md", "text", "description", "desc",
    "note", "notes", "comment", "message", "bio", "article", "post",
}
IMAGE_CONTEXT_RE = re.compile(
    r"avatar|头像|image|图片|图像|photo|照片|thumbnail|缩略图|logo|图标|(?<![a-z])icon|favicon|"
    r"(?<!dis)(?<!re)cover|封面|poster|海报|banner|(?<![a-z])ocr(?![a-z])|classify|vision",
    re.I,
)
RICH_CONTEXT_RE = re.compile(
    r"markdown|preview|预览|render|渲染|convert|转换|export|导出|pdf|html|email|邮件|"
    r"template|模板|rss|feed|订阅|富文本|editor|编辑器|import|导入|article|文章|blog|评论|comment|note|备注",
    re.I,
)
URL_CONTEXT_RE = re.compile(
    r"https?://|\burl\b|链接|地址|回调|webhook|抓取|拉取|下载|导入|远程|外链|订阅|fetch|import|proxy|preview|预览|跳转|返回地址",
    re.I,
)
# CAS / SSO / OAuth redirect-style parameter names that do not contain url/uri/link.
# They are only treated as URL carriers inside an auth/SSO/redirect context to
# avoid flagging unrelated fields like pagination `next` or `server_name`.
AUTH_URL_TOKENS = {
    "service", "services", "redirect", "redirectto", "return", "returnto", "next",
    "continue", "relay", "relaystate", "server", "targetservice", "back", "goto",
}
AUTH_CONTEXT_RE = re.compile(
    r"caslogin|cas[/_-]|/cas\b|\bcas\b|\bsso\b|sso[/_-]|single\s*sign|"
    r"\boauth2?\b|\boidc\b|\bsaml\b|\blogin\b|login|sign[-_ ]?in|sign[-_ ]?on|"
    r"\bauth\b|authentication|authorize|authorization|\bredirect\b|"
    r"登录|认证|单点|授权|跳转|回调",
    re.I,
)
# Fully lowercase concatenated URL field names produced by minified frontends:
# validateurl / callbackurl / redirecturl / strurl / serviceurl / imageurl / ...
# Require a meaningful prefix (>= 3 chars) so `curl`/`hurl` do not match.
_URL_SUFFIX_RE = re.compile(r"(?:url|uri|link|href|endpoint|callback|webhook)$")


def _url_suffix_match(name: str) -> str | None:
    norm = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    if len(norm) < 6:  # shortest real case: strurl / imgurl (3-char prefix + url)
        return None
    m = _URL_SUFFIX_RE.search(norm)
    if not m:
        return None
    prefix = norm[: m.start()]
    if len(prefix) < 3:
        return None
    return m.group(0)
TRIGGER_RE = re.compile(
    r"(?:^|[/_\-\s])(?:test|trigger|verify|validate|check|ping)(?:$|[/_\-\s])|"
    r"测试|触发|验证|发送测试|test[-_ ]?connection|send[-_ ]?test",
    re.I,
)
MD_CARRIER_RE = re.compile(r"markdown|\bmd\b|富文本|editor|编辑器", re.I)
HTML_CARRIER_RE = re.compile(
    r"html|pdf|export|导出|render|渲染|preview|预览|convert|转换|email|邮件|template|模板|import|导入",
    re.I,
)
ALLOWED_LLM_PROFILE_KINDS = {"text", "png", "jpeg", "gif", "svg", "json", "xml", "rss", "html"}
ALLOWED_CARRIERS = set(CARRIER_TEMPLATES.keys())


def _tokens(name: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return {t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t}


def _inject_location(location: str, content_type: str | None = None) -> str:
    if location == "body_form" and "multipart/form-data" in (content_type or "").lower():
        return "multipart"
    return {"body_json": "json", "body_form": "form"}.get(location, location)


def _auth_gated_urlish(p: ParamSpec, ep_context: str) -> bool:
    tokens = _tokens(p.name)
    if not (tokens & AUTH_URL_TOKENS):
        return False
    # Exclude the parameter's own name from the context check: a field called
    # `login`/`sso` on an unrelated endpoint must not make itself a URL carrier.
    haystack = f"{ep_context} {p.description or ''}"
    return bool(AUTH_CONTEXT_RE.search(haystack))


def _param_is_urlish(p: ParamSpec, ep_context: str) -> bool:
    tokens = _tokens(p.name)
    if tokens & URL_TOKENS:
        return True
    if _url_suffix_match(p.name):
        return True
    if (p.format or "").lower() in {"uri", "url"}:
        return True
    if isinstance(p.example, str) and re.match(r"^https?://", p.example.strip(), re.I):
        return True
    if p.description and URL_CONTEXT_RE.search(p.description):
        return True
    if _auth_gated_urlish(p, ep_context):
        return True
    if "source" in tokens and (
        IMAGE_CONTEXT_RE.search(ep_context) or RICH_CONTEXT_RE.search(ep_context)
    ):
        return True
    return False


def _is_trigger_endpoint(ep: ApiEndpoint) -> bool:
    if ep.method not in {"POST", "PUT", "PATCH"}:
        return False
    last = ep.path.rstrip("/").split("/")[-1].lower()
    if last in {"test", "trigger", "verify", "validate", "check", "ping", "test-connection", "test_connection"}:
        return True
    text = " ".join([ep.path, ep.summary, ep.operation_id, ep.description])
    return bool(TRIGGER_RE.search(text))


def _path_value(p: ParamSpec) -> str:
    if p.example is not None:
        return str(p.example)
    if p.default is not None:
        return str(p.default)
    if p.enum:
        return str(p.enum[0])
    if (p.format or "").lower() == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    return "1"


def _make_step(ep: ApiEndpoint, name: str = "main") -> StepPlan:
    path_params: dict[str, str] = {}
    for p in ep.parameters:
        if p.location == "path" and p.name:
            path_params[p.name] = _path_value(p)
    body = copy.deepcopy(ep.body_skeleton)
    if body is None and ep.method in {"POST", "PUT", "PATCH"}:
        ct = (ep.request_content_type or "").lower()
        if "json" in ct:
            body = {}
        elif "urlencoded" in ct or "multipart" in ct:
            body = {}
    return StepPlan(
        name=name,
        method=ep.method,
        path=ep.path,
        path_params=path_params,
        query=dict(ep.query_example),
        headers=dict(ep.headers_example),
        content_type=ep.request_content_type,
        body=body,
    )


def _rich_carriers(ep_context: str, field_name: str) -> list[str]:
    text = f"{ep_context} {field_name}"
    carriers: list[str] = []
    if MD_CARRIER_RE.search(text):
        carriers.append("markdown_image")
    if HTML_CARRIER_RE.search(text):
        carriers.append("html_img")
    if not carriers:
        carriers.append("markdown_image")
    return carriers[:2]


def _direct_plan(
    ep: ApiEndpoint,
    p: ParamSpec,
    *,
    location: str,
    carrier: str,
    confidence: float,
    profile: Profile,
    suffix: str,
    reason: str,
    source: str = "heuristic",
) -> CarrierPlan:
    inject = InjectPoint(
        step_index=0,
        location=location,  # type: ignore[arg-type]
        path=p.path,
        carrier=carrier,  # type: ignore[arg-type]
        template=CARRIER_TEMPLATES[carrier],
    )
    return CarrierPlan(
        title=f"{ep.method} {ep.path} · {p.path} · {carrier}",
        endpoint_id=ep.id,
        reason=reason,
        confidence=round(max(0.05, min(confidence, 0.95)), 2),
        source=source,
        steps=[_make_step(ep)],
        inject=inject,
        profile=profile,
        url_suffix=suffix,
    )


_HIDDEN_CONFIG_FIELD_RE = re.compile(r"(?:url|uri|endpoint|host|callback|webhook)$", re.I)
_WORKSPACE_TOKEN_RE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]{3,60})(?![\w$])")
_DESTRUCTIVE_TRIGGER_RE = re.compile(
    r"(?:^|[^a-z])(?:logout|signout|sign-out|delete|remove|destroy|purge|reset|revoke|unsubscribe)(?:[^a-z]|$)",
    re.I,
)


def _resource_keys_for_path(path: str) -> list[str]:
    """Resource nouns/placeholder names that can associate workspace config fields."""
    keys: list[str] = []
    segs = [s for s in (path or "").split("?", 1)[0].split("/") if s]
    for s in segs:
        low = s.lower().strip("{}")
        if not low or low in _GENERIC_PREFIX_SEGS or re.fullmatch(r"v\d+", low):
            continue
        if low.startswith("{") or "_" in low and low.isidentifier():
            pass
        keys.append(low)
        if low.endswith("s") and len(low) > 3:
            keys.append(low[:-1])
    return [k for k in dict.fromkeys(keys) if len(k) >= 3]


def _mine_workspace_hidden_config_fields(endpoints: list[ApiEndpoint], workspace: Any) -> list[str]:
    """Recover hidden URL-like body fields for zero-field config endpoints.

    Some two-step proxy/webhook/basket APIs accept a URL field that never appears
    in the UI form or API spec, but is referenced by admin/config JavaScript
    (e.g. ``config.forward_url``). We only attach a field when the workspace
    text literally contains the token *and* nearby context names the same
    resource as the endpoint path. This is deterministic, grounded and generic.
    """
    warnings: list[str] = []
    if workspace is None:
        return warnings
    try:
        assets = [
            a
            for a in workspace.app_assets()
            if getattr(a, "content", "")
            and str(getattr(a, "kind", "")).startswith("js")
            and getattr(a, "kind", "") != "js_vendor"
        ]
    except Exception:
        return warnings
    if not assets:
        return warnings
    corpus = "\n".join(a.content for a in assets)
    if not corpus:
        return warnings
    candidate_tokens: set[str] = set()
    for m in _WORKSPACE_TOKEN_RE.finditer(corpus):
        tok = m.group(1)
        if len(tok) < 5 or tok.lower() in {"url", "uri", "href", "endpoint"}:
            continue
        if _HIDDEN_CONFIG_FIELD_RE.search(tok) and not tok.startswith("$"):
            candidate_tokens.add(tok)
    if not candidate_tokens:
        return warnings
    corpus_low = corpus.lower()
    for ep in endpoints:
        if ep.method not in {"POST", "PUT", "PATCH"} or ep.parameters:
            continue
        keys = _resource_keys_for_path(ep.path)
        if not keys:
            continue
        found: list[str] = []
        for tok in sorted(candidate_tokens):
            low = tok.lower()
            if any(p.name == tok for p in ep.parameters):
                continue
            # Require the token to occur in a context that also names the resource.
            # Skip DOM selector strings like $("#base_uri") — those are element ids,
            # not API body fields.
            for m in re.finditer(r"(?<![#\w$])" + re.escape(low), corpus_low):
                start = max(0, m.start() - 260)
                end = min(len(corpus_low), m.end() + 300)
                ctx = corpus_low[start:end]
                if any(k in ctx for k in keys):
                    found.append(tok)
                    break
            if len(found) >= 4:
                break
        if not found:
            continue
        if ep.request_content_type is None or "json" not in ep.request_content_type.lower():
            ep.request_content_type = "application/json"
        if not isinstance(ep.body_skeleton, dict):
            ep.body_skeleton = {}
        for tok in found:
            ep.parameters.append(
                ParamSpec(
                    name=tok,
                    location="body_json",
                    path=tok,
                    type="string",
                    description=(
                        f"hidden config field mined from workspace context near resource {keys[0]!r}"
                    ),
                )
            )
            ep.body_skeleton.setdefault(tok, "")
        if "discovered:workspace_heuristic" not in ep.tags:
            ep.tags.append("discovered:workspace_heuristic")
        warnings.append(
            f"workspace heuristic: recovered hidden config field(s) {', '.join(found)} "
            f"for zero-field {ep.id} (resource={keys[0]})"
        )
    return warnings


def _synthetic_trigger_paths(save_path: str) -> list[str]:
    """Generic public-trigger candidates for resource-scoped config endpoints.

    Example: POST /api/v0/baskets/{basket} -> GET /{basket}, GET /baskets/{basket}.
    Only final path placeholders are considered, and destructive verbs are skipped.
    """
    p = (save_path or "").split("?", 1)[0].split("#", 1)[0].rstrip("/")
    segs = [s for s in p.split("/") if s]
    if len(segs) < 2 or _DESTRUCTIVE_TRIGGER_RE.search(p):
        return []
    ph_positions = [i for i, s in enumerate(segs) if "{" in s and "}" in s]
    if not ph_positions or ph_positions[-1] != len(segs) - 1:
        return []
    ph = segs[-1]
    out: list[str] = []

    def add(path: str) -> None:
        path = "/" + path.lstrip("/")
        if path.rstrip("/") != p.rstrip("/") and path not in out:
            out.append(path)

    # Public/root resource path (Request Baskets style basket view/fetch endpoint).
    add("/" + ph)
    # Drop generic prefixes (/api, /api/v0, /rest ...) but keep the collection.
    start = 0
    while start < len(segs) - 1 and (
        segs[start].lower() in _GENERIC_PREFIX_SEGS or re.fullmatch(r"v\d+", segs[start], re.I)
    ):
        start += 1
    if start < len(segs) - 1:
        add("/" + "/".join(segs[start:]))
    return out[:2]


def heuristic_plans(endpoints: list[ApiEndpoint]) -> list[CarrierPlan]:
    by_id = {ep.id: ep for ep in endpoints}
    plans: list[CarrierPlan] = []

    for ep in endpoints:
        context = ep.hint_text()
        image_ctx = bool(IMAGE_CONTEXT_RE.search(context))
        for p in ep.parameters:
            if p.location in ("path", "cookie"):
                continue
            if p.location in ("body_json", "body_form"):
                ct = (ep.request_content_type or "").lower()
                if not ct:
                    continue
                if p.location == "body_json" and not ("json" in ct):
                    continue
                if (
                    p.location == "body_form"
                    and "urlencoded" not in ct
                    and "multipart" not in ct
                    and ep.body_skeleton is None
                ):
                    continue
            if p.location == "header" and not p.name:
                continue
            tokens = _tokens(p.name)
            urlish = _param_is_urlish(p, context)

            # Rich-text fields (Markdown / HTML renderers) — only in bodies.
            if p.location in ("body_json", "body_form") and (tokens & RICH_TOKENS):
                if RICH_CONTEXT_RE.search(context) or RICH_CONTEXT_RE.search(p.description or ""):
                    for carrier in _rich_carriers(context, p.name):
                        conf = 0.58
                        if MD_CARRIER_RE.search(context) and carrier == "markdown_image":
                            conf += 0.05
                        if HTML_CARRIER_RE.search(context) and carrier == "html_img":
                            conf += 0.05
                        reason = (
                            f"富文本字段 {p.path}（{p.location}）位于渲染/导出/预览类接口；"
                            f"用 {carrier} 载体把金丝雀地址嵌进内容，触发服务端解析外链。"
                        )
                        plans.append(
                            _direct_plan(
                                ep, p, location=_inject_location(p.location, ep.request_content_type), carrier=carrier,
                                confidence=conf, profile=Profile(kind="text"), suffix="",
                                reason=reason,
                            )
                        )
                continue

            if not urlish:
                continue

            # Direct URL carrier.
            conf = 0.55
            auth_token = _auth_gated_urlish(p, context)
            suffix_hit = _url_suffix_match(p.name)
            if tokens & URL_TOKENS:
                conf += 0.15
            elif suffix_hit:
                conf += 0.10
            elif auth_token:
                conf += 0.10
            if (p.format or "").lower() in {"uri", "url"} or (
                isinstance(p.example, str) and re.match(r"^https?://", p.example.strip(), re.I)
            ):
                conf += 0.12
            if p.description and URL_CONTEXT_RE.search(p.description):
                conf += 0.05
            strong = (
                bool(tokens & URL_TOKENS)
                or bool(suffix_hit)
                or (p.format or "").lower() in {"uri", "url"}
                or auth_token
            )
            if not strong:
                conf = 0.5

            suffix_prefix = (
                re.sub(r"[^a-z0-9]", "", (p.name or "").lower())[: -len(suffix_hit)]
                if suffix_hit
                else ""
            )
            image_named = (
                bool(tokens & IMAGE_TOKENS)
                or bool(IMAGE_CONTEXT_RE.search(p.description or ""))
                or (
                    bool(suffix_prefix)
                    and (
                        suffix_prefix in IMAGE_TOKENS
                        or bool(
                            re.search(
                                r"(?:avatar|image|img|icon|favicon|logo|thumb|thumbnail|cover|photo|picture|banner|poster)$",
                                suffix_prefix,
                            )
                        )
                    )
                )
            )
            image_ish_url = image_ctx and (
                bool(tokens & {"url", "uri", "link", "src", "source"}) or bool(suffix_hit)
            )
            profile = Profile(kind="text")
            suffix = ""
            if image_named or image_ish_url:
                profile = Profile(kind="png")
                suffix = ".png"
                conf += 0.03

            inj_loc = _inject_location(p.location, ep.request_content_type)
            where = {
                "query": "查询参数",
                "header": "自定义请求头",
                "body_json": "JSON 请求体",
                "body_form": "表单请求体",
            }.get(p.location, p.location)
            if inj_loc == "multipart":
                where = "multipart/form-data 请求体"
            matched_tokens = sorted(tokens & (URL_TOKENS | IMAGE_TOKENS | AUTH_URL_TOKENS))
            semantic = "、".join(matched_tokens) or p.format or "描述/示例"
            if suffix_hit and not matched_tokens:
                semantic = f"全小写连写后缀 …{suffix_hit}"
            if auth_token:
                semantic = f"CAS/SSO 跳转语义：{semantic}"
            reason = f"字段 {p.path} 位于{where}，命中 URL 语义（{semantic}）"
            if suffix:
                reason += "；结合图片业务语义，初始金丝雀响应为 PNG 并追加 .png 后缀"
            reason += "。"
            plans.append(
                _direct_plan(
                    ep, p, location=inj_loc, carrier="direct_url",
                    confidence=conf, profile=profile, suffix=suffix, reason=reason,
                )
            )

    # Two-step chains: save webhook/config endpoint -> trigger/test endpoint.
    direct_by_ep: dict[str, list[CarrierPlan]] = {}
    for plan in plans:
        if plan.inject.carrier != "direct_url" or len(plan.steps) != 1:
            continue
        ep = by_id.get(plan.endpoint_id)
        if ep and ep.method in {"POST", "PUT", "PATCH"}:
            direct_by_ep.setdefault(ep.id, []).append(plan)

    save_eps = {
        eid: by_id[eid]
        for eid in direct_by_ep
        if eid in by_id and not _is_trigger_endpoint(by_id[eid])
    }
    chain_save_ids: set[str] = set()
    for trig in endpoints:
        if not _is_trigger_endpoint(trig):
            continue
        best: tuple[float, ApiEndpoint, CarrierPlan] | None = None
        for save_ep in save_eps.values():
            if save_ep.id == trig.id:
                continue
            score = _chain_score(save_ep, trig)
            if score is None:
                continue
            plan = max(direct_by_ep[save_ep.id], key=lambda x: x.confidence)
            total = score + plan.confidence
            if best is None or total > best[0]:
                best = (total, save_ep, plan)
        if best is None:
            continue
        _, save_ep, save_plan = best
        chain_save_ids.add(save_ep.id)
        trigger_step = _make_step(trig, name="trigger")
        configure_step = save_plan.steps[0].model_copy(deep=True)
        configure_step.name = "configure"
        plans.append(
            CarrierPlan(
                title=(
                    f"{configure_step.method} {configure_step.path} → "
                    f"{trig.method} {trig.path} · {save_plan.inject.path} · two_step"
                ),
                endpoint_id=save_ep.id,
                reason=(
                    f"两步触发链：先向 {save_ep.id} 的 {save_plan.inject.path} 写入金丝雀地址并保存，"
                    f"再调用 {trig.id}（测试/触发入口）让服务端发起外连。"
                ),
                confidence=round(min(0.8, save_plan.confidence) * 0.88 + 0.03, 2),
                source="heuristic",
                steps=[configure_step, trigger_step],
                inject=save_plan.inject.model_copy(update={"step_index": 0}),
                profile=save_plan.profile.model_copy(deep=True),
                url_suffix=save_plan.url_suffix,
            )
        )

    # Generic two-step synthesis: a URL-configuring create/save endpoint scoped to
    # a resource (/api/.../<resource>/{name}) may be triggered by simply fetching
    # the public resource path (/{name}) or the prefix-stripped collection path.
    # This covers proxy-basket / forwarder / profile-preview style flows whose
    # trigger endpoint is not named test/trigger/ping and is not in the frontend
    # endpoint inventory.
    synth_count = 0
    for save_ep_id, save_plans in direct_by_ep.items():
        save_ep = by_id.get(save_ep_id)
        if save_ep is None or save_ep.id in chain_save_ids or _is_trigger_endpoint(save_ep):
            continue
        trigger_paths = _synthetic_trigger_paths(save_ep.path)
        if not trigger_paths:
            continue
        # Give each synthetic plan its own resource name so the config request and
        # its trigger share one resource while different candidate plans (and the
        # direct no-trigger plan) do not collide on the same {placeholder} value.
        placeholder_names = set(re.findall(r"\{([^{}]+)\}", save_ep.path))
        for trig_path in trigger_paths:
            placeholder_names.update(re.findall(r"\{([^{}]+)\}", trig_path))
        for save_plan in sorted(save_plans, key=lambda x: -x.confidence):
            for trig_path in trigger_paths:
                path_values = {
                    name: f"mob{synth_count + 1:02d}" for name in sorted(placeholder_names)
                }
                configure_step = save_plan.steps[0].model_copy(deep=True)
                configure_step.name = "configure"
                configure_step.path_params = {**configure_step.path_params, **path_values}
                trigger_step = StepPlan(
                    name="trigger", method="GET", path=trig_path, path_params=dict(path_values)
                )
                plans.append(
                    CarrierPlan(
                        title=(
                            f"{configure_step.method} {configure_step.path} → GET {trig_path} · "
                            f"{save_plan.inject.path} · two_step_synth"
                        ),
                        endpoint_id=save_ep.id,
                        reason=(
                            f"通用两步触发推断：先向 {save_ep.id} 的 {save_plan.inject.path} 写入金丝雀并保存配置，"
                            f"再 GET {trig_path}（同一资源的公开访问路径/去除通用前缀后的资源路径）触发服务端外连。"
                        ),
                        confidence=round(min(0.75, save_plan.confidence) * 0.72, 2),
                        source="heuristic",
                        steps=[configure_step, trigger_step],
                        inject=save_plan.inject.model_copy(update={"step_index": 0}),
                        profile=save_plan.profile.model_copy(deep=True),
                        url_suffix=save_plan.url_suffix,
                    )
                )
                synth_count += 1
                if synth_count >= 12:
                    break
            if synth_count >= 12:
                break
        if synth_count >= 12:
            break

    # Deduplicate identical heuristic plans.
    return _dedupe(plans)


_GENERIC_PREFIX_SEGS = {
    "api",
    "v1",
    "v2",
    "v3",
    "v4",
    "rest",
    "public",
    "private",
    "internal",
    "admin",
    "diag",
    "debug",
    "tools",
}


def _chain_score(save_ep: ApiEndpoint, trig_ep: ApiEndpoint) -> float | None:
    save_path = save_ep.path.rstrip("/")
    trig_path = trig_ep.path.rstrip("/")
    if not save_path or save_path == trig_path:
        return None
    score: float | None = None
    if trig_path.startswith(save_path + "/"):
        score = 3.0
    else:
        save_segs = [s.lower() for s in save_path.strip("/").split("/") if s]
        trig_segs = [s.lower() for s in trig_path.strip("/").split("/") if s]
        common_segs: list[str] = []
        for a, b in zip(save_segs, trig_segs):
            if a == b:
                common_segs.append(a)
            else:
                break
        domain_common = [s for s in common_segs if s not in _GENERIC_PREFIX_SEGS]
        if domain_common:
            score = 1.5 + 0.5 * len(common_segs)
    if score is None:
        return None
    common_literal = len(set(save_path.lower().split("/")) & set(trig_path.lower().split("/")))
    score += 0.25 * common_literal
    if any(k in save_path.lower() for k in ("webhook", "callback", "notify", "subscribe", "settings", "config")):
        score += 0.5
    return score


def _plan_key(plan: CarrierPlan) -> tuple[Any, ...]:
    return (
        plan.endpoint_id,
        plan.inject.step_index,
        plan.inject.location,
        plan.inject.path,
        plan.inject.carrier,
        tuple((s.method, s.path) for s in plan.steps),
    )


def _dedupe(plans: list[CarrierPlan]) -> list[CarrierPlan]:
    kept: dict[tuple[Any, ...], CarrierPlan] = {}
    for plan in plans:
        key = _plan_key(plan)
        existing = kept.get(key)
        if existing is None or plan.confidence > existing.confidence:
            kept[key] = plan
    return list(kept.values())


# ---------------------------------------------------------------------------
# LLM pass
# ---------------------------------------------------------------------------


_FIELD_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,60}$")

WORKSPACE_PLANNER_SYSTEM = """你是 MorphOOB 的前端代码工作区推理与 SSRF 攻击面规划 Agent。
你面对的是经过噪声过滤的真实前端工作区（HTML 表单、JS 模块、OpenAPI/GraphQL 文档、浏览器运行时观测），以及初步提取出的接口清单。
注意：初步正则提取往往会漏掉参数或把字段体包成变量（例如 `post('/sso/login', this.form)` 导致 `needs_spec=true`、`fields=[]`），或者错估前缀/编码。你可以主动调用工作区只读工具去查源码、追踪变量定义与 HTML 表单，补全接口规格后再制定注入计划！

可用工具（每轮只输出一个严格 JSON 对象：{"thought":"简短思路","tool":"工具名","args":{...}}）：
- list_workspace_assets: {"include_vendor": false}
  列出当前所有 HTML / JS / OpenAPI / GraphQL 资产（默认已排除第三方依赖与语言包）。
- grep_workspace: {"pattern": "关键字或正则", "asset": "", "include_vendor": false, "limit": 12}
  检索前端源码（例如搜索接口末段路径、变量名、this.form、axios、$.ajax、validateurl、callback 等）。
- read_asset_slice: {"asset": "资产名", "offset": 0, "length": 2600}
  分段精读指定 HTML/JS 文件源码，追踪调用链、基础路径与完整参数字段。
- extract_html_forms: {"asset": ""}
  提取所有传统 HTML `<form>` 动作路径、方法与表单字段，以及带查询串的 `<a href>`。
- inspect_runtime_observations: {}
  查看浏览器实时抓到的接口样本、部署子路径 `app_base_path` 和页面状态码（含 401/403/404 反馈）。
- finish_planning: {"discovered_endpoints": [...], "plans": [...]}
  结束探索，输出补全/新发现的接口规格与可执行 SSRF 计划（plans 字段规则同单次规划；必须基于工作区真实代码，严禁编造不存在的路径或字段）。

finish_planning 里的 discovered_endpoints 元素格式（仅放有完整真实源码依据、需要补充或新发现的接口）：
{"method":"POST","path":"/api/...","content_type":"application/x-www-form-urlencoded|application/json","fields":[{"name":"validateurl","location":"body_form|body_json|query|header"}]}
finish_planning 里的 plans 元素格式：
{"endpoint_id":"POST /api/...","location":"json|form|query|header","parameter_path":"字段路径","carrier":"direct_url|markdown_image|html_img|svg_image","profile_kind":"text|png|jpeg|gif|svg|json|xml|rss|html","url_suffix":"","confidence":0.85,"reason":"中文理由","trigger_endpoint_id":null}"""


def _call_llm_messages(
    llm: LLMClient, messages: list[dict[str, str]], *, max_tokens: int = 2600
) -> dict[str, Any] | None:
    if hasattr(llm, "chat_messages_json"):
        return llm.chat_messages_json(messages, max_tokens=max_tokens)
    sys_msg = messages[0]["content"] if messages else ""
    body_msgs = [m["content"] for m in messages[1:]]
    return llm.chat_json(sys_msg, "\n\n".join(body_msgs), max_tokens=max_tokens)


def _llm_endpoint_view(ep: ApiEndpoint, max_fields: int = 50) -> dict[str, Any]:
    fields = []
    for p in ep.parameters:
        if p.location not in ("query", "header", "body_json", "body_form"):
            continue
        item: dict[str, Any] = {"location": p.location, "path": p.path}
        if p.type:
            item["type"] = p.type
        if p.format:
            item["format"] = p.format
        if p.description:
            item["description"] = p.description[:140]
        if p.example is not None and len(str(p.example)) <= 100:
            item["example"] = str(p.example)
        fields.append(item)
        if len(fields) >= max_fields:
            break
    view: dict[str, Any] = {
        "id": ep.id,
        "method": ep.method,
        "path": ep.path,
        "summary": ep.summary[:200],
        "description": ep.description[:300],
        "content_type": ep.request_content_type,
        "fields": fields,
        "needs_spec": not bool(fields),
    }
    if ep.body_skeleton is not None:
        try:
            view["body_example"] = json.dumps(ep.body_skeleton, ensure_ascii=False)[:600]
        except (TypeError, ValueError):
            pass
    return view


PLANNER_SYSTEM = """你是 SSRF（服务端请求伪造）攻击面规划专家。你会收到一组授权目标的接口清单（含 id、方法、路径、说明、内容类型、字段列表与示例体）。
请像人类高级安全研究员一样结合业务语境推理，识别所有真正可能让服务端主动发起外部请求的载体，并给出可执行注入计划。重点：
1. 非显式命名或压缩/业务缩写字段：如 destination、avatar_source、feed_endpoint、source、callback、validateurl、strUrl、strurl、callbackurl、redirecturl、serviceurl、imageurl、linkAddr、remoteFile 等，不局限于标准英文单词。
2. 富文本/渲染载体：Markdown 用 markdown_image，HTML 预览/转 PDF/导出用 html_img，SVG 用 svg_image。
3. 两步触发链：先保存配置（含 URL 字段的 POST/PUT/PATCH 接口），再调用测试/触发/ping 接口；endpoint_id 填保存接口，trigger_endpoint_id 填触发接口。
4. 编码判断：Java/Spring @RequestParam、CAS/SSO 登录、传统表单提交类接口（尤其是仅靠静态 JS 推断出 content_type 的端点）若明显应为表单提交，可将 location 设为 form；常规 API 用 json/query/header。location 只能是 query、json、form、header；parameter_path 必须逐字来自该接口的 fields[].path；carrier 只能是 direct_url、markdown_image、html_img、svg_image。
5. CAS/SSO/OAuth/微信配置等认证与回调接口（如 casLogin、userCasLogin、wxConfig、oauth、saml）里的 validateurl、service、redirect、returnUrl、strUrl、cas_server、targetService、next、RelayState 等都是高价值候选。
6. 严禁提出指向内网的地址或破坏性载荷；只使用金丝雀地址。只选有业务依据的载体，宁缺毋滥。
只输出 JSON 对象：
{"plans":[{"endpoint_id":"...","location":"json","parameter_path":"...","carrier":"direct_url","profile_kind":"text","url_suffix":"","confidence":0.8,"reason":"中文理由","trigger_endpoint_id":null}]}
profile_kind 可为 text/png/jpeg/gif/svg/json/xml/rss/html；图片抓取接口可用 png 并给 url_suffix 填 .png。最多给 20 条计划。"""


def _rank_endpoint_for_llm(ep: ApiEndpoint) -> tuple[int, str]:
    score = 0
    if ep.parameters:
        score += 40
    elif ep.method.upper() in {"POST", "PUT", "PATCH"}:
        # Unspecified POST/PUT/PATCH endpoints (needs_spec) should stay visible to
        # workspace planner so tool-using discovery can recover their variables.
        score += 22
    if "discovered:static_js_llm" in ep.tags or "discovered:workspace_llm" in ep.tags:
        score += 35
    if "discovered:browser" in ep.tags or "discovered:openapi" in ep.tags or "discovered:html_form" in ep.tags:
        score += 20
    if ep.method.upper() in {"POST", "PUT", "PATCH"}:
        score += 10
    ctx = ep.hint_text()
    if URL_CONTEXT_RE.search(ctx) or AUTH_CONTEXT_RE.search(ctx) or IMAGE_CONTEXT_RE.search(ctx) or RICH_CONTEXT_RE.search(ctx):
        score += 30
    if any(_param_is_urlish(p, ctx) for p in ep.parameters):
        score += 30
    return (-score, ep.id)


def _normalize_field_path(path: str) -> str:
    p = str(path or "").strip().lstrip("/")
    if p.startswith("$."):
        p = p[2:]
    p = p.strip("`\"'")
    return p


def _path_is_grounded_in_workspace(path: str, workspace: Any, known_paths: set[str]) -> bool:
    if path in known_paths:
        return True
    if workspace is None:
        return False
    subpath = (getattr(workspace, "app_base_path", "") or "").rstrip("/")
    stripped = path
    if subpath and stripped.startswith(subpath + "/"):
        stripped = stripped[len(subpath) :]
    for cand in (path, stripped, path.lstrip("/"), stripped.lstrip("/")):
        if len(cand) >= 4 and workspace.contains_text(cand):
            return True
    segs = [s for s in path.strip("/").split("/") if s and "{" not in s]
    return bool(segs and len(segs[-1]) >= 4 and workspace.contains_text(segs[-1]))


def _field_is_grounded_in_workspace(field_path: str, workspace: Any) -> bool:
    if workspace is None or not field_path:
        return False
    top_key = field_path.split(".", 1)[0].strip()
    if len(top_key) < 2:
        return False
    return bool(workspace.contains_text(top_key) or workspace.contains_text(field_path))


def _set_nested_placeholder(target: dict[str, Any], path: str) -> None:
    parts = [p for p in path.split(".") if p]
    if not parts:
        return
    cur = target
    for seg in parts[:-1]:
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[seg] = nxt
        cur = nxt
    cur.setdefault(parts[-1], "")


def _merge_workspace_discovered_endpoints(
    raw_items: Any,
    *,
    by_id: dict[str, ApiEndpoint],
    endpoints: list[ApiEndpoint],
    workspace: Any,
    warnings: list[str],
    allow_ungrounded: bool = False,
) -> None:
    if not isinstance(raw_items, list) or workspace is None:
        return
    known_paths = {ep.path for ep in endpoints}
    item_cap = 80 if allow_ungrounded else 25
    field_cap = 40 if allow_ungrounded else 15
    for raw in raw_items[:item_cap]:
        if not isinstance(raw, dict):
            continue
        method = str(raw.get("method") or "POST").strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "HEAD"}:
            continue
        raw_path = str(raw.get("path") or "").strip()
        norm_path = workspace.normalize_same_origin_path(raw_path)
        if not norm_path:
            warnings.append(f"Workspace planner proposed invalid/off-origin path {raw_path!r}; skipped")
            continue
        path_grounded = _path_is_grounded_in_workspace(norm_path, workspace, known_paths)
        if not path_grounded and not allow_ungrounded:
            warnings.append(f"Workspace planner ungrounded path {norm_path!r}; skipped")
            continue

        raw_ct = str(raw.get("content_type") or raw.get("request_content_type") or "").strip().lower()
        req_ct: str | None = None
        if method in {"POST", "PUT", "PATCH"}:
            req_ct = (
                "application/x-www-form-urlencoded"
                if "urlencoded" in raw_ct
                else "application/json"
            )

        raw_fields = raw.get("fields") or raw.get("parameters") or []
        parsed_params: list[ParamSpec] = []
        body_skeleton: dict[str, Any] = {}
        query_example: dict[str, str] = {}
        headers_example: dict[str, str] = {}
        seen_p: set[tuple[str, str]] = set()
        if isinstance(raw_fields, list):
            for f in raw_fields[:field_cap]:
                if isinstance(f, str):
                    fname = _normalize_field_path(f)
                    floc = "query" if method in {"GET", "HEAD"} else (
                        "body_form" if req_ct == "application/x-www-form-urlencoded" else "body_json"
                    )
                elif isinstance(f, dict):
                    fname = _normalize_field_path(f.get("path") or f.get("name") or "")
                    floc = str(f.get("location") or "").strip()
                    if floc == "json":
                        floc = "body_json"
                    elif floc == "form":
                        floc = "body_form"
                    elif not floc:
                        floc = "query" if method in {"GET", "HEAD"} else (
                            "body_form" if req_ct == "application/x-www-form-urlencoded" else "body_json"
                        )
                else:
                    continue
                if not fname or not _FIELD_PATH_RE.match(fname):
                    continue
                if floc not in {"query", "header", "body_json", "body_form"}:
                    continue
                if not _field_is_grounded_in_workspace(fname, workspace) and not allow_ungrounded:
                    continue
                pkey = (floc, fname)
                if pkey in seen_p:
                    continue
                seen_p.add(pkey)
                parsed_params.append(
                    ParamSpec(
                        name=fname.split(".")[-1],
                        location=floc,  # type: ignore[arg-type]
                        path=fname,
                        type="string",
                        description="recovered from workspace source inspection",
                    )
                )
                if floc == "query":
                    query_example[fname] = "sample"
                elif floc == "header":
                    headers_example[fname] = "sample"
                else:
                    _set_nested_placeholder(body_skeleton, fname)

        eid = f"{method} {norm_path}"
        existing = by_id.get(eid)
        if existing is not None:
            # Never overwrite OpenAPI/live-browser schemas; enrich empty/static endpoints cleanly.
            existing_keys = {(p.location, p.path) for p in existing.parameters}
            added = 0
            for p in parsed_params:
                if (p.location, p.path) not in existing_keys:
                    existing.parameters.append(p)
                    existing_keys.add((p.location, p.path))
                    added += 1
            if "discovered:openapi" not in existing.tags and "discovered:browser" not in existing.tags:
                if req_ct and (not existing.request_content_type or added > 0):
                    existing.request_content_type = req_ct
            if body_skeleton:
                if existing.body_skeleton is None:
                    existing.body_skeleton = body_skeleton
                elif isinstance(existing.body_skeleton, dict):
                    for bk, bv in body_skeleton.items():
                        existing.body_skeleton.setdefault(bk, bv)
            for qk, qv in query_example.items():
                existing.query_example.setdefault(qk, qv)
            for hk, hv in headers_example.items():
                existing.headers_example.setdefault(hk, hv)
            if (added > 0 or req_ct) and "discovered:workspace_llm" not in existing.tags:
                existing.tags.append("discovered:workspace_llm")
        else:
            if not parsed_params and method in {"POST", "PUT", "PATCH"}:
                continue
            new_tags = ["discovered:static_js", "discovered:workspace_llm"]
            if not path_grounded:
                new_tags.append("discovered:llm_hypothesis")
            new_ep = ApiEndpoint(
                id=eid,
                method=method,
                path=norm_path,
                summary="Recovered via Workspace Planner inspection" + (" (hypothesis)" if not path_grounded else ""),
                description="Recovered via LLM workspace inspection",
                parameters=parsed_params,
                request_content_type=req_ct,
                body_skeleton=body_skeleton if body_skeleton else None,
                query_example=query_example,
                headers_example=headers_example,
                tags=new_tags,
            )
            by_id[eid] = new_ep
            endpoints.append(new_ep)
            known_paths.add(norm_path)


def _validate_raw_llm_plans(
    raw_plans: Any,
    *,
    by_id: dict[str, ApiEndpoint],
    warnings: list[str],
    workspace: Any | None = None,
    allow_ungrounded: bool = False,
) -> list[CarrierPlan]:
    if not isinstance(raw_plans, list):
        return []
    out: list[CarrierPlan] = []
    plan_cap = 100 if allow_ungrounded else 40
    for raw in raw_plans[:plan_cap]:
        if not isinstance(raw, dict):
            continue
        eid = str(raw.get("endpoint_id") or "")
        ep = by_id.get(eid)
        if ep is None:
            warnings.append(f"LLM planner referenced unknown endpoint {eid!r}; skipped")
            continue
        loc = str(raw.get("location") or "").strip()
        carrier = str(raw.get("carrier") or "direct_url").strip()
        path = _normalize_field_path(raw.get("parameter_path") or raw.get("path") or "")
        if loc not in {"query", "json", "form", "header"} or carrier not in ALLOWED_CARRIERS or not path:
            warnings.append(f"LLM plan for {eid} has invalid location/carrier/path; skipped")
            continue
        if loc in {"query", "header"} and carrier != "direct_url":
            warnings.append(
                f"LLM plan for {eid} used non-direct carrier {carrier!r} on {loc}; skipped"
            )
            continue
        ep_ct = (ep.request_content_type or "").lower()
        is_inferred_static = (
            ("discovered:static_js" in ep.tags or "discovered:workspace_llm" in ep.tags)
            and "discovered:openapi" not in ep.tags
            and "discovered:browser" not in ep.tags
        )
        override_ct: str | None = None
        if loc == "json" and "json" not in ep_ct:
            if is_inferred_static and ep.method in {"POST", "PUT", "PATCH"} and "multipart" not in ep_ct:
                override_ct = "application/json"
            else:
                warnings.append(f"LLM plan for {eid} used location=json but content type is {ep_ct or 'unknown'}; skipped")
                continue
        if loc == "form" and "urlencoded" not in ep_ct:
            if is_inferred_static and ep.method in {"POST", "PUT", "PATCH"} and "multipart" not in ep_ct:
                override_ct = "application/x-www-form-urlencoded"
            else:
                warnings.append(f"LLM plan for {eid} used location=form but content type is {ep_ct or 'unknown'}; skipped")
                continue
        allowed_paths = {
            p.path
            for p in ep.parameters
            if (loc == "query" and p.location == "query")
            or (loc == "header" and p.location == "header")
            or (loc == "json" and (p.location == "body_json" or (override_ct and p.location == "body_form")))
            or (loc == "form" and (p.location == "body_form" or (override_ct and p.location == "body_json")))
        }
        is_hypothesis_ep = "discovered:llm_hypothesis" in ep.tags
        is_hypothesis_field = False
        if path not in allowed_paths:
            # Workspace grounding fallback: if endpoint came from JS/workspace and field exists
            # literally in workspace sources, materialize it cleanly onto the endpoint spec.
            ws_grounded_field = (
                workspace is not None
                and _FIELD_PATH_RE.match(path)
                and _field_is_grounded_in_workspace(path, workspace)
            )
            if ws_grounded_field or (allow_ungrounded and _FIELD_PATH_RE.match(path)):
                p_loc = {"json": "body_json", "form": "body_form"}.get(loc, loc)
                is_hypothesis_field = not ws_grounded_field
                ep.parameters.append(
                    ParamSpec(
                        name=path.split(".")[-1],
                        location=p_loc,  # type: ignore[arg-type]
                        path=path,
                        type="string",
                        description=(
                            "LLM hypothesis field (explore mode)"
                            if is_hypothesis_field
                            else "grounded from workspace source"
                        ),
                    )
                )
                if p_loc in {"body_json", "body_form"}:
                    if ep.body_skeleton is None:
                        ep.body_skeleton = {}
                    if isinstance(ep.body_skeleton, dict):
                        _set_nested_placeholder(ep.body_skeleton, path)
                elif p_loc == "query":
                    ep.query_example.setdefault(path, "sample")
                tag = "discovered:llm_hypothesis" if is_hypothesis_field else "discovered:workspace_llm"
                if tag not in ep.tags:
                    ep.tags.append(tag)
            else:
                warnings.append(f"LLM plan for {eid} referenced unknown field {path!r}; skipped")
                continue
        suffix = str(raw.get("url_suffix") or raw.get("suffix") or "")
        suffix = apply_url_suffix(suffix) if re.fullmatch(r"\.?[A-Za-z0-9]{1,8}", suffix or "") else ""
        kind = str(raw.get("profile_kind") or "text").lower()
        if kind not in ALLOWED_LLM_PROFILE_KINDS:
            kind = "text"
        try:
            confidence = float(raw.get("confidence", 0.65))
        except (TypeError, ValueError):
            confidence = 0.65
        confidence = max(0.05, min(confidence, 0.95))
        plan_source = "llm_hypothesis" if (is_hypothesis_ep or is_hypothesis_field) else "llm"
        if plan_source == "llm_hypothesis":
            confidence = min(confidence, 0.62)
        reason = str(raw.get("reason") or "LLM 语义判定为潜在外连载体。")
        trigger_id = raw.get("trigger_endpoint_id")
        plans_obj: list[CarrierPlan] = []
        if trigger_id:
            trig = by_id.get(str(trigger_id))
            if trig is None or trig.method not in {"POST", "PUT", "PATCH"}:
                warnings.append(f"LLM plan for {eid} referenced invalid trigger {trigger_id!r}; skipped")
                continue
            configure = _make_step(ep, name="configure")
            if override_ct:
                configure.content_type = override_ct
            trigger = _make_step(trig, name="trigger")
            plans_obj.append(
                CarrierPlan(
                    title=f"{ep.method} {ep.path} → {trig.method} {trig.path} · {path} · two_step",
                    endpoint_id=ep.id,
                    reason=f"LLM {'假设' if plan_source == 'llm_hypothesis' else ''}两步链：{reason}",
                    confidence=confidence,
                    source=plan_source,
                    steps=[configure, trigger],
                    inject=InjectPoint(
                        step_index=0, location=loc, path=path, carrier=carrier,
                        template=CARRIER_TEMPLATES[carrier],
                    ),
                    profile=Profile(kind=kind),
                    url_suffix=suffix,
                )
            )
        else:
            step = _make_step(ep)
            if override_ct:
                step.content_type = override_ct
            plans_obj.append(
                CarrierPlan(
                    title=f"{ep.method} {ep.path} · {path} · {carrier}",
                    endpoint_id=ep.id,
                    reason=f"LLM {'假设推理' if plan_source == 'llm_hypothesis' else '语义判定'}：{reason}",
                    confidence=confidence,
                    source=plan_source,
                    steps=[step],
                    inject=InjectPoint(
                        step_index=0, location=loc, path=path, carrier=carrier,
                        template=CARRIER_TEMPLATES[carrier],
                    ),
                    profile=Profile(kind=kind),
                    url_suffix=suffix,
                )
            )
        out.extend(plans_obj)
    return _dedupe(out)


def _workspace_llm_plans(
    endpoints: list[ApiEndpoint],
    workspace: Any,
    llm: LLMClient,
    business_hint: str = "",
    *,
    max_tool_turns: int = 8,
    max_endpoints: int = 80,
    llm_mode: str = "conservative",
) -> tuple[list[CarrierPlan], list[str]]:
    explore = (llm_mode or "conservative").strip().lower() == "explore"
    eff_max_endpoints = max(max_endpoints, 240) if explore else max_endpoints
    asset_lim = 60 if explore else 25
    form_lim = 30 if explore else 10
    llm_max_tok = 6000 if explore else 3000
    warnings: list[str] = []
    by_id = {ep.id: ep for ep in endpoints}
    ranked = sorted(endpoints, key=_rank_endpoint_for_llm)
    compact = [_llm_endpoint_view(ep) for ep in ranked[:eff_max_endpoints]]

    initial_state = {
        "business_hint": business_hint or "（未提供）",
        "app_base_path": getattr(workspace, "app_base_path", "") or "/",
        "workspace_assets": workspace.list_assets(include_vendor=explore)[:asset_lim],
        "html_forms_preview": workspace.all_forms()[:form_lim],
        "runtime_observations": workspace.runtime_summary(),
        "endpoints": compact,
        "instructions": "若有 needs_spec=true 或未完全展开的 JS/HTML 入口，先用 grep_workspace / read_asset_slice / extract_html_forms 查明真实参数与前缀，再调用 finish_planning 输出结果。",
    }
    sys_prompt = WORKSPACE_PLANNER_SYSTEM
    if explore:
        sys_prompt = (
            WORKSPACE_PLANNER_SYSTEM
            + "\n\n【explore 模式】不限制你只能输出源码字面已出现的路径/字段：可以对混淆/编码/拼接 JS 做还原，"
            "也可以结合业务与产品经验提出同源隐藏接口与未记录字段（例如 callback_url/debug_url/hidden endpoint）。"
            "仍然严禁提出非同源地址；无字面依据的假设请在 reason 中注明，系统会将其标记为 llm_hypothesis 并排在源码 grounded 计划之后验证。"
        )
    messages: list[dict[str, str]] = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": json.dumps(initial_state, ensure_ascii=False)},
    ]

    turn_cap = 30 if explore else 12
    eff_turns = max(max_tool_turns, 20) if explore else (max_tool_turns or 8)
    budget = max(2, min(int(eff_turns), turn_cap))
    final_data: dict[str, Any] | None = None
    for turn in range(1, budget + 1):
        action = _call_llm_messages(llm, messages, max_tokens=llm_max_tok)
        if not isinstance(action, dict):
            warnings.append(f"Workspace LLM planner stopped on turn {turn}: {llm.last_error or 'invalid JSON'}")
            break
        # Accept direct finish_planning payloads if the model jumped straight to `{plans, discovered_endpoints}`.
        if "plans" in action and "tool" not in action:
            final_data = action
            break
        tool = str(action.get("tool") or "").strip()
        args = action.get("args") if isinstance(action.get("args"), dict) else {}
        if tool == "finish_planning":
            final_data = args if ("plans" in args or "discovered_endpoints" in args) else action
            break
        ok, tool_obs = workspace.resolve_tool_call(tool, args)
        messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
        obs_msg: dict[str, Any] = {
            "tool": tool,
            "ok": ok,
            "observation": tool_obs,
            "remaining_turns": budget - turn,
        }
        if turn >= budget - 1:
            obs_msg["wrap_up_hint"] = "tool budget almost reached; call finish_planning with your grounded discovered_endpoints and plans next turn."
        messages.append({"role": "user", "content": json.dumps(obs_msg, ensure_ascii=False)})

    if final_data is None:
        return [], warnings

    _merge_workspace_discovered_endpoints(
        final_data.get("discovered_endpoints"),
        by_id=by_id,
        endpoints=endpoints,
        workspace=workspace,
        warnings=warnings,
        allow_ungrounded=explore,
    )
    plans = _validate_raw_llm_plans(
        final_data.get("plans"),
        by_id=by_id,
        warnings=warnings,
        workspace=workspace,
        allow_ungrounded=explore,
    )
    return plans, warnings


def llm_plans(
    endpoints: list[ApiEndpoint],
    llm: LLMClient | None,
    business_hint: str = "",
    max_endpoints: int = 80,
    llm_mode: str = "conservative",
) -> tuple[list[CarrierPlan], list[str]]:
    explore = (llm_mode or "conservative").strip().lower() == "explore"
    warnings: list[str] = []
    if llm is None or not llm.available:
        return [], warnings
    by_id = {ep.id: ep for ep in endpoints}
    ranked = sorted(endpoints, key=_rank_endpoint_for_llm)
    eff_max_endpoints = max(max_endpoints, 240) if explore else max_endpoints
    compact = [_llm_endpoint_view(ep) for ep in ranked[:eff_max_endpoints]]
    if not compact:
        return [], warnings
    user = (
        f"业务背景/提示：{business_hint or '（未提供）'}\n\n"
        f"接口清单（共 {len(compact)} 个）：\n{json.dumps(compact, ensure_ascii=False)}"
    )
    sys_prompt = PLANNER_SYSTEM
    if explore:
        sys_prompt = (
            PLANNER_SYSTEM
            + "\n\n【explore 模式】允许结合业务/产品经验推理未被显式列出的同源字段或载体；"
            "无源码依据的字段将被标记为 llm_hypothesis 并排在 grounded 计划之后验证。请勿受 20 条上限约束，可给出更完整候选。"
        )
    data = llm.chat_json(sys_prompt, user, max_tokens=6000 if explore else 3000)
    if data is None:
        warnings.append(f"LLM planner unavailable this round: {llm.last_error or 'no response'}")
        return [], warnings
    raw_plans = data.get("plans")
    if not isinstance(raw_plans, list):
        warnings.append("LLM planner returned no plans array")
        return [], warnings
    return (
        _validate_raw_llm_plans(
            raw_plans, by_id=by_id, warnings=warnings, allow_ungrounded=explore
        ),
        warnings,
    )


def discover_and_plan_with_workspace(
    endpoints: list[ApiEndpoint],
    *,
    workspace: Any | None = None,
    llm: LLMClient | None = None,
    business_hint: str = "",
    max_candidates: int = 24,
    use_llm: bool = True,
    max_tool_turns: int = 8,
    llm_mode: str = "conservative",
) -> tuple[list[CarrierPlan], list[str], list[ApiEndpoint]]:
    """Run tool-using workspace enrichment + heuristic & semantic carrier planning."""
    explore = (llm_mode or "conservative").strip().lower() == "explore"
    warnings: list[str] = []
    work_eps = list(endpoints)
    if workspace is not None:
        warnings.extend(_mine_workspace_hidden_config_fields(work_eps, workspace))
    llm_result: list[CarrierPlan] = []
    if use_llm and llm is not None and llm.available:
        has_ws_assets = bool(
            workspace is not None and workspace.list_assets(include_vendor=True)
        )
        if has_ws_assets:
            llm_result, llm_warnings = _workspace_llm_plans(
                work_eps,
                workspace,
                llm,
                business_hint=business_hint,
                max_tool_turns=max_tool_turns,
                llm_mode=llm_mode,
            )
            warnings.extend(llm_warnings)
        else:
            llm_result, llm_warnings = llm_plans(
                work_eps, llm, business_hint, llm_mode=llm_mode
            )
            warnings.extend(llm_warnings)

    # Run deterministic heuristics AFTER workspace enrichment so recovered fields
    # automatically receive complete heuristic + two-step plans as well.
    plans = heuristic_plans(work_eps)
    hyp_ep_ids = {ep.id for ep in work_eps if "discovered:llm_hypothesis" in ep.tags}
    for p in plans:
        if p.endpoint_id in hyp_ep_ids:
            p.source = "llm_hypothesis"
            p.confidence = min(p.confidence, 0.62)
    if llm_result:
        plans = _dedupe(plans + llm_result)
    for plan in plans:
        plan.business_hint = business_hint
    plans.sort(key=lambda p: (-p.confidence, p.endpoint_id, p.inject.path, p.inject.carrier))
    if explore:
        grounded = [p for p in plans if p.source != "llm_hypothesis"]
        hyps = [p for p in plans if p.source == "llm_hypothesis"]
        cap = max(1, max_candidates)
        plans = grounded[:cap] + hyps[:cap]
    else:
        plans = plans[: max(1, max_candidates)]
    for idx, plan in enumerate(plans, start=1):
        plan.id = f"P{idx:03d}"
    if not plans:
        warnings.append("No SSRF carrier candidates were found in the supplied spec.")
    return plans, warnings, work_eps


def plan_carriers(
    endpoints: list[ApiEndpoint],
    *,
    llm: LLMClient | None = None,
    business_hint: str = "",
    max_candidates: int = 24,
    use_llm: bool = True,
    workspace: Any | None = None,
    max_tool_turns: int = 8,
) -> tuple[list[CarrierPlan], list[str]]:
    plans, warnings, enriched = discover_and_plan_with_workspace(
        endpoints,
        workspace=workspace,
        llm=llm,
        business_hint=business_hint,
        max_candidates=max_candidates,
        use_llm=use_llm,
        max_tool_turns=max_tool_turns,
    )
    # Sync newly recovered endpoints back onto the caller's list if passed cleanly.
    if len(enriched) > len(endpoints):
        existing_ids = {ep.id for ep in endpoints}
        for ep in enriched:
            if ep.id not in existing_ids:
                endpoints.append(ep)
                existing_ids.add(ep.id)
    return plans, warnings
