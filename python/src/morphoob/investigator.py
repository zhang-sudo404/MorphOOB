"""Adaptive bidirectional ReAct investigator for MorphOOB.

Coordinates the target HTTP client side and the local Go canary listener side
inside a bounded, strictly scope-locked JSON action loop:
  - Target requests are code-enforced to stay on the configured base_url origin.
  - Callback URLs always use the local canary listener ($CANARY_URL / $CANARY_REDIRECT_URL).
  - Final classification is NEVER decided by the LLM; all collected attempts and
    Go telemetry events are adjudicated deterministically by triage.py.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

from .engine import EngineClient, EngineError, EngineUnavailableError, build_probe_url
from .llm import LLMClient
from .models import (
    CARRIER_TEMPLATES,
    AgentTraceStep,
    ApiEndpoint,
    Attempt,
    CarrierPlan,
    Profile,
    apply_url_suffix,
)
from .playbook import PlaybookRegistry
from .triage import score_event
from .utils import encode_form, maybe_json, redact_headers, truncate
from .workspace import FrontendWorkspace

ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_SAFE_REVISE_METHODS = {"GET", "POST", "PUT", "PATCH"}
_DESTRUCTIVE_REVISE_PATH_RE = re.compile(
    r"/(?:logout|log[-_ ]?out|signout|sign[-_ ]?out|delete|remove|destroy|drop|purge|wipe|"
    r"deactivate|terminate|revoke|unsubscribe|checkout|purchase|pay)(?:[/?#]|$)",
    re.I,
)
ALLOWED_PROFILE_KINDS = {"text", "png", "jpeg", "gif", "svg", "json", "xml", "rss", "html"}
SUFFIX_RE = re.compile(r"^\.?[a-z0-9]{1,8}$", re.I)

_TRIGGER_TAIL_SEGMENTS = {
    "test",
    "trigger",
    "verify",
    "validate",
    "check",
    "ping",
    "test-connection",
    "test_connection",
    "deliver",
    "send",
    "dispatch",
    "fire",
    "run",
}
_SAVE_ACTION_TAIL_SEGMENTS = {
    "register",
    "create",
    "save",
    "add",
    "new",
    "config",
    "configure",
    "setup",
    "update",
    "set",
}

_SOFT_ERROR_TEXT_RE = re.compile(
    r"challenge\s+mismatch|verification\s+failed|invalid\s+(?:url|image|format|payload|parameter|token)|"
    r"missing\s+(?:field|parameter|required)|not\s+found|does\s+not\s+exist|required|"
    r"校验失败|验证失败|参数错误|缺少|不能为空|请先|不存在|格式不合法|未通过",
    re.I,
)

INVESTIGATOR_SYSTEM = """你是 MorphOOB 的双向协同接口审计 Agent。
你的任务是在授权目标范围内，像人类资深安全研究员一样结合“目标接口响应”、“本地金丝雀监听器的实时回连遥测（含请求方法、查询串、请求头、请求正文）”以及“已采集的前端同源 JS 源码上下文”，定位并打通合法的业务前置步骤或响应契约（如 JSON ⇄ Form 编码切换、软错误补参、前置资源创建、Webhook Challenge 握手、图片/XML/JSON 格式校验、HEAD 预检、302 跳转验证）。

硬性边界：
1. 只能访问已配置的授权目标 base_url 下的路径，禁止请求任何其他域名、IP 或非 HTTP(S) 协议。
2. 需要传入回调地址时，一律使用占位符 "$CANARY_URL"（常规验证）或 "$CANARY_REDIRECT_URL"（安全两跳 /r -> /h2 验证），不要手写外部地址。
3. 最终结论与分级由确定性规则引擎根据真实遥测自动裁决，你只需收集充分证据或确认无法触发后调用 finish_investigation。
4. send_target_request 访问当前计划之外的其他端点，仅用于创建前置依赖资源（如 workspace/project/token，不带金丝雀地址）或触发当前计划已保存配置的关联 trigger/test/ping 端点；严禁把 $CANARY_URL 改注入到一个与当前计划无关的其他业务接口上凑回调。若当前目标接口确实无法触发外连，请直接调用 finish_investigation。

实战思考要点：
- 如果目标接口返回 HTTP 200 业务软错误（如 {"state":201,"success":false,"data":"账号不存在"}），但 observed_oob_events 或 oob_accepted_count 已经大于 0，说明服务端外连已经触发！此时可用 "$CANARY_REDIRECT_URL" 测一次 302 跟随（或按需 morph_probe_response 尝试获取更深回显），拿到充分证据后立即 finish_investigation。
- 如果请求报缺参、参数格式错误或 400/415/422 且无回连，优先：① 检查 initial_encoding_hint / encoding_hint 尝试 JSON ⇄ Form 切换；② 当 captured_js_count > 0 时调用 search_js_context 查看前端如何组装该接口的参数、编码与 URL 模板（例如 ?ticket=1&service=x）；③ 用 lookup_surface_endpoints 查找前置资源接口。

可用工具（每轮只输出一个严格 JSON 对象：{"thought":"简短推理","tool":"工具名","args":{...}}）：
- inspect_oob_events: {"wait_seconds": 0..4}
  查看本地金丝雀监听器针对当前 probe 收到的真实 HTTP/DNS 回连详情（含 method、path、query、headers、request_body、hop）。
- morph_probe_response: {"kind":"text|png|jpeg|gif|svg|json|xml|rss|html", "status_code":200, "content_type":"可选", "custom_body":"可选自定义正文", "extra_headers":{}, "url_suffix":".png等可选"}
  实时修改金丝雀监听器返回给目标服务器的响应（当 probe_capabilities.supports_morph=false 时不可用）。
- send_target_request: {"method":"GET|POST|PUT|PATCH", "path":"/api/...", "query":{}, "headers":{}, "body":{}或"文本", "content_type":"可选"}
  向已授权目标发送一条 HTTP 请求（自动合并认证头，body/query/headers 中的 $CANARY_URL 和 $CANARY_REDIRECT_URL 会自动替换；当 supports_redirect=false 时只使用 $CANARY_URL）。
  content_type 支持 application/json 与 application/x-www-form-urlencoded（Java Spring @RequestParam、传统表单登录/校验接口必须用后者；传结构化 body 对象时会自动按 content_type 或 headers["Content-Type"] 编码）。
- grep_workspace / search_js_context: {"pattern":"路径末段/变量名/字段名", "query":"兼容search_js_context", "asset":"", "limit":10}
  检索前端工作区源码（HTML/JS/OpenAPI），查看真实前缀、部署子路径、调用方法、表单对象与 URL 参数模板。
- read_asset_slice: {"asset":"资产名", "offset":0, "length":2600}
  分段读取工作区中某个 HTML/JS 文件源码，追踪复杂变量或路由定义。
- list_workspace_assets: {"include_vendor":false} / extract_html_forms: {} / inspect_runtime_observations: {}
  列出工作区文件、提取所有 HTML `<form>` 字段，或查看运行时 401/403/404 反馈与 `app_base_path`。
- revise_candidate_spec: {"method":"POST","path":"/真实前缀/接口","content_type":"application/json|application/x-www-form-urlencoded","inject_location":"json|form|query|header","inject_path":"字段名","body_template":{},"reason":"修正依据"}
  当发现初始计划路径 404/405、子路径前缀错误、方法或字段有误，且已在工作区源码或端点列表中定位到真实接口规格时，按源码依据修订当前计划（每个计划最多修订 2 次，严禁无源码依据猜测或跨到无关删除/登出接口），修订后即可用 send_target_request 直接验证。
- lookup_surface_endpoints: {"keyword":"关键字", "limit":8}
  检索已发现的目标 API 端点列表，寻找创建前置资源、获取令牌或触发测试的关联接口。
- search_playbooks: {"query":"当前遇到的现象或关键词", "top_k":3}
  从场景知识库检索对应的排查策略卡片。
- finish_investigation: {"summary":"简短总结"}
  完成本轮调查并交由确定性裁判输出最终分级。"""


@dataclass
class InvestigationResult:
    profile: Profile
    suffix: str
    trace: list[AgentTraceStep] = field(default_factory=list)
    ran_agent: bool = False
    trigger_reason: str = ""
    redirect_tested: bool = False
    last_request_ok: bool = False
    summary: str = ""
    revised_plan: CarrierPlan | None = None


def is_soft_application_error(status: int | None, body: str) -> bool:
    """Return True when an HTTP 2xx response carries an application-level error."""
    if status is None or not (200 <= int(status) < 300):
        return False
    text = (body or "").strip()
    if not text:
        return False
    parsed = maybe_json(text)
    if isinstance(parsed, dict):
        for flag in ("ok", "success", "verified", "valid"):
            if flag in parsed and parsed[flag] is False:
                return True
        code = parsed.get("code")
        if isinstance(code, int) and code not in {0, 200, 201}:
            return True
        if isinstance(code, str) and code.strip() not in {"", "0", "200", "OK", "ok", "SUCCESS", "success"}:
            return True
        for err_key in ("error", "err", "errmsg", "error_message", "errors"):
            val = parsed.get(err_key)
            if val not in (None, "", False, [], {}):
                return True
        msg = str(parsed.get("msg") or parsed.get("message") or parsed.get("detail") or "")
        if msg and _SOFT_ERROR_TEXT_RE.search(msg):
            return True
    return False


def needs_adaptive_investigation(
    *,
    attempts: list[Attempt],
    raw_events: list[dict[str, Any]],
    target_base_url: str,
    full_read_found: bool,
) -> tuple[bool, str]:
    """Decide whether to early-exit or enter the bidirectional ReAct loop.

    Instead of gating on a narrow HTTP status allowlist, only a clean 2xx pass
    with verified non-preflight callback evidence (or confirmed full-read echo)
    triggers early exit; every ambiguous, failing, or soft-error outcome enters
    the adaptive investigator.
    """
    if full_read_found:
        return False, "full_read canary echo already confirmed"
    if not attempts:
        return True, "no attempts executed yet"

    last = attempts[-1]
    if last.status is None or last.error:
        return True, f"transport error: {truncate(last.error or 'unknown', 120)}"
    if last.status >= 400:
        return True, f"target returned HTTP {last.status}"
    if is_soft_application_error(last.status, last.response_body):
        return True, f"application-level soft error inside HTTP {last.status}"

    scored = [score_event(ev, target_base_url) for ev in raw_events]
    accepted = [ev for ev in scored if not ev.is_fake]
    if not accepted:
        return True, "no accepted OOB callback observed after initial attempt"
    http_events = [ev for ev in accepted if ev.protocol == "http"]
    if http_events and all((ev.method or "").upper() in {"HEAD", "OPTIONS"} for ev in http_events):
        return True, "only HEAD/OPTIONS preflight callbacks observed"
    return False, "clean positive callback already confirmed"


def _resolve_authorized_target_url(
    path_or_url: str, base_url: str, query: dict[str, Any] | None = None
) -> str:
    raw = str(path_or_url or "").strip()
    if not raw:
        raise ValueError("path is required")
    if "\r" in raw or "\n" in raw:
        raise ValueError("CR/LF not allowed in path")

    base_parts = urlsplit(base_url.rstrip("/"))
    if base_parts.scheme.lower() not in {"http", "https"} or not base_parts.netloc:
        raise ValueError(f"invalid configured base_url: {base_url!r}")

    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        parts = urlsplit(raw)
        if parts.scheme.lower() not in {"http", "https"}:
            raise ValueError(f"disallowed URL scheme {parts.scheme!r}; only http/https allowed")
        if (parts.scheme.lower(), parts.netloc.lower()) != (
            base_parts.scheme.lower(),
            base_parts.netloc.lower(),
        ):
            raise ValueError(
                f"out-of-scope target origin {parts.scheme}://{parts.netloc}; "
                f"requests are locked to {base_parts.scheme}://{base_parts.netloc}"
            )
        url = raw
    else:
        if raw.startswith("//"):
            raise ValueError("protocol-relative URLs are not allowed")
        if not raw.startswith("/"):
            raw = "/" + raw
        url = base_url.rstrip("/") + raw

    if query:
        clean_q = {str(k): str(v) for k, v in query.items() if k is not None}
        if clean_q:
            url += ("&" if "?" in url else "?") + urlencode(clean_q)
    return url


def _substitute_canary(value: Any, canary_url: str, redirect_url: str) -> Any:
    if isinstance(value, str):
        return (
            value.replace("$CANARY_REDIRECT_URL", redirect_url)
            .replace("$CANARY_URL", canary_url)
            .replace("{url}", canary_url)
        )
    if isinstance(value, list):
        return [_substitute_canary(v, canary_url, redirect_url) for v in value]
    if isinstance(value, dict):
        return {
            str(k): _substitute_canary(v, canary_url, redirect_url)
            for k, v in value.items()
        }
    return value


def _contains_redirect_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return "$CANARY_REDIRECT_URL" in value
    if isinstance(value, list):
        return any(_contains_redirect_placeholder(v) for v in value)
    if isinstance(value, dict):
        return any(_contains_redirect_placeholder(v) for v in value.values())
    return False


def _contains_canary_reference(value: Any, oob_base: str) -> bool:
    base_low = oob_base.rstrip("/").lower()
    if isinstance(value, str):
        if "$CANARY_URL" in value or "$CANARY_REDIRECT_URL" in value or "{url}" in value:
            return True
        return bool(base_low and base_low in value.lower())
    if isinstance(value, list):
        return any(_contains_canary_reference(v, oob_base) for v in value)
    if isinstance(value, dict):
        return any(_contains_canary_reference(v, oob_base) for v in value.values())
    return False


def _path_matches_template(actual_path: str, template_path: str) -> bool:
    act_segs = [s for s in actual_path.strip("/").split("/") if s]
    tpl_segs = [s for s in template_path.strip("/").split("/") if s]
    if len(act_segs) != len(tpl_segs):
        return False
    for a, t in zip(act_segs, tpl_segs):
        if t.startswith("{") and t.endswith("}"):
            continue
        if a.lower() != t.lower():
            return False
    return True


def _path_allowed_for_canary(target_url: str, plan: CarrierPlan) -> bool:
    """Allow canary injection only on the current plan's target route(s) or its trigger child."""
    actual_path = (urlsplit(target_url).path or "/").rstrip("/") or "/"
    actual_segs = [s.lower() for s in actual_path.strip("/").split("/") if s]
    for step in plan.steps:
        raw_step = step.path or ""
        step_path = (
            urlsplit(raw_step).path if re.match(r"^https?://", raw_step, re.I) else raw_step
        ).split("?", 1)[0]
        if _path_matches_template(actual_path, step_path):
            return True
        step_segs = [
            s.lower()
            for s in step_path.strip("/").split("/")
            if s and not (s.startswith("{") and s.endswith("}"))
        ]
        if step_segs and step_segs[-1] in _SAVE_ACTION_TAIL_SEGMENTS:
            resource_prefix = step_segs[:-1]
        else:
            resource_prefix = step_segs
        if (
            resource_prefix
            and actual_segs
            and actual_segs[-1] in _TRIGGER_TAIL_SEGMENTS
            and len(actual_segs) > len(resource_prefix)
            and actual_segs[: len(resource_prefix)] == resource_prefix
        ):
            return True
    return False


def _sanitize_oob_events(raw_events: list[dict[str, Any]], limit: int = 8) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ev in raw_events[-limit:]:
        out.append(
            {
                "event_id": ev.get("event_id", ""),
                "protocol": ev.get("protocol", ""),
                "method": ev.get("method", ""),
                "path": ev.get("path", ""),
                "query": ev.get("query", ""),
                "remote_ip": ev.get("remote_ip", ""),
                "user_agent": ev.get("user_agent", ""),
                "headers": redact_headers(
                    {str(k): str(v) for k, v in (ev.get("headers") or {}).items()}
                ),
                "request_body": truncate(ev.get("request_body") or "", 1500),
                "request_body_truncated": bool(ev.get("request_body_truncated", False)),
                "hop": ev.get("hop", 1),
                "served_kind": ev.get("served_kind", ""),
                "latency_ms": ev.get("latency_ms", 0),
            }
        )
    return out


def _default_content_type_for_request(
    method: str,
    target_url: str,
    plan: CarrierPlan,
    surface_endpoints: list[ApiEndpoint],
) -> str:
    """Resolve default content_type only for a matching plan step or known endpoint."""
    actual_path = (urlsplit(target_url).path or "/").rstrip("/") or "/"
    m_up = method.upper()
    for step in plan.steps:
        if (step.method or "").upper() != m_up:
            continue
        raw_step = step.path or ""
        step_path = (
            urlsplit(raw_step).path if re.match(r"^https?://", raw_step, re.I) else raw_step
        ).split("?", 1)[0]
        if _path_matches_template(actual_path, step_path) and step.content_type:
            return str(step.content_type).strip()
    for ep in surface_endpoints:
        if (ep.method or "").upper() != m_up:
            continue
        if _path_matches_template(actual_path, ep.path) and ep.request_content_type:
            return str(ep.request_content_type).strip()
    return ""


def _search_local_js_context(
    js_sources: dict[str, str], query: str, *, limit: int = 3
) -> list[dict[str, str]]:
    """Search already-captured same-origin JS bundles locally in memory."""
    q = (query or "").strip()
    if not q or not js_sources:
        return []
    q_low = q.lower()
    # Search non-vendor files first so business call sites win over library code.
    items = sorted(
        js_sources.items(),
        key=lambda kv: (1 if re.search(r"vendor|polyfill|manifest|runtime", kv[0], re.I) else 0, kv[0]),
    )
    hits: list[dict[str, str]] = []
    for label, src in items:
        if not src:
            continue
        src_low = src.lower()
        pos = 0
        taken: list[tuple[int, int]] = []
        while len(hits) < limit:
            idx = src_low.find(q_low, pos)
            if idx < 0:
                break
            s = max(0, idx - 200)
            e = min(len(src), idx + len(q) + 380)
            pos = idx + len(q)
            if any(not (e <= a or s >= b) for a, b in taken):
                continue
            taken.append((s, e))
            hits.append({"file": label, "snippet": src[s:e].strip()})
        if len(hits) >= limit:
            break
    return hits


def _call_llm_messages(
    llm: LLMClient, messages: list[dict[str, str]], *, max_tokens: int = 1600
) -> dict[str, Any] | None:
    if hasattr(llm, "chat_messages_json"):
        return llm.chat_messages_json(messages, max_tokens=max_tokens)
    system = messages[0]["content"] if messages else ""
    transcript = json.dumps(messages[1:], ensure_ascii=False)
    return llm.chat_json(system, transcript, max_tokens=max_tokens)


class BidirectionalInvestigator:
    """Bounded ReAct loop coordinating target HTTP requests and dynamic Go OOB morphing."""

    def __init__(
        self,
        engine: EngineClient,
        llm: LLMClient,
        playbooks: PlaybookRegistry | None = None,
        deliverer: Any | None = None,
    ):
        self.engine = engine
        # EngineClient (default, Go /api/deliver) or LocalDeliverer (--deliver-from local).
        self.deliverer = deliverer if deliverer is not None else engine
        self.llm = llm
        self.playbooks = playbooks or PlaybookRegistry()

    def investigate(
        self,
        *,
        plan: CarrierPlan,
        probe_id: str,
        oob_base: str,
        canary_token: str,
        profile: Profile,
        suffix: str,
        base_url: str,
        extra_headers: dict[str, str],
        request_timeout_ms: int,
        insecure_tls: bool,
        attempts: list[Attempt],
        initial_events: list[dict[str, Any]],
        surface_endpoints: list[ApiEndpoint],
        trigger_reason: str,
        js_sources: dict[str, str] | None = None,
        workspace: Any | None = None,
        max_steps: int = 6,
        on_full_read: Callable[[str, Attempt], None] | None = None,
        log_fn: Callable[[str], None] | None = None,
        cancel_event: Any | None = None,
        read_only: bool = False,
        llm_mode: str = "conservative",
        allow_destructive_paths: bool = False,
    ) -> InvestigationResult:
        explore = (llm_mode or "conservative").strip().lower() == "explore"
        max_revisions = 12 if explore else 2
        step_cap = 60 if explore else 20
        inv_max_tokens = 3200 if explore else 1600
        resp_body_cap = 4000 if explore else 1500
        cur_profile = profile.model_copy(deep=True)
        cur_suffix = apply_url_suffix(suffix)
        active_plan = plan.model_copy(deep=True)
        revisions_used = 0
        revised_once = False
        budget = max(1, min(int(max_steps or (20 if explore else 6)), step_cap))
        trace: list[AgentTraceStep] = []
        redirect_tested = False
        last_request_ok = False
        summary = ""
        js_ctx = dict(js_sources or {})
        ws = workspace if workspace is not None else (
            FrontendWorkspace.from_js_sources(base_url, js_ctx) if js_ctx else None
        )
        supports_morph = bool(getattr(self.engine, "supports_morph", True))
        supports_redirect = bool(getattr(self.engine, "supports_redirect", True))

        last_att = attempts[-1] if attempts else None
        initial_playbooks = self.playbooks.retrieve(
            query_text=f"{plan.title} {plan.endpoint_id} {plan.inject.path} {trigger_reason}",
            status=last_att.status if last_att else None,
            response_body=last_att.response_body if last_att else "",
            oob_events=initial_events,
            top_k=3,
        )

        initial_encoding_hint = ""
        if last_att is not None and last_att.request_body and last_att.status is not None:
            if last_att.status in {400, 406, 415, 422} or is_soft_application_error(
                last_att.status, last_att.response_body
            ):
                last_ct = next(
                    (v for k, v in (last_att.request_headers or {}).items() if k.lower() == "content-type"),
                    "",
                )
                alt_ct = (
                    "application/json"
                    if "urlencoded" in last_ct.lower()
                    else "application/x-www-form-urlencoded"
                )
                initial_encoding_hint = (
                    f"initial attempt sent Content-Type={last_ct or 'unknown'}. "
                    f"If the server expects the other encoding (e.g. Spring @RequestParam form vs JSON body), "
                    f"retry with content_type={alt_ct!r}."
                )

        context_payload: dict[str, Any] = {
            "target_base_url": base_url,
            "trigger_reason": trigger_reason,
            "plan": {
                "id": plan.id,
                "title": plan.title,
                "endpoint_id": plan.endpoint_id,
                "inject": plan.inject.model_dump(),
                "steps": [
                    {
                        "name": s.name,
                        "method": s.method,
                        "path": s.path,
                        "content_type": s.content_type,
                        "query": s.query,
                        "body": s.body,
                    }
                    for s in plan.steps
                ],
            },
            "probe_state": {
                "probe_id": probe_id,
                "canary_token": canary_token,
                "profile_kind": cur_profile.kind,
                "url_suffix": cur_suffix,
            },
            "recent_attempts": [
                {
                    "phase": a.phase,
                    "step": a.step_name,
                    "method": a.method,
                    "url": a.url,
                    "request_headers": redact_headers(a.request_headers),
                    "request_body": truncate(a.request_body or "", 600),
                    "status": a.status,
                    "error": a.error,
                    "response_headers": redact_headers(a.response_headers),
                    "response_body": truncate(a.response_body, resp_body_cap),
                }
                for a in attempts[-3:]
            ],
            "observed_oob_events": _sanitize_oob_events(initial_events),
            "known_endpoints_count": len(surface_endpoints),
            "captured_js_count": len(js_ctx),
            "workspace_assets_count": len(ws.list_assets(include_vendor=False)) if ws is not None else 0,
            "probe_capabilities": {
                "supports_morph": supports_morph,
                "supports_redirect": supports_redirect,
            },
            "suggested_playbooks": [pb.to_prompt_dict() for pb in initial_playbooks],
            "remaining_steps": budget,
        }
        if initial_encoding_hint:
            context_payload["initial_encoding_hint"] = initial_encoding_hint

        sys_prompt = INVESTIGATOR_SYSTEM
        if explore:
            sys_prompt = (
                INVESTIGATOR_SYSTEM
                + f"\n\n【explore 模式】已放宽软限制：revise_candidate_spec 最多 {max_revisions} 次，"
                "不强制要求路径/字段已以字面形式出现在工作区源码中（可提出解混淆、动态拼接或产品经验推断的同源路径与隐藏参数，并在 reason 中注明依据）。"
                "硬边界保持不变：严禁越出授权 base_url 原点、严禁手写外部回调地址、严禁把 $CANARY_URL 塞进与当前计划无关的其他端点、最终分级仍由确定性规则裁决。"
            )
        messages: list[dict[str, str]] = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": json.dumps(context_payload, ensure_ascii=False)},
        ]

        for turn in range(1, budget + 1):
            # Cooperative cancellation (Ctrl+C in the scan terminal) and dead-engine
            # detection must happen before every LLM turn; otherwise workers keep
            # burning tokens against a control API that is already gone.
            if cancel_event is not None and cancel_event.is_set():
                trace.append(
                    AgentTraceStep(
                        turn=turn,
                        tool="cancelled",
                        observation="scan cancellation requested; adaptive loop stopped.",
                        ok=False,
                    )
                )
                break
            if isinstance(self.engine, EngineClient):
                last_health_exc: EngineUnavailableError | None = None
                for attempt in range(2):
                    try:
                        self.engine.health()
                        last_health_exc = None
                        break
                    except EngineUnavailableError as exc:
                        last_health_exc = exc
                        if attempt == 0:
                            time.sleep(0.25)
                    except EngineError:
                        # An HTTP-level error from a live control API is not a lost engine.
                        last_health_exc = None
                        break
                if last_health_exc is not None:
                    trace.append(
                        AgentTraceStep(
                            turn=turn,
                            tool="engine_health",
                            observation=f"local OOB engine control API unreachable: {last_health_exc}",
                            ok=False,
                        )
                    )
                    raise last_health_exc

            action = _call_llm_messages(self.llm, messages, max_tokens=inv_max_tokens)
            if not isinstance(action, dict):
                trace.append(
                    AgentTraceStep(
                        turn=turn,
                        tool="stop",
                        observation="LLM returned no valid JSON action; ending adaptive loop.",
                        ok=False,
                    )
                )
                break

            thought = truncate(str(action.get("thought") or ""), 400)
            tool = str(action.get("tool") or "").strip()
            args = action.get("args") if isinstance(action.get("args"), dict) else {}

            if tool == "finish_investigation":
                summary = truncate(str(args.get("summary") or thought), 400)
                trace.append(
                    AgentTraceStep(
                        turn=turn,
                        thought=thought,
                        tool=tool,
                        args={"summary": summary},
                        observation="finished",
                        ok=True,
                    )
                )
                break

            obs_dict: dict[str, Any]
            ok = True

            if tool == "inspect_oob_events":
                wait_s = args.get("wait_seconds", 0.0)
                try:
                    wait_f = max(0.0, min(float(wait_s), 4.0))
                except (TypeError, ValueError):
                    wait_f = 0.0
                if wait_f > 0:
                    time.sleep(wait_f)
                try:
                    events = self.engine.events(probe_id=probe_id)
                    sanitized = _sanitize_oob_events(events)
                    obs_dict = {"count": len(events), "events": sanitized}
                except EngineUnavailableError:
                    raise
                except EngineError as exc:
                    ok = False
                    obs_dict = {"error": str(exc)}
                safe_args = {"wait_seconds": wait_f}

            elif tool == "morph_probe_response":
                if not supports_morph:
                    ok = False
                    obs_dict = {
                        "error": (
                            "active OOB provider is read-only and does not support morph_probe_response; "
                            "skip response morphing and inspect/retry with standard $CANARY_URL instead."
                        )
                    }
                    safe_args = {"kind": str(args.get("kind") or cur_profile.kind)}
                else:
                    kind = str(args.get("kind") or cur_profile.kind).strip().lower()
                    if kind not in ALLOWED_PROFILE_KINDS:
                        ok = False
                        obs_dict = {
                            "error": f"unsupported profile kind {kind!r}; allowed: {sorted(ALLOWED_PROFILE_KINDS)}"
                        }
                        safe_args = {"kind": kind}
                    else:
                        new_prof = cur_profile.model_copy(deep=True)
                        new_prof.kind = kind  # type: ignore[assignment]
                        new_prof.canary_token = canary_token
                        new_prof.redirect_target = None
                        if "status_code" in args and args["status_code"] is not None:
                            try:
                                sc = int(args["status_code"])
                                if 100 <= sc <= 599:
                                    new_prof.status_code = sc
                            except (TypeError, ValueError):
                                pass
                        if "content_type" in args and args["content_type"] is not None:
                            ct = str(args["content_type"]).strip()
                            if "\r" not in ct and "\n" not in ct:
                                new_prof.content_type = ct or None
                        if "custom_body" in args:
                            cb = args["custom_body"]
                            if cb is None:
                                new_prof.custom_body = None
                            elif isinstance(cb, (dict, list)):
                                new_prof.custom_body = json.dumps(cb, ensure_ascii=False)
                            else:
                                new_prof.custom_body = str(cb)
                        if isinstance(args.get("extra_headers"), dict):
                            hdrs: dict[str, str] = {}
                            for hk, hv in args["extra_headers"].items():
                                k_s, v_s = str(hk).strip(), str(hv)
                                if k_s and "\r" not in k_s and "\n" not in k_s and ":" not in k_s and "\r" not in v_s and "\n" not in v_s:
                                    hdrs[k_s] = v_s
                            new_prof.extra_headers = hdrs
                        new_suffix = cur_suffix
                        if "url_suffix" in args and args["url_suffix"] is not None:
                            raw_suf = str(args["url_suffix"]).strip()
                            if raw_suf == "":
                                new_suffix = ""
                            elif SUFFIX_RE.match(raw_suf):
                                new_suffix = apply_url_suffix(raw_suf)
                        try:
                            morphed = self.engine.morph_probe(probe_id, new_prof)
                            cur_profile = Profile(**morphed["probe"]["profile"])
                            cur_suffix = new_suffix
                            obs_dict = {
                                "morphed": True,
                                "profile_kind": cur_profile.kind,
                                "status_code": cur_profile.status_code,
                                "content_type": cur_profile.content_type,
                                "url_suffix": cur_suffix,
                                "canary_url": build_probe_url(oob_base, probe_id, cur_suffix, redirect=False),
                            }
                            if cur_profile.custom_body:
                                obs_dict["custom_body_preview"] = truncate(cur_profile.custom_body, 300)
                        except EngineUnavailableError:
                            raise
                        except Exception as exc:
                            ok = False
                            obs_dict = {"error": f"morph failed: {exc}"}
                        safe_args = {
                            "kind": kind,
                            "status_code": new_prof.status_code,
                            "content_type": new_prof.content_type,
                            "url_suffix": new_suffix,
                            "has_custom_body": bool(new_prof.custom_body),
                        }
                        if new_prof.custom_body:
                            safe_args["custom_body"] = truncate(new_prof.custom_body, 300)

            elif tool == "send_target_request":
                method = str(args.get("method") or "GET").strip().upper()
                raw_path = str(args.get("path") or "")
                if read_only and method not in {"GET", "HEAD"}:
                    safe_args = {
                        "method": method,
                        "path": truncate(raw_path, 200),
                        "blocked_by": "read_only",
                    }
                    obs_dict = {
                        "error": (
                            "read-only audit mode blocked agent-initiated "
                            f"{method} request; only GET/HEAD are allowed from the agent"
                        )
                    }
                    obs_text = truncate(json.dumps(obs_dict, ensure_ascii=False), 1600)
                    trace.append(
                        AgentTraceStep(
                            turn=turn,
                            thought=thought,
                            tool=tool,
                            args=safe_args,
                            observation=obs_text,
                            ok=False,
                        )
                    )
                    if log_fn is not None:
                        log_fn(f"[{plan.id}] agent#{turn} {tool} ok=False: read-only guard")
                    messages.append(
                        {
                            "role": "assistant",
                            "content": json.dumps(
                                {"thought": thought, "tool": tool, "args": safe_args},
                                ensure_ascii=False,
                            ),
                        }
                    )
                    messages.append(
                        {
                            "role": "user",
                            "content": json.dumps(
                                {"tool_result": obs_dict, "remaining_steps": budget - turn},
                                ensure_ascii=False,
                            ),
                        }
                    )
                    continue
                raw_query = args.get("query") if isinstance(args.get("query"), dict) else {}
                raw_headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
                raw_body = args.get("body")
                raw_ct = str(args.get("content_type") or "").strip()

                canary_url = build_probe_url(oob_base, probe_id, cur_suffix, redirect=False)
                redirect_url = build_probe_url(oob_base, probe_id, cur_suffix, redirect=True)
                used_redirect = (
                    _contains_redirect_placeholder(raw_path)
                    or _contains_redirect_placeholder(raw_query)
                    or _contains_redirect_placeholder(raw_headers)
                    or _contains_redirect_placeholder(raw_body)
                )

                used_canary = (
                    _contains_canary_reference(raw_path, oob_base)
                    or _contains_canary_reference(raw_query, oob_base)
                    or _contains_canary_reference(raw_headers, oob_base)
                    or _contains_canary_reference(raw_body, oob_base)
                )

                sub_path = _substitute_canary(raw_path, canary_url, redirect_url)
                sub_query = _substitute_canary(raw_query, canary_url, redirect_url)
                sub_headers = _substitute_canary(raw_headers, canary_url, redirect_url)
                sub_body = _substitute_canary(raw_body, canary_url, redirect_url)

                header_ct = next(
                    (
                        str(hv).strip()
                        for hk, hv in sub_headers.items()
                        if str(hk).strip().lower() == "content-type" and str(hv).strip()
                    ),
                    "",
                )
                has_body = sub_body is not None and sub_body != ""
                matched_ct = ""
                if has_body:
                    try:
                        preview_url = _resolve_authorized_target_url(str(sub_path), base_url, None)
                        matched_ct = _default_content_type_for_request(
                            method, preview_url, active_plan, surface_endpoints
                        )
                    except ValueError:
                        matched_ct = ""
                # Explicit args.content_type > explicit headers["Content-Type"] > matched endpoint content_type (only when sending a body).
                preferred_ct = raw_ct or header_ct or matched_ct

                safe_args = {
                    "method": method,
                    "path": truncate(str(sub_path), 200),
                    "used_redirect": used_redirect,
                }
                if sub_query:
                    safe_args["query"] = {str(k): truncate(str(v), 160) for k, v in list(sub_query.items())[:12]}
                if sub_headers:
                    safe_args["headers"] = redact_headers({str(k): str(v) for k, v in sub_headers.items()})
                if preferred_ct:
                    safe_args["content_type"] = truncate(preferred_ct, 80)
                if has_body:
                    if isinstance(sub_body, (dict, list)):
                        if "urlencoded" in preferred_ct.lower():
                            safe_args["body"] = truncate(encode_form(sub_body), 400)
                        else:
                            safe_args["body"] = truncate(json.dumps(sub_body, ensure_ascii=False), 400)
                    else:
                        safe_args["body"] = truncate(str(sub_body), 400)

                if method not in ALLOWED_METHODS:
                    ok = False
                    obs_dict = {"error": f"unsupported HTTP method {method!r}"}
                elif used_redirect and not supports_redirect:
                    ok = False
                    obs_dict = {
                        "error": (
                            "active OOB provider does not support /r -> /h2 redirect checks; "
                            "retry using $CANARY_URL instead of $CANARY_REDIRECT_URL."
                        )
                    }
                else:
                    try:
                        target_url = _resolve_authorized_target_url(str(sub_path), base_url, sub_query)
                    except ValueError as exc:
                        ok = False
                        obs_dict = {"error": f"scope guardrail blocked request: {exc}"}
                    else:
                        if used_canary and not _path_allowed_for_canary(target_url, active_plan):
                            ok = False
                            obs_dict = {
                                "error": (
                                    f"scope guardrail blocked cross-endpoint canary injection: "
                                    f"active plan targets {active_plan.endpoint_id}; do not inject $CANARY_URL into unrelated endpoint "
                                    f"{urlsplit(target_url).path}. If source inspection proved the active endpoint's real path/prefix/method/field is different, "
                                    f"call revise_candidate_spec first, or use unrelated routes strictly without canary for prerequisites."
                                )
                            }
                        else:
                            final_headers: dict[str, str] = {}
                            for hk, hv in sub_headers.items():
                                ks, vs = str(hk).strip(), str(hv)
                                if ks and "\r" not in ks and "\n" not in ks and "\r" not in vs and "\n" not in vs:
                                    final_headers[ks] = vs
                            if isinstance(sub_body, (dict, list)):
                                if "urlencoded" in preferred_ct.lower():
                                    # Java/Spring @RequestParam & classic form endpoints bind
                                    # urlencoded fields; JSON bodies arrive as missing params.
                                    body_text = encode_form(sub_body)
                                    ct = preferred_ct or "application/x-www-form-urlencoded"
                                else:
                                    body_text = json.dumps(sub_body, ensure_ascii=False)
                                    ct = preferred_ct or "application/json"
                            elif sub_body is None:
                                body_text = ""
                                ct = raw_ct or header_ct
                            else:
                                body_text = str(sub_body)
                                ct = preferred_ct or ("text/plain; charset=utf-8" if body_text else "")
                            if ct:
                                if raw_ct:
                                    for existing_k in [k for k in final_headers if k.lower() == "content-type"]:
                                        final_headers.pop(existing_k, None)
                                    final_headers["Content-Type"] = ct
                                elif not any(k.lower() == "content-type" for k in final_headers):
                                    final_headers["Content-Type"] = ct
                            for ek, ev in extra_headers.items():
                                for existing_k in [k for k in final_headers if k.lower() == ek.lower()]:
                                    final_headers.pop(existing_k, None)
                                final_headers[ek] = ev

                            req = {
                                "probe_id": probe_id,
                                "method": method,
                                "url": target_url,
                                "headers": final_headers,
                                "body": body_text,
                                "timeout_ms": request_timeout_ms,
                                "insecure_tls": insecure_tls,
                            }
                            try:
                                res = self.deliverer.deliver_one(req)
                            except EngineUnavailableError:
                                raise
                            except Exception as exc:
                                res = {
                                    "ok": False,
                                    "status": None,
                                    "error": str(exc),
                                    "body": "",
                                    "headers": {},
                                    "elapsed_ms": 0,
                                    "dispatched_at_ms": 0,
                                }

                            status_val = res.get("status")
                            status = int(status_val) if isinstance(status_val, (int, float)) and status_val else None
                            if used_redirect:
                                redirect_tested = True
                            if status is not None and 200 <= status < 400 and not is_soft_application_error(status, str(res.get("body") or "")):
                                last_request_ok = True

                            att = Attempt(
                                phase="agent",
                                round=turn,
                                step_index=0,
                                step_name=f"agent_turn_{turn}",
                                method=method,
                                url=target_url,
                                request_headers=redact_headers(final_headers),
                                request_body=truncate(body_text, 4000) if body_text else None,
                                status=status,
                                response_headers=redact_headers(
                                    {str(k): str(v) for k, v in (res.get("headers") or {}).items()}
                                ),
                                response_body=truncate(res.get("body") or "", 8000),
                                elapsed_ms=int(res.get("elapsed_ms") or 0),
                                error=res.get("error"),
                                dispatched_at_ms=int(res.get("dispatched_at_ms") or 0),
                                profile_kind=cur_profile.kind,
                                url_suffix=cur_suffix,
                                redirect_mode=used_redirect,
                                repair_reason=thought or "adaptive agent step",
                            )
                            attempts.append(att)

                            # Check raw response for canary echo before clipping.
                            full_read_hit = False
                            if canary_token and on_full_read is not None:
                                raw_resp_body = str(res.get("body") or "")
                                tok_low = canary_token.lower()
                                pos = raw_resp_body.lower().find(tok_low)
                                if pos >= 0:
                                    start = max(0, pos - 120)
                                    end = min(len(raw_resp_body), pos + len(canary_token) + 120)
                                    on_full_read(raw_resp_body[start:end].replace("\n", " "), att)
                                    full_read_hit = True
                                else:
                                    for hk, hv in (res.get("headers") or {}).items():
                                        if tok_low in str(hv).lower():
                                            on_full_read(f"{hk}: {hv}", att)
                                            full_read_hit = True
                                            break

                            obs_dict = {
                                "status": status,
                                "error": res.get("error"),
                                "elapsed_ms": int(res.get("elapsed_ms") or 0),
                                "response_headers": att.response_headers,
                                "response_body": truncate(str(res.get("body") or ""), 1500),
                                "canary_echo_detected": full_read_hit,
                            }
                            # Non-blocking check of OOB listener so the agent immediately knows
                            # when a server-side callback landed behind a soft-error HTTP 200 body.
                            if used_canary:
                                try:
                                    now_events = self.engine.events(probe_id=probe_id)
                                    now_scored = [score_event(ev, base_url) for ev in now_events]
                                    now_accepted = [ev for ev in now_scored if not ev.is_fake]
                                    obs_dict["oob_events_count"] = len(now_events)
                                    obs_dict["oob_accepted_count"] = len(now_accepted)
                                    if now_accepted:
                                        latest = now_accepted[-1]
                                        obs_dict["oob_latest"] = {
                                            "protocol": latest.protocol,
                                            "method": latest.method,
                                            "path": latest.path,
                                            "hop": latest.hop,
                                            "user_agent": truncate(latest.user_agent, 100),
                                        }
                                except Exception:
                                    pass
                            # If a structured body gets a parameter-binding/format error,
                            # remind the agent that JSON and form encoding are interchangeable.
                            if isinstance(sub_body, (dict, list)) and status is not None and (
                                status in {400, 406, 415, 422}
                                or is_soft_application_error(status, str(res.get("body") or ""))
                            ):
                                used_ct = next(
                                    (v for k, v in final_headers.items() if k.lower() == "content-type"),
                                    "",
                                )
                                alt_ct = (
                                    "application/json"
                                    if "urlencoded" in used_ct.lower()
                                    else "application/x-www-form-urlencoded"
                                )
                                obs_dict["encoding_hint"] = (
                                    f"structured body was sent with Content-Type={used_ct or 'unknown'}. "
                                    f"If the response indicates missing/required parameters or an unsupported media type, "
                                    f"retry the same body object with content_type={alt_ct!r}."
                                )
                            if full_read_hit:
                                trace.append(
                                    AgentTraceStep(
                                        turn=turn,
                                        thought=thought,
                                        tool=tool,
                                        args=safe_args,
                                        observation=truncate(json.dumps(obs_dict, ensure_ascii=False), 1200),
                                        ok=True,
                                    )
                                )
                                summary = "full_read canary echo confirmed during adaptive investigation"
                                break

            elif tool == "revise_candidate_spec":
                if revisions_used >= max_revisions:
                    ok = False
                    obs_dict = {
                        "error": f"revise_candidate_spec limit reached (max {max_revisions} revisions per plan)"
                    }
                    safe_args = {}
                else:
                    inj_idx = max(0, min(active_plan.inject.step_index, len(active_plan.steps) - 1))
                    cur_step = active_plan.steps[inj_idx]
                    rev_method = str(args.get("method") or cur_step.method).strip().upper()
                    rev_raw_path = str(args.get("path") or cur_step.path).strip()
                    rev_ct = str(args.get("content_type") or cur_step.content_type or "").strip()
                    rev_loc = str(args.get("inject_location") or args.get("location") or active_plan.inject.location).strip()
                    rev_field = str(args.get("inject_path") or args.get("parameter_path") or active_plan.inject.path).strip()
                    rev_reason = truncate(str(args.get("reason") or thought or "source-grounded spec revision"), 200)
                    safe_args = {
                        "method": rev_method,
                        "path": truncate(rev_raw_path, 200),
                        "inject_location": rev_loc,
                        "inject_path": truncate(rev_field, 80),
                    }
                    if rev_method not in _SAFE_REVISE_METHODS:
                        ok = False
                        obs_dict = {"error": f"revise_candidate_spec allows only GET/POST/PUT/PATCH, got {rev_method!r}"}
                    elif rev_loc not in {"query", "json", "form", "header"} or not rev_field:
                        ok = False
                        obs_dict = {"error": "invalid inject_location or inject_path"}
                    else:
                        norm_path: str | None = None
                        if ws is not None:
                            norm_path = ws.normalize_same_origin_path(rev_raw_path)
                        else:
                            try:
                                norm_path = urlsplit(
                                    _resolve_authorized_target_url(rev_raw_path, base_url, None)
                                ).path or "/"
                            except ValueError:
                                norm_path = None
                        if not norm_path:
                            ok = False
                            obs_dict = {"error": f"out-of-scope or invalid target path {rev_raw_path!r}"}
                        elif (not allow_destructive_paths) and _DESTRUCTIVE_REVISE_PATH_RE.search(norm_path):
                            ok = False
                            obs_dict = {"error": f"destructive/logout path rejected by safety guardrail: {norm_path!r}"}
                        else:
                            surface_paths = {ep.path for ep in surface_endpoints} | {s.path for s in active_plan.steps}
                            subpath_pfx = (getattr(ws, "app_base_path", "") or "").rstrip("/") if ws is not None else ""
                            stripped = norm_path[len(subpath_pfx):] if subpath_pfx and norm_path.startswith(subpath_pfx + "/") else norm_path
                            segs = [s for s in norm_path.strip("/").split("/") if s and "{" not in s]
                            path_grounded = (
                                norm_path in surface_paths
                                or (
                                    ws is not None
                                    and (
                                        ws.contains_text(norm_path)
                                        or ws.contains_text(stripped)
                                        or (len(segs) > 0 and len(segs[-1]) >= 4 and ws.contains_text(segs[-1]))
                                    )
                                )
                            )
                            top_field = rev_field.split(".", 1)[0]
                            known_fields = {active_plan.inject.path.split(".", 1)[0]}
                            for ep in surface_endpoints:
                                for p in ep.parameters:
                                    known_fields.add(p.path.split(".", 1)[0])
                            field_grounded = (
                                top_field in known_fields
                                or (ws is not None and ws.contains_text(top_field))
                            )
                            is_ungrounded = (not path_grounded) or (not field_grounded)
                            if not path_grounded and not explore:
                                ok = False
                                obs_dict = {
                                    "error": (
                                        f"ungrounded revision rejected: path {norm_path!r} was not found in "
                                        "workspace HTML/JS assets or surface endpoints; inspect source first."
                                    )
                                }
                            elif not field_grounded and not explore:
                                ok = False
                                obs_dict = {
                                    "error": (
                                        f"ungrounded field rejected: {rev_field!r} was not found in workspace source or endpoint schema."
                                    )
                                }
                            else:
                                revisions_used += 1
                                revised_once = True
                                cur_step.method = rev_method  # type: ignore[assignment]
                                cur_step.path = norm_path
                                if rev_ct:
                                    cur_step.content_type = rev_ct
                                elif rev_loc == "form":
                                    cur_step.content_type = "application/x-www-form-urlencoded"
                                elif rev_loc == "json" and rev_method in {"POST", "PUT", "PATCH"}:
                                    cur_step.content_type = "application/json"
                                if isinstance(args.get("body_template"), dict):
                                    cur_step.body = dict(args["body_template"])
                                elif rev_loc in {"json", "form"} and not isinstance(cur_step.body, dict):
                                    cur_step.body = {}
                                if isinstance(args.get("query_template"), dict):
                                    cur_step.query = {str(k): str(v) for k, v in args["query_template"].items()}
                                active_plan.inject.location = rev_loc  # type: ignore[assignment]
                                active_plan.inject.path = rev_field
                                active_plan.endpoint_id = f"{rev_method} {norm_path}"
                                if is_ungrounded:
                                    active_plan.source = "llm_hypothesis"
                                active_plan.reason = (
                                    f"{active_plan.reason} "
                                    f"[{'hypothesis ' if is_ungrounded else ''}revised: {rev_reason}]"
                                )
                                obs_dict = {
                                    "revised": True,
                                    "ungrounded": is_ungrounded,
                                    "revisions_remaining": max_revisions - revisions_used,
                                    "endpoint_id": active_plan.endpoint_id,
                                    "method": cur_step.method,
                                    "path": cur_step.path,
                                    "content_type": cur_step.content_type,
                                    "inject_location": active_plan.inject.location,
                                    "inject_path": active_plan.inject.path,
                                }

            elif tool in {"list_workspace_assets", "grep_workspace", "read_asset_slice", "extract_html_forms", "inspect_runtime_observations"}:
                safe_args = {k: v for k, v in args.items() if k in {"include_vendor", "pattern", "query", "asset", "offset", "length", "limit"}}
                if ws is None:
                    ok = False
                    obs_dict = {"error": "no frontend workspace assets available for this target"}
                else:
                    ok, obs_dict = ws.resolve_tool_call(tool, args)

            elif tool == "search_js_context":
                q = str(args.get("query") or "").strip()
                max_js_lim = 20 if explore else 5
                try:
                    lim = max(1, min(int(args.get("limit") or 3), max_js_lim))
                except (TypeError, ValueError):
                    lim = 3
                if not q:
                    ok = False
                    obs_dict = {"error": "query is required for search_js_context"}
                else:
                    snippets = _search_local_js_context(js_ctx, q, limit=lim)
                    obs_dict = {
                        "query": truncate(q, 100),
                        "captured_js_count": len(js_ctx),
                        "count": len(snippets),
                        "snippets": snippets,
                    }
                safe_args = {"query": truncate(q, 100), "limit": lim}

            elif tool == "lookup_surface_endpoints":
                kw = str(args.get("keyword") or "").strip().lower()
                max_ep_lim = 60 if explore else 20
                try:
                    lim = max(1, min(int(args.get("limit") or 8), max_ep_lim))
                except (TypeError, ValueError):
                    lim = 8
                matches = []
                for ep in surface_endpoints:
                    hay = f"{ep.method} {ep.path} {ep.summary} {ep.description} {ep.operation_id}".lower()
                    param_names = " ".join(p.name.lower() for p in ep.parameters)
                    if not kw or kw in hay or kw in param_names:
                        matches.append(
                            {
                                "id": ep.id,
                                "method": ep.method,
                                "path": ep.path,
                                "content_type": ep.request_content_type,
                                "summary": ep.summary,
                                "body_skeleton": ep.body_skeleton,
                                "query_params": [p.name for p in ep.parameters if p.location == "query"],
                            }
                        )
                    if len(matches) >= lim:
                        break
                obs_dict = {"count": len(matches), "endpoints": matches}
                safe_args = {"keyword": kw, "limit": lim}

            elif tool == "search_playbooks":
                q = str(args.get("query") or "")
                try:
                    top_k = max(1, min(int(args.get("top_k") or 3), 5))
                except (TypeError, ValueError):
                    top_k = 3
                cards = self.playbooks.retrieve(query_text=q, top_k=top_k)
                obs_dict = {"playbooks": [c.to_prompt_dict() for c in cards]}
                safe_args = {"query": truncate(q, 120), "top_k": top_k}

            else:
                ok = False
                obs_dict = {"error": f"unknown tool {tool!r}"}
                safe_args = {}

            obs_text = truncate(json.dumps(obs_dict, ensure_ascii=False), 1600)
            trace.append(
                AgentTraceStep(
                    turn=turn,
                    thought=thought,
                    tool=tool,
                    args=safe_args,
                    observation=obs_text,
                    ok=ok,
                )
            )
            if log_fn is not None:
                log_fn(f"[{plan.id}] agent#{turn} {tool} ok={ok}: {thought or '-'}")

            messages.append(
                {
                    "role": "assistant",
                    "content": json.dumps({"thought": thought, "tool": tool, "args": safe_args}, ensure_ascii=False),
                }
            )
            messages.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "tool_result": obs_dict,
                            "remaining_steps": budget - turn,
                        },
                        ensure_ascii=False,
                    ),
                }
            )

        return InvestigationResult(
            profile=cur_profile,
            suffix=cur_suffix,
            trace=trace,
            ran_agent=True,
            trigger_reason=trigger_reason,
            redirect_tested=redirect_tested,
            last_request_ok=last_request_ok,
            summary=summary,
            revised_plan=active_plan if revised_once else None,
        )
