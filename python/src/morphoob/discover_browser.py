"""Playwright-based authenticated browser explorer and dual-channel traffic recorder.

Uses native Chromium/Edge CDP listeners (zero MITM proxy, zero CA certificates) to:
1. Support interactive human login handoff (--interactive-login) or saved
   storage_state.json so authenticated pages and MFA/SSO flows work cleanly.
2. Intercept all same-origin XHR/Fetch/form API calls into structured ApiEndpoints
   and standard HAR 1.2 entries.
3. Simultaneously intercept all same-origin JavaScript bundles loaded at runtime
   (including post-login lazy chunks) for downstream static route extraction.
4. Drive semantic UI exploration via the configured LLM (or a deterministic
   business-surface heuristic when --no-llm is used) under strict same-origin
   and non-destructive code guardrails.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urljoin, urlsplit

from .llm import LLMClient
from .models import ApiEndpoint
from .spec import parse_har
from .utils import maybe_json, redact_headers, truncate

LOGOUT_RE = re.compile(
    r"\b(?:logout|log[\s_-]?out|sign[\s_-]?out|signout)\b|退出登录|登出",
    re.I,
)
STATE_MUTATING_RE = re.compile(
    r"\b(?:delete|remove|destroy|drop|purge|wipe|reset|deactivate|terminate|revoke|"
    r"unsubscribe|checkout|purchase|pay\s*now|close\s*account)\b|"
    r"删除|移除|销毁|清空|重置|注销|解绑|停用|支付|付款|结账",
    re.I,
)
DESTRUCTIVE_RE = re.compile(
    f"(?:{LOGOUT_RE.pattern})|(?:{STATE_MUTATING_RE.pattern})",
    re.I,
)

HIGH_VALUE_UI_RE = re.compile(
    r"webhook|integration|callback|notify|notification|avatar|profile|logo|icon|import|export|"
    r"pdf|markdown|render|preview|unfurl|feed|rss|proxy|fetch|sync|sso|oauth|oidc|saml|calendar|"
    r"ical|settings|config|connect|plugin|api|url|link|media|upload|image|document|report|"
    r"回调|集成|通知|头像|导入|导出|预览|渲染|订阅|代理|设置|配置|链接|图片|文档|报告",
    re.I,
)

URL_INPUT_HINT_RE = re.compile(
    r"url|uri|link|webhook|callback|avatar|image|img|icon|logo|feed|rss|endpoint|destination|website|source|target|链接|地址|回调",
    re.I,
)

BROWSER_NAV_SYSTEM = """你是 MorphOOB 的前端界面探索 Agent。
你在已授权的目标网站中，通过受限的浏览器操作工具浏览页面，目的是发现并触发尽可能多的业务功能（尤其是设置、集成、Webhook、通知、头像、导入/导出、链接预览、富文本渲染、文档转换、SSO/CAS/日历/订阅配置），让后台自动录下真实的同源 API 请求与动态加载的 JS 模块。

硬性边界：
1. 严禁点击任何标注 destructive=true 或具有删除、注销、退出登录、支付、不可逆破坏语义的元素。
2. 严禁导航到授权目标域名之外的任何外部站点。
3. 填写 URL 类型测试框时，使用良性占位地址 "https://example.invalid/morphoob-sample"（仅用于触发前端发出真实 API 请求结构，不访问外部服务）。
4. 不要重复 navigate 到 failed_urls 列表里的地址（这些地址此前已超时/失败）；不要反复在相同几个地址之间空转。先结合 page_text、document_statuses、recent_actions 和 discovered_spa_routes 判断页面实际状态；优先点击未试过的业务控件或跳转到 discovered_spa_routes 中尚未访问的真实路由（SPA 哈希站点可用 "/#/路由"），若已无新业务面或连续空转则直接 done。

每轮只输出一个严格 JSON 对象：
{"thought":"简短思路","action":"click|fill|fill_and_submit|navigate|go_back|done","ref":"e1等元素编号","value":"fill时填入的文本","url":"navigate时的同源路径如/settings或/#/settings"}"""

_DOM_SNAPSHOT_JS = """
() => {
  const MAX = 55;
  document.querySelectorAll('[data-morphoob-ref]').forEach(e => e.removeAttribute('data-morphoob-ref'));
  const nativeInteractive = new Set(['a', 'button', 'input', 'textarea', 'select']);
  const roleInteractive = new Set(['button', 'tab', 'menuitem', 'link']);
  const uiClassRe = /(?:^|[\\s_-])(menu|submenu|tab|btn|button|nav|item|link)(?:$|[\\s_-])/i;
  const nodes = Array.from(document.querySelectorAll(
    'a, button, [role="button"], [role="tab"], [role="menuitem"], [onclick], input, textarea, select, div, span, li'
  ));
  const out = [];
  let idx = 0;
  for (const el of nodes) {
    if (out.length >= MAX) break;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) continue;
    if (el.disabled) continue;
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute('type') || '').toLowerCase();
    const role = (el.getAttribute('role') || '').slice(0, 30).toLowerCase();
    if (tag === 'input' && (type === 'hidden' || type === 'password' || type === 'file')) continue;
    const text = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().replace(/\\s+/g, ' ').slice(0, 80);
    const isNative = nativeInteractive.has(tag) || roleInteractive.has(role) || el.hasAttribute('onclick');
    const cls = typeof el.className === 'string' ? el.className : '';
    const isCursorClickable = style.cursor === 'pointer' || uiClassRe.test(cls);
    if (!isNative) {
      if (!isCursorClickable) continue;
      if (!text || text.length > 45) continue;
      if (el.children.length > 3) continue;
      if (el.querySelector('a[href], button, input, textarea, select, [role="button"], [role="tab"]')) continue;
    }
    idx += 1;
    const ref = 'e' + idx;
    el.setAttribute('data-morphoob-ref', ref);
    const name = (el.getAttribute('name') || el.id || '').slice(0, 60);
    const placeholder = (el.getAttribute('placeholder') || '').slice(0, 80);
    const href = tag === 'a' ? (el.getAttribute('href') || '').slice(0, 140) : '';
    const formIdx = el.form ? Array.from(document.forms).indexOf(el.form) : -1;
    const clickable = (
      tag === 'button' || tag === 'a' || roleInteractive.has(role) || el.hasAttribute('onclick') ||
      (tag === 'input' && (type === 'submit' || type === 'button')) ||
      (!nativeInteractive.has(tag) && isCursorClickable)
    );
    out.push({ref, tag, role, type, text, name, placeholder, href, formIdx, clickable});
  }
  const hasPasswordInput = Boolean(document.querySelector('input[type="password"]'));
  const pageText = ((document.body && document.body.innerText) || '').replace(/\\s+/g, ' ').trim().slice(0, 600);
  return {
    url: window.location.href,
    title: (document.title || '').slice(0, 120),
    text: pageText,
    hasPasswordInput,
    elements: out
  };
}
"""


@dataclass
class BrowserDiscoveryOptions:
    base_url: str
    start_url: str = ""
    headless: bool = True
    interactive_login: bool = False
    storage_state: str | None = None
    save_storage_state: str | None = None
    browser_channel: str = "auto"  # auto | chrome | msedge | chromium
    extra_headers: dict[str, str] = field(default_factory=dict)
    max_steps: int = 12
    action_policy: str = "safe"  # safe | deferred
    page_timeout_ms: int = 25000
    settle_ms: int = 450
    # Wait for the browser's networkidle state after navigation (heavy SPA
    # bundles/lazy chunks may still be loading after DOMContentLoaded).
    # On timeout we fall back to DOMContentLoaded + settle_ms instead of failing.
    networkidle_wait_ms: int = 5000
    insecure_tls: bool = False
    quiet: bool = False
    interactive_wait_fn: Callable[[], None] | None = None
    progress: Callable[[str], None] | None = None
    llm_mode: str = "conservative"  # conservative | explore


@dataclass
class BrowserTraceStep:
    step: int
    url: str
    action: str
    target: str = ""
    thought: str = ""
    ok: bool = True
    note: str = ""


@dataclass
class BrowserDiscoveryResult:
    endpoints: list[ApiEndpoint] = field(default_factory=list)
    har_entries: list[dict[str, Any]] = field(default_factory=list)
    captured_js: dict[str, str] = field(default_factory=dict)
    captured_html: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    session_headers: dict[str, str] = field(default_factory=dict)
    visited_urls: list[str] = field(default_factory=list)
    document_statuses: dict[str, int] = field(default_factory=dict)
    skipped_controls: list[dict[str, Any]] = field(default_factory=list)
    trace: list[BrowserTraceStep] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    browser_used: str = ""
    auth_wall_detected: bool = False
    auth_wall_reason: str = ""


def _same_origin(url: str, base_url: str) -> bool:
    u = urlsplit(url)
    b = urlsplit(base_url)
    return (
        u.scheme.lower() in {"http", "https"}
        and (u.scheme.lower(), u.netloc.lower()) == (b.scheme.lower(), b.netloc.lower())
    )


_SPA_ROUTER_PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_$])path\s*:\s*["'](/[A-Za-z0-9_.-][A-Za-z0-9_./-]{1,60})["']"""
)
_SPA_ROUTE_VENDOR_RE = re.compile(
    r"(?:^|[/._-])(?:vendor|vendors|chunk-vendors|polyfill|manifest|runtime|element-ui|antd|lodash|jquery|echarts)(?:[/._-]|$)",
    re.I,
)
_SPA_ROUTE_STATIC_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|js|mjs)$",
    re.I,
)


def _extract_spa_routes_from_js(
    captured_js: dict[str, str],
    cache: dict[str, list[str]],
    *,
    limit: int = 16,
) -> list[str]:
    """Extract real Vue/React Router paths from already-captured non-vendor JS bundles."""
    seen: set[str] = set()
    high: list[str] = []
    other: list[str] = []
    for url, text in captured_js.items():
        if _SPA_ROUTE_VENDOR_RE.search(urlsplit(url).path or url):
            continue
        routes = cache.get(url)
        if routes is None:
            routes = []
            local_seen: set[str] = set()
            for m in _SPA_ROUTER_PATH_RE.finditer(text or ""):
                rp = m.group(1).strip()
                if (
                    not rp
                    or rp in {"/", "/404", "/403", "/500"}
                    or rp.startswith("/api/")
                    or _SPA_ROUTE_STATIC_RE.search(rp)
                    or rp in local_seen
                ):
                    continue
                local_seen.add(rp)
                routes.append(rp)
                if len(routes) >= 40:
                    break
            cache[url] = routes
        for rp in routes:
            if rp in seen:
                continue
            seen.add(rp)
            if HIGH_VALUE_UI_RE.search(rp) or re.search(r"cas|sso|login|oauth|saml|admin|user", rp, re.I):
                high.append(rp)
            else:
                other.append(rp)
    return (high + other)[:limit]


def _nav_key(url: str) -> str:
    """Normalize a navigation target for failed-URL deduplication (keeps SPA #hash)."""
    raw = (url or "").strip()
    return raw.rstrip("/") or raw


def _document_status_for(url: str, statuses: dict[str, int]) -> int | None:
    """Find the main-document HTTP status for a possibly-hash-route URL."""
    clean = (url or "").split("#", 1)[0]
    if clean in statuses:
        return statuses[clean]
    alt = clean.rstrip("/") or clean
    for key, value in statuses.items():
        if (key.rstrip("/") or key) == alt:
            return value
    return None


def _element_risk_kind(el: dict[str, Any]) -> str:
    hay = " ".join(
        str(el.get(k) or "") for k in ("text", "name", "placeholder", "href", "role")
    )
    if LOGOUT_RE.search(hay):
        return "logout"
    if STATE_MUTATING_RE.search(hay):
        return "mutating"
    return "normal"


def _is_destructive_element(el: dict[str, Any]) -> bool:
    return _element_risk_kind(el) != "normal"


def _element_signature(el: dict[str, Any]) -> str:
    return "|".join(
        [
            str(el.get("tag") or ""),
            str(el.get("type") or ""),
            str(el.get("text") or "").lower(),
            str(el.get("name") or "").lower(),
            str(el.get("href") or "").lower(),
        ]
    )


def _page_fingerprint(snapshot: dict[str, Any]) -> str:
    parts = urlsplit(str(snapshot.get("url") or ""))
    route_key = f"{parts.path}#{parts.fragment}"
    labels = sorted(_element_signature(e) for e in snapshot.get("elements") or [])
    raw = route_key + "\n" + "\n".join(labels[:30])
    return hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _sample_value_for_input(el: dict[str, Any]) -> str:
    hay = " ".join(str(el.get(k) or "") for k in ("name", "placeholder", "text", "type"))
    if el.get("type") == "email" or "email" in hay.lower():
        return "audit@example.invalid"
    if el.get("type") == "number":
        return "1"
    if el.get("type") == "url" or URL_INPUT_HINT_RE.search(hay):
        return "https://example.invalid/morphoob-sample"
    return "morphoob-demo"


_AUTH_URL_RE = re.compile(r"/(?:login|signin|sign-in|cas/login|oauth/authorize|auth/login)(?:[/?#]|$)", re.I)


def _looks_like_auth_wall(
    snapshot: dict[str, Any],
    doc_statuses: dict[str, int],
) -> tuple[bool, str]:
    cur_url = str(snapshot.get("url") or "")
    doc_key = cur_url.split("#", 1)[0]
    status = doc_statuses.get(doc_key) or doc_statuses.get(cur_url)
    if status in {401, 403}:
        return True, f"main document returned HTTP {status} ({cur_url})"
    has_pw = bool(snapshot.get("hasPasswordInput"))
    url_is_login = bool(_AUTH_URL_RE.search(cur_url))
    elements = snapshot.get("elements") or []
    high_val_count = sum(
        1
        for e in elements
        if HIGH_VALUE_UI_RE.search(" ".join(str(e.get(k) or "") for k in ("text", "name", "href")))
    )
    if (has_pw or url_is_login) and len(elements) <= 8 and high_val_count == 0:
        reason = "login form / password gate without authenticated workspace controls"
        if url_is_login:
            reason = f"redirected to login page ({cur_url})"
        return True, reason
    return False, ""


def _heuristic_choose_action(
    snapshot: dict[str, Any],
    *,
    clicked_sigs: set[str],
    filled_sigs: set[str],
) -> dict[str, Any]:
    """Deterministic business-surface explorer when LLM is disabled."""
    elements = [e for e in (snapshot.get("elements") or []) if not e.get("destructive")]

    # 1. If there is an unfilled text/url input inside a form, fill it first.
    for el in elements:
        if el.get("tag") in {"input", "textarea"} and el.get("type") not in {
            "submit",
            "button",
            "checkbox",
            "radio",
        }:
            sig = _element_signature(el)
            if sig not in filled_sigs:
                return {
                    "thought": f"fill input {el.get('name') or el.get('placeholder') or el['ref']}",
                    "action": "fill",
                    "ref": el["ref"],
                    "value": _sample_value_for_input(el),
                }

    # 2. Score clickable elements (tabs, buttons, links, framework clickable divs/spans) prioritizing high-value surfaces.
    candidates: list[tuple[int, dict[str, Any]]] = []
    for el in elements:
        is_clickable = (
            bool(el.get("clickable"))
            or el.get("tag") in {"button", "a"}
            or el.get("role") in {"button", "tab", "menuitem", "link"}
            or (el.get("tag") == "input" and el.get("type") in {"submit", "button"})
        )
        if not is_clickable:
            continue
        sig = _element_signature(el)
        if sig in clicked_sigs:
            continue
        hay = " ".join(str(el.get(k) or "") for k in ("text", "name", "href", "role"))
        score = 10
        if HIGH_VALUE_UI_RE.search(hay):
            score += 40
        if el.get("type") == "submit" or el.get("formIdx", -1) >= 0:
            score += 25
        if el.get("role") == "tab":
            score += 20
        candidates.append((score, el))

    if candidates:
        candidates.sort(key=lambda item: item[0], reverse=True)
        best = candidates[0][1]
        return {
            "thought": f"click prioritized element {best.get('text') or best.get('href') or best['ref']}",
            "action": "click",
            "ref": best["ref"],
        }

    return {"thought": "no unvisited interactive controls left on current view", "action": "done"}


ACTION_NETWORKIDLE_CAP_MS = 1500


def _emit_progress(progress: Callable[[str], None] | None, message: str) -> None:
    if progress is None:
        return
    try:
        progress(message)
    except Exception:
        pass


def _wait_networkidle(page: Any, timeout_ms: int) -> bool:
    """Wait for networkidle; return False on timeout so callers can fall back.

    Playwright raises TimeoutError (or a generic Error for closed pages); the
    discovery flow must continue after DOMContentLoaded + settle_ms.
    """
    if timeout_ms <= 0:
        return True
    try:
        page.wait_for_load_state("networkidle", timeout=int(timeout_ms))
        return True
    except Exception:
        return False


def _launch_playwright_browser(
    pw: Any, *, channel: str, headless: bool, prefer_bundled: bool = False
) -> tuple[Any, str]:
    order: list[tuple[str | None, str]]
    if channel == "auto":
        order = [("chrome", "chrome"), ("msedge", "msedge"), (None, "chromium")]
    elif channel in {"chrome", "msedge"}:
        order = [(channel, channel), (None, "chromium")]
    else:
        order = [(None, "chromium")]
    if prefer_bundled:
        # Installed Chrome/Edge may apply HTTPS-First to plain-HTTP main frames,
        # producing net::ERR_BLOCKED_BY_CLIENT for http://IP targets. Bundled
        # Playwright Chromium does not upgrade; keep installed browsers only as
        # a launch fallback if the bundled binary is missing.
        order = [(None, "chromium")] + [item for item in order if item[0] is not None]

    last_err: Exception | None = None
    for ch, label in order:
        try:
            kwargs: dict[str, Any] = {"headless": headless}
            if ch is not None:
                kwargs["channel"] = ch
            browser = pw.chromium.launch(**kwargs)
            return browser, label
        except Exception as exc:
            last_err = exc
            continue
    raise RuntimeError(f"failed to launch Chromium/Chrome/Edge via Playwright: {last_err}")


def run_browser_discovery(
    options: BrowserDiscoveryOptions,
    *,
    llm: LLMClient | None = None,
) -> BrowserDiscoveryResult:
    """Explore target SPA/MPA with Playwright, capturing API traffic & runtime JS."""
    from playwright.sync_api import sync_playwright

    result = BrowserDiscoveryResult()
    base = options.base_url.rstrip("/")
    start_url = options.start_url.strip() or (base + "/")
    if not _same_origin(start_url, base):
        raise ValueError(f"start_url {start_url!r} must share origin with base_url {base!r}")

    budget = max(1, min(int(options.max_steps or 12), 30))
    max_js_bytes = 2 * 1024 * 1024
    raw_har_entries: list[dict[str, Any]] = []
    seen_entry_keys: set[tuple[str, str, str]] = set()
    non_get_api_paths: set[str] = set()
    progress = options.progress
    networkidle_warned = False

    def notify(message: str) -> None:
        _emit_progress(progress, message)

    def wait_networkidle_best_effort(page_obj: Any, timeout_ms: int) -> bool:
        nonlocal networkidle_warned
        ok = _wait_networkidle(page_obj, timeout_ms)
        if not ok and not networkidle_warned:
            result.warnings.append(
                "networkidle wait timed out on at least one page; continued after DOMContentLoaded + settle fallback"
            )
            networkidle_warned = True
        return ok

    want_headless = False if options.interactive_login else options.headless
    notify(
        f"[browser] start url={start_url} channel={options.browser_channel} "
        f"headless={want_headless} steps={budget}"
    )

    def _on_response(resp: Any) -> None:
        try:
            req = resp.request
            url = str(req.url or "")
            if not _same_origin(url, base):
                return
            rtype = str(req.resource_type or "").lower()
            method = str(req.method or "GET").upper()
            resp_ct = str(resp.headers.get("content-type") or "").lower()
            status = int(resp.status)
            if rtype == "document" and len(result.document_statuses) < 80:
                result.document_statuses[url.split("#", 1)[0]] = status

            # Channel B: capture runtime JS chunks (including post-login lazy modules).
            path_part = urlsplit(url).path.lower()
            if status == 200 and (
                rtype == "script"
                or "javascript" in resp_ct
                or path_part.endswith(".js")
                or path_part.endswith(".mjs")
            ):
                if url not in result.captured_js and len(result.captured_js) < 60:
                    try:
                        body_text = resp.text()
                        if body_text:
                            result.captured_js[url] = body_text[:max_js_bytes]
                    except Exception:
                        pass
                return

            # Capture visited HTML pages as well.
            if status < 400 and rtype == "document" and "html" in resp_ct:
                if url not in result.captured_html and len(result.captured_html) < 25:
                    try:
                        result.captured_html[url] = resp.text()[:512 * 1024]
                    except Exception:
                        pass

            # Channel A: capture API calls (XHR/Fetch) and non-GET form submissions.
            is_api = rtype in {"xhr", "fetch"} or (
                method in {"POST", "PUT", "PATCH", "DELETE"} and rtype in {"document", "other"}
            )
            if not is_api:
                return
            if method in {"POST", "PUT", "PATCH", "DELETE"}:
                norm_api_path = (urlsplit(url).path or "/").rstrip("/") or "/"
                non_get_api_paths.add(norm_api_path)

            post_data = req.post_data or ""
            req_headers = req.headers or {}
            # Retain live auth/CSRF headers strictly in memory for authenticated static & scan passes.
            for hk, hv in req_headers.items():
                low_k = str(hk).lower()
                if low_k in {"authorization", "x-csrf-token", "x-xsrf-token"} and str(hv).strip():
                    result.session_headers[str(hk)] = str(hv)
            req_ct = str(req_headers.get("content-type") or "")
            dedup_key = (method, urlsplit(url).path, post_data[:200])
            if dedup_key in seen_entry_keys:
                return
            seen_entry_keys.add(dedup_key)

            try:
                resp_text = resp.text()[:8000]
            except Exception:
                resp_text = ""

            har_req_headers = [
                {"name": str(k), "value": str(v)}
                for k, v in redact_headers({str(k): str(v) for k, v in req_headers.items()}).items()
            ]
            har_resp_headers = [
                {"name": str(k), "value": str(v)}
                for k, v in redact_headers({str(k): str(v) for k, v in (resp.headers or {}).items()}).items()
            ]
            entry: dict[str, Any] = {
                "startedDateTime": datetime.now(timezone.utc).isoformat(),
                "request": {
                    "method": method,
                    "url": url,
                    "headers": har_req_headers,
                    "queryString": [
                        {"name": k, "value": v}
                        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)
                    ],
                },
                "response": {
                    "status": status,
                    "headers": har_resp_headers,
                    "content": {"mimeType": resp_ct, "text": resp_text},
                },
            }
            if post_data:
                entry["request"]["postData"] = {
                    "mimeType": req_ct or ("application/json" if maybe_json(post_data) is not None else "text/plain"),
                    "text": post_data,
                }
            raw_har_entries.append(entry)
        except Exception:
            return

    def _route_scope_guard(route: Any) -> None:
        req = route.request
        url = str(req.url or "")
        if url.startswith(("data:", "blob:", "about:")) or _same_origin(url, base):
            route.continue_()
            return
        # Block third-party navigation or requests so exploration stays strictly on authorized origin.
        route.abort()

    with sync_playwright() as pw:
        want_headless = False if options.interactive_login else options.headless
        plain_http_start = urlsplit(start_url).scheme.lower() == "http"
        prefer_bundled = plain_http_start and options.browser_channel in {"auto", "chrome", "msedge"}
        if prefer_bundled:
            notify(
                "[browser] plain HTTP target: prefer bundled Chromium "
                "(installed Chrome/Edge may HTTPS-upgrade and fail with ERR_BLOCKED_BY_CLIENT)"
            )
        browser, used_label = _launch_playwright_browser(
            pw,
            channel=options.browser_channel,
            headless=want_headless,
            prefer_bundled=prefer_bundled,
        )
        result.browser_used = used_label
        notify(f"[browser] launched channel={used_label}")
        try:
            ctx_kwargs: dict[str, Any] = {
                "ignore_https_errors": options.insecure_tls,
            }
            if options.storage_state and Path(options.storage_state).is_file():
                ctx_kwargs["storage_state"] = str(options.storage_state)
            if options.extra_headers:
                ctx_kwargs["extra_http_headers"] = dict(options.extra_headers)
            context = browser.new_context(**ctx_kwargs)
            context.route("**/*", _route_scope_guard)
            page = context.new_page()
            page.set_default_timeout(options.page_timeout_ms)
            page.on("response", _on_response)

            notify(f"[browser] loading {start_url}")
            initial_nav_failed = False
            try:
                page.goto(start_url, wait_until="domcontentloaded", timeout=options.page_timeout_ms)
            except Exception as nav_exc:
                # Heavy SPAs may miss DOMContentLoaded yet already have loaded
                # HTML and several JS bundles. Preserve partial capture and go on.
                initial_nav_failed = True
                msg = (
                    f"initial navigation did not reach domcontentloaded within {options.page_timeout_ms}ms "
                    f"({start_url}): {truncate(str(nav_exc), 180)}; continuing with partial JS/HTML capture"
                )
                result.warnings.append(msg)
                notify(f"[browser] WARNING {msg}")
                try:
                    page.wait_for_load_state("commit", timeout=1500)
                except Exception:
                    pass
            initial_idle = wait_networkidle_best_effort(
                page,
                options.networkidle_wait_ms
                if not initial_nav_failed
                else min(options.networkidle_wait_ms, 1500),
            )
            page.wait_for_timeout(options.settle_ms)
            try:
                initial_title = str(page.title() or "")[:80]
                initial_page_url = str(page.url or start_url)
            except Exception:
                initial_title = ""
                initial_page_url = start_url
            notify(
                f"[browser] loaded url={initial_page_url} title={initial_title!r} "
                f"networkidle={'ok' if initial_idle else 'timeout-fallback'} "
                f"partial={initial_nav_failed} js={len(result.captured_js)} api={len(raw_har_entries)}"
            )

            # Optional human-in-the-loop login handoff.
            if options.interactive_login:
                if options.interactive_wait_fn is not None:
                    options.interactive_wait_fn()
                else:
                    import sys

                    print(
                        "[MorphOOB] Interactive browser window opened. Complete login (including any MFA/CAPTCHA) "
                        "and navigate to your starting view, then press Enter here to begin automated discovery...",
                        file=sys.stderr,
                        flush=True,
                    )
                    try:
                        input()
                    except EOFError:
                        pass
                wait_networkidle_best_effort(page, options.networkidle_wait_ms)
                page.wait_for_timeout(options.settle_ms)
                if options.save_storage_state:
                    save_p = Path(options.save_storage_state)
                    save_p.parent.mkdir(parents=True, exist_ok=True)
                    context.storage_state(path=str(save_p))
                notify(
                    f"[browser] login handoff complete url={page.url} "
                    f"js={len(result.captured_js)} api={len(raw_har_entries)}"
                )

            clicked_sigs: set[str] = set()
            filled_sigs: set[str] = set()
            visited_fps: set[str] = set()
            visited_url_set: set[str] = set()
            failed_nav_urls: set[str] = set()
            spa_route_cache: dict[str, list[str]] = {}
            prev_progress_sig: tuple[str, int, int] | None = None
            stuck_steps = 0
            if initial_nav_failed and not options.interactive_login:
                failed_nav_urls.add(_nav_key(start_url))
            deferred_queue: list[dict[str, str]] = []
            seen_deferred: set[tuple[str, str]] = set()
            auth_wall_hits: list[str] = []
            saw_non_auth_surface = False
            policy = (options.action_policy or "safe").strip().lower()
            if policy not in {"safe", "deferred"}:
                policy = "safe"

            for step_no in range(1, budget + 1):
                cur_url = str(page.url or "")
                if cur_url and cur_url not in visited_url_set:
                    visited_url_set.add(cur_url)
                    result.visited_urls.append(cur_url)
                notify(
                    f"[browser] step {step_no}/{budget} url={cur_url} "
                    f"api={len(raw_har_entries)} js={len(result.captured_js)}"
                )

                try:
                    raw_snap = page.evaluate(_DOM_SNAPSHOT_JS)
                except Exception as exc:
                    result.warnings.append(f"step {step_no} snapshot failed: {exc}")
                    break

                elements = []
                ref_map: dict[str, dict[str, Any]] = {}
                for el in raw_snap.get("elements") or []:
                    el = dict(el)
                    rk = _element_risk_kind(el)
                    el["risk_kind"] = rk
                    el["destructive"] = rk != "normal"
                    elements.append(el)
                    ref_map[el["ref"]] = el
                    if rk != "normal":
                        sig = _element_signature(el)
                        dkey = (cur_url, sig)
                        if dkey not in seen_deferred:
                            seen_deferred.add(dkey)
                            deferred_queue.append(
                                {
                                    "url": cur_url,
                                    "sig": sig,
                                    "label": el.get("text") or el.get("name") or el.get("href") or el["ref"],
                                    "risk_kind": rk,
                                }
                            )
                snapshot = {
                    "url": raw_snap.get("url", cur_url),
                    "title": raw_snap.get("title", ""),
                    "text": str(raw_snap.get("text") or "")[:600],
                    "hasPasswordInput": bool(raw_snap.get("hasPasswordInput")),
                    "elements": elements,
                }
                is_auth_view, auth_reason = _looks_like_auth_wall(snapshot, result.document_statuses)
                if is_auth_view:
                    auth_wall_hits.append(auth_reason)
                elif len(elements) >= 2:
                    saw_non_auth_surface = True
                fp = _page_fingerprint(snapshot)
                visited_fps.add(fp)
                progress_sig = (fp, len(raw_har_entries), len(result.captured_js))
                if progress_sig == prev_progress_sig:
                    stuck_steps += 1
                else:
                    stuck_steps = 0
                prev_progress_sig = progress_sig

                # Decide next browser action (LLM if available, else deterministic heuristic).
                if llm is not None and llm.available:
                    spa_routes = _extract_spa_routes_from_js(result.captured_js, spa_route_cache)
                    explore_mode = (options.llm_mode or "conservative").strip().lower() == "explore"
                    recent_lim = 20 if explore_mode else 8
                    api_lim = 40 if explore_mode else 15
                    nav_max_tokens = 1200 if explore_mode else 600
                    visited_lim = 50 if explore_mode else 20
                    text_lim = 1200 if explore_mode else 500
                    prompt_state: dict[str, Any] = {
                        "step": step_no,
                        "remaining_steps": budget - step_no,
                        "url": snapshot["url"],
                        "title": snapshot["title"],
                        "page_text": snapshot["text"][:text_lim],
                        "visited_urls": result.visited_urls[-visited_lim:],
                        "failed_urls": sorted(failed_nav_urls)[-20:],
                        "recent_actions": [
                            {
                                "action": t.action,
                                "target": truncate(t.target, 120),
                                "ok": t.ok,
                                "note": truncate(t.note, 140),
                            }
                            for t in result.trace[-recent_lim:]
                        ],
                        "document_statuses": {
                            k: v for k, v in list(result.document_statuses.items())[-6:]
                        },
                        "elements": [
                            {
                                "ref": e["ref"],
                                "tag": e["tag"],
                                "role": e["role"],
                                "type": e["type"],
                                "text": e["text"],
                                "name": e["name"],
                                "placeholder": e["placeholder"],
                                "href": e["href"],
                                "clickable": bool(e.get("clickable")),
                                "destructive": e["destructive"],
                            }
                            for e in elements
                        ],
                        "already_clicked_count": len(clicked_sigs),
                        "captured_api_endpoints": [
                            f"{e['request']['method']} {urlsplit(e['request']['url']).path}"
                            for e in raw_har_entries[-api_lim:]
                        ],
                        "captured_js_count": len(result.captured_js),
                    }
                    if spa_routes:
                        prompt_state["discovered_spa_routes"] = spa_routes
                    if stuck_steps >= 2:
                        prompt_state["stall_hint"] = (
                            f"last {stuck_steps} steps produced no new page state, API traffic, or JS bundles; "
                            "try an unvisited control/route from discovered_spa_routes or finish with action='done'."
                        )
                    decision = llm.chat_json(
                        BROWSER_NAV_SYSTEM,
                        json.dumps(prompt_state, ensure_ascii=False),
                        max_tokens=nav_max_tokens,
                    )
                    if not isinstance(decision, dict):
                        decision = _heuristic_choose_action(
                            snapshot, clicked_sigs=clicked_sigs, filled_sigs=filled_sigs
                        )
                else:
                    decision = _heuristic_choose_action(
                        snapshot, clicked_sigs=clicked_sigs, filled_sigs=filled_sigs
                    )

                act = str(decision.get("action") or "done").strip().lower()
                thought = truncate(str(decision.get("thought") or ""), 240)
                ref = str(decision.get("ref") or "").strip()

                if act == "done":
                    result.trace.append(
                        BrowserTraceStep(step=step_no, url=cur_url, action="done", thought=thought, ok=True)
                    )
                    break

                if act == "go_back":
                    try:
                        page.go_back(wait_until="domcontentloaded", timeout=options.page_timeout_ms)
                        wait_networkidle_best_effort(page, options.networkidle_wait_ms)
                        page.wait_for_timeout(options.settle_ms)
                        result.trace.append(
                            BrowserTraceStep(step=step_no, url=cur_url, action="go_back", thought=thought, ok=True)
                        )
                    except Exception as exc:
                        result.trace.append(
                            BrowserTraceStep(step=step_no, url=cur_url, action="go_back", thought=thought, ok=False, note=str(exc))
                        )
                    continue

                if act == "navigate":
                    nav_raw = str(decision.get("url") or "").strip()
                    nav_url = urljoin(base + "/", nav_raw)
                    if not _same_origin(nav_url, base):
                        result.trace.append(
                            BrowserTraceStep(
                                step=step_no,
                                url=cur_url,
                                action="navigate",
                                target=nav_raw,
                                thought=thought,
                                ok=False,
                                note="blocked out-of-scope navigation",
                            )
                        )
                        continue
                    nav_parts = urlsplit(nav_url)
                    nav_path_norm = (nav_parts.path or "/").rstrip("/") or "/"
                    if nav_path_norm in non_get_api_paths and not nav_parts.fragment:
                        result.trace.append(
                            BrowserTraceStep(
                                step=step_no,
                                url=cur_url,
                                action="navigate",
                                target=nav_url,
                                thought=thought,
                                ok=False,
                                note="blocked navigation to observed non-GET API endpoint",
                            )
                        )
                        continue
                    nav_key = _nav_key(nav_url)
                    if nav_key in failed_nav_urls:
                        result.trace.append(
                            BrowserTraceStep(
                                step=step_no,
                                url=cur_url,
                                action="navigate",
                                target=nav_url,
                                thought=thought,
                                ok=False,
                                note="blocked repeated navigation to previously failed URL",
                            )
                        )
                        continue
                    try:
                        nav_resp = page.goto(nav_url, wait_until="domcontentloaded", timeout=options.page_timeout_ms)
                        wait_networkidle_best_effort(page, options.networkidle_wait_ms)
                        page.wait_for_timeout(options.settle_ms)
                        resp_status = int(nav_resp.status) if nav_resp is not None else None
                        final_url = str(page.url or nav_url)
                        main_status = (
                            resp_status
                            if resp_status is not None
                            else (
                                _document_status_for(final_url, result.document_statuses)
                                or _document_status_for(nav_url, result.document_statuses)
                            )
                        )
                        note = ""
                        if main_status is not None and main_status >= 400:
                            failed_nav_urls.add(nav_key)
                            if _same_origin(final_url, base):
                                failed_nav_urls.add(_nav_key(final_url))
                            note = f"main document returned HTTP {main_status}; marked as failed URL"
                        result.trace.append(
                            BrowserTraceStep(step=step_no, url=cur_url, action="navigate", target=nav_url, thought=thought, ok=True, note=note)
                        )
                    except Exception as exc:
                        failed_nav_urls.add(nav_key)
                        result.trace.append(
                            BrowserTraceStep(
                                step=step_no,
                                url=cur_url,
                                action="navigate",
                                target=nav_url,
                                thought=thought,
                                ok=False,
                                note=f"{truncate(str(exc), 180)}; marked as failed URL",
                            )
                        )
                    continue

                target_el = ref_map.get(ref)
                if not target_el:
                    result.trace.append(
                        BrowserTraceStep(
                            step=step_no, url=cur_url, action=act, target=ref, thought=thought, ok=False, note="unknown ref"
                        )
                    )
                    continue

                # Hard destructive-action guardrail (blocks LLM and heuristics alike).
                if target_el.get("destructive"):
                    result.trace.append(
                        BrowserTraceStep(
                            step=step_no,
                            url=cur_url,
                            action=act,
                            target=f"{ref}:{target_el.get('text') or target_el.get('name')}",
                            thought=thought,
                            ok=False,
                            note="blocked by destructive-action guardrail",
                        )
                    )
                    clicked_sigs.add(_element_signature(target_el))
                    continue

                loc = page.locator(f'[data-morphoob-ref="{ref}"]').first
                label = target_el.get("text") or target_el.get("name") or target_el.get("href") or ref
                try:
                    if act in {"fill", "fill_and_submit"}:
                        val = str(decision.get("value") or _sample_value_for_input(target_el))
                        loc.fill(val, timeout=options.page_timeout_ms)
                        filled_sigs.add(_element_signature(target_el))
                        if act == "fill_and_submit":
                            loc.press("Enter")
                        wait_networkidle_best_effort(
                            page, min(options.networkidle_wait_ms, ACTION_NETWORKIDLE_CAP_MS)
                        )
                        page.wait_for_timeout(options.settle_ms)
                        result.trace.append(
                            BrowserTraceStep(step=step_no, url=cur_url, action=act, target=f"{ref}:{label}", thought=thought, ok=True)
                        )
                    elif act == "click":
                        clicked_sigs.add(_element_signature(target_el))
                        loc.click(timeout=options.page_timeout_ms)
                        wait_networkidle_best_effort(
                            page, min(options.networkidle_wait_ms, ACTION_NETWORKIDLE_CAP_MS)
                        )
                        page.wait_for_timeout(options.settle_ms)
                        result.trace.append(
                            BrowserTraceStep(step=step_no, url=cur_url, action="click", target=f"{ref}:{label}", thought=thought, ok=True)
                        )
                    else:
                        result.trace.append(
                            BrowserTraceStep(step=step_no, url=cur_url, action=act, target=ref, thought=thought, ok=False, note="unsupported action")
                        )
                except Exception as exc:
                    result.trace.append(
                        BrowserTraceStep(step=step_no, url=cur_url, action=act, target=f"{ref}:{label}", thought=thought, ok=False, note=truncate(str(exc), 160))
                    )

            # Save storage_state and snapshot live cookies BEFORE any deferred logout executes
            # so downstream static analysis and scanning retain the active session.
            if options.save_storage_state and not options.interactive_login:
                save_p = Path(options.save_storage_state)
                save_p.parent.mkdir(parents=True, exist_ok=True)
                context.storage_state(path=str(save_p))

            target_host = (urlsplit(base).hostname or "").lower()
            for c in context.cookies():
                domain = str(c.get("domain") or "").lstrip(".").lower()
                if not domain or domain == target_host or target_host.endswith("." + domain):
                    if c.get("name"):
                        result.cookies[str(c["name"])] = str(c.get("value") or "")

            if policy == "safe":
                result.skipped_controls = [
                    {"url": d["url"], "label": d["label"], "risk_kind": d["risk_kind"]}
                    for d in deferred_queue
                ]
            elif policy == "deferred" and deferred_queue:
                # Run state-mutating controls first, and execute logout controls dead last.
                ordered = sorted(
                    deferred_queue,
                    key=lambda item: 1 if item["risk_kind"] == "logout" else 0,
                )[:8]
                next_step = len(result.trace)
                for item in ordered:
                    next_step += 1
                    try:
                        if str(page.url or "") != item["url"]:
                            page.goto(item["url"], wait_until="domcontentloaded", timeout=options.page_timeout_ms)
                            wait_networkidle_best_effort(page, options.networkidle_wait_ms)
                            page.wait_for_timeout(options.settle_ms)
                        snap2 = page.evaluate(_DOM_SNAPSHOT_JS)
                        match_ref = None
                        for el2 in snap2.get("elements") or []:
                            if _element_signature(el2) == item["sig"]:
                                match_ref = el2["ref"]
                                break
                        if not match_ref:
                            result.trace.append(
                                BrowserTraceStep(
                                    step=next_step,
                                    url=item["url"],
                                    action="deferred_click",
                                    target=item["label"],
                                    thought=f"deferred {item['risk_kind']} action",
                                    ok=False,
                                    note="control no longer visible",
                                )
                            )
                            continue
                        page.locator(f'[data-morphoob-ref="{match_ref}"]').first.click(
                            timeout=options.page_timeout_ms
                        )
                        wait_networkidle_best_effort(
                            page, min(options.networkidle_wait_ms, ACTION_NETWORKIDLE_CAP_MS)
                        )
                        page.wait_for_timeout(options.settle_ms)
                        result.trace.append(
                            BrowserTraceStep(
                                step=next_step,
                                url=item["url"],
                                action="deferred_click",
                                target=f"{match_ref}:{item['label']}",
                                thought=f"deferred {item['risk_kind']} action at end of exploration",
                                ok=True,
                            )
                        )
                    except Exception as exc:
                        result.trace.append(
                            BrowserTraceStep(
                                step=next_step,
                                url=item["url"],
                                action="deferred_click",
                                target=item["label"],
                                thought=f"deferred {item['risk_kind']} action",
                                ok=False,
                                note=truncate(str(exc), 160),
                            )
                        )
            context.close()
        finally:
            browser.close()

    if (
        auth_wall_hits
        and not saw_non_auth_surface
        and not options.interactive_login
        and not options.storage_state
        and not options.extra_headers
    ):
        result.auth_wall_detected = True
        result.auth_wall_reason = auth_wall_hits[-1]
        msg = (
            f"authentication wall detected ({result.auth_wall_reason}); "
            "authenticated workspace discovery requires --interactive-login, --storage-state, or --header"
        )
        result.warnings.append(msg)
        notify(f"[browser] AUTH_WALL {result.auth_wall_reason}")

    result.har_entries = raw_har_entries
    if raw_har_entries:
        har_doc = {"log": {"version": "1.2", "creator": {"name": "MorphOOB", "version": "0.1.0"}, "entries": raw_har_entries}}
        bundle = parse_har(har_doc, base_url=base)
        bundle.source = f"browser:{base}"
        for ep in bundle.endpoints:
            if "discovered:browser" not in ep.tags:
                ep.tags.append("discovered:browser")
        result.endpoints = bundle.endpoints
        result.warnings.extend(bundle.warnings)

    notify(
        f"[browser] done visited={len(result.visited_urls)} api_endpoints={len(result.endpoints)} "
        f"js_captured={len(result.captured_js)} steps={len(result.trace)}"
    )
    return result
