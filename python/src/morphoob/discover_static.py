"""Authenticated static API surface discovery (OpenAPI, GraphQL, HTML, JS chunks).

Operates strictly within the configured authorized target origin and reuses any
authenticated headers/cookies (including sessions obtained during interactive
browser login) plus runtime JavaScript chunks captured during browser navigation.
"""

from __future__ import annotations

import html as html_lib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx

from .llm import LLMClient
from .models import ApiEndpoint, ParamSpec
from .spec import parse_openapi
from .workspace import (
    FrontendWorkspace,
    asset_priority_score,
    extract_app_base_path,
    extract_endpoints_from_html,
    is_noise_js_url,
    is_vendor_js_asset,
)

OPENAPI_CANDIDATE_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/docs/openapi.json",
)

GRAPHQL_CANDIDATE_PATHS: tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
)

_GRAPHQL_INTROSPECTION_QUERY = """
query MorphOOBSurfaceIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      kind
      name
      fields {
        name
        description
        args {
          name
          description
          type { kind name ofType { kind name ofType { kind name } } }
        }
      }
    }
  }
}
"""

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
# Inline <script> blocks without src (MPA/jQuery pages often keep all API calls here).
_INLINE_SCRIPT_RE = re.compile(
    r"""<script(?![^>]*\bsrc\s*=)([^>]*)>(.*?)</script>""", re.I | re.S
)
_JS_CHUNK_REF_RE = re.compile(
    r"""["']((?:https?://[^"'\\\s]+|/[A-Za-z0-9_./-]+|\./[A-Za-z0-9_./-]+)\.m?js(?:\?[^"'\s]*)?)["']""",
    re.I,
)
_VITE_PRELOAD_RE = re.compile(r"""["']((?:assets|static|chunks|_next/static)/[A-Za-z0-9_./-]+\.m?js)["']""", re.I)
_RELATIVE_JS_REF_RE = re.compile(
    r"""["']((?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_.-]+\.m?js(?:\?[^"'\s]*)?)["']""",
    re.I,
)

# Direct API call patterns inside JS bundles (absolute, template, or relative).
_FETCH_CALL_RE = re.compile(
    r"""\bfetch\s*\(\s*(?:[`"']([^`"'\s]{2,200})[`"']|([A-Za-z0-9_$.]+)\s*\+\s*[`"'](/[^`"'\s]{1,160})[`"'])""",
    re.I,
)
# Any client.method("/path") receiver: axios, jQuery ($.get/$.post), custom wrappers.
_CLIENT_METHOD_RE = re.compile(
    r"""([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,2})\s*\.\s*(get|post|put|patch|delete|head)\s*\(\s*(?:[`"']([^`"'\s]{2,200})[`"']|([A-Za-z0-9_$.]+)\s*\+\s*[`"'](/[^`"'\s]{1,160})[`"'])""",
    re.I,
)
# Bare custom wrapper calls: post("/api/...", data) / post(base + "/path", data).
_GENERIC_METHOD_CALL_RE = re.compile(
    r"""(?<![.\w$])(get|post|put|patch|delete|head)\s*\(\s*(?:[`"']([^`"'\s]{2,200})[`"']|([A-Za-z0-9_$.]+)\s*\+\s*[`"'](/[^`"'\s]{1,160})[`"'])""",
    re.I,
)
# Config-object calls: request({ url: "/path", ... }), axios({...}), $.ajax({ url: "...", type: "POST" }).
_CLIENT_OBJECT_CALL_RE = re.compile(
    r"""\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,2})\s*\(\s*\{(?:[^{}]|\{[^{}]*\}){0,800}?(?<![A-Za-z0-9_$])url\s*:\s*(?:[`"']([^`"'\s]{2,200})[`"']|([A-Za-z0-9_$.]+)\s*\+\s*[`"'](/[^`"'\s]{1,160})[`"'])""",
    re.I | re.S,
)
_JQUERY_AJAX_RE = re.compile(
    r"""(?:\$|jQuery)\s*\.\s*ajax\s*\(\s*\{(?:[^{}]|\{[^{}]*\}){0,800}?(?<![A-Za-z0-9_$])url\s*:\s*[`"']([^`"'\s]{2,200})[`"'](?!\s*\+\s*[A-Za-z_$])""",
    re.I | re.S,
)
# Concatenated template: url: "/api/baskets/" + basket  ->  /api/baskets/{basket}
_JQUERY_AJAX_CONCAT_RE = re.compile(
    r"""(?:\$|jQuery)\s*\.\s*ajax\s*\(\s*\{(?:[^{}]|\{[^{}]*\}){0,800}?(?<![A-Za-z0-9_$])url\s*:\s*[`"']([^`"'\s]{2,160})[`"']\s*\+\s*([A-Za-z_$][\w$]*)(?:\s*\+\s*[`"']([^`"'\s]{0,120})[`"'])?""",
    re.I | re.S,
)
_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*[`"']([^`"'\s]{2,200})[`"']""",
    re.I,
)
_LITERAL_API_PATH_RE = re.compile(
    r"""[`"'](/(?:api|wwwapi|v[0-9]+|graphql|webhook|webhooks|proxy|bff|export|import|upload|avatar|fetch|preview|unfurl|render|convert|sync|sso|cas|oauth|oidc|calendar|integrations?)(?:/[A-Za-z0-9_${}:.-]{1,60}){0,6})[`"']""",
    re.I,
)
_BASE_URL_VAR_RE = re.compile(
    r"""(?:const|let|var|this\.)\s*([A-Za-z0-9_$]*baseUrl[A-Za-z0-9_$]*)\s*=\s*(?:[^;=\n]*\|\|\s*)?["'](/[A-Za-z0-9_./-]*)["']""",
    re.I,
)
# Minified Webpack/Terser comma-expression API prefix assignments, e.g.:
#   d = (window.location.href, window.location.hostname, "/api")
_COMMA_BASE_ASSIGN_RE = re.compile(
    r"""(?<![A-Za-z0-9_$.])([A-Za-z_$][\w$]{0,30})\s*=\s*\([^()]{1,360},\s*["'`](/(?:[A-Za-z0-9_./-]{1,80}))["'`]\s*\)""",
    re.I,
)
# Plain single-letter or named API base assignments (including minified `d="/api"`).
_API_PREFIX_ASSIGN_RE = re.compile(
    r"""(?<![A-Za-z0-9_$.])([A-Za-z_$][\w$]{0,30})\s*=\s*["'`](/(?:api|v[0-9]+|rest|gateway|service|backend|bff|portal|server|web)(?:/[A-Za-z0-9_.-]{1,40}){0,3})["'`]""",
    re.I,
)
# Concatenation with a resolved base variable, e.g. `var e = d + "/sso/casLogin"`.
_BASE_CONCAT_RE = re.compile(
    r"""(?<![A-Za-z0-9_$.])([A-Za-z_$][\w$]{0,30})\s*\+\s*[`"'](/[^`"'\s]{2,160})[`"']""",
)
_FORM_ENCODE_HINT_RE = re.compile(
    r"""(?<![A-Za-z0-9_$])(?:qs|Qs|querystring)\s*\.\s*stringify\s*\(|(?<!JSON)\.stringify\s*\(|new\s+URLSearchParams\b|application/x-www-form-urlencoded""",
    re.I,
)
_WINDOW_METHOD_CALL_RE = re.compile(
    r"""\.(get|post|put|patch|delete)\s*\(\s*(?!["'`])""",
    re.I,
)
_STRING_CONST_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:[^;\n=]{0,80}\|\|\s*)?["'`]([^"'`\n]{1,160})["'`]""",
    re.I,
)
_AXIOS_CREATE_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*axios\.create\s*\(\s*\{([^{}]{0,600})\}""",
    re.I | re.S,
)
_BASEURL_PROP_RE = re.compile(
    r"""baseURL\s*:\s*(?:["'`]([^"'`\s]{1,160})["'`]|([A-Za-z_$][\w$]*))""",
    re.I,
)
_AXIOS_DEFAULTS_BASE_RE = re.compile(
    r"""axios\.defaults\.baseURL\s*=\s*(?:["'`]([^"'`\s]{1,160})["'`]|([A-Za-z_$][\w$]*))""",
    re.I,
)
_METHOD_HINT_RE = re.compile(r"""\b(?:method|type)\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']""", re.I)

# Webpack runtime chunk maps: {12: "a8f3c2"} + prefix/suffix templates.
_MAP_OBJECT_RE = re.compile(r"\{([^{}]{2,1800})\}", re.S)
_MAP_ENTRY_RE = re.compile(
    r"""(?:["']?([A-Za-z0-9_$.-]{1,40})["']?)\s*:\s*["']([^"'\n]{1,80})["']"""
)
_HASH_VALUE_RE = re.compile(r"^[0-9a-fA-F]{6,32}$")
_CHUNK_FILE_SUFFIX_RE = re.compile(r"""["'](\.(?:[A-Za-z0-9_-]+\.)*m?js)["']""")
_CHUNK_PREFIX_RE = re.compile(
    r"""["']((?:/)|(?:/?[A-Za-z0-9_.-][A-Za-z0-9_./-]{0,90}/))["']"""
)
_OBJECT_KEY_RE = re.compile(
    r"""(?<![A-Za-z0-9_$])["']?([A-Za-z_][A-Za-z0-9_-]{1,40})["']?\s*:"""
)
_IGNORED_JS_KEYS = {
    # NOTE: "redirect" is deliberately NOT ignored — CAS/SSO login endpoints
    # commonly use a payload field named `redirect` (and fetch option noise is
    # an acceptable trade-off for not missing that carrier).
    "method", "headers", "body", "credentials", "mode", "cache",
    "referrer", "signal", "timeout", "params", "data", "content-type", "accept",
    "authorization", "baseurl", "status", "ok", "json", "text", "then", "catch", "finally",
    "return", "const", "let", "var", "function", "async", "await", "true", "false",
    "null", "undefined", "type", "class", "style", "width", "height", "id",
}
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|mp4|mp3|webp|avif|js|mjs)(?:\?|$)",
    re.I,
)


@dataclass
class StaticDiscoveryResult:
    endpoints: list[ApiEndpoint] = field(default_factory=list)
    openapi_urls: list[str] = field(default_factory=list)
    graphql_urls: list[str] = field(default_factory=list)
    js_files_analyzed: list[str] = field(default_factory=list)
    analyzed_js_sources: dict[str, str] = field(default_factory=dict)
    workspace: FrontendWorkspace | None = None
    warnings: list[str] = field(default_factory=list)


def _same_origin(url: str, base_url: str) -> bool:
    u = urlsplit(url)
    b = urlsplit(base_url)
    return (
        u.scheme.lower() in {"http", "https"}
        and (u.scheme.lower(), u.netloc.lower()) == (b.scheme.lower(), b.netloc.lower())
    )


def _extract_inline_query_params(raw: str) -> list[str]:
    if "?" not in (raw or ""):
        return []
    qstr = raw.split("?", 1)[1].split("#", 1)[0]
    names: list[str] = []
    seen: set[str] = set()
    for k, _ in parse_qsl(qstr, keep_blank_values=True):
        clean = k.strip()
        if clean and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{0,40}", clean) and clean.lower() not in seen:
            seen.add(clean.lower())
            names.append(clean)
    return names


def _normalize_discovered_path(
    raw: str,
    base_url: str,
    *,
    context_url: str = "",
    allow_relative: bool = False,
) -> str | None:
    s = (raw or "").strip()
    if not s or s.startswith(("#", "data:", "blob:", "javascript:", "mailto:")):
        return None
    # Strip template literal expressions into path parameter placeholders: ${id} -> {id}
    s = re.sub(r"\$\{\s*([A-Za-z0-9_.-]+)\s*\}", r"{\1}", s)
    s = re.sub(r"\$\{[^}]+\}", "{param}", s)
    if re.match(r"^https?://", s, re.I):
        if not _same_origin(s, base_url):
            return None
        parts = urlsplit(s)
        s = parts.path or "/"
    elif not s.startswith("/"):
        if not allow_relative or s.startswith("//"):
            return None
        # Bare relative API path inside an explicit HTTP call (e.g. `fetch("api/export")`
        # or `$.post("fetch.php")` on a `/subapp/` deployment).
        path_only = s.split("?", 1)[0].split("#", 1)[0]
        looks_like_rel = (
            ("/" in path_only)
            or ("?" in s and "=" in s)
            or bool(
                re.search(r"\.(?:php|ashx|aspx|jsp|do|action|cgi|py|rb)$", path_only, re.I)
            )
        )
        if not looks_like_rel:
            return None
        anchor = context_url if (context_url and _same_origin(context_url, base_url)) else (base_url.rstrip("/") + "/")
        if not anchor.endswith("/") and not urlsplit(anchor).path.rsplit("/", 1)[-1].count("."):
            anchor = anchor.rstrip("/") + "/"
        joined = urljoin(anchor, s)
        if not _same_origin(joined, base_url):
            return None
        s = urlsplit(joined).path or "/"
    # Strip query fragment for endpoint path identity.
    s = s.split("?", 1)[0].split("#", 1)[0]
    if len(s) < 2 or len(s) > 180 or _STATIC_EXT_RE.search(s):
        return None
    if re.match(r"^/(?:application|text|image|audio|video|font|multipart|model)/", s, re.I):
        return None
    if "//" in s or " " in s or "\n" in s or "\r" in s:
        return None
    return s


_NEXT_FN_BOUNDARY_RE = re.compile(
    r"""(?:\bfunction\s*[A-Za-z0-9_$]*\s*\(|\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?(?:\([^()]{0,60}\)|[A-Za-z_$][\w$]*)\s*=>|[,;]\s*[A-Za-z_$][\w$]*\s*:\s*(?:async\s*)?(?:\([^()]{0,60}\)|[A-Za-z_$][\w$]*)\s*=>|\.\s*(?:then|catch|finally)\s*\()"""
)


def _local_call_window(
    source: str,
    start: int,
    end: int,
    *,
    max_back: int = 160,
    max_fwd: int = 380,
) -> tuple[str, str]:
    """Slice the enclosing function/statement around [start, end] without bleeding into neighbors.

    Minified single-line Webpack/Vite bundles pack dozens of API wrappers right
    next to each other (`a:function(t){...},b:function(t){...}` or arrow
    functions `a=t=>{...};b=t=>{...}`). Walking brace depth stops cleanly at
    the enclosing `{` / `}` and next function boundary.
    """
    n = len(source)
    back_lo = max(0, start - max_back)
    depth = 0
    in_quote: str | None = None
    back_pos = back_lo
    i = start - 1
    while i >= back_lo:
        ch = source[i]
        if in_quote:
            if ch == in_quote and (i == 0 or source[i - 1] != "\\"):
                in_quote = None
            i -= 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                back_pos = i + 1
                break
            depth -= 1
        elif depth == 0 and ch == ">" and i > back_lo and source[i - 1] == "=":
            back_pos = i + 1
            break
        i -= 1
    back = source[back_pos:start]
    prev_fns = list(re.finditer(r"\bfunction\s*[A-Za-z0-9_$]*\s*\([^()]{0,80}\)\s*\{?", back))
    if prev_fns:
        back = back[prev_fns[-1].end() :]

    fwd_hi = min(n, end + max_fwd)
    depth = 0
    in_quote = None
    fwd_pos = fwd_hi
    i = end
    while i < fwd_hi:
        ch = source[i]
        if in_quote:
            if ch == "\\" and i + 1 < fwd_hi:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            if depth == 0:
                fwd_pos = i
                break
            depth -= 1
        i += 1
    fwd = source[end:fwd_pos]
    bnd = _NEXT_FN_BOUNDARY_RE.search(fwd)
    if bnd:
        fwd = fwd[: bnd.start()]
    return back, fwd


def _extract_nearby_fields(
    source: str, start: int, end: int, extra_ignored: set[str] | None = None
) -> list[str]:
    back, fwd = _local_call_window(source, start, end, max_back=160, max_fwd=380)
    window = back + source[start:end] + fwd
    ignored = set(extra_ignored or ())
    found: list[str] = []
    seen: set[str] = set()
    for m in _OBJECT_KEY_RE.finditer(window):
        key = m.group(1)
        low = key.lower()
        if low in _IGNORED_JS_KEYS or low in ignored or low in seen:
            continue
        seen.add(low)
        found.append(key)
        if len(found) >= 12:
            break
    return found


def _infer_method_from_window(source: str, start: int, end: int, default: str = "GET") -> str:
    back, fwd = _local_call_window(source, start, end, max_back=80, max_fwd=260)
    window = back + source[start:end] + fwd
    m = _METHOD_HINT_RE.search(window)
    if m:
        return m.group(1).upper()
    calls = [cm.group(1).upper() for cm in _WINDOW_METHOD_CALL_RE.finditer(fwd)]
    if calls:
        # Inside the same single-function call window, prefer an explicit write
        # call (e.g. `r.a.post(e, ...)` even if `params.get("k")` preceded it).
        for meth in calls:
            if meth in {"POST", "PUT", "PATCH", "DELETE"}:
                return meth
        return calls[0]
    if (
        "JSON.stringify" in window
        or "body:" in window
        or "data:" in window
        or _FORM_ENCODE_HINT_RE.search(fwd)
    ):
        return "POST"
    return default


def _infer_content_type_from_window(source: str, start: int, end: int) -> str:
    """Infer JSON vs x-www-form-urlencoded from the local call/encoding context."""
    back, fwd = _local_call_window(source, start, end, max_back=80, max_fwd=260)
    window = back + source[start:end] + fwd
    if _FORM_ENCODE_HINT_RE.search(window) and "JSON.stringify" not in fwd:
        return "application/x-www-form-urlencoded"
    return "application/json"


def _normalize_base_prefix(raw: str, base_url: str) -> str:
    v = (raw or "").strip()
    if not v:
        return ""
    v = v.split("?", 1)[0].split("#", 1)[0]
    if re.match(r"^https?://", v, re.I):
        if not _same_origin(v, base_url):
            return ""
        v = urlsplit(v).path or ""
    if not v.startswith("/"):
        v = "/" + v.lstrip("./")
    v = v.rstrip("/")
    if not v or v == "/" or len(v) > 120 or " " in v:
        return ""
    return v


def _apply_base_prefix(raw_path: str, prefix: str) -> str:
    if not prefix:
        return raw_path
    if re.match(r"^https?://", raw_path, re.I):
        return raw_path
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path.lstrip("./")
    p = prefix.rstrip("/")
    if not p:
        return raw_path
    if raw_path == p or raw_path.startswith(p + "/"):
        return raw_path
    return p + raw_path


def _collect_base_context(
    js_source: str, base_url: str
) -> tuple[dict[str, str], dict[str, str], dict[str, str], str]:
    """Collect string consts, base vars, axios.create({baseURL}) clients and global axios base."""
    string_consts: dict[str, str] = {}
    for m in _STRING_CONST_RE.finditer(js_source):
        name, val = m.group(1), m.group(2).strip()
        if not val or len(val) > 160:
            continue
        if val.startswith(("/", "./")) or re.match(r"^https?://", val, re.I):
            string_consts[name] = val

    def _is_plausible_base_prefix(prefix: str, *, strict_short: bool) -> bool:
        segs = [s for s in prefix.strip("/").split("/") if s]
        if not segs:
            return False
        if not strict_short:
            return len(segs) <= 3
        # Short minified locals like `var e = "/api/sso/casLogin"` are
        # route literals, NOT reusable API base prefixes. Only accept short-var
        # prefixes of 1-2 segments (e.g. `/api`, `/api/v1`) or ending in an API
        # version/prefix token.
        if len(segs) <= 2:
            return True
        return len(segs) == 3 and bool(re.fullmatch(r"(?:api|v[0-9]+|rest|gateway|bff)", segs[-1], re.I))

    base_vars: dict[str, str] = {}
    for m in _BASE_URL_VAR_RE.finditer(js_source):
        base_vars[m.group(1)] = m.group(2).rstrip("/")
    for m in _COMMA_BASE_ASSIGN_RE.finditer(js_source):
        name = m.group(1)
        prefix = _normalize_base_prefix(m.group(2), base_url)
        if prefix and not _STATIC_EXT_RE.search(prefix) and _is_plausible_base_prefix(prefix, strict_short=len(name) <= 3):
            base_vars.setdefault(name, prefix)
    for m in _API_PREFIX_ASSIGN_RE.finditer(js_source):
        name = m.group(1)
        low = name.lower()
        # Only treat short minified names (d/x) with <=2 segments or API-ish
        # names (apiBase/prefix/apiUrl) as base variables. Route constants like
        # `casValidate = "/api/cas/validate"` or `e = "/api/sso/casLogin"`
        # must stay regular endpoint literals.
        is_short = len(name) <= 3
        is_api_named = any(k in low for k in ("api", "base", "prefix", "root", "gateway", "bff"))
        prefix = _normalize_base_prefix(m.group(2), base_url)
        if (
            (is_short or is_api_named)
            and prefix
            and not _STATIC_EXT_RE.search(prefix)
            and _is_plausible_base_prefix(prefix, strict_short=is_short and not is_api_named)
        ):
            base_vars.setdefault(name, prefix)
    for name, val in string_consts.items():
        low = name.lower()
        if (
            "baseurl" in low
            or "base_api" in low
            or "api_base" in low
            or low in {"api", "apiurl", "apibase", "base", "prefix"}
        ):
            base_vars.setdefault(name, val.rstrip("/"))

    client_bases: dict[str, str] = {}
    for m in _AXIOS_CREATE_RE.finditer(js_source):
        name, cfg = m.group(1), m.group(2)
        bm = _BASEURL_PROP_RE.search(cfg)
        if not bm:
            continue
        var_name = bm.group(2) or ""
        raw = bm.group(1) or string_consts.get(var_name) or base_vars.get(var_name) or ""
        prefix = _normalize_base_prefix(raw, base_url)
        if prefix:
            client_bases[name] = prefix

    axios_base = ""
    dm = _AXIOS_DEFAULTS_BASE_RE.search(js_source)
    if dm:
        var_name = dm.group(2) or ""
        raw = dm.group(1) or string_consts.get(var_name) or base_vars.get(var_name) or ""
        axios_base = _normalize_base_prefix(raw, base_url)
    return string_consts, base_vars, client_bases, axios_base


def _receiver_base(
    receiver: str, client_bases: dict[str, str], axios_base: str, base_vars: dict[str, str]
) -> str:
    if receiver in client_bases:
        return client_bases[receiver]
    if receiver.lower().endswith("axios"):
        return axios_base
    if receiver in base_vars:
        return base_vars[receiver]
    return ""


def _looks_like_http_client_name(name: str) -> bool:
    low = name.lower()
    if low in {"axios", "request", "http", "api", "service", "client", "instance", "req", "ajax"}:
        return True
    return bool(re.search(r"(?:client|service|request|http|api|axios)$", low))


def _extract_mapped_chunk_refs(js_source: str, base_url: str, limit: int = 160) -> list[str]:
    """Build lazy-chunk URLs from Webpack runtime maps (id -> hash/name) + templates.

    Handles patterns such as `"/assets/" + ({12:"a8f3c2"}[e] || e) + ".js"` and
    named-chunk runtimes where `{id:"vendors"}` and `{id:"a8f3c2"}` appear near
    the same prefix/suffix template. Only same-origin candidates are returned,
    prioritizing exact file maps and paired `name.hash.suffix` chunks ahead of
    broader fallbacks so large Webpack apps do not exhaust the fetch queue with
    404 guesses.
    """
    primary_refs: list[str] = []
    secondary_refs: list[str] = []
    fallback_refs: list[str] = []

    def add(bucket: list[str], rel: str) -> None:
        rel = (rel or "").strip()
        if not rel or len(rel) > 220 or any(ch in rel for ch in (" ", "\n", "\r", "\\")):
            return
        resolved = urljoin(base_url.rstrip("/") + "/", rel)
        if not _same_origin(resolved, base_url) or is_noise_js_url(resolved):
            return
        bucket.append(resolved)

    # Name tables are separate objects in webpack named-chunk runtimes; collect
    # them first so a hash table can pair with the closest name table nearby.
    name_tables: list[tuple[int, dict[str, str]]] = []
    for nm in _MAP_OBJECT_RE.finditer(js_source):
        entries = [(m.group(1), m.group(2)) for m in _MAP_ENTRY_RE.finditer(nm.group(1))]
        if len(entries) < 2:
            continue
        table = {
            k: v
            for k, v in entries
            if not _HASH_VALUE_RE.match(v)
            and re.fullmatch(r"[A-Za-z0-9_$@.-]{1,48}", v)
            and not v.endswith((".js", ".mjs"))
        }
        if table:
            name_tables.append((nm.start(), table))

    paired_name_table_starts: set[int] = set()
    pending_name_maps: list[tuple[int, str, str, dict[str, str]]] = []

    for obj in _MAP_OBJECT_RE.finditer(js_source):
        body = obj.group(1)
        if ":" not in body or ('"' not in body and "'" not in body):
            continue
        entries = [(m.group(1), m.group(2)) for m in _MAP_ENTRY_RE.finditer(body)]
        if not entries:
            continue
        hash_map = {k: v for k, v in entries if _HASH_VALUE_RE.match(v)}
        name_map = {
            k: v
            for k, v in entries
            if not _HASH_VALUE_RE.match(v)
            and re.fullmatch(r"[A-Za-z0-9_$@.-]{1,48}", v)
            and not v.endswith((".js", ".mjs"))
        }
        file_map = {
            k: v for k, v in entries if v.endswith((".js", ".mjs")) and "/" not in v and " " not in v
        }
        # Single-entry hash/file maps are common in small runtimes; single-entry
        # name maps are too ambiguous and are skipped unless paired with a hash map.
        if not hash_map and not file_map and len(name_map) < 2:
            continue

        wstart = max(0, obj.start() - 520)
        wend = min(len(js_source), obj.end() + 520)
        window = js_source[wstart:wend]
        suffix_candidates: list[tuple[int, str]] = []
        for sm in _CHUNK_FILE_SUFFIX_RE.finditer(window):
            dist = abs((wstart + sm.start()) - obj.end())
            suffix_candidates.append((-dist, sm.group(1)))
        # Require an explicit .js/.chunk.js/.mjs template nearby unless the map
        # itself already holds .js filenames; avoids turning CSS hex color maps
        # near "/" into bogus chunk guesses.
        if not suffix_candidates and not file_map:
            continue

        prefix_candidates: list[tuple[int, str]] = []
        for pm in _CHUNK_PREFIX_RE.finditer(window):
            val = pm.group(1)
            if "//" in val or val.startswith("http"):
                continue
            dist = abs((wstart + pm.start()) - obj.end())
            low = val.lower()
            score = -dist
            if any(k in low for k in ("static", "assets", "chunk", "dist", "build", "/js")):
                score += 450
            if val.count("/") >= 2:
                score += 120
            if val == "/":
                score -= 150
            prefix_candidates.append((score, val))
        if not prefix_candidates:
            continue

        prefix = max(prefix_candidates, key=lambda x: x[0])[1]
        suffix = max(suffix_candidates, key=lambda x: x[0])[1] if suffix_candidates else ".js"

        for v in file_map.values():
            add(primary_refs, prefix + v)
        if hash_map:
            paired_any = False
            for k, h in hash_map.items():
                if k in name_map:
                    add(primary_refs, f"{prefix}{name_map[k]}.{h}{suffix}")
                    paired_any = True
            for nstart, ntable in name_tables:
                if nstart == obj.start() or abs(nstart - obj.start()) > 1500:
                    continue
                matched_keys = [k for k in ntable if k in hash_map]
                if matched_keys:
                    paired_name_table_starts.add(nstart)
                    paired_any = True
                    for k in matched_keys:
                        add(primary_refs, f"{prefix}{ntable[k]}.{hash_map[k]}{suffix}")
            target_bucket = secondary_refs if paired_any else primary_refs
            for k, h in hash_map.items():
                add(target_bucket, f"{prefix}{h}{suffix}")
                add(target_bucket, f"{prefix}{k}.{h}{suffix}")
        elif name_map:
            pending_name_maps.append((obj.start(), prefix, suffix, name_map))

    for obj_start, prefix, suffix, nmap in pending_name_maps:
        if obj_start in paired_name_table_starts:
            continue
        for k, name in nmap.items():
            add(fallback_refs, f"{prefix}{name}{suffix}")
            add(fallback_refs, f"{prefix}{k}{suffix}")

    refs: list[str] = []
    seen: set[str] = set()
    for bucket in (primary_refs, secondary_refs, fallback_refs):
        for url in bucket:
            if url not in seen:
                seen.add(url)
                refs.append(url)
                if len(refs) >= limit:
                    return refs
    return refs


def extract_endpoints_from_js(
    js_source: str,
    *,
    base_url: str,
    source_label: str = "js",
    context_url: str = "",
) -> tuple[list[ApiEndpoint], list[str]]:
    """Extract candidate API endpoints, inferred methods/fields, and referenced chunk URLs."""
    if not js_source:
        return [], []

    # Discover referenced async chunks for recursive same-origin fetching.
    chunk_refs: list[str] = []
    seen_chunks: set[str] = set()

    def add_chunk(resolved: str) -> None:
        if _same_origin(resolved, base_url) and not is_noise_js_url(resolved) and resolved not in seen_chunks:
            seen_chunks.add(resolved)
            chunk_refs.append(resolved)

    for pat in (_JS_CHUNK_REF_RE, _VITE_PRELOAD_RE, _RELATIVE_JS_REF_RE):
        for m in pat.finditer(js_source):
            add_chunk(urljoin(base_url.rstrip("/") + "/", m.group(1).strip()))
    for mapped in _extract_mapped_chunk_refs(js_source, base_url):
        add_chunk(mapped)

    # Resolve baseURL context: plain vars, axios.create({baseURL}) clients, axios.defaults.baseURL.
    _, base_vars, client_bases, axios_base = _collect_base_context(js_source, base_url)

    # Aggregate (method, path) -> fields & snippet context.
    agg: dict[tuple[str, str], dict[str, Any]] = {}

    def record(
        method: str,
        raw_path: str,
        pos_start: int,
        pos_end: int,
        confidence_hint: str,
        extra_ignored: set[str] | None = None,
        allow_relative: bool = False,
    ) -> None:
        inline_q = _extract_inline_query_params(raw_path)
        norm = _normalize_discovered_path(
            raw_path, base_url, context_url=context_url, allow_relative=allow_relative
        )
        if not norm:
            return
        fields = _extract_nearby_fields(
            js_source, pos_start, pos_end, extra_ignored=extra_ignored
        )
        m_up = method.upper()
        inferred_ct = (
            _infer_content_type_from_window(js_source, pos_start, pos_end)
            if m_up in {"POST", "PUT", "PATCH"}
            else None
        )
        key = (m_up, norm)
        entry = agg.setdefault(
            key,
            {
                "fields": [],
                "seen_fields": set(),
                "query_fields": [],
                "seen_query_fields": set(),
                "hints": set(),
                "content_type": inferred_ct,
            },
        )
        entry["hints"].add(confidence_hint)
        if inferred_ct == "application/x-www-form-urlencoded":
            entry["content_type"] = inferred_ct
        elif not entry.get("content_type") and inferred_ct:
            entry["content_type"] = inferred_ct
        for qf in inline_q:
            if qf.lower() not in entry["seen_query_fields"]:
                entry["seen_query_fields"].add(qf.lower())
                entry["query_fields"].append(qf)
        for f in fields:
            if f.lower() not in entry["seen_fields"]:
                entry["seen_fields"].add(f.lower())
                entry["fields"].append(f)

    def resolve_var_concat(var_name: str, suffix_path: str, receiver: str = "") -> str:
        short_var = var_name.split(".")[-1]
        prefix = base_vars.get(var_name) or base_vars.get(short_var) or ""
        if prefix:
            return prefix + suffix_path
        receiver_prefix = (
            _receiver_base(receiver, client_bases, axios_base, base_vars) if receiver else ""
        )
        if receiver_prefix:
            return _apply_base_prefix(suffix_path, receiver_prefix)
        return suffix_path

    # 1. fetch(...) calls
    for m in _FETCH_CALL_RE.finditer(js_source):
        direct, var_name, suffix_path = m.group(1), m.group(2), m.group(3)
        if direct:
            raw_p = direct
        elif var_name and suffix_path:
            raw_p = resolve_var_concat(var_name, suffix_path)
        else:
            continue
        method = _infer_method_from_window(js_source, m.start(), m.end(), default="GET")
        record(method, raw_p, m.start(), m.end(), "js_fetch", allow_relative=bool(direct))

    # 2. Any client.method("/path") call (axios instances, custom http wrappers, $http, $.get/post...).
    for m in _CLIENT_METHOD_RE.finditer(js_source):
        receiver = m.group(1)
        receiver_root = receiver.split(".")[0]
        method = m.group(2).upper()
        direct, var_name, suffix_path = m.group(3), m.group(4), m.group(5)
        if direct:
            receiver_prefix = _receiver_base(receiver_root, client_bases, axios_base, base_vars)
            raw_p = _apply_base_prefix(direct, receiver_prefix)
        elif var_name and suffix_path:
            raw_p = resolve_var_concat(var_name, suffix_path, receiver_root)
        else:
            continue
        is_known_http_client = (
            receiver_root in client_bases
            or receiver_root in base_vars
            or _looks_like_http_client_name(receiver_root)
            or receiver_root.lower() in {"$http", "httpclient", "apiclient", "$", "jquery"}
        )
        # Avoid capturing Map.get("/zh-CN") / cache.delete("/tab/1") noise from
        # non-HTTP receivers unless the path itself clearly looks like an API URL.
        if not is_known_http_client and method in {"GET", "DELETE"}:
            if not (
                re.match(r"^https?://", raw_p, re.I)
                or _LITERAL_API_PATH_RE.fullmatch(f'"{raw_p.split("?", 1)[0]}"')
            ):
                continue
        hint = "js_client" if is_known_http_client else "js_method"
        record(method, raw_p, m.start(), m.end(), hint, allow_relative=bool(direct and is_known_http_client))

    # 3. Bare custom wrapper calls: post("/api/...", data) / post(base + "/path", data).
    for m in _GENERIC_METHOD_CALL_RE.finditer(js_source):
        method = m.group(1).upper()
        direct, var_name, suffix_path = m.group(2), m.group(3), m.group(4)
        if direct:
            raw_p = direct
        elif var_name and suffix_path:
            raw_p = resolve_var_concat(var_name, suffix_path)
        else:
            continue
        record(method, raw_p, m.start(), m.end(), "js_wrapper", allow_relative=bool(direct))

    # 4. Config-object calls: request({ url: "/...", method: "post", data: {...} }).
    for m in _CLIENT_OBJECT_CALL_RE.finditer(js_source):
        receiver = m.group(1)
        receiver_root = receiver.split(".")[0]
        if not (_looks_like_http_client_name(receiver_root) or receiver_root in client_bases or receiver_root in {"$", "jQuery"}):
            continue
        direct, var_name, suffix_path = m.group(2), m.group(3), m.group(4)
        if direct:
            raw_p = direct
        elif var_name and suffix_path:
            raw_p = resolve_var_concat(var_name, suffix_path, receiver_root)
        else:
            continue
        if direct:
            receiver_prefix = _receiver_base(receiver_root, client_bases, axios_base, base_vars)
            raw_p = _apply_base_prefix(raw_p, receiver_prefix)
        method = _infer_method_from_window(js_source, m.start(), m.end(), default="GET")
        # The `url` key belongs to the HTTP config, not to the request body.
        record(method, raw_p, m.start(), m.end(), "js_object", extra_ignored={"url"}, allow_relative=bool(direct))

    # 4b. jQuery $.ajax({ url: "...", ... })
    for m in _JQUERY_AJAX_RE.finditer(js_source):
        raw_p = m.group(1)
        method = _infer_method_from_window(js_source, m.start(), m.end(), default="GET")
        record(method, raw_p, m.start(), m.end(), "js_jquery_ajax", extra_ignored={"url"}, allow_relative=True)
    # 4c. Concatenated jQuery URL: url: "/api/baskets/" + basket
    for m in _JQUERY_AJAX_CONCAT_RE.finditer(js_source):
        raw_p = m.group(1) + "{" + m.group(2) + "}" + (m.group(3) or "")
        method = _infer_method_from_window(js_source, m.start(), m.end(), default="GET")
        record(method, raw_p, m.start(), m.end(), "js_jquery_ajax", extra_ignored={"url"}, allow_relative=True)

    # 5. XHR open calls
    for m in _XHR_OPEN_RE.finditer(js_source):
        record(m.group(1).upper(), m.group(2), m.start(), m.end(), "js_xhr", allow_relative=True)

    # 5b. Minified `<baseVar> + "/subpath"` concatenations (e.g. `var e = d + "/sso/casLogin"`
    # followed by `r.a.post(e, c.a.stringify(a))` where `d = (..., "/api")`).
    used_base_prefixes: set[str] = set()
    if base_vars:
        for m in _BASE_CONCAT_RE.finditer(js_source):
            var_name, suffix_path = m.group(1), m.group(2)
            prefix = base_vars.get(var_name)
            if not prefix:
                continue
            used_base_prefixes.add(prefix.rstrip("/"))
            combined = _apply_base_prefix(suffix_path, prefix)
            norm = _normalize_discovered_path(combined, base_url)
            if not norm:
                continue
            default_post = bool(
                re.search(
                    r"(?:login|logout|sign[-_]?in|sign[-_]?on|auth|cas|sso|saml|oauth|oidc|callback|redirect|"
                    r"token|session|webhook|import|export|avatar|upload|render|create|save|test|ping|"
                    r"notify|send|submit)",
                    norm,
                    re.I,
                )
            )
            method = _infer_method_from_window(
                js_source, m.start(), m.end(), default="POST" if default_post else "GET"
            )
            record(method, norm, m.start(), m.end(), "js_concat")

    # 6. Literal API paths not already seen with a method
    seen_paths = {p for _, p in agg}
    base_prefix_values = {
        v.rstrip("/")
        for v in base_vars.values()
        if v.startswith("/") and (v.rstrip("/") in used_base_prefixes or len([s for s in v.strip("/").split("/") if s]) <= 2)
    }
    base_prefix_values.update(v.rstrip("/") for v in client_bases.values() if v)
    if axios_base:
        base_prefix_values.add(axios_base.rstrip("/"))
    for m in _LITERAL_API_PATH_RE.finditer(js_source):
        norm = _normalize_discovered_path(m.group(1), base_url)
        if not norm or norm in seen_paths or norm in base_prefix_values:
            continue
        default_post = bool(
            re.search(
                r"(?:login|logout|sign[-_]?in|sign[-_]?on|auth|cas|sso|saml|oauth|oidc|callback|redirect|"
                r"token|session|webhook|import|export|avatar|upload|render|create|save|test|ping|"
                r"notify|send|submit)",
                norm,
                re.I,
            )
        )
        method = _infer_method_from_window(
            js_source, m.start(), m.end(), default="POST" if default_post else "GET"
        )
        record(method, norm, m.start(), m.end(), "js_literal")
        seen_paths.add(norm)

    endpoints: list[ApiEndpoint] = []
    for (method, path), info in sorted(agg.items()):
        params: list[ParamSpec] = []
        body_skeleton: dict[str, Any] | None = None
        query_example: dict[str, str] = {}
        seen_q: set[str] = set()
        for qname in info.get("query_fields") or []:
            ql = qname.lower()
            if ql in seen_q:
                continue
            seen_q.add(ql)
            query_example[qname] = "sample"
            params.append(
                ParamSpec(
                    name=qname,
                    location="query",
                    path=qname,
                    type="string",
                    description=f"query param inferred from {source_label}",
                )
            )
        req_ct: str | None = None
        if method in {"POST", "PUT", "PATCH"}:
            req_ct = info.get("content_type") or "application/json"
            param_loc = "body_form" if "urlencoded" in req_ct.lower() else "body_json"
            body_skeleton = {}
            for fname in info["fields"]:
                body_skeleton[fname] = ""
                params.append(
                    ParamSpec(
                        name=fname,
                        location=param_loc,  # type: ignore[arg-type]
                        path=fname,
                        type="string",
                        description=f"inferred from {source_label}",
                    )
                )
        else:
            for fname in info["fields"]:
                if fname.lower() in seen_q:
                    continue
                seen_q.add(fname.lower())
                query_example[fname] = "sample"
                params.append(
                    ParamSpec(
                        name=fname,
                        location="query",
                        path=fname,
                        type="string",
                        description=f"inferred from {source_label}",
                    )
                )
        endpoints.append(
            ApiEndpoint(
                id=f"{method} {path}",
                method=method,
                path=path,
                summary=f"Discovered from {source_label} ({','.join(sorted(info['hints']))})",
                description=f"Static JS extraction from {source_label}",
                parameters=params,
                request_content_type=req_ct,
                body_skeleton=body_skeleton if body_skeleton else None,
                query_example=query_example,
                tags=["discovered:static_js"],
            )
        )
    return endpoints, chunk_refs


def _parse_graphql_introspection(data: dict[str, Any], path: str) -> list[ApiEndpoint]:
    schema = (data.get("data") or {}).get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict):
        return []
    root_names = {
        str((schema.get("queryType") or {}).get("name") or ""),
        str((schema.get("mutationType") or {}).get("name") or ""),
    }
    root_names.discard("")
    endpoints: list[ApiEndpoint] = []
    for t in schema.get("types") or []:
        if not isinstance(t, dict) or t.get("name") not in root_names:
            continue
        op_kind = "mutation" if t.get("name") == (schema.get("mutationType") or {}).get("name") else "query"
        for field_def in t.get("fields") or []:
            if not isinstance(field_def, dict):
                continue
            fname = str(field_def.get("name") or "").strip()
            if not fname:
                continue
            args = field_def.get("args") or []
            if not args:
                continue
            variables: dict[str, Any] = {}
            params: list[ParamSpec] = []
            var_decls: list[str] = []
            call_args: list[str] = []
            for a in args:
                if not isinstance(a, dict) or not a.get("name"):
                    continue
                aname = str(a["name"])
                variables[aname] = ""
                var_decls.append(f"${aname}: String")
                call_args.append(f"{aname}: ${aname}")
                params.append(
                    ParamSpec(
                        name=aname,
                        location="body_json",
                        path=f"variables.{aname}",
                        type="string",
                        description=str(a.get("description") or f"GraphQL {op_kind} {fname} arg"),
                    )
                )
            gql_query = f"{op_kind} ({', '.join(var_decls)}) {{ {fname}({', '.join(call_args)}) }}"
            endpoints.append(
                ApiEndpoint(
                    id=f"POST {path}#{fname}",
                    method="POST",
                    path=path,
                    operation_id=fname,
                    summary=f"GraphQL {op_kind} {fname}",
                    description=str(field_def.get("description") or ""),
                    parameters=params,
                    request_content_type="application/json",
                    body_skeleton={"query": gql_query, "variables": variables},
                    tags=["discovered:graphql"],
                )
            )
    return endpoints


_VENDOR_BUNDLE_RE = re.compile(
    r"""(?:^|[/._-])(?:vendor|vendors|chunk-vendors|polyfill|polyfills|manifest|runtime|"""
    r"""element-ui|element-plus|antd|ant-design|lodash|jquery|moment|dayjs|echarts|"""
    r"""core-js|babel|vue(?:\.runtime)?|react-dom|codemirror|tinymce|ckeditor|pdf\.worker)(?:[/._-]|$)""",
    re.I,
)
# Tier 1: strong business outbound/SSRF semantics (not generic library helpers like URLSearchParams).
_LLM_JS_STRONG_SIGNAL_RE = re.compile(
    r"""validateurl|caslogin|servicevalidate|webhook|callbackurl|redirecturl|returnurl|targeturl|"""
    r"""imageurl|avatarurl|strurl|serviceurl|unfurl|oembed|logonsso|wxconfig|importuser|"""
    r"""avatar_source|callback_url|redirect_uri|relaystate|preview_url|remote_url|fetch_url|export_url""",
    re.I,
)
# Tier 2: follow referenced payload/form objects (e.g. `post("/api/...", this.loginForm)`
# or `r.a.post(e, qs.stringify(this.loginForm))`).
_LLM_PAYLOAD_VAR_RE = re.compile(
    r"""(?:\.|(?<![.\w$]))(?:post|put|patch)\s*\(\s*[^,()]{1,120},\s*(?:[A-Za-z0-9_$.]+\.stringify\s*\(\s*)?(?:this\.)?([A-Za-z_$][A-Za-z0-9_$]{3,40})\b""",
    re.I,
)
_LLM_PAYLOAD_SKIP_VARS = {
    "json", "formdata", "null", "true", "false", "undefined", "window", "document",
    "object", "array", "string", "number", "axios", "fetch", "config", "options",
}
# Tier 3: general API calls, base-concat calls & form encoding in app bundles.
_LLM_JS_MED_SIGNAL_RE = re.compile(
    r"""/(?:api|home|v[0-9]+|proxy|import|export|avatar|webhook|callback|unfurl|preview|render|sso|cas|oauth)/[A-Za-z0-9_./-]{2,80}|"""
    r"""(?<!JSON)\.stringify\s*\(|URLSearchParams|x-www-form-urlencoded|"""
    r"""\.(?:post|put|patch)\s*\([^()]{1,120}|axios\.create|baseURL""",
    re.I,
)
_LLM_JS_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,60}$")
_GROUNDING_GENERIC_SEGS = {
    "api", "v1", "v2", "v3", "v4", "rest", "home", "web", "app", "public", "private", "internal",
}
_GROUNDING_GENERIC_VERBS = {
    "test", "ping", "check", "verify", "validate", "run", "send", "create", "save", "update", "delete", "get", "list",
}

JS_STATIC_LLM_SYSTEM = """你是前端 JS 打包源码静态分析与 SSRF 攻击面专家。你会收到从授权目标站点提取的同源业务 JS 片段（可能经过 Webpack/Vite/Terser 压缩，例如 d=(...,"/api")、var e=d+"/home/...", a={validateurl:t}, r.a.post(e, c.a.stringify(a))，也可能包含引用的表单对象定义如 loginForm:{...}）。
请像人类代码审计员一样通读这些片段，还原所有**真实在片段里出现**且可能接收 URL、回调地址、CAS/SSO 校验地址、跳转地址、图片/文档/导入/导出/预览链接的后端 API 端点。
严格要求：
1. 还原完整相对路径（如果片段里有前缀变量如 d="/api" 或 axios baseURL，必须拼接成 "/api/..."）；禁止编造未出现在片段里的路径或域名。
2. 准确判断请求编码：若调用处出现 qs.stringify / c.a.stringify / URLSearchParams / x-www-form-urlencoded，则 content_type 填 "application/x-www-form-urlencoded"，否则填 "application/json"。
3. 若调用处传的是表单变量（如 this.loginForm / formData），请对照同批片段里的对象定义提取真实字段名；只提取确实在片段中出现的参数名（body_fields / query_fields），不要编造。
4. 留意调用方传入的 URL 模板或业务语境（例如 `p3/serviceValidate?ticket=...&service=...`），简短写进 reason，便于下游动态验证。
只输出严格 JSON：
{"endpoints":[{"method":"POST","path":"/api/...","content_type":"application/x-www-form-urlencoded","body_fields":["validateurl"],"query_fields":[],"reason":"简短说明（可含观察到的 URL 形态）"}]}
最多返回 25 条，优先保留含 URL/校验/回调/导入/导出/预览/CAS/SSO 语义的端点。"""


def _is_vendor_js(label: str, src: str = "") -> bool:
    return is_vendor_js_asset(label, src)


def _order_sources_app_first(
    analyzed_sources: list[tuple[str, str]],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    app_sources: list[tuple[str, str]] = []
    vendor_sources: list[tuple[str, str]] = []
    for label, src in analyzed_sources:
        if not src:
            continue
        if _is_vendor_js(label, src):
            vendor_sources.append((label, src))
        else:
            app_sources.append((label, src))
    return app_sources, vendor_sources


def _collect_llm_js_snippets(
    analyzed_sources: list[tuple[str, str]],
    *,
    max_snippets: int = 28,
    max_total_chars: int = 18000,
) -> list[dict[str, str]]:
    """Collect app-first, vendor-safe, non-overlapping high-signal windows from JS bundles."""
    app_sources, vendor_sources = _order_sources_app_first(analyzed_sources)
    ordered_all = app_sources + vendor_sources
    snippets: list[dict[str, str]] = []
    total_chars = 0
    per_file_intervals: dict[str, list[tuple[int, int]]] = {}
    per_file_counts: dict[str, int] = {}

    def try_add(
        label: str,
        src: str,
        s: int,
        e: int,
        *,
        tier: str,
        file_cap: int | None = None,
    ) -> bool:
        nonlocal total_chars
        if len(snippets) >= max_snippets or total_chars >= max_total_chars:
            return False
        if file_cap is not None and per_file_counts.get(label, 0) >= file_cap:
            return False
        s = max(0, s)
        e = min(len(src), e)
        taken = per_file_intervals.setdefault(label, [])
        if any(not (e <= a or s >= b) for a, b in taken):
            return False
        chunk = src[s:e].strip()
        if not chunk:
            return False
        remain = max_total_chars - total_chars
        if len(chunk) > remain:
            if remain < 80:
                return False
            chunk = chunk[:remain]
        taken.append((s, e))
        per_file_counts[label] = per_file_counts.get(label, 0) + 1
        snippets.append({"file": label, "tier": tier, "snippet": chunk})
        total_chars += len(chunk)
        return True

    # Tier 0: API prefix / axios baseURL declarations (app bundles first, up to 5 total).
    base_added = 0
    for label, src in ordered_all:
        if base_added >= 5:
            break
        for pat in (_COMMA_BASE_ASSIGN_RE, _API_PREFIX_ASSIGN_RE, _AXIOS_CREATE_RE, _AXIOS_DEFAULTS_BASE_RE):
            for m in pat.finditer(src):
                if try_add(label, src, m.start() - 40, m.end() + 140, tier="base"):
                    base_added += 1
                if base_added >= 5:
                    break
            if base_added >= 5:
                break

    # Tier 1: strong business SSRF/CAS/webhook/URL-field signals in APP bundles first
    # (never starved by axios/qs internals inside vendor.js).
    app_file_cap = max(8, max_snippets // max(1, len(app_sources))) if len(app_sources) > 1 else max_snippets
    for label, src in app_sources:
        if len(snippets) >= max_snippets or total_chars >= max_total_chars:
            break
        for m in _LLM_JS_STRONG_SIGNAL_RE.finditer(src):
            try_add(label, src, m.start() - 200, m.end() + 340, tier="strong", file_cap=app_file_cap)
            if len(snippets) >= max_snippets or total_chars >= max_total_chars:
                break

    # Tier 2: referenced payload/form object definitions in APP bundles
    # (recovers `post("/api/...", this.loginForm)` when fields live in `data(){return{loginForm:{...}}}`).
    sym_added = 0
    for label, src in app_sources:
        if sym_added >= 6 or len(snippets) >= max_snippets or total_chars >= max_total_chars:
            break
        seen_vars: set[str] = set()
        for pm in _LLM_PAYLOAD_VAR_RE.finditer(src):
            var_name = pm.group(1)
            if var_name.lower() in _LLM_PAYLOAD_SKIP_VARS or var_name in seen_vars:
                continue
            seen_vars.add(var_name)
            def_re = re.compile(
                rf"""(?<![A-Za-z0-9_$]){re.escape(var_name)}\s*[:=]\s*\{{[^{{}}]{{4,380}}\}}"""
            )
            dm = def_re.search(src)
            if dm and try_add(label, src, dm.start() - 40, dm.end() + 60, tier=f"symbol:{var_name}"):
                sym_added += 1
            if sym_added >= 6:
                break

    # Tier 3: general API calls, base-concat routes & form encoding in APP bundles.
    for label, src in app_sources:
        if len(snippets) >= max_snippets or total_chars >= max_total_chars:
            break
        for m in _LLM_JS_MED_SIGNAL_RE.finditer(src):
            try_add(label, src, m.start() - 180, m.end() + 280, tier="api")
            if len(snippets) >= max_snippets or total_chars >= max_total_chars:
                break

    # Tier 4 (fallback only): if app bundles left spare budget (or all bundles were
    # named generically), scan vendor bundles ONLY for strong business signals or
    # explicit API paths, strictly capped so library boilerplate never floods the prompt.
    if vendor_sources and len(snippets) < max_snippets and total_chars < max_total_chars:
        vendor_cap = max(2, min(4, max_snippets - len(snippets)))
        for label, src in vendor_sources:
            if len(snippets) >= max_snippets or total_chars >= max_total_chars:
                break
            for m in _LLM_JS_STRONG_SIGNAL_RE.finditer(src):
                try_add(label, src, m.start() - 160, m.end() + 260, tier="vendor_strong", file_cap=vendor_cap)
                if len(snippets) >= max_snippets or total_chars >= max_total_chars:
                    break

    return snippets


def _is_path_grounded_in_snippets(norm_path: str, snippet_blob: str) -> bool:
    """Verify the LLM-proposed path is anchored to real literal segment(s) in shown snippets."""
    raw_segs = [s.strip() for s in norm_path.strip("/").split("/") if s.strip()]
    literal_segs = [
        s.lower()
        for s in raw_segs
        if not (s.startswith("{") and s.endswith("}")) and not s.startswith(":")
    ]
    if not literal_segs:
        return False
    meaningful = [
        s for s in literal_segs
        if s not in _GROUNDING_GENERIC_SEGS and len(s) >= 2 and re.fullmatch(r"[a-z0-9_.-]{2,60}", s)
    ]
    if not meaningful:
        # Path consists solely of generic segments like `/api/v1` — require exact path match.
        return norm_path.lower() in snippet_blob
    anchor = meaningful[-1]
    if anchor not in snippet_blob:
        return False
    # If the trailing literal is a generic verb (`ping`/`test`/`verify`) or very short (len<3),
    # also require the preceding meaningful segment to appear so `/api/fabricated/{id}/ping` is caught.
    if (anchor in _GROUNDING_GENERIC_VERBS or len(anchor) < 3) and len(meaningful) >= 2:
        if meaningful[-2] not in snippet_blob:
            return False
    return True


def _llm_extract_js_endpoints(
    analyzed_sources: list[tuple[str, str]],
    *,
    base_url: str,
    llm: LLMClient | None,
    notify: Callable[[str], None],
    llm_mode: str = "conservative",
) -> list[ApiEndpoint]:
    if llm is None or not llm.available or not analyzed_sources:
        return []
    explore = (llm_mode or "conservative").strip().lower() == "explore"
    snippets = _collect_llm_js_snippets(
        analyzed_sources,
        max_snippets=80 if explore else 28,
        max_total_chars=52000 if explore else 18000,
    )
    if not snippets:
        return []

    # In conservative mode keep at most 2 focused batches; in explore mode scan
    # up to 8 batches so large minified/obfuscated bundles are not silently truncated.
    base_snips = [s for s in snippets if s.get("tier") == "base"]
    other_snips = [s for s in snippets if s.get("tier") != "base"]
    batches: list[list[dict[str, str]]] = []
    batch_size = 16
    if len(snippets) <= batch_size:
        batches.append(snippets)
    elif not explore:
        first_other = max(1, batch_size - len(base_snips))
        batches.append(base_snips + other_snips[:first_other])
        rest = other_snips[first_other : first_other + first_other]
        if rest:
            batches.append(base_snips + rest)
    else:
        chunk_other = max(1, batch_size - len(base_snips))
        for start in range(0, len(other_snips), chunk_other):
            batches.append(base_snips + other_snips[start : start + chunk_other])
            if len(batches) >= 8:
                break

    notify(f"[static] llm js-review start: snippets={len(snippets)} batches={len(batches)} mode={'explore' if explore else 'conservative'}")
    out: list[ApiEndpoint] = []
    seen: set[tuple[str, str]] = set()
    sys_prompt = JS_STATIC_LLM_SYSTEM
    if explore:
        sys_prompt = (
            JS_STATIC_LLM_SYSTEM
            + "\n\n【explore 模式】可对混淆、Base64/Unicode 编码或字符串拼接的 URL 做还原推理，"
            "也可补充基于当前产品特征推断出的同源隐藏端点（仅限同源路径），并在 reason 中注明依据（如 decoded/inferred）。"
        )
    ep_cap = 80 if explore else 30
    llm_max_tok = 4000 if explore else 2400

    for batch_idx, batch in enumerate(batches, start=1):
        snippet_blob = "\n".join(s["snippet"] for s in batch).lower()
        payload_snips = [{"file": s["file"], "snippet": s["snippet"]} for s in batch]
        data = llm.chat_json(
            sys_prompt,
            json.dumps({"base_url": base_url, "batch": batch_idx, "snippets": payload_snips}, ensure_ascii=False),
            max_tokens=llm_max_tok,
        )
        if not isinstance(data, dict) or not isinstance(data.get("endpoints"), list):
            if batch_idx == 1 and len(batches) == 1:
                notify("[static] llm js-review: no structured endpoints returned")
            continue
        for raw in data["endpoints"][:ep_cap]:
            if not isinstance(raw, dict):
                continue
            method = str(raw.get("method") or "POST").strip().upper()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                continue
            norm_path = _normalize_discovered_path(str(raw.get("path") or ""), base_url)
            if not norm_path:
                continue
            grounded = _is_path_grounded_in_snippets(norm_path, snippet_blob)
            if not grounded:
                if not explore:
                    notify(f"[static] llm js-review dropped ungrounded path {norm_path}")
                    continue
                notify(f"[static] llm js-review kept hypothesis path {norm_path}")
            key = (method, norm_path)
            if key in seen:
                continue
            seen.add(key)
            raw_ct = str(raw.get("content_type") or "").strip().lower()
            req_ct: str | None = None
            if method in {"POST", "PUT", "PATCH"}:
                req_ct = "application/x-www-form-urlencoded" if "urlencoded" in raw_ct else "application/json"
            params: list[ParamSpec] = []
            body_skeleton: dict[str, Any] | None = {} if req_ct else None
            query_example: dict[str, str] = {}
            body_loc = "body_form" if (req_ct and "urlencoded" in req_ct) else "body_json"
            for f in raw.get("body_fields") or []:
                fname = str(f or "").strip()
                if fname and _LLM_JS_FIELD_RE.match(fname):
                    if body_skeleton is not None:
                        body_skeleton[fname] = ""
                    params.append(
                        ParamSpec(
                            name=fname,
                            location=body_loc,  # type: ignore[arg-type]
                            path=fname,
                            type="string",
                            description="inferred by LLM from JS bundle",
                        )
                    )
            for f in raw.get("query_fields") or []:
                fname = str(f or "").strip()
                if fname and _LLM_JS_FIELD_RE.match(fname):
                    query_example[fname] = "sample"
                    params.append(
                        ParamSpec(
                            name=fname,
                            location="query",
                            path=fname,
                            type="string",
                            description="inferred by LLM from JS bundle",
                        )
                    )
            reason = str(raw.get("reason") or "LLM extracted from JS bundle")[:200]
            tags = ["discovered:static_js", "discovered:static_js_llm"]
            if not grounded:
                tags.append("discovered:llm_hypothesis")
            out.append(
                ApiEndpoint(
                    id=f"{method} {norm_path}",
                    method=method,
                    path=norm_path,
                    summary=f"LLM JS review{' (hypothesis)' if not grounded else ''}: {reason}",
                    description=reason,
                    parameters=params,
                    request_content_type=req_ct,
                    body_skeleton=body_skeleton if body_skeleton else None,
                    query_example=query_example,
                    tags=tags,
                )
            )
    notify(f"[static] llm js-review done: endpoints={len(out)}")
    return out


def run_static_discovery(
    base_url: str,
    *,
    start_url: str = "",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    captured_js: dict[str, str] | None = None,
    captured_html: dict[str, str] | None = None,
    timeout: float = 15.0,
    insecure_tls: bool = False,
    trust_env: bool = False,
    max_js_files: int = 35,
    max_js_bytes: int = 2 * 1024 * 1024,
    llm: LLMClient | None = None,
    progress: Callable[[str], None] | None = None,
    llm_mode: str = "conservative",
) -> StaticDiscoveryResult:
    """Run authenticated same-origin OpenAPI, GraphQL, HTML and JS chunk discovery."""
    result = StaticDiscoveryResult()
    base = base_url.rstrip("/")
    app_base_path = extract_app_base_path(start_url or base, captured_html)
    workspace = FrontendWorkspace(
        base_url=base,
        start_url=start_url or (base + "/"),
        app_base_path=app_base_path,
    )
    result.workspace = workspace

    def notify(message: str) -> None:
        if progress is None:
            return
        try:
            progress(message)
        except Exception:
            pass

    req_headers = {"User-Agent": "MorphOOB-Discover/0.1"}
    if headers:
        req_headers.update(headers)

    # Priority queue: list of (priority_score, seq, js_url, preloaded_text)
    js_queue: list[tuple[int, int, str, str | None]] = []
    seen_js: set[str] = set()
    seq_counter = 0
    inline_sources: list[tuple[str, str]] = []
    seen_inline_pages: set[tuple[str, int]] = set()
    inline_seq = 0

    def enqueue_js(url: str, body: str | None = None, *, base_prio_boost: int = 0) -> bool:
        nonlocal seq_counter
        if not _same_origin(url, base) or is_noise_js_url(url) or url in seen_js:
            return False
        seen_js.add(url)
        seq_counter += 1
        prio = asset_priority_score(url) + base_prio_boost
        js_queue.append((prio, seq_counter, url, body))
        return True

    def ingest_html_page(page_url: str, html_text: str) -> int:
        if not html_text:
            return 0
        nonlocal app_base_path, inline_seq
        detected_bp = extract_app_base_path(page_url, {page_url: html_text})
        if detected_bp and not app_base_path:
            app_base_path = detected_bp
            workspace.app_base_path = app_base_path
        short_html = urlsplit(page_url).path or "/"
        workspace.add_asset(f"html:{short_html}", kind="html", url=page_url, content=html_text[:512 * 1024])
        html_eps = extract_endpoints_from_html(
            html_text,
            page_url=page_url,
            base_url=base,
            app_base_path=app_base_path,
        )
        if html_eps:
            result.endpoints.extend(html_eps)
        # Inline <script> blocks: many MPA/jQuery apps keep every API call there
        # (e.g. Request Baskets' /web and /web/baskets pages). Analyze them as JS
        # sources instead of only queuing external <script src> bundles.
        page_key = (page_url.split("#", 1)[0], len(html_text))
        if page_key not in seen_inline_pages:
            seen_inline_pages.add(page_key)
            for im in _INLINE_SCRIPT_RE.finditer(html_text):
                attrs = (im.group(1) or "").lower()
                code = (im.group(2) or "").strip()
                if len(code) < 24 or len(code) > max_js_bytes:
                    continue
                if re.search(
                    r"""type\s*=\s*["'](?:application/(?:ld\+)?json|text/template|text/html)["']""",
                    attrs,
                ):
                    continue
                inline_seq += 1
                label = f"{short_html}#inline-js-{inline_seq}"
                workspace.add_asset(label, kind="js_inline", url=page_url, content=code[:512 * 1024])
                inline_eps, inline_chunks = extract_endpoints_from_js(
                    code, base_url=base, source_label=label
                )
                if inline_eps:
                    result.endpoints.extend(inline_eps)
                    ep_preview = " ; ".join(f"{e.method} {e.path}" for e in inline_eps[:4])
                    notify(
                        f"[static] inline js {label}: endpoints={len(inline_eps)} | {ep_preview[:300]}"
                    )
                for chunk in (inline_chunks or [])[:40]:
                    enqueue_js(chunk, None, base_prio_boost=-10)
                inline_sources.append((label, code))
        added = 0
        for m in _SCRIPT_SRC_RE.finditer(html_text):
            resolved = urljoin(page_url, m.group(1).strip())
            if enqueue_js(resolved, None, base_prio_boost=-20):
                added += 1
        return added

    # Seed with runtime JS chunks already intercepted by the authenticated browser.
    for js_url, body in (captured_js or {}).items():
        enqueue_js(js_url, body, base_prio_boost=-50 if body else 0)

    # Extract HTML forms/links and script references from already-captured HTML pages.
    for page_url, html_text in (captured_html or {}).items():
        ingest_html_page(page_url, html_text or "")

    notify(f"[static] start base={base} subpath={app_base_path or '/'} js_seed={len(js_queue)}")
    analyzed_sources: list[tuple[str, str]] = []
    fetched_html_pages: dict[str, str] = {}

    with httpx.Client(
        timeout=httpx.Timeout(timeout, connect=min(timeout, 8.0)),
        verify=not insecure_tls,
        follow_redirects=True,
        trust_env=trust_env,
        headers=req_headers,
        cookies=cookies or {},
    ) as client:
        # 1. Probe authenticated OpenAPI / Swagger endpoints on target origin (and subpath if any).
        openapi_bases = [base + app_base_path, base] if app_base_path else [base]
        for obase in openapi_bases:
            if result.openapi_urls:
                break
            for candidate in OPENAPI_CANDIDATE_PATHS:
                url = obase.rstrip("/") + candidate
                try:
                    resp = client.get(url)
                    if resp.status_code == 200 and resp.content:
                        doc = resp.json()
                        if isinstance(doc, dict) and ("paths" in doc) and ("openapi" in doc or "swagger" in doc):
                            bundle = parse_openapi(doc, base_url=base)
                            bundle.source = url
                            for ep in bundle.endpoints:
                                if "discovered:openapi" not in ep.tags:
                                    ep.tags.append("discovered:openapi")
                            result.endpoints.extend(bundle.endpoints)
                            result.openapi_urls.append(url)
                            workspace.add_asset(urlsplit(url).path or candidate, kind="openapi", url=url, content=resp.text[:512 * 1024])
                            break
                except Exception:
                    continue
        if result.openapi_urls:
            notify(
                f"[static] openapi found: {result.openapi_urls[0]} "
                f"endpoints={sum(1 for e in result.endpoints if 'discovered:openapi' in e.tags)}"
            )
        else:
            notify("[static] openapi: none")

        # 2. Probe authenticated GraphQL introspection if available.
        for gbase in openapi_bases:
            if result.graphql_urls:
                break
            for candidate in GRAPHQL_CANDIDATE_PATHS:
                url = gbase.rstrip("/") + candidate
                try:
                    resp = client.post(url, json={"query": _GRAPHQL_INTROSPECTION_QUERY})
                    if resp.status_code == 200 and resp.content:
                        doc = resp.json()
                        gql_eps = _parse_graphql_introspection(doc, urlsplit(url).path or candidate)
                        if gql_eps:
                            result.endpoints.extend(gql_eps)
                            result.graphql_urls.append(url)
                            workspace.add_asset(urlsplit(url).path or candidate, kind="graphql", url=url, content=resp.text[:512 * 1024])
                            break
                except Exception:
                    continue
        if result.graphql_urls:
            notify(
                f"[static] graphql found: {result.graphql_urls[0]} "
                f"endpoints={sum(1 for e in result.endpoints if 'discovered:graphql' in e.tags)}"
            )
        else:
            notify("[static] graphql: none")

        # 3. Fetch entry HTML if not already captured by browser.
        if not captured_html:
            entry_urls: list[str] = []
            if start_url and _same_origin(start_url, base):
                entry_urls.append(start_url.split("#", 1)[0])
            if (base + "/") not in entry_urls:
                entry_urls.append(base + "/")
            for entry_u in entry_urls:
                try:
                    resp = client.get(entry_u)
                    ct_low = (resp.headers.get("content-type") or "").lower()
                    if resp.status_code < 400 and (
                        "html" in ct_low or "<script" in resp.text[:4000].lower() or "<form" in resp.text[:8000].lower()
                    ):
                        added_from_html = ingest_html_page(str(resp.url), resp.text)
                        fetched_html_pages[str(resp.url).split("#", 1)[0]] = resp.text
                        notify(
                            f"[static] entry HTML {entry_u} status={resp.status_code} "
                            f"scripts_found={added_from_html}"
                        )
                        if added_from_html > 0 or any("discovered:html_form" in e.tags for e in result.endpoints):
                            break
                    else:
                        notify(
                            f"[static] entry HTML {entry_u} status={resp.status_code} "
                            f"ct={ct_low or '-'}"
                        )
                except Exception as exc:
                    msg = f"entry HTML fetch failed ({entry_u}): {exc}"
                    result.warnings.append(msg)
                    notify(f"[static] WARNING {msg}")

        # 3b. Shallow same-origin HTML link crawl. MPA/admin sites often keep
        # critical API/config fields on linked pages (e.g. /web/baskets) that are
        # not part of the entry HTML; static analysis should see those too.
        seed_html_pages: dict[str, str] = {}
        for page_u, page_h in (captured_html or {}).items():
            if page_h:
                seed_html_pages[page_u.split("#", 1)[0]] = page_h
        seed_html_pages.update(fetched_html_pages)
        html_crawl_queue: list[str] = []
        seen_html_urls: set[str] = set(seed_html_pages.keys())
        html_crawl_limit = 8
        anchor_re = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.I)

        def html_links(page_url: str, text: str) -> list[str]:
            out: list[str] = []
            for am in anchor_re.finditer(text or ""):
                href = html_lib.unescape(am.group(1).strip())
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                    continue
                resolved = urljoin(page_url, href).split("#", 1)[0]
                if not _same_origin(resolved, base) or resolved in seen_html_urls:
                    continue
                low_path = urlsplit(resolved).path.lower()
                if re.search(
                    r"(?:logout|sign-?out|delete|remove|destroy|purge|reset|revoke|unsubscribe)", low_path
                ):
                    continue
                if re.search(
                    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|pdf|zip|woff2?|map|txt|json)$",
                    low_path,
                ):
                    continue
                seen_html_urls.add(resolved)
                out.append(resolved)
            return out

        for page_u, page_h in seed_html_pages.items():
            html_crawl_queue.extend(html_links(page_u, page_h))
        crawled_pages = 0
        qidx = 0
        while qidx < len(html_crawl_queue) and crawled_pages < html_crawl_limit:
            crawl_u = html_crawl_queue[qidx]
            qidx += 1
            try:
                cr = client.get(crawl_u)
                cct = (cr.headers.get("content-type") or "").lower()
                ctext = cr.text or ""
                if cr.status_code >= 400 or not (
                    "html" in cct or "<html" in ctext[:2000].lower() or "<script" in ctext[:4000].lower()
                ):
                    continue
                crawled_pages += 1
                final_url = str(cr.url).split("#", 1)[0]
                fetched_html_pages[final_url] = ctext
                ingest_html_page(final_url, ctext)
                notify(
                    f"[static] crawled HTML {crawl_u} -> {final_url} status={cr.status_code} "
                    f"inline_endpoints_total={sum(1 for e in result.endpoints if 'discovered:static_js' in e.tags)}"
                )
                for extra_u in html_links(final_url, ctext):
                    if extra_u not in html_crawl_queue:
                        html_crawl_queue.append(extra_u)
            except Exception:
                continue
        if crawled_pages:
            notify(f"[static] html crawl done: pages={crawled_pages} html_pages={len(seed_html_pages) + crawled_pages}")
        notify(f"[static] js_queue={len(js_queue)} js_max={max_js_files}")
        if not js_queue and not result.endpoints:
            msg = (
                "no same-origin JavaScript bundles were found from the entry HTML / captured traffic; "
                "static endpoint extraction has nothing to analyze"
            )
            result.warnings.append(msg)
            notify(f"[static] WARNING {msg}")

        # 4. Priority-ordered recursive analysis of captured + remaining same-origin JS chunks.
        context_anchor = (
            (base + app_base_path.rstrip("/") + "/")
            if app_base_path
            else (
                start_url.split("#", 1)[0]
                if (start_url and _same_origin(start_url, base))
                else (base + "/")
            )
        )
        while js_queue and len(result.js_files_analyzed) < max_js_files:
            js_queue.sort(key=lambda item: (item[0], item[1]))
            _, _, js_url, preloaded = js_queue.pop(0)
            text = preloaded
            if text is None:
                try:
                    resp = client.get(js_url)
                    if resp.status_code != 200:
                        msg = f"JS fetch failed ({js_url}): HTTP {resp.status_code}"
                        result.warnings.append(msg)
                        notify(f"[static] WARNING {msg}")
                        continue
                    raw = resp.content[:max_js_bytes]
                    text = raw.decode("utf-8", errors="replace")
                except Exception as exc:
                    msg = f"JS fetch failed ({js_url}): {exc}"
                    result.warnings.append(msg)
                    notify(f"[static] WARNING {msg}")
                    continue
            else:
                text = text[:max_js_bytes]

            result.js_files_analyzed.append(js_url)
            short_name = urlsplit(js_url).path or js_url
            analyzed_sources.append((short_name, text))
            result.analyzed_js_sources[short_name] = text
            asset_kind = "js_vendor" if is_vendor_js_asset(short_name, text) else "js_app"
            workspace.add_asset(short_name, kind=asset_kind, url=js_url, content=text)
            eps, more_chunks = extract_endpoints_from_js(
                text,
                base_url=base,
                source_label=short_name,
                context_url=context_anchor,
            )
            result.endpoints.extend(eps)
            added_chunks = 0
            for chunk_url in more_chunks:
                if len(seen_js) >= max(max_js_files * 3, 120):
                    break
                if enqueue_js(chunk_url, None):
                    added_chunks += 1
            if eps:
                preview_parts = []
                for ep in eps[:6]:
                    flds = ",".join(p.name for p in ep.parameters[:6]) or "-"
                    preview_parts.append(f"{ep.method} {ep.path} fields={flds}")
                preview = " ; ".join(preview_parts)
                if len(eps) > 6:
                    preview += f" ; …(+{len(eps) - 6})"
                notify(
                    f"[static] js {len(result.js_files_analyzed)}/{max_js_files} {short_name} "
                    f"new_endpoints={len(eps)} total={len(result.endpoints)} chunks+={added_chunks} | {preview[:420]}"
                )
            else:
                notify(
                    f"[static] js {len(result.js_files_analyzed)}/{max_js_files} {short_name} "
                    f"new_endpoints=0 total={len(result.endpoints)} chunks+={added_chunks}"
                )

    # 5. Optional LLM comprehension pass over high-signal minified JS snippets
    # (including inline HTML scripts collected above).
    analyzed_sources.extend(inline_sources)
    llm_eps = _llm_extract_js_endpoints(
        analyzed_sources, base_url=base, llm=llm, notify=notify, llm_mode=llm_mode
    )
    if llm_eps:
        result.endpoints.extend(llm_eps)

    notify(
        f"[static] done: js_analyzed={len(result.js_files_analyzed)} endpoints={len(result.endpoints)}"
    )
    return result
