"""Framework-agnostic frontend code workspace and read-only inspection tools.

Replaces single-shot regex-only slicing with an indexed, noise-filtered in-memory
workspace of all captured same-origin HTML templates, JS bundles, OpenAPI docs,
and browser runtime observations so planning and investigation agents can grep,
read code slices, follow symbols, and extract HTML forms like a code auditor.
"""

from __future__ import annotations

import html as html_lib
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from .models import ApiEndpoint, ParamSpec

# Locale/i18n bundles often appear as 30-80 small files (e.g. moment/locale/*.js
# or /es-us.js, /zh-cn.js) that return 404 or consume static JS budgets.
_LOCALE_DIR_RE = re.compile(
    r"(?:^|/)(?:locales?|i18n|lang|langs|moment/locale|dayjs/locale|"
    r"element-ui/lib/locale|element-plus/.*/locale|antd/.*/locale)(?:/|$)",
    re.I,
)
_ROOT_LOCALE_FILE_RE = re.compile(
    r"^/(?:af|am|ar|az|be|bg|bm|bn|bo|br|bs|ca|cs|cv|cy|da|de|dv|el|en|eo|es|et|eu|"
    r"fa|fi|fo|fr|fy|ga|gd|gl|gom|gu|he|hi|hr|hu|hy|id|is|it|ja|jv|ka|kk|km|kn|ko|ky|"
    r"lb|lo|lt|lv|me|mi|mk|ml|mn|mr|ms|mt|my|nb|ne|nl|nn|oc|pa|pl|pt|ro|ru|sd|se|si|"
    r"sk|sl|sq|sr|ss|sv|sw|ta|te|tet|tg|th|tk|tl|tlh|tr|tzl|tzm|ug|uk|ur|uz|vi|yo|zh)"
    r"(?:-[A-Za-z0-9]{2,4})?\.m?js$",
    re.I,
)
_VENDOR_ASSET_RE = re.compile(
    r"""(?:^|[/._-])(?:vendor|vendors|chunk-vendors|polyfill|polyfills|manifest|runtime|"""
    r"""element-ui|element-plus|antd|ant-design|lodash|jquery|moment|dayjs|echarts|"""
    r"""core-js|babel|vue(?:\.runtime)?|react-dom|codemirror|tinymce|ckeditor|pdf\.worker)(?:[/._-]|$)""",
    re.I,
)
_MIME_OR_FORMAT_PREFIX_RE = re.compile(
    r"^/(?:application|text|image|audio|video|font|multipart|model|chemical|x-)/",
    re.I,
)
_HTML_BASE_RE = re.compile(r"""<base[^>]+href\s*=\s*["']([^"']+)["']""", re.I)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_ATTR_RE = re.compile(r"""([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_FIELD_TAG_RE = re.compile(r"<(input|select|textarea)\b([^>]*)>", re.I)
_ANCHOR_HREF_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"'#]+)["'][^>]*>""", re.I)


def is_noise_js_url(url: str) -> bool:
    """Return True for locale/i18n bundles that should be excluded from static JS budgets."""
    path = (urlsplit(url).path or url).strip()
    if not path:
        return False
    if _LOCALE_DIR_RE.search(path):
        return True
    if _ROOT_LOCALE_FILE_RE.match(path):
        return True
    return False


def is_vendor_js_asset(label: str, source: str = "") -> bool:
    """Return True for third-party library/runtime bundles."""
    if _VENDOR_ASSET_RE.search(label or ""):
        return True
    head = (source or "")[:700].lower()
    if any(
        marker in head
        for marker in (
            "vue.js v",
            "reactdom",
            "lodash",
            "jquery v",
            "moment.js",
            "element-ui",
            "echarts",
            "ant design",
        )
    ):
        return True
    return False


def asset_priority_score(url: str) -> int:
    """Lower score = higher priority in static JS fetching queue."""
    path = (urlsplit(url).path or url).lower()
    if is_noise_js_url(url):
        return 900
    if is_vendor_js_asset(path):
        return 500
    if any(k in path for k in ("app.", "main.", "index.", "entry.", "globals.", "routes", "router", "api")):
        return 10
    if ".chunk." in path or "/chunks/" in path or "/static/" in path or "/assets/" in path:
        return 30
    return 50


def extract_app_base_path(start_url: str, captured_html: dict[str, str] | None = None) -> str:
    """Derive non-root deployment subpath (e.g. '/subapp') from start_url or <base href>."""
    for _, html_text in (captured_html or {}).items():
        m = _HTML_BASE_RE.search(html_text or "")
        if m:
            href = html_lib.unescape(m.group(1).strip())
            if href and not href.startswith(("#", "javascript:")):
                p = urlsplit(href).path if re.match(r"^https?://", href, re.I) else href.split("?", 1)[0]
                if p.startswith("/"):
                    cleaned = p.rstrip("/")
                    if cleaned and cleaned != "/":
                        return cleaned
    if start_url:
        raw_path = urlsplit(start_url).path or "/"
        if raw_path != "/":
            if raw_path.endswith("/"):
                return raw_path.rstrip("/")
            parent = raw_path.rsplit("/", 1)[0].rstrip("/")
            if parent and parent != "/":
                return parent
            return ""
    return ""


def _parse_attrs(tag_attrs: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag_attrs or ""):
        k = m.group(1).lower()
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        out[k] = html_lib.unescape(v)
    return out


def extract_endpoints_from_html(
    html_text: str,
    *,
    page_url: str,
    base_url: str,
    app_base_path: str = "",
) -> list[ApiEndpoint]:
    """Extract HTML <form> endpoints and query-bearing same-origin links."""
    if not html_text:
        return []
    b_parts = urlsplit(base_url)
    origin = f"{b_parts.scheme.lower()}://{b_parts.netloc.lower()}"
    resolved_page = page_url if page_url.startswith(("http://", "https://")) else (origin + "/")
    # Check <base href> inside this page.
    base_m = _HTML_BASE_RE.search(html_text)
    resolve_against = resolved_page
    if base_m:
        cand = html_lib.unescape(base_m.group(1).strip())
        if cand:
            resolve_against = urljoin(resolved_page, cand)

    endpoints: list[ApiEndpoint] = []
    seen: set[tuple[str, str]] = set()

    def same_origin_path(raw_target: str) -> tuple[str, dict[str, str]] | None:
        raw_t = (raw_target or "").strip()
        if raw_t.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            return None
        target = urljoin(resolve_against, raw_t) if raw_t else resolved_page
        parts = urlsplit(target)
        if f"{parts.scheme.lower()}://{parts.netloc.lower()}" != origin:
            return None
        path = parts.path or "/"
        if app_base_path and raw_t.startswith("/") and not path.startswith(app_base_path + "/") and path != app_base_path:
            # Keep raw root-relative path as resolved; coordinator handles subpath retries if needed.
            pass
        if _MIME_OR_FORMAT_PREFIX_RE.match(path):
            return None
        qdict = {k: (v or "sample") for k, v in parse_qsl(parts.query, keep_blank_values=True) if k}
        return path, qdict

    # 1. HTML forms
    for fm in _FORM_TAG_RE.finditer(html_text):
        attrs = _parse_attrs(fm.group(1))
        inner = fm.group(2)
        method = (attrs.get("method") or "GET").strip().upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            method = "POST" if method else "GET"
        action = attrs.get("action", "")
        resolved = same_origin_path(action)
        if resolved is None:
            continue
        path, query_ex = resolved
        enctype = (attrs.get("enctype") or "application/x-www-form-urlencoded").lower()
        params: list[ParamSpec] = []
        body_skeleton: dict[str, Any] = {}
        for k, v in query_ex.items():
            params.append(
                ParamSpec(
                    name=k,
                    location="query",
                    path=k,
                    type="string",
                    example=v,
                    description=f"HTML form query param from {urlsplit(resolved_page).path or '/'}",
                )
            )
        seen_names: set[str] = set()
        for ft in _FIELD_TAG_RE.finditer(inner):
            fattrs = _parse_attrs(ft.group(2))
            fname = (fattrs.get("name") or "").strip()
            if not fname or fname in seen_names:
                continue
            ftype = (fattrs.get("type") or "").lower()
            if ftype in {"submit", "button", "reset", "image"}:
                continue
            seen_names.add(fname)
            fval = fattrs.get("value") or ""
            if method in {"GET", "DELETE"}:
                query_ex.setdefault(fname, fval or "sample")
                params.append(
                    ParamSpec(
                        name=fname,
                        location="query",
                        path=fname,
                        type=ftype or "string",
                        example=fval or None,
                        description=f"HTML <form> input from {urlsplit(resolved_page).path or '/'}",
                    )
                )
            elif "multipart" not in enctype:
                body_skeleton[fname] = fval
                params.append(
                    ParamSpec(
                        name=fname,
                        location="body_form",
                        path=fname,
                        type=ftype or "string",
                        example=fval or None,
                        description=f"HTML <form> input from {urlsplit(resolved_page).path or '/'}",
                    )
                )
        if not params:
            continue
        key = (method, path)
        if key in seen:
            continue
        seen.add(key)
        req_ct = None
        if method in {"POST", "PUT", "PATCH"}:
            req_ct = "multipart/form-data" if "multipart" in enctype else "application/x-www-form-urlencoded"
        endpoints.append(
            ApiEndpoint(
                id=f"{method} {path}",
                method=method,
                path=path,
                summary=f"HTML form on {urlsplit(resolved_page).path or '/'}",
                description=f"Extracted from HTML <form> on {resolved_page}",
                parameters=params,
                request_content_type=req_ct,
                body_skeleton=body_skeleton if body_skeleton else None,
                query_example=query_ex,
                tags=["discovered:html_form"],
            )
        )

    # 2. Query-bearing anchor links (often SSO/redirect/fetch endpoints in MPA pages)
    for am in _ANCHOR_HREF_RE.finditer(html_text):
        href = html_lib.unescape(am.group(1).strip())
        if "?" not in href:
            continue
        resolved = same_origin_path(href)
        if resolved is None:
            continue
        path, qdict = resolved
        if not qdict or (re.search(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?)$", path, re.I)):
            continue
        key = ("GET", path)
        if key in seen:
            continue
        seen.add(key)
        params = [
            ParamSpec(
                name=k,
                location="query",
                path=k,
                type="string",
                example=v,
                description=f"HTML link query param from {urlsplit(resolved_page).path or '/'}",
            )
            for k, v in qdict.items()
        ]
        endpoints.append(
            ApiEndpoint(
                id=f"GET {path}",
                method="GET",
                path=path,
                summary=f"HTML link on {urlsplit(resolved_page).path or '/'}",
                description=f"Extracted from <a href> on {resolved_page}",
                parameters=params,
                query_example=qdict,
                tags=["discovered:html_link"],
            )
        )

    return endpoints


@dataclass
class WorkspaceAsset:
    name: str
    kind: str  # html | js_app | js_vendor | openapi | graphql
    url: str
    content: str

    @property
    def size(self) -> int:
        return len(self.content)


@dataclass
class FrontendWorkspace:
    """Indexed repository of captured HTML/JS assets and runtime network hints."""

    base_url: str
    start_url: str = ""
    app_base_path: str = ""
    assets: dict[str, WorkspaceAsset] = field(default_factory=dict)
    runtime_api_observations: list[dict[str, Any]] = field(default_factory=list)
    observed_document_statuses: dict[str, int] = field(default_factory=dict)
    endpoint_status_feedback: dict[str, int] = field(default_factory=dict)

    def add_asset(self, name: str, *, kind: str, url: str, content: str) -> None:
        if not name or not content:
            return
        if name not in self.assets or len(content) > len(self.assets[name].content):
            self.assets[name] = WorkspaceAsset(name=name, kind=kind, url=url, content=content)

    @classmethod
    def from_js_sources(
        cls, base_url: str, js_sources: dict[str, str] | None = None
    ) -> "FrontendWorkspace":
        ws = cls(base_url=base_url.rstrip("/"))
        for label, body in (js_sources or {}).items():
            if not body:
                continue
            kind = "js_vendor" if is_vendor_js_asset(label, body) else "js_app"
            ws.add_asset(label, kind=kind, url=urljoin(ws.base_url + "/", label), content=body)
        return ws

    def normalize_same_origin_path(self, raw_path: str) -> str | None:
        raw = (raw_path or "").strip()
        if not raw or raw.startswith(("#", "data:", "blob:", "javascript:", "mailto:", "//")):
            return None
        bparts = urlsplit(self.base_url)
        if re.match(r"^https?://", raw, re.I):
            uparts = urlsplit(raw)
            if (uparts.scheme.lower(), uparts.netloc.lower()) != (bparts.scheme.lower(), bparts.netloc.lower()):
                return None
            p = uparts.path or "/"
        elif raw.startswith("/"):
            p = raw.split("?", 1)[0].split("#", 1)[0]
        else:
            anchor = self.base_url.rstrip("/") + ((self.app_base_path.rstrip("/") + "/") if self.app_base_path else "/")
            joined = urljoin(anchor, raw)
            uparts = urlsplit(joined)
            if (uparts.scheme.lower(), uparts.netloc.lower()) != (bparts.scheme.lower(), bparts.netloc.lower()):
                return None
            p = uparts.path or "/"
        if not p.startswith("/") or "//" in p or " " in p or len(p) > 180:
            return None
        return p

    def contains_text(self, token: str, *, include_vendor: bool = True) -> bool:
        needle = (token or "").strip().lower()
        if not needle:
            return False
        for a in self.app_assets():
            if not include_vendor and a.kind == "js_vendor":
                continue
            if needle in a.content.lower():
                return True
        return False

    def app_assets(self) -> list[WorkspaceAsset]:
        order = {"html": 0, "openapi": 1, "graphql": 1, "js_app": 2, "js_vendor": 3}
        return sorted(self.assets.values(), key=lambda a: (order.get(a.kind, 4), a.name))

    def list_assets(self, *, include_vendor: bool = False) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for a in self.app_assets():
            if not include_vendor and a.kind == "js_vendor":
                continue
            out.append(
                {
                    "asset": a.name,
                    "kind": a.kind,
                    "chars": a.size,
                    "url": a.url,
                }
            )
        return out

    def grep(
        self,
        pattern: str,
        *,
        include_vendor: bool = False,
        asset: str = "",
        limit: int = 12,
        context_before: int = 220,
        context_after: int = 380,
    ) -> list[dict[str, Any]]:
        q = (pattern or "").strip()
        if not q:
            return []
        try:
            rx = re.compile(q, re.I)
        except re.error:
            rx = re.compile(re.escape(q), re.I)

        candidates = self.app_assets()
        if asset:
            candidates = [a for a in candidates if asset.lower() in a.name.lower()]
        elif not include_vendor:
            candidates = [a for a in candidates if a.kind != "js_vendor"]

        lim = max(1, min(int(limit or 12), 25))
        hits: list[dict[str, Any]] = []
        for a in candidates:
            if not a.content:
                continue
            taken: list[tuple[int, int]] = []
            for m in rx.finditer(a.content):
                s = max(0, m.start() - context_before)
                e = min(a.size, m.end() + context_after)
                if any(not (e <= ts or s >= te) for ts, te in taken):
                    continue
                taken.append((s, e))
                hits.append(
                    {
                        "asset": a.name,
                        "kind": a.kind,
                        "offset": m.start(),
                        "snippet": a.content[s:e].strip(),
                        "total_chars": a.size,
                    }
                )
                if len(hits) >= lim:
                    return hits
        return hits

    def read_slice(self, asset: str, *, offset: int = 0, length: int = 2600) -> dict[str, Any]:
        target_name = (asset or "").strip()
        found = self.assets.get(target_name)
        if found is None and target_name:
            matches = [a for a in self.app_assets() if target_name.lower() in a.name.lower()]
            if matches:
                found = matches[0]
        if found is None:
            return {"error": f"asset not found: {target_name!r}", "available": [a.name for a in self.app_assets()[:20]]}
        start = max(0, min(int(offset or 0), max(0, found.size - 1)))
        span = max(200, min(int(length or 2600), 4000))
        end = min(found.size, start + span)
        return {
            "asset": found.name,
            "kind": found.kind,
            "offset": start,
            "end": end,
            "total_chars": found.size,
            "has_more": end < found.size,
            "content": found.content[start:end],
        }

    def all_forms(self) -> list[dict[str, Any]]:
        forms: list[dict[str, Any]] = []
        for a in self.app_assets():
            if a.kind != "html":
                continue
            for ep in extract_endpoints_from_html(
                a.content,
                page_url=a.url,
                base_url=self.base_url,
                app_base_path=self.app_base_path,
            ):
                forms.append(
                    {
                        "asset": a.name,
                        "id": ep.id,
                        "method": ep.method,
                        "path": ep.path,
                        "content_type": ep.request_content_type,
                        "fields": [{"name": p.name, "location": p.location, "example": p.example} for p in ep.parameters],
                    }
                )
        return forms

    def runtime_summary(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "start_url": self.start_url,
            "app_base_path": self.app_base_path,
            "document_statuses": dict(list(self.observed_document_statuses.items())[-15:]),
            "runtime_api_calls": self.runtime_api_observations[-25:],
            "endpoint_status_feedback": dict(list(self.endpoint_status_feedback.items())[:40]),
        }

    def resolve_tool_call(self, tool: str, args: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        """Execute one of the read-only workspace tools safely."""
        if tool == "list_workspace_assets":
            inc_v = bool(args.get("include_vendor", False))
            items = self.list_assets(include_vendor=inc_v)
            return True, {"count": len(items), "assets": items}
        if tool == "grep_workspace":
            pat = str(args.get("pattern") or args.get("query") or "").strip()
            if not pat:
                return False, {"error": "pattern is required"}
            hits = self.grep(
                pat,
                include_vendor=bool(args.get("include_vendor", False)),
                asset=str(args.get("asset") or ""),
                limit=int(args.get("limit") or 12),
            )
            return True, {"pattern": pat, "count": len(hits), "matches": hits}
        if tool == "read_asset_slice":
            try:
                off = int(args.get("offset") or 0)
            except (TypeError, ValueError):
                off = 0
            try:
                length = int(args.get("length") or 2600)
            except (TypeError, ValueError):
                length = 2600
            res = self.read_slice(str(args.get("asset") or ""), offset=off, length=length)
            return ("error" not in res), res
        if tool == "extract_html_forms":
            forms = self.all_forms()
            filt = str(args.get("asset") or "").strip().lower()
            if filt:
                forms = [f for f in forms if filt in str(f.get("asset") or "").lower()]
            return True, {"count": len(forms), "forms": forms[:25]}
        if tool == "inspect_runtime_observations":
            return True, self.runtime_summary()
        return False, {"error": f"unknown workspace tool: {tool!r}"}
