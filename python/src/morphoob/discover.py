"""Unified authenticated surface discovery pipeline (Browser Dynamic + Static JS/API).

Execution order designed for authenticated modern web applications:
1. Acquire/reuse authenticated session state (interactive human login handoff,
   saved storage_state.json, or explicit CLI headers).
2. Run Playwright browser exploration (if enabled), simultaneously capturing:
   - live authenticated XHR/Fetch/form API calls,
   - runtime-loaded JavaScript bundles (including post-login lazy chunks),
   - live authenticated cookies and Bearer/CSRF headers (in memory only).
3. Run authenticated static analysis using the exact same session cookies/headers:
   - mine all dynamically intercepted JS chunks,
   - recursively fetch unvisited same-origin lazy chunks,
   - probe OpenAPI/Swagger and GraphQL introspection endpoints.
4. Fuse and deduplicate all endpoints into a standard SpecBundle ready for
   MorphOOB's planner and bidirectional ReAct investigator.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .discover_browser import BrowserDiscoveryOptions, BrowserDiscoveryResult, run_browser_discovery
from .discover_static import StaticDiscoveryResult, run_static_discovery
from .llm import LLMClient
from .models import ApiEndpoint
from .spec import SpecBundle
from .utils import redact_headers


@dataclass
class DiscoverOptions:
    url: str
    base_url: str = ""
    use_browser: bool = True
    headless: bool = True
    interactive_login: bool = False
    storage_state: str | None = None
    save_storage_state: str | None = None
    browser_channel: str = "auto"
    extra_headers: dict[str, str] = field(default_factory=dict)
    max_browser_steps: int = 12
    action_policy: str = "safe"  # safe | deferred
    max_js_files: int = 35
    timeout: float = 15.0
    insecure_tls: bool = False
    trust_env: bool = False
    page_timeout_ms: int = 25000
    quiet: bool = False
    interactive_wait_fn: Callable[[], None] | None = None
    networkidle_wait_ms: int = 5000
    progress: Callable[[str], None] | None = None
    llm_mode: str = "conservative"  # conservative | explore


@dataclass
class DiscoveryBundle:
    spec_bundle: SpecBundle
    session_headers: dict[str, str] = field(default_factory=dict)
    js_sources: dict[str, str] = field(default_factory=dict)
    workspace: Any = None  # FrontendWorkspace when discovered from --url
    har_document: dict[str, Any] | None = None
    stats: dict[str, Any] = field(default_factory=dict)
    skipped_controls: list[dict[str, Any]] = field(default_factory=list)
    browser_trace: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    auth_wall_detected: bool = False
    auth_wall_reason: str = ""

    def public_summary_dict(self) -> dict[str, Any]:
        """Serializable summary with all sensitive headers strictly redacted."""
        eps = []
        for ep in self.spec_bundle.endpoints:
            d = ep.model_dump()
            d["headers_example"] = redact_headers(d.get("headers_example") or {})
            eps.append(d)
        return {
            "api_base": self.spec_bundle.api_base,
            "source": self.spec_bundle.source,
            "stats": self.stats,
            "auth_wall_detected": self.auth_wall_detected,
            "auth_wall_reason": self.auth_wall_reason,
            "endpoints": eps,
            "skipped_controls": self.skipped_controls,
            "browser_trace": self.browser_trace,
            "warnings": self.warnings,
        }


def _origin_of(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        raise ValueError(f"invalid target URL (expected http:// or https://): {url!r}")
    return f"{parts.scheme.lower()}://{parts.netloc}"


def _parse_cookie_header(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in (raw or "").split(";"):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


def _fuse_endpoints(
    browser_eps: list[ApiEndpoint], static_eps: list[ApiEndpoint]
) -> list[ApiEndpoint]:
    """Merge browser-observed APIs with OpenAPI/GraphQL/static-JS discoveries.

    Priority when merging the same (method, path):
    - OpenAPI/Swagger provides authoritative typed schemas;
    - Live browser captures provide real runtime request shapes & auth context;
    - Static JS fills in hidden/unclicked routes and extra inferred fields.
    """
    by_key: dict[tuple[str, str], ApiEndpoint] = {}
    order: list[tuple[str, str]] = []

    def _key(ep: ApiEndpoint) -> tuple[str, str]:
        if "discovered:graphql" in ep.tags and ep.operation_id:
            return (ep.method.upper(), f"{ep.path}#{ep.operation_id}")
        return (ep.method.upper(), ep.path)

    # 1. Insert OpenAPI & GraphQL first (authoritative structured schemas).
    for ep in static_eps:
        if "discovered:openapi" in ep.tags or "discovered:graphql" in ep.tags:
            k = _key(ep)
            if k not in by_key:
                by_key[k] = ep.model_copy(deep=True)
                order.append(k)

    # 2. Merge live browser captures (enrich OpenAPI or insert as primary live capture).
    for ep in browser_eps:
        k = _key(ep)
        if k in by_key:
            existing = by_key[k]
            if "discovered:browser" not in existing.tags:
                existing.tags.append("discovered:browser")
            if not existing.body_skeleton and ep.body_skeleton:
                existing.body_skeleton = ep.body_skeleton
            if ep.headers_example:
                for hk, hv in ep.headers_example.items():
                    existing.headers_example.setdefault(hk, hv)
            known_paths = {(p.location, p.path) for p in existing.parameters}
            for p in ep.parameters:
                if (p.location, p.path) not in known_paths:
                    existing.parameters.append(p)
                    known_paths.add((p.location, p.path))
        else:
            by_key[k] = ep.model_copy(deep=True)
            order.append(k)

    # 3. Merge static JS extractions (add hidden unclicked routes & supplement missing fields).
    for ep in static_eps:
        if "discovered:openapi" in ep.tags or "discovered:graphql" in ep.tags:
            continue
        k = _key(ep)
        if k in by_key:
            existing = by_key[k]
            if "discovered:static_js" not in existing.tags:
                existing.tags.append("discovered:static_js")
            is_llm = "discovered:static_js_llm" in ep.tags
            # LLM structured JS reading may correct regex-inferred encoding/fields
            # for regex-only endpoints (never override live browser captures or OpenAPI).
            if (
                is_llm
                and "discovered:static_js_llm" not in existing.tags
                and "discovered:browser" not in existing.tags
                and "discovered:openapi" not in existing.tags
                and ep.parameters
            ):
                if ep.request_content_type:
                    existing.request_content_type = ep.request_content_type
                if isinstance(ep.body_skeleton, dict) and ep.body_skeleton:
                    existing.body_skeleton = dict(ep.body_skeleton)
                if ep.description and "Static JS extraction" in (existing.description or ""):
                    existing.description = ep.description
                has_llm_body = any(p.location in {"body_json", "body_form"} for p in ep.parameters)
                if has_llm_body:
                    # Replace stale regex-inferred body params cleanly so JSON/Form
                    # locations never mix and bled neighbor keys do not linger.
                    existing.parameters = [
                        p for p in existing.parameters if p.location not in {"body_json", "body_form"}
                    ]
            if is_llm and "discovered:static_js_llm" not in existing.tags:
                existing.tags.append("discovered:static_js_llm")
            known_paths = {(p.location, p.path) for p in existing.parameters}
            for p in ep.parameters:
                if (p.location, p.path) not in known_paths:
                    existing.parameters.append(p)
                    known_paths.add((p.location, p.path))
                    if p.location in {"body_json", "body_form"} and isinstance(existing.body_skeleton, dict):
                        existing.body_skeleton.setdefault(p.name, "")
        else:
            by_key[k] = ep.model_copy(deep=True)
            order.append(k)

    return [by_key[k] for k in order]


def discover_surface(
    options: DiscoverOptions,
    *,
    llm: LLMClient | None = None,
) -> DiscoveryBundle:
    """Run authenticated browser + static surface discovery and fuse the results."""
    start_url = options.url.strip()
    base_url = (options.base_url.strip() or _origin_of(start_url)).rstrip("/")
    _origin_of(base_url)  # validate scheme + host

    warnings: list[str] = []
    browser_res = BrowserDiscoveryResult()
    progress = options.progress

    def notify(message: str) -> None:
        if progress is None:
            return
        try:
            progress(message)
        except Exception:
            pass

    notify(
        f"[discover] target={start_url} base={base_url} browser={'on' if options.use_browser else 'off'}"
    )

    if options.use_browser:
        try:
            b_opts = BrowserDiscoveryOptions(
                base_url=base_url,
                start_url=start_url,
                headless=options.headless,
                interactive_login=options.interactive_login,
                storage_state=options.storage_state,
                save_storage_state=options.save_storage_state,
                browser_channel=options.browser_channel,
                extra_headers=dict(options.extra_headers),
                max_steps=options.max_browser_steps,
                action_policy=options.action_policy,
                insecure_tls=options.insecure_tls,
                quiet=options.quiet,
                interactive_wait_fn=options.interactive_wait_fn,
                networkidle_wait_ms=options.networkidle_wait_ms,
                page_timeout_ms=options.page_timeout_ms,
                progress=progress,
                llm_mode=options.llm_mode,
            )
            browser_res = run_browser_discovery(b_opts, llm=llm)
            warnings.extend(browser_res.warnings)
            notify(
                f"[discover] browser phase done: endpoints={len(browser_res.endpoints)} "
                f"js_captured={len(browser_res.captured_js)} cookies={len(browser_res.cookies)}"
            )
        except Exception as exc:
            warnings.append(f"browser discovery failed (continuing with static discovery): {exc}")
            notify(f"[discover] browser phase failed: {exc}")

    # Combine explicit headers + live authenticated session headers/cookies from the browser.
    merged_headers: dict[str, str] = {}
    merged_headers.update(browser_res.session_headers)
    merged_headers.update(options.extra_headers)

    merged_cookies: dict[str, str] = {}
    for hk, hv in list(merged_headers.items()):
        if hk.lower() == "cookie":
            merged_cookies.update(_parse_cookie_header(hv))
    merged_cookies.update(browser_res.cookies)

    notify(
        f"[discover] static phase start: js_seed={len(browser_res.captured_js)} "
        f"html_seed={len(browser_res.captured_html)}"
    )
    static_res: StaticDiscoveryResult = run_static_discovery(
        base_url,
        start_url=start_url,
        headers=merged_headers,
        cookies=merged_cookies,
        captured_js=browser_res.captured_js,
        captured_html=browser_res.captured_html,
        timeout=options.timeout,
        insecure_tls=options.insecure_tls,
        trust_env=options.trust_env,
        max_js_files=options.max_js_files,
        llm=llm,
        progress=progress,
        llm_mode=options.llm_mode,
    )
    warnings.extend(static_res.warnings)
    notify(
        f"[discover] static phase done: endpoints={len(static_res.endpoints)} "
        f"js_analyzed={len(static_res.js_files_analyzed)} openapi={len(static_res.openapi_urls)} "
        f"graphql={len(static_res.graphql_urls)}"
    )

    fused = _fuse_endpoints(browser_res.endpoints, static_res.endpoints)
    if static_res.workspace is not None:
        ws = static_res.workspace
        ws.observed_document_statuses.update(browser_res.document_statuses)
        for ep in browser_res.endpoints:
            ws.runtime_api_observations.append(
                {
                    "method": ep.method,
                    "path": ep.path,
                    "content_type": ep.request_content_type,
                    "fields": [p.name for p in ep.parameters if p.location != "header"][:10],
                }
            )
    notify(
        f"[discover] fused endpoints={len(fused)} (browser={len(browser_res.endpoints)}, "
        f"static={len(static_res.endpoints)})"
    )

    # A path-only auth/CAS endpoint cannot be planned safely without knowing a
    # field to inject; surface it loudly instead of silently producing plans=0.
    for ep in fused:
        if (
            ep.method in {"POST", "PUT", "PATCH"}
            and not ep.parameters
            and re.search(r"cas|sso|login|signin|oauth|oidc|saml|\bauth\b", ep.path, re.I)
        ):
            warning = (
                f"{ep.id} was discovered without request fields; planner will skip it until a real body is observed "
                "(use --interactive-login to trigger it or provide HAR)"
            )
            warnings.append(warning)
            notify(f"[discover] WARNING {warning}")
    spec_bundle = SpecBundle(
        endpoints=fused,
        api_base=base_url,
        kind="discovered",
        source=f"discover:{start_url}",
        warnings=warnings,
    )

    # Build in-memory session headers (including Cookie) for immediate follow-up scanning.
    scan_session_headers = dict(merged_headers)
    if merged_cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in merged_cookies.items())
        for hk in [k for k in scan_session_headers if k.lower() == "cookie"]:
            scan_session_headers.pop(hk, None)
        scan_session_headers["Cookie"] = cookie_str

    har_doc: dict[str, Any] | None = None
    if browser_res.har_entries:
        har_doc = {
            "log": {
                "version": "1.2",
                "creator": {"name": "MorphOOB", "version": "0.1.0"},
                "entries": browser_res.har_entries,
            }
        }

    stats = {
        "browser_used": browser_res.browser_used or ("disabled" if not options.use_browser else "unavailable"),
        "visited_urls": len(browser_res.visited_urls),
        "auth_wall_detected": browser_res.auth_wall_detected,
        "auth_wall_reason": browser_res.auth_wall_reason,
        "action_policy": options.action_policy,
        "networkidle_wait_ms": options.networkidle_wait_ms,
        "page_timeout_ms": options.page_timeout_ms,
        "trust_env": options.trust_env,
        "skipped_controls": len(browser_res.skipped_controls),
        "browser_steps": len(browser_res.trace),
        "browser_endpoints": len(browser_res.endpoints),
        "static_endpoints": len(static_res.endpoints),
        "fused_endpoints": len(fused),
        "js_captured_runtime": len(browser_res.captured_js),
        "js_analyzed_total": len(static_res.js_files_analyzed),
        "openapi_urls": static_res.openapi_urls,
        "graphql_urls": static_res.graphql_urls,
    }

    return DiscoveryBundle(
        spec_bundle=spec_bundle,
        session_headers=scan_session_headers,
        js_sources=dict(static_res.analyzed_js_sources),
        workspace=static_res.workspace,
        har_document=har_doc,
        stats=stats,
        skipped_controls=browser_res.skipped_controls,
        browser_trace=[asdict(t) for t in browser_res.trace],
        warnings=warnings,
        auth_wall_detected=browser_res.auth_wall_detected,
        auth_wall_reason=browser_res.auth_wall_reason,
    )


def write_discovery_artifacts(bundle: DiscoveryBundle, out_dir: str | Path) -> dict[str, str]:
    """Persist redacted surface.json and (if recorded) captured.har."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    surface_path = out / "surface.json"
    surface_path.write_text(
        json.dumps(bundle.public_summary_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    written["surface"] = str(surface_path)
    if bundle.har_document is not None:
        har_path = out / "captured.har"
        har_path.write_text(
            json.dumps(bundle.har_document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        written["har"] = str(har_path)
    return written
