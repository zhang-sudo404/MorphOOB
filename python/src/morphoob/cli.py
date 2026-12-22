"""MorphOOB command line interface."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .console import (
    BOLD_MAGENTA,
    CYAN,
    DEBUG,
    GRAY,
    GREEN,
    MAGENTA,
    NORMAL,
    SILENT,
    VERBOSE,
    YELLOW,
    Console,
    env_debug_enabled,
    format_ms,
    strip_ansi,
)
from .coordinator import CampaignCoordinator, CoordinatorOptions
from .discover import DiscoverOptions, discover_surface, write_discovery_artifacts
from .auto_templates import (
    default_template_dir,
    discover_auto_template_plans,
    load_bundled_template_index,
)
from .protocol_seeds import BUILTIN_PROFILES, discover_seed_plans
from .engine import (
    EngineClient,
    LocalDeliverer,
    ManagedEngine,
    find_engine_binary,
    wait_until_engine_ready,
)
from .llm import LLMSettings, LLMClient
from .orchestrator import Orchestrator, ScanOptions
from .planner import discover_and_plan_with_workspace
from .public_oob import build_public_oob_client
from .report import write_reports
from .spec import SpecBundle, load_spec
from .utils import redact_headers


def _redacted_plan_dict(plan: Any) -> dict[str, Any]:
    data = plan.model_dump()
    for step in data.get("steps") or []:
        if isinstance(step, dict) and isinstance(step.get("headers"), dict):
            step["headers"] = redact_headers(step["headers"])
    return data


def _add_llm_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--llm-model", default=None, help="OpenAI-compatible model name (env MORPHOOB_LLM_MODEL)")
    p.add_argument("--llm-base-url", default=None, help="OpenAI-compatible base URL (env MORPHOOB_LLM_BASE_URL)")
    p.add_argument("--llm-api-key", default=None, help="API key (or env MORPHOOB_LLM_API_KEY / OPENAI_API_KEY)")
    p.add_argument("--no-llm", action="store_true", help="disable LLM and use deterministic rules only")
    p.add_argument(
        "--llm-mode",
        choices=["conservative", "explore"],
        default="conservative",
        help="conservative (default, grounded/bounded LLM) or explore (lift soft AI caps: allow ungrounded same-origin hypotheses tagged llm_hypothesis in a deferred wave, larger JS/workspace/tool/revision/step budgets; hard safety locks & deterministic triage stay ON)",
    )


def _make_llm(args: argparse.Namespace) -> LLMClient:
    settings = LLMSettings.from_env(
        enabled=not getattr(args, "no_llm", False),
        model=getattr(args, "llm_model", None),
        base_url=getattr(args, "llm_base_url", None),
        api_key=getattr(args, "llm_api_key", None),
    )
    client = LLMClient(settings)
    budget = int(getattr(args, "llm_max_calls", 0) or 0)
    if budget > 0:
        client.max_calls = budget
    return client


def _parse_headers(raw_headers: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in raw_headers or []:
        if ":" not in raw:
            raise SystemExit(f"invalid header (expected 'Name: Value'): {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise SystemExit(f"invalid header name: {raw!r}")
        out[name] = value.strip()
    return out


def _add_discovery_args(p: argparse.ArgumentParser) -> None:
    d_group = p.add_argument_group("discovery (used with --url)")
    d_group.add_argument("--browser", action=argparse.BooleanOptionalAction, default=True, help="enable Playwright browser exploration & dual CDP capture")
    d_group.add_argument("--headless", action=argparse.BooleanOptionalAction, default=True, help="run browser headlessly (automatically headed when --interactive-login is set)")
    d_group.add_argument("--interactive-login", action="store_true", help="open a visible browser window so you can complete login/MFA/CAPTCHA before automated exploration")
    d_group.add_argument("--storage-state", default=None, help="load saved Playwright storage_state.json for authenticated discovery")
    d_group.add_argument("--save-storage-state", default=None, help="save authenticated Playwright storage_state.json after login/discovery")
    d_group.add_argument("--browser-channel", choices=["auto", "chrome", "msedge", "chromium"], default="auto", help="browser binary channel used by Playwright")
    d_group.add_argument("--max-browser-steps", type=int, default=12, help="max interactive exploration steps in browser (1-30)")
    d_group.add_argument("--action-policy", choices=["safe", "deferred"], default="safe", help="safe: skip destructive/logout buttons (log to skipped_controls); deferred: execute mutating controls then logout at the very end")
    d_group.add_argument("--max-js-files", type=int, default=35, help="max same-origin JS bundles analyzed statically")
    d_group.add_argument("--networkidle-wait-ms", type=int, default=5000, help="wait for networkidle after navigation for heavy SPA bundles (ms; 0 disables; timeout falls back to DOMContentLoaded + settle)")
    d_group.add_argument("--page-timeout-ms", type=int, default=25000, help="Playwright page.goto timeout in ms (default 25000); on timeout partial JS/HTML capture is preserved and exploration continues")
    d_group.add_argument("--fetch-timeout", type=float, default=15.0, help="static HTML/JS/OpenAPI fetch timeout in seconds (default 15)")
    d_group.add_argument("--trust-env", action="store_true", help="static HTML/JS fetches honor system HTTP(S)_PROXY environment variables (httpx trust_env)")
    d_group.add_argument("--progress", action=argparse.BooleanOptionalAction, default=True, help="print live discovery progress to stderr (JS bundles, endpoints, fields)")


def _add_output_args(p: argparse.ArgumentParser, *, top_level: bool = False) -> None:
    prefix = "top_" if top_level else ""
    group = p.add_argument_group("output")
    group.add_argument(
        "-q",
        "--quiet",
        "-s",
        "--silent",
        dest=f"{prefix}quiet",
        action="store_true",
        default=False,
        help="silent mode: hide banner and progress logs; emit only results and errors",
    )
    group.add_argument(
        "-v",
        "--verbose",
        dest=f"{prefix}verbose",
        action="count",
        default=0,
        help="increase output verbosity (-v verbose details, -vv debug diagnostics)",
    )
    group.add_argument(
        "--debug",
        dest=f"{prefix}debug",
        action="store_true",
        default=False,
        help="debug mode (equivalent to -vv; prints tracebacks on error)",
    )
    group.add_argument(
        "-nc",
        "--no-color",
        dest=f"{prefix}no_color",
        action="store_true",
        default=False,
        help="disable ANSI colors (also respects NO_COLOR env var)",
    )
    group.add_argument(
        "-nb",
        "--no-banner",
        dest=f"{prefix}no_banner",
        action="store_true",
        default=False,
        help="hide the ASCII logo banner",
    )


def _is_debug(args: argparse.Namespace) -> bool:
    verbose_n = int(getattr(args, "verbose", 0) or 0) + int(getattr(args, "top_verbose", 0) or 0)
    return bool(
        getattr(args, "debug", False)
        or getattr(args, "top_debug", False)
        or verbose_n >= 2
        or env_debug_enabled()
    )


def _make_console(args: argparse.Namespace, *, json_mode: bool = False) -> Console:
    quiet = bool(getattr(args, "quiet", False) or getattr(args, "top_quiet", False))
    verbose_n = int(getattr(args, "verbose", 0) or 0) + int(getattr(args, "top_verbose", 0) or 0)
    debug = bool(getattr(args, "debug", False) or getattr(args, "top_debug", False))
    no_color = bool(getattr(args, "no_color", False) or getattr(args, "top_no_color", False))
    no_banner = bool(getattr(args, "no_banner", False) or getattr(args, "top_no_banner", False))
    if quiet:
        verbosity = SILENT
    elif debug or verbose_n >= 2 or env_debug_enabled():
        verbosity = DEBUG
    elif verbose_n >= 1:
        verbosity = VERBOSE
    elif json_mode:
        verbosity = SILENT
    else:
        verbosity = NORMAL
    return Console(
        verbosity=verbosity,
        no_color=no_color,
        show_banner=not (no_banner or json_mode or quiet),
    )


def _discovery_progress(args: argparse.Namespace, console: Console) -> Callable[[str], None] | None:
    if console.verbosity == SILENT or not getattr(args, "progress", True):
        return None
    return console.route_log


def _load_discovery_context(
    args: argparse.Namespace,
    *,
    llm: LLMClient | None = None,
    console: Console | None = None,
) -> tuple[SpecBundle, dict[str, str], dict[str, str], Any, bool, str]:
    c = console or _make_console(args)
    har = getattr(args, "har", None)
    spec = getattr(args, "spec", None)
    url = getattr(args, "url", None)
    base = getattr(args, "base_url", None)
    extra_hdrs = _parse_headers(getattr(args, "header", None))
    if url:
        disc = discover_surface(
            DiscoverOptions(
                url=url,
                base_url=base or "",
                use_browser=getattr(args, "browser", True),
                headless=getattr(args, "headless", True),
                interactive_login=getattr(args, "interactive_login", False),
                storage_state=getattr(args, "storage_state", None),
                save_storage_state=getattr(args, "save_storage_state", None),
                browser_channel=getattr(args, "browser_channel", "auto"),
                extra_headers=extra_hdrs,
                max_browser_steps=getattr(args, "max_browser_steps", 12),
                action_policy=getattr(args, "action_policy", "safe"),
                max_js_files=getattr(args, "max_js_files", 35),
                insecure_tls=getattr(args, "insecure_tls", False),
                trust_env=getattr(args, "trust_env", False),
                timeout=getattr(args, "fetch_timeout", 15.0),
                page_timeout_ms=getattr(args, "page_timeout_ms", 25000),
                quiet=(c.verbosity == SILENT),
                networkidle_wait_ms=getattr(args, "networkidle_wait_ms", 5000),
                progress=_discovery_progress(args, c),
                llm_mode=getattr(args, "llm_mode", "conservative") or "conservative",
            ),
            llm=llm if (llm and llm.available) else None,
        )
        out_dir = getattr(args, "out", "")
        if out_dir:
            write_discovery_artifacts(disc, out_dir)
        return (
            disc.spec_bundle,
            disc.session_headers,
            disc.js_sources,
            disc.workspace,
            disc.auth_wall_detected,
            disc.auth_wall_reason,
        )
    source_name = None
    if har:
        source_name = har
    elif spec:
        source_name = spec
    if har:
        bundle = load_spec(path=har, base_url=base)
    elif spec:
        bundle = load_spec(path=spec, base_url=base)
    else:
        raise SystemExit("provide --url <https://target>, --spec <openapi.yaml|json>, or --har <traffic.har>")
    bundle.source = source_name or bundle.source
    return bundle, extra_hdrs, {}, None, False, ""


def _load_bundle(
    args: argparse.Namespace, *, llm: LLMClient | None = None
) -> tuple[SpecBundle, dict[str, str], dict[str, str]]:
    bundle, session_headers, js_sources, _, _, _ = _load_discovery_context(args, llm=llm)
    return bundle, session_headers, js_sources


def _print_plan_summary(plans: list[Any], warnings: list[str], console: Console) -> None:
    if not plans:
        console.inf("No carrier plans found.")
    for p in plans:
        for line in console.format_plan_lines(p):
            console.out(line)
    for w in warnings:
        console.warn(w)


def cmd_discover(args: argparse.Namespace) -> int:
    console = _make_console(args, json_mode=args.json)
    console.banner(__version__)
    llm = _make_llm(args)
    disc = discover_surface(
        DiscoverOptions(
            url=args.url,
            base_url=args.base_url or "",
            use_browser=args.browser,
            headless=args.headless,
            interactive_login=args.interactive_login,
            storage_state=args.storage_state,
            save_storage_state=args.save_storage_state,
            browser_channel=args.browser_channel,
            extra_headers=_parse_headers(args.header),
            max_browser_steps=args.max_browser_steps,
            action_policy=args.action_policy,
            max_js_files=args.max_js_files,
            insecure_tls=args.insecure_tls,
            trust_env=args.trust_env,
            timeout=args.fetch_timeout,
            page_timeout_ms=args.page_timeout_ms,
            quiet=(console.verbosity == SILENT),
            networkidle_wait_ms=getattr(args, "networkidle_wait_ms", 5000),
            progress=_discovery_progress(args, console),
            llm_mode=getattr(args, "llm_mode", "conservative") or "conservative",
        ),
        llm=llm if llm.available else None,
    )
    written: dict[str, str] = {}
    if args.out:
        written = write_discovery_artifacts(disc, args.out)
    payload = disc.public_summary_dict()
    if args.json:
        console.out(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        st = disc.stats
        console.inf(
            f"api_base={disc.spec_bundle.api_base}  endpoints={st.get('fused_endpoints', 0)} "
            f"(browser={st.get('browser_endpoints', 0)}, static={st.get('static_endpoints', 0)})  "
            f"js_runtime={st.get('js_captured_runtime', 0)}  js_total={st.get('js_analyzed_total', 0)}  "
            f"browser={st.get('browser_used')}"
        )
        c_out = console.stdout_color and console.verbosity != SILENT
        for ep in disc.spec_bundle.endpoints:
            tags = ",".join(ep.tags) if ep.tags else "-"
            fields = ", ".join(p.path for p in ep.parameters[:6])
            method_s = console._paint(f"{ep.method:<6}", CYAN, color=c_out)
            tags_s = console._paint(f"[{tags}]", GRAY, color=c_out)
            fields_s = f"fields={fields or '-'}"
            console.out(f"  {method_s} {ep.path:<40} {tags_s}  {fields_s}")
        for w in disc.warnings:
            console.warn(w)
        for k, path in written.items():
            console.inf(f"artifact[{k}]: {path}")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    console = _make_console(args, json_mode=args.json)
    console.banner(__version__)
    llm = _make_llm(args)
    llm_mode = getattr(args, "llm_mode", "conservative") or "conservative"
    if llm.available and llm_mode == "explore":
        console.warn(
            "llm_mode=explore enabled: ungrounded same-origin hypotheses & expanded budgets active "
            "(origin lock, canary/redirect lock, anti-cross-talk, and deterministic triage remain ON)"
        )
    bundle, _, _, workspace, _, _ = _load_discovery_context(args, llm=llm, console=console)
    plans, warnings, enriched_eps = discover_and_plan_with_workspace(
        bundle.endpoints,
        workspace=workspace,
        llm=llm,
        business_hint=getattr(args, "business_hint", "") or "",
        max_candidates=args.max_candidates,
        use_llm=not args.no_llm,
        llm_mode=llm_mode,
    )
    bundle.endpoints = enriched_eps
    warnings = bundle.warnings + warnings
    payload = {
        "api_base": bundle.api_base,
        "kind": bundle.kind,
        "source": bundle.source,
        "llm_enabled": llm.available,
        "llm_mode": llm_mode,
        "plans": [_redacted_plan_dict(p) for p in plans],
        "warnings": warnings,
    }
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "plans.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        console.inf(f"plans written: {out / 'plans.json'}")
    if args.json:
        console.out(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        console.inf(
            f"api_base={bundle.api_base or '(unknown, pass --base-url)'}  "
            f"endpoints={len(bundle.endpoints)}  plans={len(plans)}"
        )
        _print_plan_summary(plans, warnings, console)
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    console = _make_console(args, json_mode=getattr(args, "json", False))
    settings = LLMSettings.from_env(enabled=True)
    try:
        engine_path = str(find_engine_binary(None))
        engine_exists = True
    except Exception:
        engine_path = ""
        engine_exists = False
    info: dict[str, Any] = {
        "version": __version__,
        "python": sys.version.split()[0],
        "cwd": str(Path.cwd()),
        "engine": {
            "binary": engine_path,
            "exists": engine_exists,
            "env_MORPHOOB_ENGINE_BIN_set": bool(os.getenv("MORPHOOB_ENGINE_BIN")),
        },
        "llm": {
            "enabled": bool(settings.enabled),
            "model": settings.model,
            "base_url": settings.base_url,
            "api_key_set": bool(settings.api_key),
        },
        "oob_providers": ["engine", "dnslog", "webhook.site"],
        "builtin_seed_profiles": [str(p.get("id")) for p in BUILTIN_PROFILES],
        "templates": {
            "directory": str(default_template_dir()),
            "present": (default_template_dir() / "http" / "cves").is_dir(),
            "bundled_index_templates": len(load_bundled_template_index()),
            "auto_sync": os.getenv("MORPHOOB_TEMPLATE_AUTOSYNC", "1"),
        },
        "history_file": str(_history_file()),
        "env_files": {
            "repo_dotenv": (Path(__file__).resolve().parents[3] / ".env").is_file(),
            "cwd_dotenv": (Path.cwd() / ".env").is_file(),
        },
    }
    if getattr(args, "json", False):
        console.out(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    console.header("config", str(info["version"]))
    console.rule("Environment")
    c_out = console.stdout_color and console.verbosity != SILENT
    console.out(f"  python        : {info['python']}")
    console.out(f"  cwd           : {info['cwd']}")
    eng = info["engine"]
    eng_state = (
        console._paint("found", GREEN, color=c_out)
        if eng["exists"]
        else console._paint("missing", YELLOW, color=c_out)
    )
    console.out(f"  engine        : {eng['binary'] or '(not found)'} [{eng_state}]")
    llm = info["llm"]
    llm_key = (
        console._paint("set", GREEN, color=c_out)
        if llm["api_key_set"]
        else console._paint("unset", GRAY, color=c_out)
    )
    console.out(
        f"  llm           : enabled={llm['enabled']}  model={llm['model'] or '-'}  "
        f"base_url={llm['base_url'] or '-'}  api_key={llm_key}"
    )
    console.out(f"  oob providers : {', '.join(info['oob_providers'])}")
    console.out(f"  builtin seeds : {', '.join(info['builtin_seed_profiles']) or '-'}")
    tpl = info["templates"]
    console.out(
        f"  templates     : dir={tpl['directory']}  present={tpl['present']}  "
        f"bundled={tpl['bundled_index_templates']}  auto_sync={tpl['auto_sync']}"
    )
    console.out(f"  history       : {info['history_file']}")
    return 0


def _history_file() -> Path:
    override = os.getenv("MORPHOOB_HISTORY_FILE", "").strip()
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    try:
        root = here.parents[3]
        if (root / "pyproject.toml").is_file():
            return root / "out" / "scan-history.jsonl"
    except IndexError:
        pass
    return Path.home() / ".morphoob" / "scan-history.jsonl"


def _append_scan_history(
    report: Any, *, out_dir: Path, profile: str, seed_matches: list[str] | None = None
) -> None:
    """Append operational metadata only; planner never reads this history."""
    hist = _history_file()
    hist.parent.mkdir(parents=True, exist_ok=True)
    counts = dict(getattr(report, "counts", {}) or {})
    positive = sum(
        int(counts.get(k, 0))
        for k in ("full_read", "redirect_following", "blind_http", "dns_only")
    )
    record = {
        "timestamp": getattr(report, "scanned_at", ""),
        "base_url": getattr(report, "base_url", ""),
        "out_dir": str(out_dir.resolve()),
        "profile": profile,
        "plans": int(getattr(report, "total_plans", 0) or 0),
        "positive": positive,
        "counts": counts,
        "llm_model": getattr(report, "llm_model", ""),
        "seed_matches": list(seed_matches or []),
    }
    with hist.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def cmd_history(args: argparse.Namespace) -> int:
    console = _make_console(args, json_mode=getattr(args, "json", False))
    hist = _history_file()
    records: list[dict[str, Any]] = []
    if hist.is_file():
        for line in hist.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                records.append(rec)
    limit = max(1, int(getattr(args, "limit", 20) or 20))
    records = records[-limit:]
    if getattr(args, "json", False):
        console.out(json.dumps(records, ensure_ascii=False, indent=2))
        return 0
    console.header("history", __version__)
    if not records:
        console.inf("no scan history yet")
        return 0
    c_out = console.stdout_color and console.verbosity != SILENT
    for rec in records:
        pos = int(rec.get("positive", 0) or 0)
        pos_s = console._paint(f"positive={pos:<2}", GREEN if pos > 0 else GRAY, color=c_out)
        console.out(
            f"{rec.get('timestamp', '-')}  plans={rec.get('plans', 0):<3} "
            f"{pos_s} {rec.get('base_url', '-')}  "
            f"out={rec.get('out_dir', '-')}"
        )
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    import time

    json_mode = bool(getattr(args, "json", False))
    console = _make_console(args, json_mode=json_mode or bool(args.plan_only))
    console.banner(__version__)
    scan_t0 = time.monotonic()
    llm = _make_llm(args)
    usage_start = (
        dict(llm.usage_snapshot())
        if callable(getattr(llm, "usage_snapshot", None))
        else None
    )
    disc_t0 = time.monotonic()
    llm_mode = getattr(args, "llm_mode", "conservative") or "conservative"
    allow_destructive = bool(getattr(args, "allow_destructive_paths", False))
    if llm.available and llm_mode == "explore":
        console.warn(
            "llm_mode=explore enabled: ungrounded same-origin hypotheses & expanded budgets active "
            "(origin lock, canary/redirect lock, anti-cross-talk, and deterministic triage remain ON)"
        )
    if allow_destructive:
        console.warn(
            "--allow-destructive-paths enabled: revise_candidate_spec may target logout/delete/pay paths on the authorized origin"
        )
    bundle, session_headers, js_sources, workspace, auth_wall_detected, auth_wall_reason = _load_discovery_context(
        args, llm=llm, console=console
    )
    discovery_ms = int((time.monotonic() - disc_t0) * 1000)
    base_url = (args.base_url or bundle.api_base or "").rstrip("/")
    if not base_url:
        raise SystemExit("target base URL is unknown; pass --base-url http://host:port")
    profile_mode = getattr(args, "profile", "quick") or "quick"
    eff_max_cand = max(args.max_candidates, 48) if profile_mode == "thorough" else args.max_candidates
    if llm_mode == "explore" and profile_mode == "thorough":
        eff_max_cand = max(eff_max_cand, 64)
    eff_max_steps = max(args.max_agent_steps, 12) if profile_mode == "thorough" else args.max_agent_steps
    if llm_mode == "explore":
        eff_max_steps = max(eff_max_steps, 20)
    plan_t0 = time.monotonic()
    plans, warnings, enriched_eps = discover_and_plan_with_workspace(
        bundle.endpoints,
        workspace=workspace,
        llm=llm,
        business_hint=args.business_hint or "",
        max_candidates=eff_max_cand,
        use_llm=not args.no_llm,
        llm_mode=llm_mode,
    )
    planning_ms = int((time.monotonic() - plan_t0) * 1000)
    bundle.endpoints = enriched_eps
    warnings = bundle.warnings + warnings
    # Product/protocol seed layer: fingerprints the landing page and adds raw
    # request templates for hidden protocol surfaces (SAML SOAP, XML, etc.).
    seed_t0 = time.monotonic()
    seed_plans, seed_warnings, _seed_meta = discover_seed_plans(
        base_url,
        seed_file=getattr(args, "seed_file", None),
        nuclei_templates=list(getattr(args, "nuclei_template", None) or []),
        use_builtin=not bool(getattr(args, "no_builtin_seeds", False)),
        headers=session_headers,
        timeout=float(getattr(args, "fetch_timeout", 12.0) or 12.0),
        insecure_tls=args.insecure_tls,
        trust_env=bool(getattr(args, "trust_env", False)),
        progress=(console.route_log if console.verbosity != SILENT else None),
    )
    warnings.extend(seed_warnings)
    auto_plans: list[Any] = []
    auto_meta: dict[str, Any] = {}
    if getattr(args, "auto_templates", True):
        auto_plans, auto_warnings, auto_meta = discover_auto_template_plans(
            base_url,
            headers=session_headers,
            timeout=float(getattr(args, "fetch_timeout", 12.0) or 12.0),
            insecure_tls=args.insecure_tls,
            trust_env=bool(getattr(args, "trust_env", False)),
            limit=int(getattr(args, "template_limit", 12) or 12),
            directory=getattr(args, "template_dir", None),
            auto_sync=True,
            progress=(console.route_log if console.verbosity != SILENT else None),
        )
        warnings.extend(auto_warnings)
        auto_selected = list(auto_meta.get("selected") or [])
        if auto_selected:
            _seed_meta = dict(_seed_meta or {})
            _seed_meta["matched"] = list(_seed_meta.get("matched") or []) + [
                f"auto:{x}" for x in auto_selected
            ]
    seeds_ms = int((time.monotonic() - seed_t0) * 1000)
    merged_seed_plans = list(seed_plans) + list(auto_plans)
    if merged_seed_plans:
        seen_seed_sigs: set[tuple[Any, ...]] = set()
        unique_seed_plans: list[Any] = []
        for plan in merged_seed_plans:
            sig = (
                tuple(
                    ((s.method or "GET").upper(), s.path, s.content_type or "")
                    for s in plan.steps
                ),
                plan.inject.location,
                plan.inject.carrier,
            )
            if sig in seen_seed_sigs:
                continue
            seen_seed_sigs.add(sig)
            unique_seed_plans.append(plan)
        plans = sorted(
            plans + unique_seed_plans,
            key=lambda p: (-p.confidence, p.endpoint_id, p.inject.path, p.inject.carrier),
        )
        for idx, plan in enumerate(plans, start=1):
            plan.id = f"P{idx:03d}"
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.plan_only:
        payload = {
            "api_base": base_url,
            "source": bundle.source,
            "plans": [_redacted_plan_dict(p) for p in plans],
            "warnings": warnings,
        }
        path = out_dir / "plans.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        console.out(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    options = ScanOptions(
        base_url=base_url,
        extra_headers=session_headers,
        callback_wait=args.callback_wait,
        max_repair_rounds=args.max_repair_rounds,
        workers=args.workers,
        request_timeout_ms=args.timeout_ms,
        insecure_tls=args.insecure_tls,
        redirect_check=args.redirect_check,
        stack=args.stack,
        quiet=(console.verbosity == SILENT),
        adaptive_agent=args.adaptive_agent,
        max_agent_steps=eff_max_steps,
        playbooks_path=args.playbooks,
        read_only=bool(getattr(args, "read_only", False)),
        llm_mode=llm_mode,
        allow_destructive_paths=allow_destructive,
    )

    managed: ManagedEngine | None = None
    deliverer: LocalDeliverer | None = None
    oob_provider = getattr(args, "oob_provider", "engine") or "engine"
    engine: Any
    if oob_provider != "engine":
        # Public callback service (dnslog.cn / webhook.site) reachable from the target.
        # There is no Go engine here, so target requests always leave from this machine.
        engine = build_public_oob_client(oob_provider)
        if args.engine_url:
            console.warn(f"--engine-url is ignored when --oob-provider {oob_provider} is used")
    elif args.engine_url:
        engine = wait_until_engine_ready(args.engine_url)
    else:
        if args.oob_advertise and args.http_listen.strip().endswith(":0"):
            console.warn(
                "--oob-advertise is set while --http-listen uses an ephemeral port (:0); "
                "pass an explicit port (e.g. --http-listen 0.0.0.0:9091) matching --oob-advertise."
            )
        managed = ManagedEngine(
            binary=args.engine_bin,
            http_listen=args.http_listen,
            dns_listen=args.dns_listen,
            control_listen=args.control_listen,
            advertise=args.oob_advertise,
            dns_answer=args.dns_answer,
        )
        engine = managed.start()
    try:
        engine_info = engine.health()
        deliver_from = "local" if oob_provider != "engine" else args.deliver_from
        if deliver_from == "local":
            # Target requests leave from this machine (same egress as discovery);
            # probe registration / response morphing / callback telemetry stay on the engine.
            deliverer = LocalDeliverer(engine, trust_env=getattr(args, "trust_env", False))
        engine_info["deliver_from"] = deliver_from
        engine_info["oob_provider"] = oob_provider
        if oob_provider != "engine":
            console.inf(
                f"oob provider: {oob_provider}  callback base={engine_info.get('base_url')}"
            )
            console.inf(f"delivery: local (this machine)  callbacks/events: {oob_provider}")
        else:
            console.inf(
                f"engine: {engine.control_url}  base_url={engine_info.get('base_url')}  "
                f"dns={engine_info.get('dns_listen') or 'off'}"
            )
            if deliverer is not None:
                console.inf(
                    f"delivery: local (this machine)  oob/morph/events: {engine.control_url}"
                )
            else:
                console.vrb(f"delivery: engine ({engine.control_url})")
        if llm.available:
            mode_tag = f", {llm_mode}" if llm_mode != "conservative" else ""
            llm_state = console._paint(
                f"on ({llm.settings.model or 'configured'}{mode_tag})",
                MAGENTA,
                color=console.stderr_color,
            )
        else:
            llm_state = console._paint("off", GRAY, color=console.stderr_color)
        console.inf(
            f"target: {base_url}  profile={profile_mode}  llm={llm_state}  "
            f"endpoints={len(bundle.endpoints)}  plans={len(plans)}"
        )
        orchestrator = Orchestrator(
            engine,
            llm if llm.available else None,
            deliverer=deliverer,
            log_fn=console.route_log,
        )
        coordinator = CampaignCoordinator(orchestrator)
        report = coordinator.run(
            endpoints=bundle.endpoints,
            plans=plans,
            scan_options=options,
            coord_options=CoordinatorOptions(
                profile=profile_mode,
                max_duration_s=getattr(args, "max_duration", 0.0),
                max_candidates=eff_max_cand,
                auth_wall_detected=auth_wall_detected,
                auth_wall_reason=auth_wall_reason,
                business_hint=args.business_hint or "",
                spec_source=bundle.source,
                engine_info=engine_info,
            ),
            workspace=workspace,
            js_sources=js_sources,
        )
        report.warnings = warnings + report.warnings
        merged_timings = {
            "discovery_ms": discovery_ms,
            "planning_ms": planning_ms,
            "seeds_ms": seeds_ms,
            **dict(report.phase_timings_ms or {}),
        }
        merged_timings["total_ms"] = int((time.monotonic() - scan_t0) * 1000)
        report.phase_timings_ms = merged_timings
        if usage_start is not None and callable(getattr(llm, "usage_snapshot", None)):
            usage_end = llm.usage_snapshot()
            report.llm_usage = {
                k: max(0, int(usage_end.get(k, 0)) - int(usage_start.get(k, 0)))
                for k in ("calls", "prompt_tokens", "completion_tokens", "total_tokens")
            }
        formats = ["json", "md", "html", "sarif"] if not args.format else args.format
        written = write_reports(report, out_dir, formats)
        try:
            _append_scan_history(
                report,
                out_dir=out_dir,
                profile=profile_mode,
                seed_matches=list((_seed_meta or {}).get("matched") or []),
            )
        except Exception:
            pass
    finally:
        if deliverer is not None:
            deliverer.close()
        if managed is not None:
            managed.stop()
        elif args.engine_url or oob_provider != "engine":
            engine.close()

    if json_mode:
        console.out(json.dumps(report.model_dump(), ensure_ascii=False, indent=2))
        return 0

    positive = [
        f
        for f in report.findings
        if f.classification in {"full_read", "redirect_following", "blind_http", "dns_only"}
    ]
    if console.verbosity == SILENT:
        for f in positive:
            console.out(console.format_finding(f, for_stdout=True))
        return 0

    console.rule("MorphOOB Summary")
    pos_text = (
        console._paint(str(len(positive)), GREEN, color=console.stderr_color)
        if positive
        else "0"
    )
    console.inf(
        f"plans={report.total_plans}  positive={pos_text}  "
        f"filtered_callbacks={report.filtered_callback_count}  warnings={len(report.warnings)}"
    )
    if report.phase_timings_ms:
        t_parts = "  ".join(
            f"{k.removesuffix('_ms')}={format_ms(v)}"
            for k, v in report.phase_timings_ms.items()
        )
        console.inf(f"timings: {t_parts}")
    if report.llm_usage and report.llm_usage.get("calls", 0) > 0:
        u = report.llm_usage
        model_label = f"model={report.llm_model}  " if report.llm_model else ""
        calls_s = console._paint(
            f"calls={u.get('calls', 0)}", BOLD_MAGENTA, color=console.stderr_color
        )
        toks_s = console._paint(
            f"total_tokens={u.get('total_tokens', 0)}",
            BOLD_MAGENTA,
            color=console.stderr_color,
        )
        console.llm(
            f"{model_label}{calls_s}  {toks_s} "
            f"(prompt={u.get('prompt_tokens', 0)}, completion={u.get('completion_tokens', 0)})"
        )
    counts_str = "  ".join(f"{k}={v}" for k, v in sorted(report.counts.items())) or "none"
    console.inf(f"counts: {counts_str}")
    for f in positive:
        console.out(console.format_finding(f, for_stdout=True))
    if console.verbosity >= VERBOSE:
        for f in report.findings:
            if f not in positive:
                console.vrb(strip_ansi(console.format_finding(f, for_stdout=False)))
        for w in report.warnings:
            console.dbg(f"warning: {w}")
    for label, path in written.items():
        console.inf(f"report[{label}]: {path}")
    return 0


def cmd_engine(args: argparse.Namespace) -> int:
    binary = find_engine_binary(args.engine_bin)
    cmd = [str(binary), *args.passthrough]
    raise SystemExit(subprocess.call(cmd))


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import run_mcp

    run_mcp(transport=args.transport, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="morphoob", description="Go dynamic OOB engine + Python closed-loop SSRF audit agents")
    parser.add_argument("--version", action="version", version=f"morphoob {__version__}")
    _add_output_args(parser, top_level=True)
    sub = parser.add_subparsers(dest="command", required=True)

    # discover
    p_disc = sub.add_parser("discover", help="discover authenticated APIs via browser exploration + static JS/OpenAPI/GraphQL mining")
    p_disc.add_argument("--url", required=True, help="target starting URL (e.g. https://app.example.com)")
    p_disc.add_argument("--base-url", default="", help="optional origin override")
    p_disc.add_argument("--header", action="append", default=[], help="extra header (e.g. 'Authorization: Bearer ...' or 'Cookie: ...')")
    p_disc.add_argument("--out", default="", help="write surface.json and captured.har to this directory")
    p_disc.add_argument("--json", action="store_true", help="print discovery summary as JSON")
    p_disc.add_argument("--insecure-tls", action="store_true", help="skip TLS verification (lab use)")
    _add_output_args(p_disc)
    _add_discovery_args(p_disc)
    _add_llm_args(p_disc)
    p_disc.set_defaults(func=cmd_discover)

    # plan
    p_plan = sub.add_parser("plan", help="parse an API spec or discover a URL and print carrier plans (no probe requests sent)")
    p_plan.add_argument("--url", help="target URL for live browser + static discovery (no OpenAPI/HAR needed)")
    p_plan.add_argument("--spec", help="OpenAPI/Swagger spec path (YAML or JSON)")
    p_plan.add_argument("--har", help="HAR traffic file")
    p_plan.add_argument("--base-url", help="target base URL (or origin override for HAR)")
    p_plan.add_argument("--header", action="append", default=[], help="extra header for discovery")
    p_plan.add_argument("--business-hint", default="", help="extra business context for the planner")
    p_plan.add_argument("--max-candidates", type=int, default=24)
    p_plan.add_argument("--out", default="", help="write plans.json to this directory")
    p_plan.add_argument("--json", action="store_true", help="print JSON instead of a human summary")
    p_plan.add_argument("--insecure-tls", action="store_true", help="skip TLS verification (lab use)")
    _add_output_args(p_plan)
    _add_discovery_args(p_plan)
    _add_llm_args(p_plan)
    p_plan.set_defaults(func=cmd_plan)

    # scan
    p_scan = sub.add_parser("scan", help="run the closed-loop SSRF audit against a target")
    p_scan.add_argument("--url", help="target URL for standalone browser + static discovery followed by automatic scan")
    p_scan.add_argument("--spec", help="OpenAPI/Swagger spec path (YAML or JSON)")
    p_scan.add_argument("--har", help="HAR traffic file (replays recorded requests with canary injection)")
    p_scan.add_argument("--base-url", help="target base URL (required unless --url or spec defines an absolute server URL)")
    p_scan.add_argument("--out", default="out", help="report output directory (default: out)")
    p_scan.add_argument("--business-hint", default="", help="business context hint, e.g. '头像导入/文档导出/回调通知'")
    p_scan.add_argument(
        "--seed-file",
        default=None,
        help="optional JSON/YAML protocol seed profiles (fingerprint -> raw request templates with {url} canary slot)",
    )
    p_scan.add_argument(
        "--nuclei-template",
        action="append",
        default=[],
        help="import nuclei HTTP raw-request YAML template(s); {{interactsh-url}} becomes the canary slot (matchers ignored)",
    )
    p_scan.add_argument(
        "--no-builtin-seeds",
        action="store_true",
        help="disable built-in product protocol profiles (use only --seed-file/--nuclei-template)",
    )
    p_scan.add_argument(
        "--auto-templates",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="auto-sync/index nuclei SSRF-OAST templates and select by target fingerprint (default: on)",
    )
    p_scan.add_argument(
        "--template-dir",
        default=None,
        help="local nuclei-templates checkout (default: repo out/nuclei-templates or ~/.morphoob/nuclei-templates)",
    )
    p_scan.add_argument(
        "--template-limit",
        type=int,
        default=12,
        help="max auto-selected nuclei templates per scan (default 12)",
    )
    p_scan.add_argument("--header", action="append", default=[], help="extra header for every request, e.g. 'Authorization: Bearer ...'")
    p_scan.add_argument("--workers", type=int, default=4, help="plans processed concurrently (1-16)")
    p_scan.add_argument("--max-candidates", type=int, default=24)
    p_scan.add_argument("--profile", choices=["quick", "thorough"], default="quick", help="scan budget profile: quick (default, fast verification + 404/405 repair) or thorough (expanded waves + deeper agent step budget)")
    p_scan.add_argument("--max-duration", type=float, default=0.0, help="overall scan wall-clock timeout in seconds (0 uses profile default: 180s quick / 900s thorough)")
    p_scan.add_argument("--max-repair-rounds", type=int, default=2, help="max error-driven repair retries per plan (deterministic mode)")
    p_scan.add_argument("--adaptive-agent", action=argparse.BooleanOptionalAction, default=True, help="enable Agent-First bidirectional ReAct investigation when LLM is available")
    p_scan.add_argument("--max-agent-steps", type=int, default=6, help="max bidirectional ReAct steps per plan (1-20 conservative / 1-60 explore)")
    p_scan.add_argument(
        "--allow-destructive-paths",
        action="store_true",
        help="allow revise_candidate_spec to target logout/delete/pay paths on the authorized origin (lab/staging use only)",
    )
    p_scan.add_argument("--playbooks", default=None, help="optional custom YAML/JSON scenario playbook file")
    p_scan.add_argument("--callback-wait", type=float, default=3.0, help="seconds to wait for callbacks before triage")
    p_scan.add_argument("--timeout-ms", type=int, default=8000, help="per-request timeout used by the deliverer (Go engine or --deliver-from local)")
    p_scan.add_argument("--redirect-check", action=argparse.BooleanOptionalAction, default=True, help="run the safe /r -> /h2 redirect check")
    p_scan.add_argument(
        "--read-only",
        action="store_true",
        help="skip structurally mutating business plans (PUT/PATCH/DELETE and POST paths like add*/comment*/upload*); auth/login/proxy/trigger POSTs remain testable",
    )
    p_scan.add_argument(
        "--llm-max-calls",
        type=int,
        default=0,
        help="maximum LLM API calls for this scan (0 = unlimited); calls degrade to rules when exhausted",
    )
    p_scan.add_argument("--insecure-tls", action="store_true", help="skip TLS verification when talking to the target (lab use)")
    p_scan.add_argument("--stack", choices=["auto", "python", "node", "go", "java"], default="auto", help="remediation snippet stack")
    p_scan.add_argument("--plan-only", action="store_true", help="stop after planning and write out/plans.json")
    p_scan.add_argument("--json", action="store_true", help="print full ScanReport JSON to stdout (suppresses banner and progress logs)")
    p_scan.add_argument("--format", action="append", choices=["json", "md", "html", "sarif"], default=None, help="report formats (default: all)")
    _add_output_args(p_scan)
    _add_discovery_args(p_scan)
    engine_group = p_scan.add_argument_group("engine")
    engine_group.add_argument("--engine-bin", default=None, help="path to morphoobd executable")
    engine_group.add_argument("--engine-url", default=None, help="use an already-running control API, e.g. http://127.0.0.1:9092")
    engine_group.add_argument(
        "--deliver-from",
        choices=["engine", "local"],
        default="engine",
        help="where target HTTP requests are sent from: engine (default; Go deliverer on the "
             "engine host) or local (this machine, same egress as discovery; OOB registration, "
             "response morphing and callback events still go to --engine-url). Use local when "
             "the remote engine cannot reach the target (e.g. geo-blocked domestic assets).",
    )
    engine_group.add_argument(
        "--oob-provider",
        choices=["engine", "dnslog", "webhook.site"],
        default="engine",
        help="callback service behind the canary address: engine (default, Go morphoobd) or a "
             "public service the target can reach — dnslog (dnslog.cn, DNS-only) or webhook.site "
             "(blind HTTP). Public providers always deliver locally and ignore --engine-url.",
    )
    engine_group.add_argument("--http-listen", default="127.0.0.1:0", help="OOB HTTP bind address when auto-starting")
    engine_group.add_argument("--dns-listen", default="127.0.0.1:0", help="OOB DNS bind address when auto-starting (empty disables)")
    engine_group.add_argument("--control-listen", default="127.0.0.1:0", help="control API bind address when auto-starting")
    engine_group.add_argument("--oob-advertise", default="", help="base URL given to targets, e.g. http://host.docker.internal:9091")
    engine_group.add_argument("--dns-answer", default="127.0.0.1", help="IPv4 answer returned for DNS probe queries")
    _add_llm_args(p_scan)
    p_scan.set_defaults(func=cmd_scan)

    # effective configuration (secrets masked)
    p_cfg = sub.add_parser("config", help="show effective local configuration (secrets masked)")
    p_cfg.add_argument("--json", action="store_true")
    _add_output_args(p_cfg)
    p_cfg.set_defaults(func=cmd_config)

    # scan history (operational metadata only; never fed to the planner)
    p_hist = sub.add_parser("history", help="list recent scan summaries from out/scan-history.jsonl")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.add_argument("--json", action="store_true")
    _add_output_args(p_hist)
    p_hist.set_defaults(func=cmd_history)

    # engine passthrough
    p_eng = sub.add_parser("engine", help="run morphoobd with the supplied arguments")
    p_eng.add_argument("--engine-bin", default=None)
    p_eng.add_argument("passthrough", nargs=argparse.REMAINDER)
    p_eng.set_defaults(func=cmd_engine)

    # mcp
    p_mcp = sub.add_parser("mcp", help="run the MorphOOB MCP server")
    p_mcp.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    p_mcp.add_argument("--host", default="127.0.0.1", help="bind host for sse/streamable-http transports")
    p_mcp.add_argument("--port", type=int, default=8765, help="bind port for sse/streamable-http transports")
    p_mcp.set_defaults(func=cmd_mcp)

    return parser


def _run_engine_passthrough(raw_args: list[str]) -> int:
    engine_bin: str | None = None
    passthrough: list[str] = []
    i = 0
    while i < len(raw_args):
        tok = raw_args[i]
        if tok == "--":
            passthrough.extend(raw_args[i + 1 :])
            break
        if tok == "--engine-bin" and i + 1 < len(raw_args):
            engine_bin = raw_args[i + 1]
            i += 2
            continue
        if tok.startswith("--engine-bin="):
            engine_bin = tok.split("=", 1)[1]
            i += 1
            continue
        passthrough.append(tok)
        i += 1
    binary = find_engine_binary(engine_bin)
    return int(subprocess.call([str(binary), *passthrough]))


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "engine":
        try:
            return _run_engine_passthrough(raw[1:])
        except Exception as exc:
            if env_debug_enabled():
                raise
            Console(show_banner=False).error(str(exc))
            return 1
    parser = build_parser()
    args = parser.parse_args(raw)
    try:
        return int(args.func(args) or 0)
    except SystemExit:
        raise
    except Exception as exc:  # clean CLI error instead of a traceback
        if _is_debug(args):
            raise
        err_console = _make_console(args, json_mode=True)
        err_console.error(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
