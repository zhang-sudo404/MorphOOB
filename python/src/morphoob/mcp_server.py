"""MorphOOB MCP server (stdio / sse / streamable-http): expose planning, OOB probing and full scans.

Tools are thin wrappers around the same EngineClient / agents used by the CLI,
so any standard MCP client can drive the Go engine directly.
"""

from __future__ import annotations

import atexit
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .engine import EngineClient, EngineError, ManagedEngine, repo_root, wait_until_engine_ready
from .llm import LLMClient, LLMSettings
from .models import Attempt, CarrierPlan, Profile
from .orchestrator import Orchestrator, ScanOptions
from .planner import plan_carriers
from .remediation import remediation_for
from .report import write_reports
from .spec import load_spec
from .triage import score_event, triage
from .utils import redact_headers

mcp = FastMCP("MorphOOB")

POSITIVE = {"full_read", "redirect_following", "blind_http", "dns_only"}
ALLOWED_KINDS = {"text", "png", "jpeg", "gif", "svg", "json", "xml", "rss", "html", "redirect"}


class _EngineRuntime:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.managed: ManagedEngine | None = None
        self.engine: EngineClient | None = None

    def get_engine(self) -> EngineClient:
        with self._lock:
            if self.engine is not None:
                try:
                    self.engine.health()
                    return self.engine
                except EngineError:
                    self._stop_locked()
            control = os.getenv("MORPHOOB_CONTROL_URL", "").strip()
            if control:
                self.engine = wait_until_engine_ready(control)
                return self.engine
            managed = ManagedEngine(
                binary=os.getenv("MORPHOOB_ENGINE_BIN") or None,
                http_listen=os.getenv("MORPHOOB_HTTP_LISTEN", "127.0.0.1:9091"),
                dns_listen=os.getenv("MORPHOOB_DNS_LISTEN", "127.0.0.1:15353"),
                control_listen=os.getenv("MORPHOOB_CONTROL_LISTEN", "127.0.0.1:9092"),
                advertise=os.getenv("MORPHOOB_OOB_ADVERTISE", ""),
                dns_answer=os.getenv("MORPHOOB_DNS_ANSWER", "127.0.0.1"),
            )
            self.engine = managed.start()
            self.managed = managed
            return self.engine

    def _stop_locked(self) -> None:
        if self.managed is not None:
            self.managed.stop()
            self.managed = None
        elif self.engine is not None:
            self.engine.close()
        self.engine = None

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()


_runtime = _EngineRuntime()
atexit.register(_runtime.stop)


def _llm(use_llm: bool) -> LLMClient:
    return LLMClient(LLMSettings.from_env(enabled=use_llm))


def _profile(profile_kind: str, status_code: int = 0, content_type: str = "", custom_body: str = "") -> Profile:
    kind = (profile_kind or "text").strip().lower()
    if kind not in ALLOWED_KINDS:
        raise ValueError(f"unsupported profile_kind {profile_kind!r}; allowed: {sorted(ALLOWED_KINDS)}")
    data: dict[str, Any] = {"kind": kind}
    if status_code:
        data["status_code"] = int(status_code)
    if content_type:
        data["content_type"] = content_type
    if custom_body:
        data["custom_body"] = custom_body
    return Profile(**data)


@mcp.tool()
def morphoob_plan(
    spec_path: str = "",
    spec_text: str = "",
    base_url: str = "",
    business_hint: str = "",
    max_candidates: int = 24,
    use_llm: bool = True,
) -> dict[str, Any]:
    """解析 OpenAPI/Swagger/HAR 并规划隐藏 SSRF 载体（不发包）。

    返回 CarrierPlan 列表：每个计划包含 steps（可含两步链）、inject（注入位置/字段/载体）、
    profile（初始 OOB 响应形态）与置信度。spec_path 与 spec_text 二选一。
    """
    if not spec_path and not spec_text:
        raise ValueError("provide spec_path or spec_text")
    bundle = load_spec(
        path=spec_path or None,
        text=spec_text or None,
        base_url=base_url or None,
        source_name=spec_path or "<inline>",
    )
    llm = _llm(use_llm)
    plans, warnings = plan_carriers(
        bundle.endpoints,
        llm=llm,
        business_hint=business_hint,
        max_candidates=max_candidates,
        use_llm=use_llm,
    )
    redacted_plans = []
    for p in plans:
        d = p.model_dump()
        for step in d.get("steps") or []:
            if isinstance(step, dict) and isinstance(step.get("headers"), dict):
                step["headers"] = redact_headers(step["headers"])
        redacted_plans.append(d)
    return {
        "api_base": bundle.api_base,
        "kind": bundle.kind,
        "llm_enabled": llm.available,
        "plans": redacted_plans,
        "warnings": bundle.warnings + warnings,
    }


@mcp.tool()
def morphoob_engine_start() -> dict[str, Any]:
    """启动（或复用）Go OOB 引擎并返回 health 信息。

    默认自动在 127.0.0.1:9091(HTTP) / 15353(DNS) / 9092(control) 启动；
    可用环境变量 MORPHOOB_CONTROL_URL 连接已有引擎，或用 MORPHOOB_OOB_ADVERTISE 指定对目标可见的回调基址。
    """
    engine = _runtime.get_engine()
    health = engine.health()
    health["control_url"] = engine.control_url
    return health


@mcp.tool()
def morphoob_register_probe(
    endpoint: str = "",
    carrier: str = "",
    field: str = "",
    profile_kind: str = "text",
    probe_id: str = "",
) -> dict[str, Any]:
    """注册一个金丝雀探针，返回 probe id、canary token、/c/<id> 与 /r/<id> 地址。"""
    engine = _runtime.get_engine()
    prof = _profile(profile_kind)
    out = engine.register_probe(
        endpoint=endpoint, carrier=carrier, field=field, profile=prof, probe_id=probe_id or None
    )
    out["oob_base"] = str(out.get("url", "")).split("/c/", 1)[0]
    return out


@mcp.tool()
def morphoob_morph_probe(
    probe_id: str,
    profile_kind: str = "text",
    status_code: int = 0,
    content_type: str = "",
    custom_body: str = "",
) -> dict[str, Any]:
    """实时变形某个探针的 OOB 响应（text/png/jpeg/gif/svg/json/xml/rss/html/redirect）。"""
    engine = _runtime.get_engine()
    prof = _profile(profile_kind, status_code, content_type, custom_body)
    return engine.morph_probe(probe_id, prof)


@mcp.tool()
def morphoob_deliver(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str = "",
    probe_id: str = "",
    timeout_ms: int = 8000,
    insecure_tls: bool = False,
) -> dict[str, Any]:
    """用 Go 引擎向目标接口发送一发请求（不跟随目标 3xx；带 probe_id 时记录精确派发时间）。"""
    engine = _runtime.get_engine()
    req: dict[str, Any] = {
        "method": method,
        "url": url,
        "headers": headers or {},
        "body": body,
        "timeout_ms": timeout_ms,
        "insecure_tls": insecure_tls,
    }
    if probe_id:
        req["probe_id"] = probe_id
    result = engine.deliver_one(req)
    headers_out = result.get("headers") or {}
    if isinstance(headers_out, dict):
        result["headers"] = redact_headers({str(k): str(v) for k, v in headers_out.items()})
    return result


@mcp.tool()
def morphoob_callbacks(
    probe_id: str = "",
    protocol: str = "",
    since_ms: int = 0,
    limit: int = 1000,
    target_base_url: str = "",
) -> dict[str, Any]:
    """读取 OOB 回调，并附带假回调溯源评分（fake_score / fake_reasons / is_fake）。"""
    engine = _runtime.get_engine()
    events = engine.events(probe_id or None, protocol or None, since_ms or None, limit)
    scored = [score_event(ev, target_base_url).model_dump() for ev in events]
    return {"events": scored, "count": len(scored)}


@mcp.tool()
def morphoob_triage(
    probe_id: str,
    canary_token: str,
    plan: dict[str, Any],
    attempts: list[dict[str, Any]],
    events: list[dict[str, Any]] | None = None,
    stack: str = "auto",
    use_llm: bool = True,
    target_base_url: str = "",
) -> dict[str, Any]:
    """按证据链定级：Full-Read / Redirect-Following / Blind-HTTP / DNS-Only，并过滤假回调、生成修复代码。

    events 为空时会自动从引擎读取该 probe 的原始回调。plan/attempts 结构见 CarrierPlan/Attempt 模型。
    """
    plan_obj = CarrierPlan(**plan)
    attempt_objs = [Attempt(**a) for a in attempts]
    if events is None:
        events = _runtime.get_engine().events(probe_id)
    result = triage(
        plan=plan_obj,
        probe_id=probe_id,
        canary_token=canary_token,
        attempts=attempt_objs,
        raw_events=events,
        llm=_llm(use_llm),
        stack=stack,
        target_base_url=target_base_url,
    )
    code = remediation_for(result.recommended_stack) if result.classification in POSITIVE else ""
    return {"triage": result.model_dump(), "remediation_code": code}


@mcp.tool()
def morphoob_scan(
    spec_path: str = "",
    har_path: str = "",
    base_url: str = "",
    out_dir: str = "",
    business_hint: str = "",
    max_candidates: int = 24,
    workers: int = 4,
    max_repair_rounds: int = 2,
    callback_wait: float = 3.0,
    use_llm: bool = True,
    stack: str = "auto",
    redirect_check: bool = True,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """一键闭环扫描：规划 → 注册探针 → 发包 → 报错修复/变形 → 等回调 → 溯源定级 → 写报告。

    返回报告文件路径与精简结论；完整证据链在 morphoob-report.json / md / html / sarif。
    """
    if not spec_path and not har_path:
        raise ValueError("provide spec_path or har_path")
    source_path = har_path or spec_path
    bundle = load_spec(path=source_path, base_url=base_url or None)
    target = (base_url or bundle.api_base or "").rstrip("/")
    if not target:
        raise ValueError("target base URL is unknown; provide base_url")
    llm = _llm(use_llm)
    plans, warnings = plan_carriers(
        bundle.endpoints,
        llm=llm,
        business_hint=business_hint,
        max_candidates=max_candidates,
        use_llm=use_llm,
    )
    warnings = bundle.warnings + warnings
    engine = _runtime.get_engine()
    engine_info = engine.health()
    options = ScanOptions(
        base_url=target,
        extra_headers=extra_headers or {},
        callback_wait=callback_wait,
        max_repair_rounds=max_repair_rounds,
        workers=workers,
        redirect_check=redirect_check,
        stack=stack,
        quiet=True,
    )
    orchestrator = Orchestrator(engine, llm if llm.available else None)
    report = orchestrator.execute(
        plans,
        options,
        spec_source=bundle.source,
        business_hint=business_hint,
        engine_info=engine_info,
        surface_endpoints=bundle.endpoints,
    )
    report.warnings = warnings + report.warnings
    if out_dir:
        out = Path(out_dir)
    else:
        root = repo_root() or Path.cwd()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out = root / "out" / f"mcp-scan-{stamp}"
    written = write_reports(report, out, ["json", "md", "html", "sarif"])
    positive = [f for f in report.findings if f.classification in POSITIVE]
    return {
        "base_url": target,
        "out_dir": str(out),
        "files": written,
        "total_plans": report.total_plans,
        "positive_count": len(positive),
        "counts": report.counts,
        "filtered_callback_count": report.filtered_callback_count,
        "llm_enabled": report.llm_enabled,
        "warnings": report.warnings,
        "findings": [
            {
                "plan_id": f.plan.id,
                "endpoint": f.plan.endpoint_id,
                "field": f.plan.inject.path,
                "carrier": f.plan.inject.carrier,
                "classification": f.classification,
                "severity": f.severity,
                "confidence": f.confidence,
                "probe_id": f.probe_id,
                "repair_rounds": f.repair_rounds,
                "accepted_events": len(f.accepted_events),
                "filtered_events": len(f.filtered_events),
                "reason": f.reason,
            }
            for f in report.findings
        ],
    }


def run_mcp(transport: str = "stdio", host: str = "127.0.0.1", port: int = 8765) -> None:
    """Run the MCP server. stdio for local hosts, sse/streamable-http for networked hosts."""
    mcp.settings.host = host
    mcp.settings.port = int(port)
    mcp.run(transport=transport)  # type: ignore[arg-type]


if __name__ == "__main__":
    run_mcp()
