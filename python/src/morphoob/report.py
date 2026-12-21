"""Report writers: JSON, Markdown, standalone HTML and SARIF 2.1.0."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from .models import Finding, ScanReport
from .remediation import GUIDANCE

POSITIVE = ["full_read", "redirect_following", "blind_http", "dns_only"]
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _one_line(value: Any, limit: int = 160) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _md_cell(value: Any, limit: int = 120) -> str:
    return _one_line(value, limit).replace("|", "\\|")


def _attempt_rows(finding: Finding, md: bool = True) -> list[str]:
    rows: list[str] = []
    for idx, a in enumerate(finding.attempts, start=1):
        status = str(a.status) if a.status is not None else "-"
        profile = f"{a.profile_kind}{a.url_suffix or ''}" + ("/r" if a.redirect_mode else "")
        detail = a.repair_reason or ""
        if a.error:
            detail = (detail + " " if detail else "") + f"ERR: {a.error}"
        if a.response_body:
            detail = (detail + " " if detail else "") + "resp: " + _one_line(a.response_body, 70)
        if md:
            rows.append(
                f"| {idx} | {a.phase} | {a.round} | {a.step_index + 1}:{a.step_name} | "
                f"{_md_cell(a.method + ' ' + a.url, 90)} | {status} | {a.elapsed_ms} | "
                f"{_md_cell(profile, 30)} | {_md_cell(detail, 130)} |"
            )
        else:
            rows.append(
                f"<tr><td>{idx}</td><td>{html.escape(a.phase)}</td><td>{a.round}</td>"
                f"<td>{a.step_index + 1}:{html.escape(a.step_name)}</td>"
                f"<td class='mono'>{html.escape(_one_line(a.method + ' ' + a.url, 110))}</td>"
                f"<td>{status}</td><td>{a.elapsed_ms}</td>"
                f"<td>{html.escape(profile)}</td><td>{html.escape(_one_line(detail, 160))}</td></tr>"
            )
    return rows


def _event_rows(events: list[Any], md: bool = True) -> list[str]:
    rows: list[str] = []
    for e in events:
        target_path = e.path or e.query_name or "-"
        if getattr(e, "query", ""):
            target_path = f"{target_path}?{e.query}"
        if getattr(e, "request_body", ""):
            target_path = f"{target_path} [body: {_one_line(e.request_body, 40)}]"
        if md:
            rows.append(
                f"| {e.protocol} | {e.hop} | {e.method or '-'} | {_md_cell(target_path, 70)} | "
                f"{_md_cell(e.remote_ip or '-', 40)} | {_md_cell(e.user_agent or '-', 60)} | "
                f"{e.latency_ms} | {e.served_kind or e.query_type or '-'} |"
            )
        else:
            rows.append(
                f"<tr><td>{html.escape(e.protocol)}</td><td>{e.hop}</td><td>{html.escape(e.method or '-')}</td>"
                f"<td class='mono'>{html.escape(_one_line(target_path, 90))}</td>"
                f"<td>{html.escape(e.remote_ip or '-')}</td>"
                f"<td>{html.escape(_one_line(e.user_agent or '-', 80))}</td>"
                f"<td>{e.latency_ms}</td><td>{html.escape(e.served_kind or e.query_type or '-')}</td></tr>"
            )
    return rows


def _agent_trace_rows(finding: Finding, md: bool = True) -> list[str]:
    rows: list[str] = []
    for step in finding.agent_trace:
        status = "ok" if step.ok else "blocked/err"
        args_str = json.dumps(step.args, ensure_ascii=False) if step.args else "{}"
        if md:
            rows.append(
                f"| {step.turn} | {_md_cell(step.tool, 30)} | {status} | "
                f"{_md_cell(step.thought, 90)} | {_md_cell(args_str, 90)} | {_md_cell(step.observation, 110)} |"
            )
        else:
            rows.append(
                f"<tr><td>{step.turn}</td><td class='mono'>{html.escape(step.tool)}</td><td>{html.escape(status)}</td>"
                f"<td>{html.escape(_one_line(step.thought, 120))}</td>"
                f"<td class='mono'>{html.escape(_one_line(args_str, 120))}</td>"
                f"<td class='mono'>{html.escape(_one_line(step.observation, 140))}</td></tr>"
            )
    return rows


def report_to_markdown(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append("# MorphOOB SSRF 审计报告")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：`{report.scanned_at}`")
    lines.append(f"- 目标：`{report.base_url}`")
    lines.append(f"- 规格来源：`{report.spec_source}`")
    deliver_from = str((report.engine or {}).get("deliver_from") or "").strip()
    oob_provider = str((report.engine or {}).get("oob_provider") or "").strip()
    if deliver_from:
        if deliver_from == "local":
            detail = (
                f"（本机发包，公共回调 provider：{oob_provider}）"
                if oob_provider not in {"", "engine"}
                else "（本机发包，引擎只做打点/变形/收回调）"
            )
        else:
            detail = "（引擎主机发包）"
        lines.append(f"- 投递出口：`{deliver_from}`{detail}")
    lines.append(
        f"- LLM：{'启用（' + report.llm_model + '）' if report.llm_enabled else '未启用（纯规则模式）'}"
    )
    if report.llm_usage and report.llm_usage.get("calls", 0) > 0:
        u = report.llm_usage
        lines.append(
            f"- LLM 用量：calls={u.get('calls', 0)}，prompt={u.get('prompt_tokens', 0)}，"
            f"completion={u.get('completion_tokens', 0)}，total={u.get('total_tokens', 0)}"
        )
    if report.phase_timings_ms:
        t_str = " / ".join(f"{k}={v}ms" for k, v in report.phase_timings_ms.items())
        lines.append(f"- 阶段耗时：`{t_str}`")
    lines.append(f"- 候选计划：{report.total_plans} 个；过滤假回调：{report.filtered_callback_count} 条")
    lines.append(
        "- 结论分布："
        + ("、".join(f"{k}={v}" for k, v in sorted(report.counts.items())) or "无")
    )
    lines.append("")
    lines.append("## 结论总览")
    lines.append("")
    lines.append("| 计划 | 入口 | 注入字段 / 载体 | 结论 | 级别 | 置信度 | 修复轮数 | 回调(采纳/过滤) |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for f in report.findings:
        title = f"{f.plan.steps[0].method} {f.plan.steps[0].path}" if f.plan.steps else f.plan.endpoint_id
        lines.append(
            f"| {f.plan.id} | {_md_cell(title, 70)} | {_md_cell(f.plan.inject.path, 50)} / {f.plan.inject.carrier} | "
            f"{f.classification_label} | {f.severity} | {f.confidence:.2f} | {f.repair_rounds} | "
            f"{len(f.accepted_events)} / {len(f.filtered_events)} |"
        )
    if report.warnings:
        lines.append("")
        lines.append("## 规划警告")
        lines.append("")
        for w in report.warnings:
            lines.append(f"- {w}")

    for f in sorted(report.findings, key=lambda x: SEVERITY_RANK.get(x.severity, 9)):
        lines.append("")
        lines.append(f"## {f.plan.id} · {f.classification_label}")
        lines.append("")
        lines.append(f"- 级别 / 置信度：**{f.severity}** / {f.confidence:.2f}")
        lines.append(f"- 计划：`{f.plan.title or f.plan.endpoint_id}`（source={f.plan.source}, confidence={f.plan.confidence}）")
        lines.append(f"- 规划理由：{f.plan.reason}")
        lines.append(f"- Probe：`{f.probe_id}`，canary：`{f.canary_token}`")
        lines.append(f"- 金丝雀注入基址：`{f.injected_url}`")
        lines.append(f"- 研判：{f.reason}")
        if f.llm_note:
            lines.append(f"- LLM 复核：{f.llm_note}")
        if f.evidence_snippet:
            lines.append("")
            lines.append("回显证据：")
            lines.append("")
            lines.append("```text")
            lines.append(_one_line(f.evidence_snippet, 1200))
            lines.append("```")

        lines.append("")
        lines.append("### 请求 / 修复轨迹")
        lines.append("")
        lines.append("| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        lines.extend(_attempt_rows(f, md=True))

        if f.agent_trace:
            lines.append("")
            lines.append("### 双端自适应调查轨迹")
            lines.append("")
            lines.append("| 轮次 | 工具 | 状态 | 推理 | 参数 | 观测 |")
            lines.append("|---|---|---|---|---|---|")
            lines.extend(_agent_trace_rows(f, md=True))

        lines.append("")
        lines.append("### 采纳的服务端回调")
        lines.append("")
        if f.accepted_events:
            lines.append("| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |")
            lines.append("|---|---|---|---|---|---|---|---|")
            lines.extend(_event_rows(f.accepted_events, md=True))
        else:
            lines.append("（无）")

        lines.append("")
        lines.append("### 被过滤的假回调")
        lines.append("")
        if f.filtered_events:
            lines.append("| 协议 | 来源 IP | User-Agent | 延迟ms | 风险分 | 过滤原因 |")
            lines.append("|---|---|---|---|---|---|")
            for e in f.filtered_events:
                lines.append(
                    f"| {e.protocol} | {_md_cell(e.remote_ip, 40)} | {_md_cell(e.user_agent or '-', 70)} | "
                    f"{e.latency_ms} | {e.fake_score} | {_md_cell('；'.join(e.fake_reasons), 100)} |"
                )
        else:
            lines.append("（无）")

        if f.remediation_code:
            lines.append("")
            lines.append(f"### 修复建议（{f.recommended_stack}）")
            lines.append("")
            for g in GUIDANCE:
                lines.append(f"- {g}")
            lines.append("")
            fence_lang = "javascript" if f.recommended_stack == "node" else f.recommended_stack
            lines.append("```" + fence_lang)
            lines.append(f.remediation_code.rstrip())
            lines.append("```")
    lines.append("")
    return "\n".join(lines)


HTML_CSS = """
:root{--bg:#0f172a;--card:#16213b;--line:#2a3a5c;--text:#e6edf7;--muted:#93a4c0;--hi:#ff6b6b;--med:#f7b955;--low:#58c4dd;--ok:#4ade80}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 60px}h1{font-size:26px;margin:0 0 6px}h2{font-size:18px;margin:26px 0 12px}
.sub{color:var(--muted);margin-bottom:18px}.cards{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:130px}
.card .num{font-size:24px;font-weight:700}.card .lbl{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);margin:10px 0 18px}
th,td{padding:7px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:12.5px}
th{color:var(--muted);font-weight:600;background:#1b2a49}.mono{font-family:Consolas,Menlo,monospace;font-size:12px;word-break:break-all}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600}
.high{background:rgba(255,107,107,.16);color:var(--hi)}.medium{background:rgba(247,185,85,.16);color:var(--med)}
.low{background:rgba(88,196,221,.16);color:var(--low)}.info{background:rgba(147,164,192,.16);color:var(--muted)}
section.find{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:16px 0}
section.find h3{margin:0 0 8px;font-size:16px}.meta{color:var(--muted);font-size:12.5px;margin:4px 0}
pre{background:#0b1222;border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;font-size:12px;line-height:1.5}
code{font-family:Consolas,Menlo,monospace}details{margin:10px 0}summary{cursor:pointer;color:#9fc2ff}
"""


def _badge(severity: str, label: str) -> str:
    return f"<span class='badge {html.escape(severity)}'>{html.escape(label)}</span>"


def report_to_html(report: ScanReport) -> str:
    cards = [
        ("候选计划", report.total_plans),
        ("确认命中", sum(1 for x in report.findings if x.classification in POSITIVE)),
        ("Full-Read", report.counts.get("full_read", 0)),
        ("Redirect", report.counts.get("redirect_following", 0)),
        ("Blind/HTTP", report.counts.get("blind_http", 0)),
        ("DNS-Only", report.counts.get("dns_only", 0)),
        ("假回调过滤", report.filtered_callback_count),
    ]
    parts: list[str] = []
    parts.append("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>")
    parts.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    parts.append("<title>MorphOOB SSRF 审计报告</title>")
    parts.append(f"<style>{HTML_CSS}</style></head><body><div class='wrap'>")
    parts.append("<h1>MorphOOB · SSRF 审计报告</h1>")
    deliver_from = str((report.engine or {}).get("deliver_from") or "").strip()
    oob_provider = str((report.engine or {}).get("oob_provider") or "").strip()
    parts.append(
        f"<div class='sub'>目标 <code>{html.escape(report.base_url)}</code> · 规格 "
        f"<code>{html.escape(report.spec_source)}</code> · 生成于 {html.escape(report.scanned_at)} · "
        f"LLM：{'启用 ' + html.escape(report.llm_model) if report.llm_enabled else '未启用（规则模式）'}"
        + (f" · 投递：<code>{html.escape(deliver_from)}</code>" if deliver_from else "")
        + (
            f" · 回调：<code>{html.escape(oob_provider)}</code>"
            if oob_provider and oob_provider != "engine"
            else ""
        )
        + (
            f" · 耗时：<code>{report.phase_timings_ms.get('total_ms', 0)}ms</code>"
            if report.phase_timings_ms
            else ""
        )
        + (
            f" · LLM 用量：<code>{report.llm_usage.get('calls', 0)} 次 / {report.llm_usage.get('total_tokens', 0)} tokens</code>"
            if report.llm_usage and report.llm_usage.get("calls", 0) > 0
            else ""
        )
        + "</div>"
    )
    parts.append("<div class='cards'>")
    for label, num in cards:
        parts.append(f"<div class='card'><div class='num'>{num}</div><div class='lbl'>{html.escape(label)}</div></div>")
    parts.append("</div>")

    parts.append("<h2>结论总览</h2><table><thead><tr><th>计划</th><th>入口</th><th>注入字段 / 载体</th><th>结论</th><th>级别</th><th>置信度</th><th>修复轮数</th><th>回调(采纳/过滤)</th></tr></thead><tbody>")
    for x in report.findings:
        entry = f"{x.plan.steps[0].method} {x.plan.steps[0].path}" if x.plan.steps else x.plan.endpoint_id
        parts.append(
            f"<tr><td>{html.escape(x.plan.id)}</td><td class='mono'>{html.escape(entry)}</td>"
            f"<td>{html.escape(x.plan.inject.path)} / {html.escape(x.plan.inject.carrier)}</td>"
            f"<td>{html.escape(x.classification_label)}</td><td>{_badge(x.severity, x.severity)}</td>"
            f"<td>{x.confidence:.2f}</td><td>{x.repair_rounds}</td>"
            f"<td>{len(x.accepted_events)} / {len(x.filtered_events)}</td></tr>"
        )
    parts.append("</tbody></table>")

    if report.warnings:
        parts.append("<h2>规划警告</h2><ul>")
        for w in report.warnings:
            parts.append(f"<li>{html.escape(w)}</li>")
        parts.append("</ul>")

    for x in sorted(report.findings, key=lambda v: SEVERITY_RANK.get(v.severity, 9)):
        parts.append("<section class='find'>")
        parts.append(f"<h3>{html.escape(x.plan.id)} · {_badge(x.severity, x.classification_label)}</h3>")
        parts.append(
            f"<div class='meta'>级别 {html.escape(x.severity)} · 置信度 {x.confidence:.2f} · "
            f"Probe <code>{html.escape(x.probe_id)}</code> · Canary <code>{html.escape(x.canary_token)}</code> · "
            f"source={html.escape(x.plan.source)} · repair_rounds={x.repair_rounds}</div>"
        )
        parts.append(f"<div class='meta'>计划：{html.escape(x.plan.title or x.plan.endpoint_id)}</div>")
        parts.append(f"<div class='meta'>规划理由：{html.escape(x.plan.reason)}</div>")
        parts.append(f"<p>{html.escape(x.reason)}</p>")
        if x.llm_note:
            parts.append(f"<div class='meta'>LLM 复核：{html.escape(x.llm_note)}</div>")
        if x.evidence_snippet:
            parts.append(f"<pre><code>{html.escape(_one_line(x.evidence_snippet, 1500))}</code></pre>")

        parts.append("<details open><summary>请求 / 修复轨迹</summary><table><thead><tr><th>#</th><th>阶段</th><th>轮次</th><th>步骤</th><th>请求</th><th>HTTP</th><th>耗时ms</th><th>OOB 形态</th><th>备注 / 响应片段</th></tr></thead><tbody>")
        parts.extend(_attempt_rows(x, md=False))
        parts.append("</tbody></table></details>")

        if x.agent_trace:
            parts.append("<details open><summary>双端自适应调查轨迹</summary><table><thead><tr><th>轮次</th><th>工具</th><th>状态</th><th>推理</th><th>参数</th><th>观测</th></tr></thead><tbody>")
            parts.extend(_agent_trace_rows(x, md=False))
            parts.append("</tbody></table></details>")

        if x.accepted_events:
            parts.append("<details open><summary>采纳的服务端回调</summary><table><thead><tr><th>协议</th><th>Hop</th><th>方法</th><th>路径/查询名</th><th>来源 IP</th><th>User-Agent</th><th>延迟ms</th><th>返回形态</th></tr></thead><tbody>")
            parts.extend(_event_rows(x.accepted_events, md=False))
            parts.append("</tbody></table></details>")
        if x.filtered_events:
            parts.append("<details open><summary>被过滤的假回调</summary><table><thead><tr><th>协议</th><th>来源 IP</th><th>User-Agent</th><th>延迟ms</th><th>风险分</th><th>过滤原因</th></tr></thead><tbody>")
            for e in x.filtered_events:
                parts.append(
                    f"<tr><td>{html.escape(e.protocol)}</td><td>{html.escape(e.remote_ip)}</td>"
                    f"<td class='mono'>{html.escape(_one_line(e.user_agent or '-', 90))}</td>"
                    f"<td>{e.latency_ms}</td><td>{e.fake_score}</td>"
                    f"<td>{html.escape('；'.join(e.fake_reasons))}</td></tr>"
                )
            parts.append("</tbody></table></details>")
        if x.remediation_code:
            parts.append(f"<details open><summary>修复建议（{html.escape(x.recommended_stack)}）</summary><ul>")
            for g in GUIDANCE:
                parts.append(f"<li>{html.escape(g)}</li>")
            parts.append(f"</ul><pre><code>{html.escape(x.remediation_code)}</code></pre></details>")
        parts.append("</section>")

    parts.append("</div></body></html>")
    return "".join(parts)


SARIF_RULES = [
    {
        "id": "morphoob/full-read",
        "name": "SsrfFullRead",
        "shortDescription": {"text": "SSRF Full-Read: target response echoed the OOB canary body"},
        "defaultConfiguration": {"level": "error"},
        "properties": {"security-severity": "8.6", "tags": ["security", "ssrf"]},
    },
    {
        "id": "morphoob/redirect-following",
        "name": "SsrfRedirectFollowing",
        "shortDescription": {"text": "SSRF Redirect-Following: server followed the safe OOB 302 to hop 2"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"security-severity": "5.3", "tags": ["security", "ssrf"]},
    },
    {
        "id": "morphoob/blind-http",
        "name": "SsrfBlindHttp",
        "shortDescription": {"text": "SSRF Blind-HTTP: server-side HTTP callback without response echo"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"security-severity": "5.3", "tags": ["security", "ssrf"]},
    },
    {
        "id": "morphoob/dns-only",
        "name": "SsrfDnsOnly",
        "shortDescription": {"text": "SSRF DNS-Only: only a DNS lookup reached the OOB listener"},
        "defaultConfiguration": {"level": "note"},
        "properties": {"security-severity": "3.1", "tags": ["security", "ssrf"]},
    },
]


def report_to_sarif(report: ScanReport) -> str:
    results: list[dict[str, Any]] = []
    level_map = {"full_read": "error", "redirect_following": "warning", "blind_http": "warning", "dns_only": "note"}
    for f in report.findings:
        if f.classification not in POSITIVE:
            continue
        results.append(
            {
                "ruleId": f"morphoob/{f.classification.replace('_', '-')}",
                "level": level_map[f.classification],
                "message": {"text": f"{f.classification_label} @ {f.plan.endpoint_id} [{f.plan.inject.path} / {f.plan.inject.carrier}]: {f.reason}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "morphoob://endpoint/" + _quote_uri(f.plan.endpoint_id)},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "probe_id": f.probe_id,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "carrier": f.plan.inject.carrier,
                    "field": f.plan.inject.path,
                    "canary_token": f.canary_token,
                    "evidence": _one_line(f.evidence_snippet, 500),
                    "accepted_callbacks": len(f.accepted_events),
                    "filtered_callbacks": len(f.filtered_events),
                    "repair_rounds": f.repair_rounds,
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "MorphOOB", "version": report.version, "semanticVersion": report.version, "rules": SARIF_RULES}},
                "results": results,
                "properties": {
                    "target": report.base_url,
                    "spec": report.spec_source,
                    "total_plans": report.total_plans,
                    "filtered_callbacks": report.filtered_callback_count,
                    "phase_timings_ms": report.phase_timings_ms,
                    "llm_usage": report.llm_usage,
                },
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)


def _quote_uri(text: str) -> str:
    from urllib.parse import quote

    return quote(text, safe="")


def report_to_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def write_reports(report: ScanReport, out_dir: str | Path, formats: list[str] | None = None) -> dict[str, str]:
    formats = formats or ["json", "md", "html", "sarif"]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    writers = {
        "json": ("morphoob-report.json", report_to_json),
        "md": ("morphoob-report.md", report_to_markdown),
        "markdown": ("morphoob-report.md", report_to_markdown),
        "html": ("morphoob-report.html", report_to_html),
        "sarif": ("morphoob-report.sarif", report_to_sarif),
    }
    written: dict[str, str] = {}
    for fmt in formats:
        key = fmt.strip().lower()
        if key not in writers:
            raise ValueError(f"unsupported report format: {fmt}")
        filename, func = writers[key]
        path = out / filename
        path.write_text(func(report), encoding="utf-8")
        written[key] = str(path)
    return written
