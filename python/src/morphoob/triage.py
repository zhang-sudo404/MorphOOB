"""Triage Agent: filter fake callbacks, classify evidence, suggest a fix stack.

Classification is evidence-first and deterministic; the optional LLM only adds
a human-readable review note and never overrides canary-echo / hop-2 evidence.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

from .llm import LLMClient
from .models import (
    CLASSIFICATION_LABELS,
    SEVERITY_BY_CLASSIFICATION,
    Attempt,
    CallbackEventModel,
    CarrierPlan,
    TriageResult,
)
from .utils import redact_headers, truncate

PREVIEW_UA_RE = re.compile(
    r"slackbot|telegrambot|discordbot|twitterbot|facebookexternalhit|linkedinbot|whatsapp|"
    r"skypeuripreview|pinterest|embedly|quora link preview|redditbot|mastodon|vkshare|outbrain|"
    r"nuzzel|alwayspreview|linkpreview|link preview",
    re.I,
)
GATEWAY_UA_RE = re.compile(
    r"urlscan|virustotal|proofpoint|mimecast|barracuda|zscaler|cloudflare-traffic-manager|google-inspectiontool",
    re.I,
)
GENERIC_CRAWLER_RE = re.compile(r"\b(bot|crawler|spider)\b", re.I)
BROWSER_UA_RE = re.compile(r"mozilla/.*(chrome/|safari/|firefox/)", re.I)

FAKE_SCORE_THRESHOLD = 70
LATENCY_OUTLIER_MS = 60_000
LATENCY_EXTREME_MS = 300_000

_LOCAL_BRIDGE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_local_bridge_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr.version == net.version and addr in net for net in _LOCAL_BRIDGE_NETS)


def _configured_scanner_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Optional scanner/preview egress ranges, e.g. MORPHOOB_FAKE_CB_CIDRS=1.2.3.0/24,5.6.7.8/32."""
    raw = os.getenv("MORPHOOB_FAKE_CB_CIDRS", "")
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return out


def score_event(raw: dict[str, Any], target_base_url: str = "") -> CallbackEventModel:
    """Annotate one callback with fake-callback risk signals."""
    ev = CallbackEventModel(**raw)
    ev.headers = redact_headers(ev.headers)
    reasons: list[str] = []
    score = 0

    # Source netblock: configured scanner/preview egress ranges + loopback consistency.
    try:
        remote = ipaddress.ip_address(ev.remote_ip)
    except ValueError:
        remote = None
    if remote is not None:
        for net in _configured_scanner_networks():
            if remote.version == net.version and remote in net:
                score += 80
                reasons.append(f"source IP inside configured scanner/preview netblock {net}")
                break
        if target_base_url:
            target_host = (urlsplit(target_base_url).hostname or "").lower()
            target_is_local = target_host in {"localhost", "::1"} or target_host.startswith("127.")
            # Allow RFC1918/ULA Docker bridge IPs when target is local (container -> host).
            if target_is_local and not remote.is_loopback and not _is_local_bridge_ip(remote):
                score += 20
                reasons.append("callback source is outside the loopback target")
            elif not target_is_local and remote.is_loopback:
                score += 20
                reasons.append("callback source is loopback although the target is remote")

    ua = ev.user_agent or ""
    if ev.protocol == "http":
        if PREVIEW_UA_RE.search(ua):
            score += 80
            reasons.append("preview/link-bot User-Agent")
        elif GATEWAY_UA_RE.search(ua):
            score += 80
            reasons.append("security-gateway/scanner User-Agent")
        elif GENERIC_CRAWLER_RE.search(ua):
            score += 70
            reasons.append("generic crawler User-Agent")
        elif BROWSER_UA_RE.search(ua):
            score += 35
            reasons.append("browser-like User-Agent (possible preload/link preview)")
        if (ev.method or "").upper() in {"HEAD", "OPTIONS"}:
            score += 10
            reasons.append("non-fetch method")

    if ev.latency_ms > LATENCY_EXTREME_MS:
        score += 80
        reasons.append(f"latency {ev.latency_ms}ms far outside the trigger window")
    elif ev.latency_ms > LATENCY_OUTLIER_MS:
        score += 40
        reasons.append(f"latency {ev.latency_ms}ms is an outlier")

    ev.fake_score = score
    ev.fake_reasons = reasons
    ev.is_fake = score >= FAKE_SCORE_THRESHOLD
    return ev


def _find_canary_evidence(attempts: list[Attempt], canary_token: str) -> tuple[str, Attempt | None]:
    if not canary_token:
        return "", None
    token_low = canary_token.lower()
    for attempt in reversed(attempts):
        body = attempt.response_body or ""
        idx = body.lower().find(token_low)
        if idx >= 0:
            start = max(0, idx - 120)
            end = min(len(body), idx + len(canary_token) + 120)
            return body[start:end].replace("\n", " "), attempt
        for name, value in (attempt.response_headers or {}).items():
            if token_low in str(value).lower():
                return f"{name}: {value}", attempt
    return "", None


def detect_stack(attempts: list[Attempt], override: str = "auto") -> str:
    allowed = {"python", "node", "go", "java"}
    if override in allowed:
        return override
    signals: list[str] = []
    for attempt in attempts:
        for k, v in (attempt.response_headers or {}).items():
            if k.lower() in {"server", "x-powered-by", "x-aspnet-version"}:
                signals.append(str(v).lower())
    text = " ".join(signals)
    if re.search(r"express|\bnode\.?js\b|next\.js|nuxt|koa", text):
        return "node"
    if re.search(r"tomcat|jetty|java|servlet|spring|undertow|coyote", text):
        return "java"
    if re.search(r"\bgo\b|golang|\bgin\b|\bfiber\b|net/http", text):
        return "go"
    return "python"


def _last_failure_summary(attempts: list[Attempt]) -> str:
    if not attempts:
        return "没有实际发送任何请求。"
    last = attempts[-1]
    if last.error:
        return f"最后一次投递失败：{truncate(last.error, 200)}"
    if last.status is not None and last.status >= 400:
        return f"目标始终返回 HTTP {last.status}（校验拦截或鉴权失败），未观察到回调。"
    if last.status is not None:
        return f"最后一次请求返回 HTTP {last.status}，但在等待窗口内没有收到回调。"
    return "没有可用的投递结果。"


TRIAGE_SYSTEM = """你是 SSRF 回调溯源与安全评估 Agent。根据金丝雀编号、请求结果和 OOB 回调遥测，给出一句简洁的中文研判说明（不超过 100 字），说明为什么这些回调可信或不可信、以及风险形态。
分类已经由确定性规则给出，你不要改变分类。只输出 JSON 对象：{"note":"中文研判说明"}"""


def _llm_note(
    llm: LLMClient | None,
    plan: CarrierPlan,
    classification: str,
    accepted: list[CallbackEventModel],
    filtered: list[CallbackEventModel],
    evidence_snippet: str,
) -> str:
    if llm is None or not llm.available:
        return ""
    if not accepted and not filtered:
        return ""
    data = {
        "injection": {"endpoint": plan.endpoint_id, "field": plan.inject.path, "carrier": plan.inject.carrier},
        "rule_classification": classification,
        "accepted_events": [
            {
                "protocol": e.protocol, "hop": e.hop, "method": e.method, "ua": e.user_agent,
                "remote_ip": e.remote_ip, "latency_ms": e.latency_ms,
                "served_kind": e.served_kind, "query_type": e.query_type,
            }
            for e in accepted[:6]
        ],
        "filtered_events": [
            {"protocol": e.protocol, "ua": e.user_agent, "latency_ms": e.latency_ms, "reasons": e.fake_reasons}
            for e in filtered[:4]
        ],
        "canary_echo": truncate(evidence_snippet, 300),
    }
    result = llm.chat_json(TRIAGE_SYSTEM, json.dumps(data, ensure_ascii=False), max_tokens=400)
    if not result:
        return ""
    return str(result.get("note") or "")[:300]


def triage(
    *,
    plan: CarrierPlan,
    probe_id: str,
    canary_token: str,
    attempts: list[Attempt],
    raw_events: list[dict[str, Any]],
    llm: LLMClient | None = None,
    stack: str = "auto",
    target_base_url: str = "",
    pre_evidence: tuple[str, Attempt | None] | None = None,
) -> TriageResult:
    scored = [score_event(ev, target_base_url) for ev in raw_events]
    accepted = [ev for ev in scored if not ev.is_fake]
    filtered = [ev for ev in scored if ev.is_fake]

    if pre_evidence and pre_evidence[0] and pre_evidence[1] is not None:
        evidence_snippet, evidence_attempt = pre_evidence
    else:
        evidence_snippet, evidence_attempt = _find_canary_evidence(attempts, canary_token)

    if evidence_snippet and evidence_attempt is not None:
        classification = "full_read"
        confidence = 0.98
        reason = (
            f"目标响应（step {evidence_attempt.step_index + 1}, HTTP {evidence_attempt.status}）"
            f"回显了只在金丝雀响应中出现的 token {canary_token}，证明服务端完整读取了带外内容。"
        )
    elif any(ev.hop >= 2 for ev in accepted):
        classification = "redirect_following"
        confidence = 0.9
        reason = "目标服务端跟随了 OOB 服务器 /r/<id> 的 302，跳转到同服务器的 /h2/<id>，触发 hop=2 回调；未拦截重定向。"
    elif any(ev.protocol == "http" for ev in accepted):
        classification = "blind_http"
        confidence = 0.85
        first = next(ev for ev in accepted if ev.protocol == "http")
        reason = (
            f"收到服务端 HTTP 回调（{first.method or 'GET'} {first.path}，UA={first.user_agent or '空'}，"
            f"延迟 {first.latency_ms}ms），但响应中未回显金丝雀内容，判定为盲外连。"
        )
    elif any(ev.protocol == "dns" for ev in accepted):
        classification = "dns_only"
        confidence = 0.75
        first = next(ev for ev in accepted if ev.protocol == "dns")
        reason = (
            f"仅收到 DNS 解析请求（{first.query_name or '?'} {first.query_type or ''}），"
            "没有后续 HTTP 回调，判定为 DNS-Only 外带。"
        )
    elif filtered:
        classification = "false_positive_filtered"
        confidence = 0.8
        reasons = sorted({r for ev in filtered for r in ev.fake_reasons})
        reason = "所有回调均被溯源评分判定为假回调（" + "；".join(reasons) + "），不计为真实服务端外连。"
    elif attempts and (
        (any(a.error for a in attempts) and all(a.status is None for a in attempts))
        or (attempts[-1].status is None and bool(attempts[-1].error))
    ):
        classification = "error"
        confidence = 0.8
        reason = _last_failure_summary(attempts)
    elif attempts and all((a.status or 0) >= 400 for a in attempts):
        classification = "no_callback"
        confidence = 0.75
        reason = _last_failure_summary(attempts)
    else:
        classification = "no_callback"
        confidence = 0.7
        reason = _last_failure_summary(attempts)

    llm_note = _llm_note(llm, plan, classification, accepted, filtered, evidence_snippet)
    return TriageResult(
        classification=classification,  # type: ignore[arg-type]
        classification_label=CLASSIFICATION_LABELS[classification],
        severity=SEVERITY_BY_CLASSIFICATION[classification],  # type: ignore[arg-type]
        confidence=confidence,
        reason=reason,
        evidence_snippet=evidence_snippet,
        accepted_events=accepted,
        filtered_events=filtered,
        triage_source="rules+llm" if llm_note else "rules",
        llm_note=llm_note,
        recommended_stack=detect_stack(attempts, stack),
    )
