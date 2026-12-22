"""Shared data models for MorphOOB's planner, orchestrator and reporters."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ProfileKind = Literal[
    "text", "png", "jpeg", "gif", "svg", "json", "xml", "rss", "html", "redirect"
]
CarrierKind = Literal["direct_url", "markdown_image", "html_img", "svg_image"]
InjectLocation = Literal["query", "json", "form", "multipart", "header", "raw"]
Classification = Literal[
    "full_read",
    "redirect_following",
    "blind_http",
    "dns_only",
    "false_positive_filtered",
    "no_callback",
    "error",
]

CARRIER_TEMPLATES: dict[str, str] = {
    "direct_url": "{url}",
    "markdown_image": "![canary]({url})",
    "html_img": '<img src="{url}" alt="canary">',
    "svg_image": '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><image href="{url}"/></svg>',
}

SEVERITY_BY_CLASSIFICATION: dict[str, str] = {
    "full_read": "high",
    "redirect_following": "medium",
    "blind_http": "medium",
    "dns_only": "low",
    "false_positive_filtered": "info",
    "no_callback": "info",
    "error": "info",
}

CLASSIFICATION_LABELS: dict[str, str] = {
    "full_read": "Full-Read（响应回显金丝雀内容）",
    "redirect_following": "Redirect-Following（未拦截 302 重定向）",
    "blind_http": "Blind-HTTP（服务端 HTTP 外连，无回显）",
    "dns_only": "DNS-Only（仅 DNS 解析外带）",
    "false_positive_filtered": "假回调已过滤（未见真实服务端外连）",
    "no_callback": "未触发回调",
    "error": "执行出错",
}


class Profile(BaseModel):
    """Dynamic OOB responder profile (mirrors the Go engine struct)."""

    kind: ProfileKind = "text"
    status_code: int | None = None
    content_type: str | None = None
    canary_token: str | None = None
    extra_headers: dict[str, str] = Field(default_factory=dict)
    custom_body: str | None = None
    redirect_target: str | None = None

    def public_dict(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


class ParamSpec(BaseModel):
    name: str
    location: Literal["query", "path", "header", "cookie", "body_json", "body_form"]
    path: str
    required: bool = False
    type: str | None = None
    format: str | None = None
    description: str = ""
    default: Any = None
    example: Any = None
    enum: list[Any] = Field(default_factory=list)


class ApiEndpoint(BaseModel):
    id: str
    method: str
    path: str
    full_url: str | None = None
    operation_id: str = ""
    summary: str = ""
    description: str = ""
    parameters: list[ParamSpec] = Field(default_factory=list)
    request_content_type: str | None = None
    body_skeleton: Any = None
    query_example: dict[str, str] = Field(default_factory=dict)
    headers_example: dict[str, str] = Field(default_factory=dict)
    raw_body: str | None = None
    tags: list[str] = Field(default_factory=list)

    def hint_text(self) -> str:
        biz_tags = [t for t in self.tags if not t.startswith("discovered:")]
        parts = [
            self.operation_id,
            self.summary,
            self.description,
            " ".join(biz_tags),
            self.path,
        ]
        return " ".join(p for p in parts if p)


class InjectPoint(BaseModel):
    step_index: int = 0
    location: InjectLocation = "json"
    path: str = ""
    carrier: CarrierKind = "direct_url"
    template: str = "{url}"


class StepPlan(BaseModel):
    name: str = "main"
    method: str = "GET"
    path: str = "/"
    path_params: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    content_type: str | None = None
    body: Any = None


class CarrierPlan(BaseModel):
    id: str = ""
    title: str = ""
    endpoint_id: str
    reason: str = ""
    confidence: float = 0.5
    source: str = "heuristic"
    steps: list[StepPlan]
    inject: InjectPoint
    profile: Profile = Field(default_factory=Profile)
    url_suffix: str = ""
    business_hint: str = ""


class Attempt(BaseModel):
    phase: str = "initial"  # initial | repair | redirect_check
    round: int = 0
    step_index: int = 0
    step_name: str = "main"
    method: str = "GET"
    url: str = ""
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: str | None = None
    status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: str = ""
    elapsed_ms: int = 0
    error: str | None = None
    dispatched_at_ms: int = 0
    profile_kind: str = "text"
    url_suffix: str = ""
    redirect_mode: bool = False
    repair_reason: str | None = None


class CallbackEventModel(BaseModel):
    event_id: str = ""
    probe_id: str
    protocol: str = "http"
    method: str = ""
    path: str = ""
    query: str = ""
    host: str = ""
    query_name: str = ""
    query_type: str = ""
    remote_ip: str = ""
    user_agent: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    request_body: str = ""
    request_body_truncated: bool = False
    hop: int = 1
    served_kind: str = ""
    received_at_ms: int = 0
    latency_ms: int = 0
    fake_score: int = 0
    fake_reasons: list[str] = Field(default_factory=list)
    is_fake: bool = False


class AgentTraceStep(BaseModel):
    turn: int
    thought: str = ""
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    observation: str = ""
    ok: bool = True


class TriageResult(BaseModel):
    classification: Classification
    classification_label: str
    severity: Literal["high", "medium", "low", "info"]
    confidence: float
    reason: str
    evidence_snippet: str = ""
    accepted_events: list[CallbackEventModel] = Field(default_factory=list)
    filtered_events: list[CallbackEventModel] = Field(default_factory=list)
    triage_source: str = "rules"
    llm_note: str = ""
    recommended_stack: str = "python"


class Finding(BaseModel):
    plan: CarrierPlan
    probe_id: str = ""
    injected_url: str = ""
    canary_token: str = ""
    classification: Classification
    classification_label: str
    severity: Literal["high", "medium", "low", "info"]
    confidence: float = 0.5
    reason: str = ""
    evidence_snippet: str = ""
    accepted_events: list[CallbackEventModel] = Field(default_factory=list)
    filtered_events: list[CallbackEventModel] = Field(default_factory=list)
    attempts: list[Attempt] = Field(default_factory=list)
    repair_rounds: int = 0
    investigation_mode: str = "deterministic"
    agent_trace: list[AgentTraceStep] = Field(default_factory=list)
    triage_source: str = "rules"
    llm_note: str = ""
    recommended_stack: str = "python"
    remediation_code: str = ""


class ScanReport(BaseModel):
    tool: str = "MorphOOB"
    version: str = "0.1.0"
    scanned_at: str = ""
    base_url: str = ""
    spec_source: str = ""
    business_hint: str = ""
    llm_enabled: bool = False
    llm_model: str = ""
    llm_mode: str = "conservative"
    adaptive_agent_enabled: bool = False
    total_plans: int = 0
    counts: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    filtered_callback_count: int = 0
    phase_timings_ms: dict[str, int] = Field(default_factory=dict)
    llm_usage: dict[str, int] = Field(default_factory=dict)
    engine: dict[str, Any] = Field(default_factory=dict)


def apply_url_suffix(suffix: str | None) -> str:
    """Normalize a filename suffix like 'png' to '.png'."""
    s = (suffix or "").strip()
    if not s:
        return ""
    if not s.startswith("."):
        s = "." + s
    return s
