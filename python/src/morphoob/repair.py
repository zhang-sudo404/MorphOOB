"""Repair Agent: read 4xx/5xx validation errors and propose request + OOB changes.

Two layers:
1. deterministic heuristics for the common validation walls (missing fields,
   "expected PNG/JSON/XML", extension requirements);
2. an optional LLM pass for errors the heuristics do not recognise.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field

from .llm import LLMClient
from .models import CarrierPlan, Profile, StepPlan, apply_url_suffix
from .utils import redact_headers, set_path, truncate

REPAIRABLE_STATUSES = {400, 406, 415, 422}

KIND_SUFFIX: dict[str, str] = {
    "png": ".png",
    "jpeg": ".jpg",
    "gif": ".gif",
    "svg": ".svg",
    "json": ".json",
    "xml": ".xml",
    "rss": ".rss",
    "html": ".html",
    "text": "",
}


class RepairDecision(BaseModel):
    step_index: int | None = None
    profile: Profile | None = None
    url_suffix: str | None = None
    body_patch: dict[str, Any] = Field(default_factory=dict)
    query_patch: dict[str, str] = Field(default_factory=dict)
    headers_patch: dict[str, str] = Field(default_factory=dict)
    reason: str = ""
    give_up: bool = False

    def has_changes(self) -> bool:
        return bool(
            self.profile is not None
            or self.url_suffix is not None
            or self.body_patch
            or self.query_patch
            or self.headers_patch
        )


_REQUEST_JSON_ERR_RE = re.compile(
    r"(invalid|malformed|bad|unexpected|decode|parse).{0,25}\bjson\b.{0,20}(body|request|payload|input|syntax|character|token)"
    r"|json\s+decode\s+error|expecting\s+value|request\s+body\s+must\s+be\s+(?:valid\s+)?json",
    re.I,
)
_NEGATED_IMAGE_RE = re.compile(
    r"\b(?:png|jpe?g|gif|svg)\b\s+(?:is\s+)?(?:not\s+allowed|forbidden|unsupported|disallowed)"
    r"|头像(?:不存在|不能为空|未找到)|(?:请先登录|unauthorized|forbidden).{0,20}(?:头像|avatar)",
    re.I,
)


def _detect_media_kind(text: str) -> tuple[str | None, str]:
    low = text.lower()
    if not _NEGATED_IMAGE_RE.search(low):
        for pattern, kind, suffix in (
            (r"\bpng\b", "png", ".png"),
            (r"\bjpe?g\b", "jpeg", ".jpg"),
            (r"\bgif\b", "gif", ".gif"),
            (r"\bsvg\b", "svg", ".svg"),
        ):
            if re.search(pattern, low):
                return kind, suffix
        if re.search(
            r"(?:valid|invalid|expected|must\s+be|unsupported|format|content[- ]type|image/)\s*.{0,25}(?:\bimage\b|\bphoto\b|\bpicture\b|图片|图像|头像)"
            r"|(?:image|图片|图像|头像).{0,25}(?:format|invalid|expected|required|格式|无效|不合法)",
            low,
        ):
            return "png", ".png"
    if not _REQUEST_JSON_ERR_RE.search(low):
        if re.search(
            r"(?:response|remote|fetched|upstream|feed|webhook|endpoint|url|payload\s+from).{0,40}\bjson\b"
            r"|(?:expect|require|must\s+return|not\s+(?:a\s+)?valid|invalid\s+response|content[- ]type).{0,40}\bjson\b"
            r"|\bjson\b.{0,30}(?:response|expected|required|document)",
            low,
        ):
            return "json", ".json"
    for pattern, kind, suffix in (
        (r"\brss\b|application/rss", "rss", ".rss"),
        (r"(expect|require|must|invalid|not\s+(?:a\s+)?valid|content[- ]type).{0,40}\bxml\b|\bxml\b.{0,40}(expected|required|invalid|format)", "xml", ".xml"),
        (r"(expect|require|must|invalid|not\s+(?:a\s+)?valid|content[- ]type).{0,40}\bhtml\b|\bhtml\b.{0,40}(expected|required|invalid|format)", "html", ".html"),
    ):
        if re.search(pattern, low):
            return kind, suffix
    return None, ""


def _loc_to_typed_path(parts: list[Any]) -> tuple[str, str]:
    loc_kind = "body"
    if parts:
        first = str(parts[0]).lower()
        if first in {"query", "header", "body", "form", "json", "path"}:
            loc_kind = "body" if first in {"body", "form", "json"} else first
    path = ""
    for part in parts:
        s = str(part)
        if s in {"body", "query", "header", "path", "form", "json"}:
            continue
        if s.isdigit():
            path += f"[{int(s)}]"
        else:
            path = f"{path}.{s}" if path else s
    return loc_kind, path


def _extract_missing_fields_typed(body_text: str) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(loc_kind: str, name: str) -> None:
        clean = name.strip(" .:：\"'`")
        clean = re.sub(r"^body\.", "", clean)
        if clean and len(clean) < 200 and (loc_kind, clean) not in seen:
            seen.add((loc_kind, clean))
            fields.append((loc_kind, clean))

    parsed = None
    try:
        parsed = json.loads(body_text)
    except (TypeError, ValueError):
        parsed = None

    if parsed is not None:
        def walk(obj: Any) -> None:
            if isinstance(obj, dict):
                loc = obj.get("loc") or obj.get("location")
                msg = obj.get("msg") or obj.get("message") or obj.get("error") or ""
                if isinstance(loc, list) and isinstance(msg, str) and re.search(
                    r"missing|required|缺少|必填", msg, re.I
                ):
                    loc_kind, fpath = _loc_to_typed_path(loc)
                    if loc_kind != "path":
                        add(loc_kind, fpath)
                for v in obj.values():
                    walk(v)
            elif isinstance(obj, list):
                for v in obj:
                    walk(v)

        walk(parsed)

    patterns = [
        r"(?i)missing (?:required )?(?:field|parameter|property|key|argument)[:\s]+[\"'`]?([A-Za-z_][\w.\-\[\]]*)",
        r"(?i)(?:field|parameter|property|key)[:\s]+[\"'`]?([A-Za-z_][\w.\-\[\]]*)[\"'`]? (?:is|are) required",
        r"(?i)the (?:required )?(?:field|parameter)[:\s]+[\"'`]?([A-Za-z_][\w.\-\[\]]*)",
        r"(?i)field required.*?(?:loc[:\s]+)?[\"'`]([A-Za-z_][\w.\-\[\]]*)[\"'`]",
        r"缺少(?:必填)?(?:字段|参数)?[：:\s]*([A-Za-z_][\w.\-\[\]]*)",
        r"未提供(?:必填)?(?:字段|参数)?[：:\s]*([A-Za-z_][\w.\-\[\]]*)",
    ]
    existing_paths = {p for _, p in fields}
    for pat in patterns:
        for m in re.finditer(pat, body_text):
            candidate = m.group(1).strip(" .:：\"'`")
            candidate = re.sub(r"^body\.", "", candidate)
            if candidate and candidate not in existing_paths:
                add("body", candidate)
                existing_paths.add(candidate)
    return fields


def _extract_missing_fields(body_text: str) -> list[str]:
    return [fpath for _, fpath in _extract_missing_fields_typed(body_text)]


_URLISH_LEAF = re.compile(
    r"url|uri|link|href|src|webhook|callback|endpoint|avatar|image|img|dest|target|source|feed|icon|logo",
    re.I,
)


def _guess_field_value(field: str, probe_url: str, kind: str | None, profile_kind: str) -> Any:
    leaf = re.split(r"[.\[\]]+", field)[-1] or field
    low = leaf.lower()
    if _URLISH_LEAF.search(low):
        return probe_url
    if "email" in low:
        return "test@example.com"
    if low in {"name", "title", "subject"}:
        return "morphoob-test"
    if low in {"event_type", "event", "event_name", "type", "action", "kind"}:
        return "test"
    if low in {"format", "file_type", "mime", "mime_type", "content_type", "extension"}:
        return kind or (profile_kind if profile_kind != "text" else "png")
    return "test"


def _merge_profile(current: Profile, kind: str) -> Profile:
    updated = current.model_copy(deep=True)
    updated.kind = kind  # type: ignore[assignment]
    updated.status_code = 200
    updated.content_type = None
    updated.custom_body = None
    updated.redirect_target = None
    return updated


def _with_suffix(probe_url: str, old_suffix: str, new_suffix: str | None) -> str:
    if new_suffix is None:
        return probe_url
    clean_old = apply_url_suffix(old_suffix)
    clean_new = apply_url_suffix(new_suffix)
    base = probe_url[: -len(clean_old)] if clean_old and probe_url.endswith(clean_old) else probe_url
    return base + clean_new


def _heuristic_decision(
    *,
    response: dict[str, Any],
    profile: Profile,
    suffix: str,
    probe_url: str,
    step_index: int,
    step_method: str = "POST",
) -> RepairDecision | None:
    status = response.get("status") or 0
    body_text = str(response.get("body") or "") + " " + str(response.get("error") or "")
    decision = RepairDecision(step_index=step_index)
    reasons: list[str] = []

    kind, suffix_hint = _detect_media_kind(body_text)
    if kind:
        if profile.kind != kind:
            decision.profile = _merge_profile(profile, kind)
            reasons.append(f"error suggests the OOB response must be valid {kind.upper()}, so morph the responder to {kind}")
        if suffix_hint and suffix != suffix_hint:
            decision.url_suffix = suffix_hint
            reasons.append(f"add {suffix_hint} suffix to the canary URL")
    elif status in {400, 422} and re.search(r"(?i)\.(png|jpe?g|gif|svg)\b", body_text):
        # Extension demanded but the media word was too distant for the regex above.
        m = re.search(r"(?i)\.(png|jpe?g|gif|svg)\b", body_text)
        ext = m.group(1).lower() if m else "png"
        kind2 = "jpeg" if ext in {"jpg", "jpeg"} else ext
        if profile.kind != kind2:
            decision.profile = _merge_profile(profile, kind2)
        wanted = "." + ("jpg" if kind2 == "jpeg" else kind2)
        if suffix != wanted:
            decision.url_suffix = wanted
        reasons.append(f"error mentions extension {wanted}; switch responder to {kind2}")

    effective_probe_url = _with_suffix(probe_url, suffix, decision.url_suffix)
    for loc_kind, field in _extract_missing_fields_typed(body_text):
        if not field:
            continue
        value = _guess_field_value(field, effective_probe_url, kind, profile.kind)
        if loc_kind == "query" or (loc_kind == "body" and step_method.upper() in {"GET", "HEAD", "DELETE"}):
            decision.query_patch[field] = str(value)
            reasons.append(f"fill missing query param {field}")
        elif loc_kind == "header":
            decision.headers_patch[field] = str(value)
            reasons.append(f"fill missing header {field}")
        else:
            patch: dict[str, Any] = {}
            try:
                set_path(patch, field, value)
            except TypeError:
                continue
            decision.body_patch = _deep_merge_patch(decision.body_patch, patch)
            reasons.append(f"fill missing field {field}")

    if not decision.has_changes():
        return None
    decision.reason = "; ".join(reasons)
    return decision


def _deep_merge_patch(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in patch.items():
        if isinstance(out.get(k), dict) and isinstance(v, dict):
            out[k] = _deep_merge_patch(out[k], v)
        else:
            out[k] = v
    return out


REPAIR_SYSTEM = """你是 SSRF 授权测试的“修复 Agent”。上一轮请求被目标服务端拒绝（通常是 400/415/422）。
请根据报错内容，给出最小修复方案，让请求能穿过业务校验并触发服务端去访问金丝雀地址。
约束：
- 只允许修改：OOB 响应类型 profile_kind、金丝雀 URL 后缀 url_suffix、请求 JSON/表单字段补丁 body_patch、query_patch、headers_patch。绝不修改目标服务地址。
- profile_kind 只能是 text/png/jpeg/gif/svg/json/xml/rss/html 之一。
- body_patch 是与当前 body 深度合并的 JSON 片段；字段路径用点号（嵌套对象）或 key 名。需要金丝雀地址时写字符串 $CANARY_URL，系统会替换为真实探针地址。
- 如果报错无法通过上述方式修复，give_up 设为 true，并说明原因。
只输出 JSON 对象：
{"give_up":false,"profile_kind":null,"url_suffix":null,"body_patch":{},"query_patch":{},"headers_patch":{},"step_index":null,"reason":"中文理由"}"""


def _replace_canary_placeholder(value: Any, probe_url: str) -> Any:
    if isinstance(value, str):
        return value.replace("$CANARY_URL", probe_url).replace("{{canary_url}}", probe_url)
    if isinstance(value, dict):
        return {k: _replace_canary_placeholder(v, probe_url) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_canary_placeholder(v, probe_url) for v in value]
    return value


def _llm_decision(
    *,
    llm: LLMClient,
    plan: CarrierPlan,
    step_index: int,
    step: StepPlan,
    current_body: Any,
    current_query: dict[str, str],
    current_headers: dict[str, str],
    response: dict[str, Any],
    profile: Profile,
    suffix: str,
    probe_url: str,
    round_no: int,
    llm_mode: str = "conservative",
) -> RepairDecision | None:
    explore = (llm_mode or "conservative").strip().lower() == "explore"
    user = {
        "round": round_no,
        "failed_step_index": step_index,
        "step": {"method": step.method, "path": step.path, "content_type": step.content_type},
        "injection": plan.inject.model_dump(),
        "current_body": current_body,
        "current_query": current_query,
        "current_headers": redact_headers(current_headers),
        "current_profile": profile.public_dict(),
        "current_suffix": suffix,
        "probe_url": probe_url,
        "response_status": response.get("status"),
        "response_headers": redact_headers(
            {str(k): str(v) for k, v in (response.get("headers") or {}).items()}
        ),
        "response_body": truncate(response.get("body") or response.get("error") or "", 8000 if explore else 3000),
    }
    data = llm.chat_json(
        REPAIR_SYSTEM,
        json.dumps(user, ensure_ascii=False, default=str),
        max_tokens=2400 if explore else 1200,
    )
    if not data:
        return None
    decision = RepairDecision(step_index=step_index)
    if bool(data.get("give_up")):
        decision.give_up = True
        decision.reason = str(data.get("reason") or "LLM suggested giving up")
        return decision
    kind = str(data.get("profile_kind") or "").lower().strip()
    if kind and kind not in KIND_SUFFIX:
        kind = ""
    if kind and kind != profile.kind:
        decision.profile = _merge_profile(profile, kind)
    raw_suffix = data.get("url_suffix")
    if isinstance(raw_suffix, str):
        candidate = raw_suffix.strip()
        if re.fullmatch(r"\.?[A-Za-z0-9]{1,8}", candidate):
            normalized = apply_url_suffix(candidate)
            if normalized != suffix:
                decision.url_suffix = normalized
    effective_probe_url = _with_suffix(probe_url, suffix, decision.url_suffix)
    for key, attr in (("body_patch", "body_patch"), ("query_patch", "query_patch"), ("headers_patch", "headers_patch")):
        raw_patch = data.get(key)
        if isinstance(raw_patch, dict) and raw_patch:
            cleaned = _replace_canary_placeholder(raw_patch, effective_probe_url)
            if attr == "body_patch":
                setattr(decision, attr, cleaned)
            else:
                setattr(decision, attr, {str(k): str(v) for k, v in cleaned.items()})
    raw_step = data.get("step_index")
    if isinstance(raw_step, int) and 0 <= raw_step < len(plan.steps):
        decision.step_index = raw_step
    decision.reason = str(data.get("reason") or "LLM proposed a repair")
    if not decision.has_changes() and not decision.give_up:
        return None
    return decision


class RepairAgent:
    """Combines deterministic repair rules with an optional LLM fallback."""

    def __init__(self, llm: LLMClient | None = None):
        self.llm = llm

    def decide(
        self,
        *,
        plan: CarrierPlan,
        step_index: int,
        step: StepPlan,
        current_body: Any,
        current_query: dict[str, str],
        current_headers: dict[str, str],
        response: dict[str, Any],
        profile: Profile,
        suffix: str,
        probe_url: str,
        round_no: int,
        llm_mode: str = "conservative",
    ) -> RepairDecision | None:
        decision = _heuristic_decision(
            response=response,
            profile=profile,
            suffix=suffix,
            probe_url=probe_url,
            step_index=step_index,
            step_method=step.method,
        )
        if decision is not None and decision.has_changes():
            return decision
        if self.llm is not None and self.llm.available:
            return _llm_decision(
                llm=self.llm,
                plan=plan,
                step_index=step_index,
                step=step,
                current_body=current_body,
                current_query=current_query,
                current_headers=current_headers,
                response=response,
                profile=profile,
                suffix=suffix,
                probe_url=probe_url,
                round_no=round_no,
                llm_mode=llm_mode,
            )
        return None
