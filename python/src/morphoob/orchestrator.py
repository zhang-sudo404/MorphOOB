"""Closed-loop scan orchestrator: register → deliver → repair → observe → triage."""

from __future__ import annotations

import copy
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

from .engine import EngineClient, EngineError, EngineUnavailableError, build_probe_url
from .investigator import (
    BidirectionalInvestigator,
    is_soft_application_error,
    needs_adaptive_investigation,
)
from .llm import LLMClient
from .models import (
    CLASSIFICATION_LABELS,
    SEVERITY_BY_CLASSIFICATION,
    AgentTraceStep,
    ApiEndpoint,
    Attempt,
    CarrierPlan,
    Finding,
    Profile,
    ScanReport,
    TriageResult,
    apply_url_suffix,
)
from .playbook import PlaybookRegistry, load_custom_playbooks
from .repair import REPAIRABLE_STATUSES, RepairAgent
from .remediation import remediation_for
from .triage import _find_canary_evidence, triage
from .utils import (
    encode_form,
    encode_multipart,
    extract_runtime_vars,
    maybe_json,
    redact_headers,
    replace_path_params,
    set_path,
    truncate,
)

POSITIVE_CLASSIFICATIONS = {"full_read", "redirect_following", "blind_http", "dns_only"}
_MUTATING_PATH_RE = re.compile(
    r"(?:^|[/_\-.?&])(?:add|create|save|submit|comment|reply|post|upload|import|"
    r"delete|remove|update|edit|reset|revoke|publish|send|checkout|purchase)(?:[/_\-.]|$)",
    re.I,
)


def _read_only_blocked(plan: CarrierPlan) -> bool:
    """Conservative audit switch: skip requests that are structurally mutating.

    GET/HEAD are always allowed. POST to auth/login/setup/trigger/proxy-like
    endpoints is allowed (needed for SSRF probes); POST paths that name common
    write actions (add*/create*/comment*/upload*/...) and PUT/PATCH/DELETE plans
    are skipped when --read-only is enabled.
    """
    for step in plan.steps:
        method = (step.method or "GET").upper()
        if method in {"PUT", "PATCH", "DELETE"}:
            return True
        if method == "POST" and _MUTATING_PATH_RE.search(step.path or ""):
            return True
    return False


@dataclass
class ScanOptions:
    base_url: str
    extra_headers: dict[str, str] = field(default_factory=dict)
    callback_wait: float = 3.0
    max_repair_rounds: int = 2
    workers: int = 4
    request_timeout_ms: int = 8000
    insecure_tls: bool = False
    redirect_check: bool = True
    stack: str = "auto"
    quiet: bool = False
    adaptive_agent: bool = True
    max_agent_steps: int = 6
    playbooks_path: str | None = None
    read_only: bool = False
    llm_mode: str = "conservative"
    allow_destructive_paths: bool = False


def _has_header_ci(headers: dict[str, str], name: str) -> bool:
    lower = name.lower()
    return any(k.lower() == lower for k in headers)


def _set_header_ci(headers: dict[str, str], name: str, value: str) -> None:
    lower = name.lower()
    for k in [k for k in headers if k.lower() == lower]:
        headers.pop(k, None)
    headers[name] = value


def _apply_body_patch(body: Any, patch: dict[str, Any]) -> Any:
    if body is None:
        body = {}
    for key, value in patch.items():
        if "." in key or "[" in key:
            body = set_path(body, key, value)
        elif isinstance(value, dict) and isinstance(body, dict) and isinstance(body.get(key), dict):
            body[key] = _apply_body_patch(body[key], value)
        elif isinstance(body, dict):
            body[key] = value
    return body


class Orchestrator:
    def __init__(
        self,
        engine: EngineClient,
        llm: LLMClient | None = None,
        *,
        playbooks: PlaybookRegistry | None = None,
        deliverer: Any | None = None,
        log_fn: Callable[[str], None] | None = None,
    ):
        self.engine = engine
        # Anything exposing ``deliver_one(req) -> dict``: EngineClient (default,
        # sends via the Go engine's /api/deliver) or LocalDeliverer (--deliver-from local).
        self.deliverer = deliverer if deliverer is not None else engine
        self.llm = llm
        self.repair_agent = RepairAgent(llm)
        self.playbooks = playbooks or PlaybookRegistry()
        self._log_fn = log_fn
        self._log_lock = threading.Lock()
        # Shared cooperative cancellation (Ctrl+C) + sticky engine-loss flag.
        self.cancel_event = threading.Event()
        self.engine_unavailable_reason: str | None = None

    # -- logging ---------------------------------------------------------
    def _log(self, message: str, quiet: bool = False) -> None:
        if quiet:
            return
        with self._log_lock:
            if self._log_fn is not None:
                self._log_fn(message)
            else:
                print(message, flush=True)

    # -- request construction --------------------------------------------
    def _build_request(
        self,
        plan: CarrierPlan,
        step_index: int,
        *,
        probe_id: str,
        oob_base: str,
        suffix: str,
        redirect_mode: bool,
        bodies: list[Any],
        queries: list[dict[str, str]],
        headers: list[dict[str, str]],
        runtime: dict[str, str],
        options: ScanOptions,
    ) -> dict[str, Any]:
        step = plan.steps[step_index]
        inject = plan.inject
        step_headers = dict(headers[step_index])
        body = copy.deepcopy(bodies[step_index])
        query = dict(queries[step_index])
        probe_url = build_probe_url(
            oob_base, probe_id, apply_url_suffix(suffix), redirect=redirect_mode
        )

        if inject.step_index == step_index:
            value = inject.template.replace("{url}", probe_url)
            if inject.location == "json":
                if body is None:
                    body = {}
                if not isinstance(body, (dict, list)):
                    raise ValueError("JSON injection target is not an object/array")
                body = set_path(body, inject.path, value)
            elif inject.location in {"form", "multipart"}:
                if body is None:
                    body = {}
                if not isinstance(body, dict):
                    raise ValueError(f"{inject.location} injection target is not an object")
                body = set_path(body, inject.path, value)
            elif inject.location == "query":
                query[inject.path] = value
            elif inject.location == "header":
                _set_header_ci(step_headers, inject.path, value)
            elif inject.location == "raw":
                # Raw seed request (XML/SOAP/XXE/gopher template): the step body
                # is a literal template string using {url} as the canary slot.
                if not isinstance(body, str):
                    raise ValueError("raw injection target must be a string body template")
                body = body.replace("{url}", value)

        resolved_path = replace_path_params(step.path, runtime, step.path_params)
        if re.match(r"^https?://", resolved_path, re.I):
            rp = urlsplit(resolved_path)
            bp = urlsplit(options.base_url)
            if (rp.scheme.lower(), rp.netloc.lower()) != (bp.scheme.lower(), bp.netloc.lower()):
                raise ValueError(
                    f"step path origin {rp.scheme}://{rp.netloc} does not match target base_url {options.base_url}"
                )
            url = resolved_path
        else:
            if not resolved_path.startswith("/"):
                resolved_path = "/" + resolved_path
            url = options.base_url.rstrip("/") + resolved_path
        if query:
            url += ("&" if "?" in url else "?") + urlencode(query)

        ct = step.content_type
        body_text: str | None
        if body is None:
            body_text = None
        elif isinstance(body, (dict, list)):
            is_multipart = bool(ct and "multipart/form-data" in ct.lower()) or (
                inject.step_index == step_index and inject.location == "multipart"
            )
            is_form = bool(ct and "urlencoded" in ct.lower()) or (
                body is not None
                and inject.step_index == step_index
                and inject.location == "form"
                and not ct
            )
            if is_multipart and isinstance(body, dict):
                ct, body_text = encode_multipart(body)
            elif is_form and isinstance(body, dict):
                body_text = encode_form(body)
                ct = ct or "application/x-www-form-urlencoded"
            else:
                body_text = json.dumps(body, ensure_ascii=False)
                ct = ct or "application/json"
        elif isinstance(body, str):
            body_text = body
            ct = ct or "text/plain; charset=utf-8"
        else:
            body_text = json.dumps(body, ensure_ascii=False)
            ct = ct or "application/json"

        final_headers = dict(step_headers)
        if ct and (
            not _has_header_ci(final_headers, "Content-Type")
            or ("multipart/form-data" in ct.lower() and "boundary=" in ct.lower())
        ):
            _set_header_ci(final_headers, "Content-Type", ct)
        for k, v in options.extra_headers.items():
            if (
                k.lower() == "content-type"
                and ct
                and "multipart/form-data" in ct.lower()
                and "boundary=" in ct.lower()
            ):
                continue
            _set_header_ci(final_headers, k, v)

        return {
            "probe_id": probe_id,
            "method": step.method,
            "url": url,
            "headers": final_headers,
            "body": body_text or "",
            "timeout_ms": options.request_timeout_ms,
            "insecure_tls": options.insecure_tls,
        }

    # -- one plan ---------------------------------------------------------
    def _run_plan(
        self,
        plan: CarrierPlan,
        options: ScanOptions,
        *,
        surface_endpoints: list[ApiEndpoint] | None = None,
        playbooks: PlaybookRegistry | None = None,
        js_sources: dict[str, str] | None = None,
        workspace: Any | None = None,
    ) -> Finding:
        try:
            return self._run_plan_inner(
                plan,
                options,
                surface_endpoints=surface_endpoints or [],
                playbooks=playbooks or self.playbooks,
                js_sources=js_sources or {},
                workspace=workspace,
            )
        except EngineUnavailableError as exc:
            # A dead control API invalidates all remaining work: fail this plan
            # fast and let the coordinator stop the remaining waves.
            self.engine_unavailable_reason = str(exc)
            self._log(
                f"[{plan.id}] local OOB engine control API unreachable; stopping adaptive loop ({exc})",
                options.quiet,
            )
            return self._error_finding(
                plan,
                f"本地 OOB 引擎控制 API 不可用，扫描中止（本轮回调证据不完整）：{exc}",
            )
        except Exception as exc:  # keep one broken candidate from aborting the scan
            self._log(f"[{plan.id}] internal error: {exc}", options.quiet)
            return self._error_finding(plan, f"internal orchestrator error: {type(exc).__name__}: {exc}")

    def _error_finding(self, plan: CarrierPlan, reason: str) -> Finding:
        return Finding(
            plan=plan,
            classification="error",
            classification_label=CLASSIFICATION_LABELS["error"],
            severity="info",
            confidence=0.9,
            reason=reason,
            triage_source="rules",
        )

    def _run_plan_inner(
        self,
        plan: CarrierPlan,
        options: ScanOptions,
        *,
        surface_endpoints: list[ApiEndpoint],
        playbooks: PlaybookRegistry,
        js_sources: dict[str, str],
        workspace: Any | None = None,
    ) -> Finding:
        self._log(
            f"[{plan.id}] {plan.steps[0].method} {plan.steps[0].path} field={plan.inject.path} "
            f"carrier={plan.inject.carrier} conf={plan.confidence}",
            options.quiet,
        )
        work_plan = plan.model_copy(deep=True)
        if options.read_only and _read_only_blocked(work_plan):
            self._log(
                f"[{plan.id}] skipped by --read-only (mutating business request): "
                f"{work_plan.steps[0].method} {work_plan.steps[0].path}",
                options.quiet,
            )
            return self._error_finding(
                work_plan,
                "read-only 审计模式：该计划包含会改变目标状态的写请求，已跳过（未发送）。",
            )
        profile = work_plan.profile.model_copy(deep=True)
        suffix = work_plan.url_suffix
        attempts: list[Attempt] = []
        repairs = 0
        investigation_mode = "deterministic"
        agent_trace: list[AgentTraceStep] = []
        agent_tested_redirect = False

        try:
            reg = self.engine.register_probe(
                endpoint=work_plan.endpoint_id,
                carrier=work_plan.inject.carrier,
                field=work_plan.inject.path,
                profile=profile,
            )
        except Exception as exc:
            return self._error_finding(plan, f"register probe failed: {exc}")

        probe_id = str(reg["id"])
        oob_base = str(reg["url"]).split("/c/", 1)[0]
        profile = Profile(**reg["probe"]["profile"])
        canary = profile.canary_token or ""

        bodies = [copy.deepcopy(s.body) for s in work_plan.steps]
        queries = [dict(s.query) for s in work_plan.steps]
        headers = [dict(s.headers) for s in work_plan.steps]
        runtime: dict[str, str] = {}
        inject_idx = work_plan.inject.step_index
        full_read_evidence: tuple[str, Attempt | None] = ("", None)

        def deliver_step(
            idx: int,
            *,
            phase: str,
            round_no: int,
            redirect_mode: bool,
            repair_reason: str | None,
        ) -> dict[str, Any]:
            nonlocal full_read_evidence
            step = work_plan.steps[idx]
            try:
                req = self._build_request(
                    work_plan,
                    idx,
                    probe_id=probe_id,
                    oob_base=oob_base,
                    suffix=suffix,
                    redirect_mode=redirect_mode,
                    bodies=bodies,
                    queries=queries,
                    headers=headers,
                    runtime=runtime,
                    options=options,
                )
            except Exception as exc:
                att = Attempt(
                    phase=phase, round=round_no, step_index=idx, step_name=step.name,
                    method=step.method, profile_kind=profile.kind, url_suffix=suffix,
                    redirect_mode=redirect_mode, repair_reason=repair_reason,
                    error=f"build request failed: {exc}",
                )
                attempts.append(att)
                return {"ok": False, "status": None, "error": att.error, "body": "", "headers": {}}

            try:
                res = self.deliverer.deliver_one(req)
            except Exception as exc:
                res = {
                    "ok": False, "status": None, "error": str(exc), "body": "",
                    "headers": {}, "elapsed_ms": 0, "dispatched_at_ms": 0,
                }
            status_value = res.get("status")
            status = int(status_value) if isinstance(status_value, (int, float)) and status_value else None
            att = Attempt(
                phase=phase,
                round=round_no,
                step_index=idx,
                step_name=step.name,
                method=step.method,
                url=str(req.get("url") or ""),
                request_headers=redact_headers(req.get("headers") or {}),
                request_body=truncate(req.get("body"), 4000) if req.get("body") else None,
                status=status,
                response_headers=redact_headers(
                    {str(k): str(v) for k, v in (res.get("headers") or {}).items()}
                ),
                response_body=truncate(res.get("body") or "", 8000),
                elapsed_ms=int(res.get("elapsed_ms") or 0),
                error=res.get("error"),
                dispatched_at_ms=int(res.get("dispatched_at_ms") or 0),
                profile_kind=profile.kind,
                url_suffix=suffix,
                redirect_mode=redirect_mode,
                repair_reason=repair_reason,
            )
            attempts.append(att)
            # Search raw (untruncated) response body/headers for canary echo before 8KB clipping.
            if canary and not full_read_evidence[0]:
                raw_body = str(res.get("body") or "")
                token_low = canary.lower()
                pos = raw_body.lower().find(token_low)
                if pos >= 0:
                    start = max(0, pos - 120)
                    end = min(len(raw_body), pos + len(canary) + 120)
                    full_read_evidence = (raw_body[start:end].replace("\n", " "), att)
                else:
                    for hk, hv in (res.get("headers") or {}).items():
                        if token_low in str(hv).lower():
                            full_read_evidence = (f"{hk}: {hv}", att)
                            break
            if res.get("body"):
                parsed = maybe_json(str(res.get("body")))
                if parsed is not None:
                    runtime.update(extract_runtime_vars(parsed))
            return res

        def run_pass(
            start_index: int,
            *,
            phase: str,
            round_no: int,
            redirect_mode: bool,
            repair_reason: str | None,
        ) -> tuple[bool, int, dict[str, Any]]:
            last_res: dict[str, Any] = {}
            for idx in range(start_index, len(work_plan.steps)):
                res = deliver_step(
                    idx, phase=phase, round_no=round_no, redirect_mode=redirect_mode,
                    repair_reason=repair_reason,
                )
                last_res = res
                status = res.get("status")
                if status is None or not (200 <= int(status) < 400):
                    return False, idx, res
            return True, len(work_plan.steps) - 1, last_res

        # ---- execution: Agent-First adaptive loop (when LLM enabled) or deterministic repair ----
        round_no = 0
        last_pass_ok = False
        initial_pass_ok = False
        use_adaptive = bool(self.llm is not None and self.llm.available and options.adaptive_agent)

        if use_adaptive:
            ok, _, init_res = run_pass(
                0,
                phase="initial",
                round_no=0,
                redirect_mode=False,
                repair_reason=None,
            )
            initial_pass_ok = ok
            last_pass_ok = ok
            try:
                initial_events = self.engine.events(probe_id=probe_id)
            except EngineUnavailableError:
                raise
            except EngineError:
                initial_events = []
            if (
                not initial_events
                and ok
                and not full_read_evidence[0]
                and not is_soft_application_error(
                    attempts[-1].status if attempts else None,
                    str(init_res.get("body") or ""),
                )
                and options.callback_wait > 0
            ):
                time.sleep(min(options.callback_wait, 0.4))
                try:
                    initial_events = self.engine.events(probe_id=probe_id)
                except EngineUnavailableError:
                    raise
                except EngineError:
                    initial_events = []

            should_investigate, trigger_reason = needs_adaptive_investigation(
                attempts=attempts,
                raw_events=initial_events,
                target_base_url=options.base_url,
                full_read_found=bool(full_read_evidence[0]),
            )
            if should_investigate and self.llm is not None:
                investigation_mode = "adaptive_agent"
                self._log(
                    f"[{plan.id}] entering adaptive ReAct investigator ({trigger_reason})",
                    options.quiet,
                )

                def _record_full_read(snippet: str, att: Attempt) -> None:
                    nonlocal full_read_evidence
                    if not full_read_evidence[0]:
                        full_read_evidence = (snippet, att)

                investigator = BidirectionalInvestigator(
                    self.engine, self.llm, playbooks, deliverer=self.deliverer
                )
                inv = investigator.investigate(
                    plan=work_plan,
                    probe_id=probe_id,
                    oob_base=oob_base,
                    canary_token=canary,
                    profile=profile,
                    suffix=suffix,
                    base_url=options.base_url,
                    extra_headers=options.extra_headers,
                    request_timeout_ms=options.request_timeout_ms,
                    insecure_tls=options.insecure_tls,
                    attempts=attempts,
                    initial_events=initial_events,
                    surface_endpoints=surface_endpoints,
                    js_sources=js_sources,
                    workspace=workspace,
                    trigger_reason=trigger_reason,
                    max_steps=options.max_agent_steps,
                    on_full_read=_record_full_read,
                    log_fn=lambda msg: self._log(msg, options.quiet),
                    cancel_event=self.cancel_event,
                    read_only=options.read_only,
                    llm_mode=options.llm_mode,
                    allow_destructive_paths=options.allow_destructive_paths,
                )
                profile = inv.profile
                suffix = inv.suffix
                if inv.revised_plan is not None:
                    work_plan = inv.revised_plan
                    bodies = [copy.deepcopy(s.body) for s in work_plan.steps]
                    queries = [dict(s.query) for s in work_plan.steps]
                    headers = [dict(s.headers) for s in work_plan.steps]
                    inject_idx = work_plan.inject.step_index
                agent_trace = inv.trace
                agent_tested_redirect = inv.redirect_tested
                last_pass_ok = last_pass_ok or inv.last_request_ok
                repairs = sum(
                    1
                    for step in agent_trace
                    if step.ok
                    and step.tool in {"morph_probe_response", "send_target_request", "revise_candidate_spec"}
                )
                round_no = len(agent_trace)
            else:
                investigation_mode = "early_exit"
        else:
            next_start = 0
            pending_reason: str | None = None
            while True:
                ok, failed_idx, res = run_pass(
                    next_start,
                    phase="initial" if repairs == 0 else "repair",
                    round_no=round_no,
                    redirect_mode=False,
                    repair_reason=pending_reason,
                )
                last_pass_ok = ok
                if ok:
                    break
                status = res.get("status")
                if status is None or int(status) not in REPAIRABLE_STATUSES:
                    break
                if repairs >= options.max_repair_rounds:
                    self._log(f"[{plan.id}] repair budget exhausted at step {failed_idx} (HTTP {status})", options.quiet)
                    break
                decision = self.repair_agent.decide(
                    plan=work_plan,
                    step_index=failed_idx,
                    step=work_plan.steps[failed_idx],
                    current_body=bodies[failed_idx],
                    current_query=queries[failed_idx],
                    current_headers=headers[failed_idx],
                    response=res,
                    profile=profile,
                    suffix=suffix,
                    probe_url=build_probe_url(oob_base, probe_id, apply_url_suffix(suffix), redirect=False),
                    round_no=repairs + 1,
                    llm_mode=options.llm_mode,
                )
                if decision is None or decision.give_up or not decision.has_changes():
                    if decision is not None and decision.reason:
                        self._log(f"[{plan.id}] repair gave up: {decision.reason}", options.quiet)
                    break

                changed_steps: set[int] = set()
                morph_changed = False
                suffix_changed = False
                if decision.profile is not None:
                    profile = decision.profile.model_copy(deep=True)
                    try:
                        morphed = self.engine.morph_probe(probe_id, profile)
                        profile = Profile(**morphed["probe"]["profile"])
                        morph_changed = True
                    except Exception as exc:
                        self._log(f"[{plan.id}] morph failed: {exc}", options.quiet)
                        break
                if decision.url_suffix is not None:
                    suffix = apply_url_suffix(decision.url_suffix)
                    suffix_changed = True
                target_step = failed_idx
                if isinstance(decision.step_index, int) and 0 <= decision.step_index < len(work_plan.steps):
                    target_step = decision.step_index
                if decision.body_patch:
                    bodies[target_step] = _apply_body_patch(bodies[target_step], decision.body_patch)
                    changed_steps.add(target_step)
                if decision.query_patch:
                    for k, v in decision.query_patch.items():
                        queries[target_step][str(k)] = str(v)
                    changed_steps.add(target_step)
                if decision.headers_patch:
                    for k, v in decision.headers_patch.items():
                        _set_header_ci(headers[target_step], str(k), str(v))
                    changed_steps.add(target_step)
                if not changed_steps and not morph_changed and not suffix_changed:
                    break

                repairs += 1
                round_no += 1
                pending_reason = decision.reason or "repair applied"
                self._log(
                    f"[{plan.id}] repair#{repairs} after HTTP {status}: {pending_reason} "
                    f"(profile={profile.kind} suffix={suffix or '-'})",
                    options.quiet,
                )
                next_start = failed_idx
                if changed_steps:
                    next_start = min(next_start, min(changed_steps))
                if suffix_changed:
                    next_start = min(next_start, inject_idx)

        # ---- safe two-hop redirect check ----
        evidence_now = full_read_evidence[0] or _find_canary_evidence(attempts, canary)[0]
        allow_plan_redirect = initial_pass_ok if investigation_mode == "adaptive_agent" else last_pass_ok
        supports_redirect = bool(getattr(self.engine, "supports_redirect", True))
        if (
            options.redirect_check
            and supports_redirect
            and allow_plan_redirect
            and not evidence_now
            and not agent_tested_redirect
        ):
            try:
                # Route /r/<id>[.ext] unconditionally issues a safe same-server 302
                # to /h2/<id>[.ext], while preserving any morphed profile (e.g. png/json)
                # for hop 2 so strict media validators still succeed on hop 2.
                run_pass(
                    0,
                    phase="redirect_check",
                    round_no=round_no + 1,
                    redirect_mode=True,
                    repair_reason="safe /r/<id> -> /h2/<id> redirect check",
                )
            except Exception as exc:
                self._log(f"[{plan.id}] redirect check skipped: {exc}", options.quiet)

        if options.callback_wait > 0:
            time.sleep(options.callback_wait)
        event_poll_unavailable = ""
        try:
            raw_events = self.engine.events(probe_id=probe_id)
        except EngineUnavailableError as exc:
            raw_events = []
            event_poll_unavailable = str(exc)
            self.engine_unavailable_reason = str(exc)
            self._log(f"[{plan.id}] event poll failed (engine unavailable): {exc}", options.quiet)
        except EngineError as exc:
            raw_events = []
            self._log(f"[{plan.id}] event poll failed: {exc}", options.quiet)

        result = triage(
            plan=work_plan,
            probe_id=probe_id,
            canary_token=canary,
            attempts=attempts,
            raw_events=raw_events,
            llm=self.llm,
            stack=options.stack,
            target_base_url=options.base_url,
            pre_evidence=full_read_evidence if full_read_evidence[0] else None,
        )
        # A lost engine means we cannot know whether callbacks landed. Never
        # turn that into a false "no_callback" negative; keep any real positive
        # evidence (full_read/canary echo) but otherwise report an error.
        if (
            event_poll_unavailable
            and not result.accepted_events
            and result.classification not in POSITIVE_CLASSIFICATIONS
        ):
            result = TriageResult(
                classification="error",
                classification_label=CLASSIFICATION_LABELS["error"],
                severity="info",
                confidence=0.9,
                reason=(
                    "最终回调查询失败：本地 OOB 引擎控制 API 不可达，回调证据不完整 "
                    f"({event_poll_unavailable})"
                ),
                evidence_snippet=result.evidence_snippet,
                accepted_events=result.accepted_events,
                filtered_events=result.filtered_events,
                triage_source="rules",
                llm_note="",
                recommended_stack=result.recommended_stack,
            )
        remediation = remediation_for(result.recommended_stack) if result.classification in POSITIVE_CLASSIFICATIONS else ""
        redacted_plan = work_plan.model_copy(deep=True)
        for s in redacted_plan.steps:
            s.headers = redact_headers(s.headers)
        finding = Finding(
            plan=redacted_plan,
            probe_id=probe_id,
            injected_url=build_probe_url(oob_base, probe_id, apply_url_suffix(suffix), redirect=False),
            canary_token=canary,
            classification=result.classification,
            classification_label=result.classification_label,
            severity=result.severity,
            confidence=result.confidence,
            reason=result.reason,
            evidence_snippet=result.evidence_snippet,
            accepted_events=result.accepted_events,
            filtered_events=result.filtered_events,
            attempts=attempts,
            repair_rounds=repairs,
            investigation_mode=investigation_mode,
            agent_trace=agent_trace,
            triage_source=result.triage_source,
            llm_note=result.llm_note,
            recommended_stack=result.recommended_stack,
            remediation_code=remediation,
        )
        self._log(
            f"[{plan.id}] => {finding.classification} ({finding.severity}) mode={investigation_mode} probe={probe_id} "
            f"repairs={repairs} agent_steps={len(agent_trace)} accepted={len(finding.accepted_events)} filtered={len(finding.filtered_events)}",
            options.quiet,
        )
        return finding

    # -- batch ------------------------------------------------------------
    def execute(
        self,
        plans: list[CarrierPlan],
        options: ScanOptions,
        *,
        spec_source: str = "",
        business_hint: str = "",
        engine_info: dict[str, Any] | None = None,
        surface_endpoints: list[ApiEndpoint] | None = None,
        js_sources: dict[str, str] | None = None,
        workspace: Any | None = None,
    ) -> ScanReport:
        playbooks = self.playbooks
        warnings: list[str] = []
        if options.playbooks_path:
            try:
                extra = load_custom_playbooks(options.playbooks_path)
                playbooks = PlaybookRegistry(extra)
            except Exception as exc:
                warnings.append(f"failed to load custom playbooks {options.playbooks_path!r}: {exc}")

        endpoints = list(surface_endpoints or [])
        js_ctx = dict(js_sources or {})
        t0 = time.monotonic()
        usage_before = (
            self.llm.usage_snapshot()
            if self.llm is not None and callable(getattr(self.llm, "usage_snapshot", None))
            else None
        )
        findings: list[Finding] = []
        self.cancel_event.clear()
        self.engine_unavailable_reason = None
        workers = max(1, min(int(options.workers or 1), 16))
        if workers == 1 or len(plans) <= 1:
            findings = [
                self._run_plan(
                    p,
                    options,
                    surface_endpoints=endpoints,
                    playbooks=playbooks,
                    js_sources=js_ctx,
                    workspace=workspace,
                )
                for p in plans
            ]
        else:
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="morphoob")
            futures = [
                pool.submit(
                    self._run_plan,
                    p,
                    options,
                    surface_endpoints=endpoints,
                    playbooks=playbooks,
                    js_sources=js_ctx,
                    workspace=workspace,
                )
                for p in plans
            ]
            try:
                findings = [f.result() for f in futures]
            except BaseException:
                # Ctrl+C: stop agent loops cooperatively at their next turn and
                # do not block the main thread waiting for all workers.
                self.cancel_event.set()
                for fut in futures:
                    fut.cancel()
                pool.shutdown(wait=False, cancel_futures=True)
                raise
            else:
                pool.shutdown(wait=True)
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.classification] = counts.get(f.classification, 0) + 1
        execute_ms = int((time.monotonic() - t0) * 1000)
        usage_delta: dict[str, int] = {}
        if usage_before is not None and self.llm is not None:
            usage_after = self.llm.usage_snapshot()
            usage_delta = {
                k: max(0, int(usage_after.get(k, 0)) - int(usage_before.get(k, 0)))
                for k in ("calls", "prompt_tokens", "completion_tokens", "total_tokens")
            }
        report = ScanReport(
            scanned_at=datetime.now(timezone.utc).isoformat(),
            base_url=options.base_url,
            spec_source=spec_source,
            business_hint=business_hint,
            llm_enabled=bool(self.llm and self.llm.available),
            llm_model=(
                str(getattr(getattr(self.llm, "settings", None), "model", "") or "")
                if self.llm and self.llm.available
                else ""
            ),
            adaptive_agent_enabled=bool(self.llm and self.llm.available and options.adaptive_agent),
            total_plans=len(plans),
            counts=counts,
            findings=findings,
            warnings=warnings,
            filtered_callback_count=sum(len(f.filtered_events) for f in findings),
            phase_timings_ms={"execute_ms": execute_ms},
            llm_usage=usage_delta,
            engine=engine_info or {},
        )
        return report
