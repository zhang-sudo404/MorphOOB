"""Wave-based CampaignCoordinator for MorphOOB.

Replaces fragile single-pass execution with diagnostic backtracking across waves:
- Records live HTTP status feedback into FrontendWorkspace.
- Triggers an immediate stop-loss (never attempts auth bypass) if unauthenticated
  targets consistently answer 401/403 or hit a login wall without hits.
- Diagnoses global 404/405 mismatches (wrong deployment subpath, wrong guessed
  API prefix, or GET vs POST) and re-runs grounded repaired plans from Workspace.
- In `--profile thorough` mode, expands into secondary waves across remaining
  untested endpoints / LLM workspace discoveries within the wall-clock budget.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .models import (
    ApiEndpoint,
    Attempt,
    CarrierPlan,
    Finding,
    ScanReport,
)
from .orchestrator import POSITIVE_CLASSIFICATIONS, Orchestrator, ScanOptions
from .planner import (
    discover_and_plan_with_workspace,
    heuristic_plans,
)
from .workspace import FrontendWorkspace


def _plan_dedup_key(plan: CarrierPlan) -> tuple[str, str, str, str, str]:
    inj_step = plan.steps[min(plan.inject.step_index, len(plan.steps) - 1)]
    trig = plan.steps[-1].path if len(plan.steps) > 1 else ""
    return (
        inj_step.method.upper(),
        inj_step.path,
        plan.inject.location,
        plan.inject.path,
        trig,
    )


def _last_target_status(f: Finding) -> tuple[int | None, dict[str, str]]:
    if not f.attempts:
        return None, {}
    last: Attempt = f.attempts[-1]
    return last.status, dict(last.response_headers or {})


def _candidate_repaired_path(
    failed_path: str,
    workspace: FrontendWorkspace | None,
) -> str | None:
    if workspace is None or not failed_path:
        return None
    subpath = (workspace.app_base_path or "").rstrip("/")
    # 1. Missing deployment subpath (e.g. target served under /subapp/...).
    if subpath and not failed_path.startswith(subpath + "/"):
        sub_candidate = subpath + (failed_path if failed_path.startswith("/") else "/" + failed_path)
        stripped = failed_path.lstrip("/")
        if workspace.contains_text(sub_candidate) or workspace.contains_text(stripped):
            return sub_candidate
    # 2. Guessed leading prefix (e.g. /api/home/foo -> /home/foo when workspace holds tail).
    segs = [s for s in failed_path.strip("/").split("/") if s]
    if len(segs) >= 2:
        tail_path = "/" + "/".join(segs[1:])
        if tail_path != failed_path and workspace.contains_text(tail_path):
            return tail_path
    return None


@dataclass
class CoordinatorOptions:
    profile: str = "quick"  # quick | thorough
    max_duration_s: float = 0.0  # 0 uses profile default (quick=180s, thorough=900s)
    max_candidates: int = 24
    auth_wall_detected: bool = False
    auth_wall_reason: str = ""
    business_hint: str = ""
    spec_source: str = ""
    engine_info: dict[str, Any] = field(default_factory=dict)


class CampaignCoordinator:
    """Adaptive wave coordinator coordinating planner, orchestrator, and workspace."""

    def __init__(self, orchestrator: Orchestrator):
        self.orchestrator = orchestrator

    def _effective_budget(self, opts: CoordinatorOptions, scan_opts: ScanOptions) -> tuple[str, int, int, float, ScanOptions]:
        profile = (opts.profile or "quick").strip().lower()
        if profile not in {"quick", "thorough"}:
            profile = "quick"
        explore = (scan_opts.llm_mode or "conservative").strip().lower() == "explore"
        if profile == "thorough":
            max_waves = 4 if explore else 3
            max_cand = max(int(opts.max_candidates or 24), 64 if explore else 48)
            default_dur = 1800.0 if explore else 900.0
            eff_scan = ScanOptions(
                base_url=scan_opts.base_url,
                extra_headers=dict(scan_opts.extra_headers),
                callback_wait=scan_opts.callback_wait,
                max_repair_rounds=max(scan_opts.max_repair_rounds, 3),
                workers=scan_opts.workers,
                request_timeout_ms=scan_opts.request_timeout_ms,
                insecure_tls=scan_opts.insecure_tls,
                redirect_check=scan_opts.redirect_check,
                stack=scan_opts.stack,
                quiet=scan_opts.quiet,
                adaptive_agent=scan_opts.adaptive_agent,
                max_agent_steps=max(scan_opts.max_agent_steps, 20 if explore else 12),
                playbooks_path=scan_opts.playbooks_path,
                read_only=scan_opts.read_only,
                llm_mode=scan_opts.llm_mode,
                allow_destructive_paths=scan_opts.allow_destructive_paths,
            )
        else:
            # Allow 1 global backtracking repair wave even in quick mode when Wave 1 fails 404/405.
            max_waves = 3 if explore else 2
            max_cand = max(1, int(opts.max_candidates or 24))
            default_dur = 900.0 if explore else 180.0
            eff_scan = scan_opts
        budget_s = opts.max_duration_s if opts.max_duration_s != 0 else default_dur
        return profile, max_waves, max_cand, budget_s, eff_scan

    def _deterministic_repair_plans(
        self,
        wave_findings: list[Finding],
        workspace: FrontendWorkspace | None,
        attempted_keys: set[tuple[str, str, str, str, str]],
    ) -> tuple[list[CarrierPlan], list[str]]:
        repaired: list[CarrierPlan] = []
        notes: list[str] = []
        for f in wave_findings:
            if f.classification in POSITIVE_CLASSIFICATIONS:
                continue
            status, resp_hdrs = _last_target_status(f)
            if status not in {404, 405}:
                continue
            new_plan = f.plan.model_copy(deep=True)
            inj_idx = min(new_plan.inject.step_index, len(new_plan.steps) - 1)
            step = new_plan.steps[inj_idx]
            changed_reason = ""
            if status == 404:
                alt_path = _candidate_repaired_path(step.path, workspace)
                if alt_path and alt_path != step.path:
                    step.path = alt_path
                    new_plan.endpoint_id = f"{step.method} {alt_path}"
                    new_plan.title = f"{step.method} {alt_path} · {new_plan.inject.path} · {new_plan.inject.carrier}"
                    changed_reason = f"repaired 404 prefix -> {alt_path}"
            elif status == 405:
                allow_raw = next(
                    (v for k, v in resp_hdrs.items() if k.lower() == "allow"),
                    "",
                )
                allowed_methods = [m.strip().upper() for m in allow_raw.split(",") if m.strip()]
                alt_method = next((m for m in ("POST", "GET", "PUT") if m in allowed_methods and m != step.method), "")
                if not alt_method and workspace is not None:
                    if step.method == "GET" and workspace.contains_text(".post("):
                        alt_method = "POST"
                    elif step.method == "POST" and workspace.contains_text(".get("):
                        alt_method = "GET"
                if alt_method and alt_method != step.method:
                    old_method = step.method
                    step.method = alt_method  # type: ignore[assignment]
                    if alt_method in {"POST", "PUT", "PATCH"} and new_plan.inject.location == "query":
                        new_plan.inject.location = "form"  # type: ignore[assignment]
                        step.content_type = step.content_type or "application/x-www-form-urlencoded"
                        if not isinstance(step.body, dict):
                            step.body = {}
                    new_plan.endpoint_id = f"{alt_method} {step.path}"
                    new_plan.title = f"{alt_method} {step.path} · {new_plan.inject.path} · {new_plan.inject.carrier}"
                    changed_reason = f"repaired 405 method {old_method} -> {alt_method}"
            if not changed_reason:
                continue
            key = _plan_dedup_key(new_plan)
            if key in attempted_keys:
                continue
            new_plan.reason = f"{new_plan.reason} [{changed_reason}]"
            repaired.append(new_plan)
            notes.append(changed_reason)
        return repaired, notes

    def run(
        self,
        *,
        endpoints: list[ApiEndpoint],
        plans: list[CarrierPlan],
        scan_options: ScanOptions,
        coord_options: CoordinatorOptions,
        workspace: FrontendWorkspace | None = None,
        js_sources: dict[str, str] | None = None,
    ) -> ScanReport:
        t0 = time.monotonic()
        profile, max_waves, max_cand, budget_s, eff_scan = self._effective_budget(
            coord_options, scan_options
        )
        work_eps = list(endpoints)
        work_js = dict(js_sources or {})
        warnings: list[str] = []
        wave_summaries: list[dict[str, Any]] = []
        phase_timings_ms: dict[str, int] = {}
        all_findings: list[Finding] = []
        attempted_keys: set[tuple[str, str, str, str, str]] = set()
        seen_filter_events = 0
        saw_non_auth_wave = False
        usage_before: dict[str, int] | None = None
        if self.orchestrator.llm is not None:
            if callable(getattr(self.orchestrator.llm, "usage_snapshot", None)):
                usage_before = dict(self.orchestrator.llm.usage_snapshot())
            elif hasattr(self.orchestrator.llm, "calls"):
                usage_before = {
                    "calls": int(getattr(self.orchestrator.llm, "calls", 0) or 0),
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                }

        def within_time() -> bool:
            if budget_s < 0:
                return True
            return (time.monotonic() - t0) < budget_s

        # Wave isolation: grounded plans always run ahead of LLM hypothesis plans
        # so speculative ungrounded paths never crowd out source-backed endpoints.
        grounded_initial = [p for p in plans if p.source != "llm_hypothesis"]
        deferred_hypotheses = [p for p in plans if p.source == "llm_hypothesis"]
        if grounded_initial:
            current_queue: list[CarrierPlan] = list(grounded_initial)
        else:
            current_queue = list(deferred_hypotheses)
            deferred_hypotheses = []
        # If planning produced 0 candidates yet workspace exists & LLM available in thorough mode,
        # give the workspace planner one deep mining opportunity before giving up.
        if (
            not current_queue
            and profile == "thorough"
            and workspace is not None
            and self.orchestrator.llm is not None
            and self.orchestrator.llm.available
            and not coord_options.auth_wall_detected
        ):
            deep_plans, deep_warn, work_eps = discover_and_plan_with_workspace(
                work_eps,
                workspace=workspace,
                llm=self.orchestrator.llm,
                business_hint=coord_options.business_hint,
                max_candidates=max_cand,
                use_llm=True,
                max_tool_turns=20 if eff_scan.llm_mode == "explore" else 10,
                llm_mode=eff_scan.llm_mode,
            )
            warnings.extend(deep_warn)
            current_queue = deep_plans

        wave_no = 0
        while (
            current_queue
            and wave_no < max_waves
            and within_time()
            and not getattr(self.orchestrator, "engine_unavailable_reason", None)
        ):
            wave_no += 1
            batch: list[CarrierPlan] = []
            for p in current_queue:
                k = _plan_dedup_key(p)
                if k in attempted_keys:
                    continue
                attempted_keys.add(k)
                p_copy = p.model_copy(deep=True)
                p_copy.id = f"W{wave_no}P{len(batch) + 1:03d}"
                batch.append(p_copy)
            if not batch:
                break

            if not eff_scan.quiet and wave_no > 1:
                self.orchestrator._log(
                    f"[coordinator] wave {wave_no}/{max_waves}: dispatching {len(batch)} candidates (profile={profile})",
                    eff_scan.quiet,
                )

            wave_t0 = time.monotonic()
            wave_report = self.orchestrator.execute(
                batch,
                eff_scan,
                spec_source=coord_options.spec_source,
                business_hint=coord_options.business_hint,
                engine_info=coord_options.engine_info,
                surface_endpoints=work_eps,
                js_sources=work_js,
                workspace=workspace,
            )
            wave_ms = int((time.monotonic() - wave_t0) * 1000)
            phase_timings_ms[f"wave_{wave_no}_ms"] = wave_ms
            warnings.extend(wave_report.warnings)
            all_findings.extend(wave_report.findings)
            seen_filter_events += wave_report.filtered_callback_count

            pos_count = sum(
                1 for f in wave_report.findings if f.classification in POSITIVE_CLASSIFICATIONS
            )
            status_401_403 = 0
            status_404_405 = 0
            status_seen = 0
            for f in wave_report.findings:
                st, _ = _last_target_status(f)
                if st is not None:
                    status_seen += 1
                    if workspace is not None:
                        workspace.endpoint_status_feedback[f.plan.endpoint_id] = st
                if f.classification not in POSITIVE_CLASSIFICATIONS:
                    if st in {401, 403}:
                        status_401_403 += 1
                    elif st in {404, 405}:
                        status_404_405 += 1

            wave_summaries.append(
                {
                    "wave": wave_no,
                    "plans": len(batch),
                    "positive": pos_count,
                    "auth_errors": status_401_403,
                    "not_found_or_method": status_404_405,
                    "elapsed_ms": wave_ms,
                }
            )

            # 0. Engine loss: callback evidence for this and later waves is
            # incomplete. Stop launching further waves (their results would all
            # be errors) while keeping the partial report from this wave.
            engine_lost = getattr(self.orchestrator, "engine_unavailable_reason", None)
            if engine_lost:
                stop_msg = (
                    f"[coordinator] local OOB engine control API became unreachable in wave "
                    f"{wave_no}; stopping remaining waves: {engine_lost}"
                )
                warnings.append(stop_msg)
                self.orchestrator._log(stop_msg, eff_scan.quiet)
                break

            # 1. Auth stop-loss: unauthenticated scan blocked by 401/403 or login wall,
            #    OR authenticated session expired mid-scan (sudden wave of 401/403).
            no_auth_supplied = not any(
                k.lower() in {"cookie", "authorization"}
                for k in eff_scan.extra_headers
            )
            wave_total = len(wave_report.findings)
            if (
                no_auth_supplied
                and pos_count == 0
                and wave_total > 0
                and (
                    status_401_403 == wave_total
                    or (coord_options.auth_wall_detected and status_401_403 > 0)
                )
            ):
                stop_msg = (
                    f"[coordinator] auth stop-loss after wave {wave_no}: {status_401_403}/{wave_total} "
                    "probes returned HTTP 401/403 without session credentials; re-run with "
                    "--interactive-login, --storage-state, or --header"
                )
                warnings.append(stop_msg)
                self.orchestrator._log(stop_msg, eff_scan.quiet)
                break
            if (
                not no_auth_supplied
                and pos_count == 0
                and wave_total > 0
                and (
                    (saw_non_auth_wave and status_401_403 >= max(2, int(wave_total * 0.8 + 0.9999)))
                    or (status_401_403 == wave_total and (wave_total >= 2 or coord_options.auth_wall_detected))
                )
            ):
                stop_msg = (
                    f"[coordinator] session-expiry stop-loss after wave {wave_no}: {status_401_403}/{wave_total} "
                    "probes returned HTTP 401/403 despite session credentials (session may have expired); "
                    "refresh credentials and re-run"
                )
                warnings.append(stop_msg)
                self.orchestrator._log(stop_msg, eff_scan.quiet)
                break
            if status_seen > 0 and status_401_403 < max(1, wave_total // 2):
                saw_non_auth_wave = True

            if wave_no >= max_waves or not within_time():
                break

            next_queue: list[CarrierPlan] = []
            # 2. Global 404/405 backtracking & workspace prefix/method recovery.
            if status_404_405 > 0 and (status_404_405 >= max(1, len(wave_report.findings) // 2) or profile == "thorough"):
                det_repairs, det_notes = self._deterministic_repair_plans(
                    wave_report.findings, workspace, attempted_keys
                )
                if det_repairs:
                    next_queue.extend(det_repairs)
                    self.orchestrator._log(
                        f"[coordinator] diagnosed {status_404_405} 404/405 mismatches; queued {len(det_repairs)} workspace repairs ({', '.join(det_notes[:3])})",
                        eff_scan.quiet,
                    )

            # 2b. Queue deferred LLM hypothesis plans after Wave 1 grounded pass finishes.
            if deferred_hypotheses and within_time():
                next_queue.extend(deferred_hypotheses)
                self.orchestrator._log(
                    f"[coordinator] queuing {len(deferred_hypotheses)} LLM hypothesis plan(s) after grounded wave {wave_no}",
                    eff_scan.quiet,
                )
                deferred_hypotheses = []

            # 3. Thorough mode: expand secondary coverage using workspace planner when justified.
            if profile == "thorough" and (len(next_queue) == 0 or pos_count == 0):
                more_heur = heuristic_plans(work_eps)
                for hp in more_heur:
                    hp.business_hint = coord_options.business_hint
                    if _plan_dedup_key(hp) not in attempted_keys:
                        next_queue.append(hp)
                tested_ep_ids = {f.plan.endpoint_id for f in all_findings}
                has_untested_or_needs_spec = any(
                    (not ep.parameters and ep.method in {"POST", "PUT", "PATCH"})
                    or (ep.id not in tested_ep_ids and ep.parameters)
                    for ep in work_eps
                )
                if (
                    workspace is not None
                    and self.orchestrator.llm is not None
                    and self.orchestrator.llm.available
                    and within_time()
                    and (pos_count == 0 or status_404_405 > 0 or has_untested_or_needs_spec)
                ):
                    llm_extra, llm_w, work_eps = discover_and_plan_with_workspace(
                        work_eps,
                        workspace=workspace,
                        llm=self.orchestrator.llm,
                        business_hint=(
                            f"{coord_options.business_hint} "
                            f"(Wave {wave_no} status feedback: 404/405={status_404_405}, 401/403={status_401_403}; "
                            f"avoid already-tested paths and focus on remaining/corrected endpoints)"
                        ).strip(),
                        max_candidates=max_cand,
                        use_llm=True,
                        max_tool_turns=20 if eff_scan.llm_mode == "explore" else 8,
                        llm_mode=eff_scan.llm_mode,
                    )
                    warnings.extend(llm_w)
                    for lp in llm_extra:
                        if _plan_dedup_key(lp) not in attempted_keys:
                            next_queue.append(lp)

            # Keep unique unseen candidates bounded per wave.
            deduped_next: list[CarrierPlan] = []
            seen_next: set[tuple[str, str, str, str, str]] = set()
            for cand in next_queue:
                k = _plan_dedup_key(cand)
                if k in attempted_keys or k in seen_next:
                    continue
                seen_next.add(k)
                deduped_next.append(cand)
            current_queue = deduped_next[:max_cand]

        # Reconcile consolidated report: keep positive findings and avoid keeping duplicate
        # failed versions when a repaired wave succeeded on the same logical plan.
        counts: dict[str, int] = {}
        for idx, f in enumerate(all_findings, start=1):
            f.plan.id = f"P{idx:03d}"
            counts[f.classification] = counts.get(f.classification, 0) + 1

        if coord_options.auth_wall_detected and not any(
            "auth stop-loss" in w or "authentication wall" in w for w in warnings
        ):
            warnings.append(
                f"authentication wall noted ({coord_options.auth_wall_reason or 'login gate'})"
            )

        total_ms = int((time.monotonic() - t0) * 1000)
        phase_timings_ms["execute_ms"] = sum(
            v for k, v in phase_timings_ms.items() if k.startswith("wave_")
        )
        phase_timings_ms["total_ms"] = total_ms
        llm_usage: dict[str, int] = {}
        if usage_before is not None and self.orchestrator.llm is not None:
            if callable(getattr(self.orchestrator.llm, "usage_snapshot", None)):
                usage_after = self.orchestrator.llm.usage_snapshot()
            else:
                usage_after = {
                    "calls": int(getattr(self.orchestrator.llm, "calls", 0) or 0),
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                }
            llm_usage = {
                k: max(0, int(usage_after.get(k, 0)) - int(usage_before.get(k, 0)))
                for k in ("calls", "prompt_tokens", "completion_tokens", "total_tokens")
            }

        eng_meta = dict(coord_options.engine_info or {})
        eng_meta["profile"] = profile
        eng_meta["llm_mode"] = eff_scan.llm_mode
        eng_meta["campaign_waves"] = wave_summaries
        eng_meta["elapsed_s"] = round(total_ms / 1000.0, 2)

        return ScanReport(
            scanned_at=datetime.now(timezone.utc).isoformat(),
            base_url=eff_scan.base_url,
            spec_source=coord_options.spec_source,
            business_hint=coord_options.business_hint,
            llm_enabled=bool(self.orchestrator.llm and self.orchestrator.llm.available),
            llm_model=(
                str(getattr(getattr(self.orchestrator.llm, "settings", None), "model", "") or "")
                if self.orchestrator.llm and self.orchestrator.llm.available
                else ""
            ),
            llm_mode=eff_scan.llm_mode,
            adaptive_agent_enabled=bool(
                self.orchestrator.llm and self.orchestrator.llm.available and eff_scan.adaptive_agent
            ),
            total_plans=len(all_findings),
            counts=counts,
            findings=all_findings,
            warnings=warnings,
            filtered_callback_count=seen_filter_events,
            phase_timings_ms=phase_timings_ms,
            llm_usage=llm_usage,
            engine=eng_meta,
        )
