# MorphOOB Architecture & Closed-Loop Pipeline

## 1. Component Overview

| Component | File | Responsibility |
| --- | --- | --- |
| Go engine entrypoint | `go-core/cmd/morphoobd/main.go` | Parses flags, starts HTTP/DNS/control listeners, prints one `ready` JSON line, exits gracefully |
| OOB server | `go-core/internal/oob/server.go` | Probe registration & morphing, `/c/<id>` `/r/<id>` `/h2/<id>` routing, DNS handling, event telemetry, dispatch timestamps |
| Response renderer | `go-core/internal/oob/responder.go` | 10 dynamic response profiles (valid binary media included); `redirect` targets same-server `/h2/<id>` only |
| Deliverer | `go-core/internal/oob/deliver.go` | Concurrent delivery, timeouts, ignores env proxies, never follows target `3xx`, 256 KiB response cap, dispatch timestamps |
| Control API | `go-core/internal/oob/control.go` | Loopback-only JSON REST API consumed by Python and MCP callers |
| Discovery & Workspace | `python/src/morphoob/discover*.py`, `workspace.py` | Framework-agnostic clickable DOM snapshot, non-GET API navigation guard, `auth_wall_detected`, locale/i18n noise filtering, subpath/`<base href>`/HTML `<form>`/`$.ajax` extraction, and read-only `FrontendWorkspace` tools |
| Spec parser | `python/src/morphoob/spec.py` | OpenAPI 3 / Swagger 2 / HAR -> `ApiEndpoint[]` (including `multipart/form-data` hybrid file+URL schemas) |
| Tool-using planner | `python/src/morphoob/planner.py` | Workspace tool calls for variable/zero-field endpoints plus heuristic and semantic `CarrierPlan[]` |
| Playbook registry | `python/src/morphoob/playbook.py`, `playbooks/builtin.yaml` | 18 built-in outbound contract cards (extensible via `--playbooks`) |
| Adaptive investigator | `python/src/morphoob/investigator.py` | Bounded ReAct loop (up to 20 steps) driving target requests, OOB morphing, workspace queries, and source-grounded `revise_candidate_spec` (max 2/plan) |
| Wave coordinator | `python/src/morphoob/coordinator.py` | Manages `quick`/`thorough` budgets, 401/403 auth & mid-scan session-expiry stop-loss, 404/405 prefix/method backtracking, phase timings, and LLM token ledger |
| Public OOB adapters | `python/src/morphoob/public_oob.py` | Optional `dnslog` / `webhook.site` providers declaring `supports_morph=False` and `supports_redirect=False` |
| Deterministic repair | `python/src/morphoob/repair.py` | Rule-based fallback for media types, suffixes, and missing required fields |
| Orchestrator | `python/src/morphoob/orchestrator.py` | Probe registration -> initial pass -> early exit or adaptive investigation -> 302 check -> callback wait -> deterministic triage |
| Triage | `python/src/morphoob/triage.py` | Fake-callback scoring, `full_read` / `redirect_following` / `blind_http` / `dns_only` adjudication, stack inference |
| Remediation | `python/src/morphoob/remediation.py` | Safe outbound-fetch templates for Python / Node / Go / Java |
| Reporting | `python/src/morphoob/report.py` | JSON, Markdown, standalone escaped HTML, and SARIF 2.1.0 (including `phase_timings_ms` and `llm_usage`) |
| MCP server | `python/src/morphoob/mcp_server.py` | 8 tools over stdio / SSE / Streamable HTTP |

## 2. Plan Model (`CarrierPlan`)

```text
CarrierPlan
 ├─ endpoint_id     "POST /api/import/profile"
 ├─ steps[]         1 (single-step) or 2 (configure -> trigger)
 │    ├─ method / path / path_params
 │    ├─ query / headers / content_type
 │    └─ body        schema skeleton, HAR body, or synthetic multipart file markers
 ├─ inject
 │    ├─ step_index  target step index
 │    ├─ location    query | json | form | multipart | header | raw
 │    ├─ path        dotted/indexed field path (e.g. a.b[0].c)
 │    ├─ carrier     direct_url | markdown_image | html_img | svg_image
 │    └─ template    e.g. ![canary]({url})
 ├─ profile          initial OOB response profile (image context defaults to png)
 ├─ url_suffix       e.g. ".png"
 └─ confidence / source / reason
```

Planning sources:
1. **Heuristics**: URL field tokens (`url`, `webhook`, `avatar`, etc.), lowercase concatenated suffixes (`validateurl`, `imageurl`), auth-gated redirect tokens (`service`, `redirect`, `next` in SSO/CAS context), `format: uri`, HTTP URL examples, rich-text renderer fields (`markdown_image`, `html_img`), `multipart/form-data` hybrid forms, and two-step `save -> trigger` chains.
2. **Optional LLM planner**: Receives compact endpoint inventories and optional read-only workspace tools. All returned endpoints, fields, locations, and carriers are validated strictly against known schemas or workspace source.

## 3. Single-Plan State Machine

```text
register_probe(profile) -> probe_id / canary / oob_base
        |
        v
initial pass: deliver steps sequentially
        |
        +-- 2xx/3xx clean + trusted non-HEAD callback (or full_read) -> early_exit
        |
        +-- 400/406/415/422 (rule mode) -> RepairAgent.decide (max max_repair_rounds)
        |       profile change -> PATCH /api/probes/{id}
        |       suffix / patch -> rerun from earliest affected step
        |
        +-- LLM + --adaptive-agent -> BidirectionalInvestigator (max max_agent_steps)
        |       inspect_oob_events / morph_probe_response / send_target_request /
        |       workspace tools / revise_candidate_spec (max 2)
        v
if prior pass succeeded, no full_read yet, redirect_check enabled, and provider supports_redirect:
    rerun steps using /r/<id>[.ext] (always 302 -> same-server /h2/<id>[.ext])
        |
        v
sleep(callback_wait) -> GET /api/events -> TriageAgent -> Finding -> Report
```

Key behaviors:
- **Anti-destructive browser policy (`--action-policy safe|deferred`)**: `safe` (default) skips destructive/logout controls and records them in `skipped_controls`; `deferred` saves session state after regular exploration and clicks deferred controls last.
- **Wave coordination & stop-loss (`CampaignCoordinator`)**: Tracks HTTP status feedback per endpoint. Stops immediately on unauthenticated `401`/`403` login walls or mid-scan authenticated session expiry (sustained `401`/`403` waves) instead of burning budget. Globally backtracks on `404`/`405` using workspace deployment subpaths or `Allow` headers.
- **Observability**: `ScanReport` records `phase_timings_ms` (`discovery_ms`, `planning_ms`, `seeds_ms`, `wave_*_ms`, `execute_ms`, `total_ms`) and `llm_usage` (`calls`, `prompt_tokens`, `completion_tokens`, `total_tokens`).
- **Delivery egress (`--deliver-from engine|local`)**: `engine` sends requests via Go `/api/deliver`; `local` sends from the Python process via `LocalDeliverer` (respecting `--trust-env`, never following target `3xx`).
- **Public blind providers (`--oob-provider dnslog|webhook.site`)**: Expose the same interface as `EngineClient` with `supports_morph=False` and `supports_redirect=False`, disabling redundant `/r/` redirect checks.

## 4. Deterministic Triage Priority

1. Canary token echoed in response body or headers -> `full_read` (`0.98`, `high`)
2. Accepted callback with `hop >= 2` -> `redirect_following` (`0.90`, `medium`)
3. Accepted HTTP callback -> `blind_http` (`0.85`, `medium`)
4. Accepted DNS callback -> `dns_only` (`0.75`, `low`)
5. Callbacks received, all filtered as likely fake -> `false_positive_filtered` (`0.80`, `info`)
6. All requests errored with no HTTP status -> `error` (`info`)
7. Otherwise -> `no_callback` (`info`)

LLM notes are explanatory only and never override deterministic classifications or confidence scores.

## 5. Fake-Callback Scoring

- Link-preview bots (`slackbot`, `telegrambot`, `discordbot`, `twitterbot`, `facebookexternalhit`, `linkedinbot`, `whatsapp`, etc.): `+80`
- Security scanners / gateways (`urlscan`, `virustotal`, `proofpoint`, `mimecast`, `barracuda`, `zscaler`, etc.): `+80`
- Generic `crawler` / `bot` / `spider`: `+70`
- Standard browser User-Agent: `+35`
- Latency `> 60s`: `+40`; `> 300s`: `+80`
- `HEAD` / `OPTIONS` method: `+10`
- Source IP matching `MORPHOOB_FAKE_CB_CIDRS`: `+80`; loopback mismatch vs target base URL: `+20`
- Threshold `70`. Filtered callbacks remain preserved in `filtered_events` for manual review.

## 6. Extension Points

- New OOB response profile: `responder.go` (`validKinds`, `Render`), `models.ProfileKind`, `repair.KIND_SUFFIX`, `mcp_server.ALLOWED_KINDS`.
- New carrier semantics: `planner.py` token sets, context regexes, and carrier validation.
- New fake-callback fingerprints: `triage.py`.
- New remediation language template: `remediation.py` (`TEMPLATES`) and `triage.detect_stack`.
