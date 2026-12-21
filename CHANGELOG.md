# Changelog

All notable changes to MorphOOB are documented in this file. The project follows Semantic Versioning (`0.x` while interfaces evolve).

## [0.1.0] - 2026-12-20

### Added
- **Go zero-dependency engine (`go-core/cmd/morphoobd`)**: HTTP OOB listener (`/c`, `/r`, `/h2` with query & 4 KiB request body telemetry and exact `HEAD` `Content-Length`), UDP DNS listener, 10 dynamic response profiles (including valid PNG/JPEG/GIF/SVG/JSON/XML/RSS/HTML and same-server 302 hop-2), non-redirect-following concurrent deliverer, and loopback-only control API.
- **Frontend Code Workspace (`workspace.py`)**: Noise-filtered (locale/i18n) asset indexing, `<base href>` / deployment subpath normalization, HTML `<form>` / `<a href>` / jQuery `$.ajax` extraction, and 5 read-only inspection tools shared by planner and investigator.
- **Tool-Using Planner & Browser Discovery (`planner.py`, `discover_browser.py`, `discover_static.py`)**: Framework-agnostic clickable DOM snapshot, non-GET API navigation guard, `auth_wall_detected`, `--action-policy safe|deferred`, `--interactive-login`, `--storage-state`, and workspace-backed variable payload recovery.
- **Wave-Based `CampaignCoordinator` (`coordinator.py`)**: `--profile quick|thorough` and `--max-duration` wall-clock budgets, global `404`/`405` prefix/method backtracking, unauthenticated `401`/`403` auth stop-loss, and `revise_candidate_spec` (max 2 source-grounded revisions/plan, up to 20 agent steps).
- **Protocol Seeds & Auto Templates (`protocol_seeds.py`, `auto_templates.py`)**: Raw XML/SOAP/text seed profiles (`--seed-file`, `--nuclei-template`), bundled 403-entry `nuclei_ssrf_index.json.gz` pinned to `projectdiscovery/nuclei-templates` commit `b482b29b9d61db8d518dd7e1748b17308081b35c` (`2026-12-20`), safe YAML size limits, and directory containment checks.
- **Safety, Providers & Operations**: `--read-only`, `--llm-max-calls`, `--deliver-from local` (`--trust-env`), `--oob-provider dnslog|webhook.site` with explicit `supports_morph`/`supports_redirect` capability flags, `morphoob config`, `morphoob history`, `morphoob.benchmark`, 8-tool MCP server (`morphoob mcp`), runnable local lab (`examples/lab/lab_server.py`), and JSON/Markdown/HTML/SARIF 2.1.0 reporting.
- **Open-source engineering baseline**: unified `pyproject.toml`, cleaned `Dockerfile`, cross-platform `Makefile` + `scripts/build.sh`, GitHub Actions CI & Release workflows, `SECURITY.md`, `NOTICE.md`, `THIRD_PARTY_LICENSES.md`, `CONTRIBUTING.md`, and sanitized example reports.
