# Security Policy

## Authorized Use Only

MorphOOB is designed strictly for **authorized security auditing**, defensive regression testing, self-hosted assets, and local educational labs. Never run MorphOOB against systems without explicit written permission from the asset owner.

## Reporting a Vulnerability in MorphOOB

If you discover a security issue in MorphOOB itself (for example, template path traversal, SSRF/redirect bypass inside the Go engine, secret leakage in reports, or unsafe MCP exposure):

- Please use GitHub **Private Vulnerability Reporting** (Security Advisories) on this repository rather than opening a public issue.
- Include the affected component/version, minimal reproduction steps (using `127.0.0.1` fixtures only), and suggested impact/fix.

## Telemetry & Data Flow Transparency

MorphOOB contains **no hidden telemetry**, no usage analytics, and no automatic upload of target data to the maintainers.

Data flows depend strictly on the options you enable:

1. **Local disk outputs**: Reports (`json`/`md`/`html`/`sarif`), discovery artifacts (`surface.json`, redacted `captured.har`), optional `--save-storage-state` session cookies (contains live secrets — never commit!), and operational metadata in `out/scan-history.jsonl` (`MORPHOOB_HISTORY_FILE`).
2. **Optional LLM provider** (`MORPHOOB_LLM_BASE_URL` / `MORPHOOB_LLM_API_KEY`): When enabled (omitting `--no-llm` with an API key set), endpoint metadata, high-signal JS/HTML code snippets, redacted request/response excerpts, and callback telemetry are sent to your configured OpenAI-compatible API endpoint. Run with `--no-llm` to keep everything local/offline.
3. **Optional auto-template sync** (`--auto-templates`): On public targets, selected metadata-matched template YAML files are downloaded from `MORPHOOB_TEMPLATE_RAW_BASE` (pinned commit by default). Disable with `--no-auto-templates` or `MORPHOOB_TEMPLATE_AUTOSYNC=0`.
4. **Optional public OOB providers** (`--oob-provider dnslog|webhook.site`): Only canary identifiers/callbacks traverse the chosen public callback service.

## Built-in Safety Guardrails

- Go control API (`/api/*`) enforces **loopback-only** binding (`127.0.0.1` / `::1`).
- Go and Python deliverers do **not** follow target HTTP `3xx` redirects, cap responses at 256 KiB, and default to `trust_env=False`.
- Redirect verification (`/r/<id>` → `/h2/<id>`) only redirects back to the **same OOB listener** and rejects external or cross-probe targets.
- Browser discovery and adaptive investigation enforce same-origin locks, redact sensitive headers (`Authorization`, `Cookie`, CSRF tokens) from persisted reports/HARs, and block destructive/logout controls by default (`--action-policy safe`).
- `--read-only` skips mutating plans and blocks non-`GET`/`HEAD` requests inside the adaptive investigator.
- YAML loading strictly uses `yaml.safe_load` with a 512 KiB template size limit; template fetches enforce directory containment (`relative_to`) and `http`/`https` schemes.
