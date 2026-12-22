# MorphOOB

Dynamic out-of-band (OOB) SSRF audit toolkit: a zero-dependency Go OOB engine paired with a Python adaptive auditing CLI and MCP server.

[English](README.md) · [简体中文](README_ZH.md)

> **Disclaimer**: For authorized security testing, self-hosted assets, and local labs only. Do not scan targets without explicit permission.

## Features

- **Go dynamic OOB engine (`morphoobd`)**: HTTP (`/c`, `/r`, `/h2`) and UDP DNS listeners, 10 dynamic response profiles (PNG, JPEG, GIF, SVG, JSON, XML, RSS, HTML, text, same-server 302 redirect), and a loopback-only control API.
- **Discovery & Workspace**: Playwright CDP capture (APIs + lazy JS), static JS/HTML/`<form>`/`$.ajax` extraction, OpenAPI/Swagger, HAR replay, and locale-noise filtering.
- **Adaptive verification**: Supports `query`, `JSON`, `form`, `header`, raw XML/SOAP seeds, two-step `save -> trigger` chains, optional bounded LLM ReAct investigation, and deterministic `triage` (`full_read` / `redirect_following` / `blind_http` / `dns_only`).
- **Fake-callback filtering**: Scores User-Agent, latency, method, and source signals; filtered events are preserved separately.
- **Safety defaults**: Same-origin locks, no target `3xx` following, header redaction, `--read-only`, `--action-policy safe|deferred`, `--llm-max-calls`, `--llm-mode conservative|explore` (default `conservative`; optional `--allow-destructive-paths` opt-in), and no hidden telemetry.
- **Outputs & integration**: Subfinder-style ASCII banner & leveled CLI (`-s/-q`, `-v`, `-vv/--debug`, `-nc`, `-nb`, `scan --json`) with `[LLM]`/`[AGT]` highlighting, JSON / Markdown / escaped HTML / SARIF 2.1.0 reports, and an 8-tool MCP server (`morphoob mcp`).

> Note: MorphOOB focuses strictly on SSRF / outbound-callback verification. It is not a generic CVE scanner or a full nuclei engine (the bundled `nuclei_ssrf_index.json.gz` stores 403 metadata entries only, pinned to a fixed upstream commit).

## Install

Requires Go >= 1.22 and Python >= 3.10.

```bash
git clone https://github.com/zhang-sudo404/MorphOOB.git MorphOOB
cd MorphOOB

# Build Go engine (Linux/macOS; on Windows run scripts\build.ps1)
make build

# Install Python package (use "." for lean core without LLM/MCP/Playwright)
python3 -m pip install -e ".[all]"
morphoob config
```

## Quick Start

Try the built-in loopback lab (no external targets):

```bash
# Terminal 1
python3 examples/lab/lab_server.py --port 8000

# Terminal 2
morphoob scan \
  --spec examples/lab/lab-openapi.yaml \
  --base-url http://127.0.0.1:8000 \
  --seed-file examples/lab/lab_seed.yaml \
  --no-builtin-seeds --no-auto-templates --no-llm \
  --out out/lab-report
```

See [docs/examples/report.md](docs/examples/report.md) for sample output.

Common modes:

```bash
# Discover & scan a URL (add --profile thorough for multi-wave deep mode)
morphoob scan --url https://target.example.com --profile quick --out out/scan

# Authenticated browser login handoff
morphoob discover --url https://target.example.com/login --interactive-login --save-storage-state out/auth.json
morphoob scan --url https://target.example.com --storage-state out/auth.json --out out/scan

# Docker (default image runs as non-root UID 10001 without Playwright; pass --no-browser)
# On Linux, ensure ./out is writable by UID 10001 (or pass --user "$(id -u):$(id -g)").
docker build -t morphoob:local .
docker run --rm -v "${PWD}/out:/app/out" morphoob:local scan --url http://host.docker.internal:8000 --no-browser --no-llm --out /app/out/scan
```

## Configuration & OOB Routing

- **LLM (optional)**: Copy `.env.example` to `.env` and set `MORPHOOB_LLM_BASE_URL`, `MORPHOOB_LLM_MODEL`, and `MORPHOOB_LLM_API_KEY`. When enabled, endpoint metadata, JS/HTML snippets, redacted response excerpts, and callback metadata are sent to your configured API provider. Use `--no-llm` for offline mode.
- **OOB routes** (network reachability between the target and your callback address — firewall, routing, proxy, reverse proxy, or DNS delegation — is configured by you):
  - Local / LAN / Docker: `--http-listen 0.0.0.0:9091 --oob-advertise http://<HOST>:9091`
  - Remote engine (control API forwarded to loopback): `--engine-url http://127.0.0.1:9092` (add `--deliver-from local` to send target requests from the client machine; see `scripts/remote-morphoobd.sh`)
  - Reverse proxy / custom forwarding: expose only callback port `9091` (never control port `9092`) and pass `--oob-advertise https://<CALLBACK_URL>`
  - Optional public blind providers (no morph / 302): `--oob-provider webhook.site` or `--oob-provider dnslog`
- **Auto templates**: Public targets fetch metadata-matched YAML on demand from a pinned `projectdiscovery/nuclei-templates` commit (override via `MORPHOOB_TEMPLATE_RAW_BASE` or disable via `--no-auto-templates`). Private/loopback targets require `--template-dir`.

## Development

```bash
make test    # Go vet, Go tests, Python unittest suite
make bench   # Offline loopback benchmark
```

## Documentation

- [docs/USER_MANUAL_ZH.md](docs/USER_MANUAL_ZH.md) — Detailed Chinese guide
- [docs/ARCHITECTURE_EN.md](docs/ARCHITECTURE_EN.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Architecture & triage rules (EN / ZH)
- [docs/CONTROL_API_EN.md](docs/CONTROL_API_EN.md) · [docs/CONTROL_API.md](docs/CONTROL_API.md) — Go engine REST API (EN / ZH)
- [SECURITY.md](SECURITY.md) — Scope, data flow, and safety guardrails
- [CONTRIBUTING.md](CONTRIBUTING.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md)

## Contributors

- **zhang-sudo404** — Creator & maintainer
- **Gemini** — AI engineering contributor (CLI output layer, `explore` mode, tests, and documentation)

## License

MIT — see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
