# Third-Party Licenses

MorphOOB itself is distributed under the MIT License (`LICENSE`). Below are the licenses of bundled metadata, runtime dependencies, and container base images.

## Go Core (`go-core/`)

- **Go standard library only** (zero third-party Go modules) — BSD-3-Clause License (<https://go.dev/LICENSE>)

## Python Core & Optional Dependencies

| Package | Required | License | Purpose |
|---|---|---|---|
| `pydantic` (`>=2.6`) | Core | MIT | Structured data models & validation |
| `httpx` (`>=0.27`) | Core | BSD-3-Clause | HTTP client (`LocalDeliverer`, static fetch, public OOB providers) |
| `PyYAML` (`>=6.0`) | Core | MIT | OpenAPI, seed, playbook, and nuclei template YAML parsing (`safe_load`) |
| `openai` (`>=1.0`) | Optional (`[llm]`) | Apache-2.0 | OpenAI-compatible LLM API client |
| `mcp` (`>=1.0`) | Optional (`[mcp]`) | MIT | Model Context Protocol server (`morphoob mcp`) |
| `playwright` (`>=1.40`) | Optional (`[browser]`) | Apache-2.0 | Browser exploration & CDP capture |
| `pytest` (`>=8.0`) | Dev (`[dev]`) | MIT | Test runner compatibility |

## Bundled Data Index

| Artifact | Source | License | Details |
|---|---|---|---|
| `python/src/morphoob/data/nuclei_ssrf_index.json.gz` | `projectdiscovery/nuclei-templates` | MIT | 403 metadata entries from `http/cves`, pinned commit `b482b29b9d61db8d518dd7e1748b17308081b35c` (`2026-12-20`) |

## Docker Base Images (`Dockerfile`)

- `golang:1.22-alpine` — Go (BSD-3-Clause) + Alpine Linux packages (MIT / GPL / component licenses)
- `python:3.12-slim` — Python (PSF-2.0) + Debian packages (component licenses)

## External Services (Optional, User-Initiated Only)

- Public callback providers (`--oob-provider dnslog|webhook.site`) and user-configured LLM APIs (`MORPHOOB_LLM_BASE_URL`) are third-party services governed by their respective terms of service.
