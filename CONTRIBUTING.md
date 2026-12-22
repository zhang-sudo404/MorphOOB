# Contributing to MorphOOB

This repository is shared **as-is** under the MIT License as a personal open-source release.

**Issues, Discussions, and Pull Requests are not actively reviewed or accepted.** Please feel free to **fork** the repository and adapt it for your own authorized testing workflows.

If you maintain a fork, the following original design principles and local test commands may help:

## Ground Rules

- **Never commit real target data**: no live client domains, IPs, cookies, HAR captures, API keys, `.env`, or unredacted reports. Use RFC 2606 (`example.com`, `example.invalid`) and RFC 5737 (`198.51.100.0/24`, `203.0.113.0/24`) or `127.0.0.1` fixtures in tests and docs.
- **Keep Go zero-dependency**: `go-core/` uses only the Go standard library.
- **Keep deterministic adjudication**: LLM modules may plan, inspect workspaces, and propose guarded actions, but final verdicts always come from `triage.py` based on OOB/response evidence.
- **Preserve safety guardrails**: same-origin locks, loopback control API, no target 3xx following, header redaction, and safe YAML/path checks.

## Local Development & Tests

Linux / macOS:

```bash
make build
make test
make bench
```

Windows (PowerShell):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Test
$env:PYTHONPATH = "$PWD\python\src"
python -m unittest discover -s python\tests -p "test_*.py" -v
python -m morphoob.benchmark
```

## Ideas for Your Own Fork

- **Add a protocol seed**: define a public protocol surface in YAML matching `examples/lab/lab_seed.yaml` schema and add a unit test in `python/tests/test_protocol_seeds.py`.
- **Add a playbook card**: extend `python/src/morphoob/playbooks/builtin.yaml` for a common outbound HTTP contract (Webhook, SSO/OIDC, ICS, RSS, etc.).
- **Add a benchmark scenario**: expand `python/src/morphoob/benchmark.py` or `examples/lab/lab_server.py` (loopback-only fetches!).
- **Add a report format / OOB provider**: follow the `EngineClient` / `PublicOobProvider` interface with explicit `supports_morph` / `supports_redirect` flags.
- **Nuclei extractor / cookie-chain support**: improve `protocol_seeds.py` safely while keeping deterministic OOB verification.
