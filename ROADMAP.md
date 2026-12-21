# Roadmap

## Near Term (`0.2.x`)
- Soft HTTP `200`-wrapped `404`/`405` routing errors feeding into coordinator backtracking.
- `morphoob doctor` command (one-shot check for Go binary, template index, Playwright browser, LLM connectivity, and OOB reachability).
- `morphoob templates status|sync|select` subcommands for inspecting and updating the bundled index explicitly.

## Medium Term (`0.3.x`)
- Expanded loopback multi-architecture benchmark suite with automated baseline vs rule vs LLM A/B reports.
- Expose `FrontendWorkspace` read-only tools through `morphoob mcp`.
- Optional nuclei multi-request variable chains and extractor support (still adjudicated via OOB evidence).

## Longer Term
- Additional public OOB callback providers behind `PublicOobProvider`.
- Optional lightweight local Web UI for inspecting `surface.json`, `agent_trace`, and callback timelines.
- Expanded fake-callback gateway/scanner fingerprint lists.
