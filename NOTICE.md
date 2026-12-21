# NOTICE

MorphOOB is licensed under the MIT License (see `LICENSE`).

## Bundled Third-Party Metadata Index

MorphOOB includes a compressed metadata index at:

- `python/src/morphoob/data/nuclei_ssrf_index.json.gz`

Source details:

- Upstream project: `projectdiscovery/nuclei-templates` (<https://github.com/projectdiscovery/nuclei-templates>)
- License: MIT License (ProjectDiscovery, Inc.)
- Scope indexed: `http/cves` templates containing raw HTTP requests with `interactsh` / `oast` placeholders (403 metadata entries; no raw YAML exploit bodies are bundled in this repository)
- Pinned upstream commit: `b482b29b9d61db8d518dd7e1748b17308081b35c`
- Index snapshot date: `2026-12-20`

When scanning public targets with `--auto-templates` enabled, selected YAML files are fetched on demand from `MORPHOOB_TEMPLATE_RAW_BASE` (defaulting to the pinned commit above) into the local cache directory (`out/nuclei-templates` or `~/.morphoob/nuclei-templates`). Set `--no-auto-templates` or `MORPHOOB_TEMPLATE_AUTOSYNC=0` to disable network template fetching entirely.
