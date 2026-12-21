# `morphoobd` Control API

Default control address: `http://127.0.0.1:9092`. The Go engine **enforces loopback-only binding** (`127.0.0.1` / `::1`) because the control API has no authentication — never expose it publicly. All request and response bodies are JSON.

## `GET /healthz`

```json
{
  "status": "ok",
  "service": "morphoobd",
  "version": "0.1.0",
  "base_url": "http://127.0.0.1:9091",
  "http_listen": "127.0.0.1:9091",
  "dns_listen": "127.0.0.1:15353",
  "control_listen": "127.0.0.1:9092",
  "probe_count": 0,
  "event_count": 0
}
```

## `POST /api/probes`

Request:

```json
{
  "id": "optional_probe_id",
  "endpoint": "POST /api/avatar",
  "carrier": "direct_url",
  "field": "avatar_source",
  "profile": {
    "kind": "png",
    "status_code": 200,
    "content_type": null,
    "canary_token": null,
    "extra_headers": {},
    "custom_body": null
  }
}
```

- Omit `id` to auto-generate `p` + 10 hex characters. Valid IDs match `[A-Za-z0-9_-]{1,64}`; duplicates return `409`.
- Supported `profile.kind`: `text | png | jpeg | gif | svg | json | xml | rss | html | redirect`.
- Omitting `profile` defaults to `{"kind": "text"}`; omitting `canary_token` generates `MOB_XXXXXXXX`.
- `custom_body` max size is 64 KiB. `extra_headers`, `content_type`, `canary_token`, and `redirect_target` reject CR/LF characters. `redirect_target` may only point to the probe's own `/h2/<id>[.ext]` path or be empty.

Response (`201`):

```json
{
  "id": "p1a2b3c4d5e",
  "probe": {
    "id": "p1a2b3c4d5e",
    "endpoint": "POST /api/avatar",
    "carrier": "direct_url",
    "field": "avatar_source",
    "profile": {"kind": "png", "status_code": 200, "canary_token": "MOB_9F3A2C1B"},
    "created_at_ms": 1760000000000,
    "dispatched_at_ms": 0,
    "dispatches": 0,
    "morph_history": ["png"]
  },
  "url": "http://127.0.0.1:9091/c/p1a2b3c4d5e",
  "redirect_url": "http://127.0.0.1:9091/r/p1a2b3c4d5e"
}
```

Callback URL conventions:
- `/c/<id>[.ext]` — serves the probe's current profile; `.ext` is optional (e.g. `.png`).
- `/r/<id>[.ext]` — always responds `302` to `{base_url}/h2/<id>[.ext]` on the same engine, preserving `.ext`.
- `/h2/<id>[.ext]` — hop 2; serves the probe's current profile (falls back to text canary if profile is `redirect` to prevent loops) and records `hop=2`.
- Only registered probes emit events; unknown IDs receive a response without recording telemetry.

## `PATCH /api/probes/{id}`

```json
{"profile": {"kind": "json"}}
```

Updates the probe's profile, preserves `canary_token` when omitted, and appends the new kind to `morph_history`. Returns `404` for unknown IDs and `400` for invalid profiles.

## `POST /api/probes/{id}/dispatched`

Refreshes the dispatch timestamp manually:

```json
{"id": "p1a2b3c4d5e", "dispatched_at_ms": 1760000001234}
```

## `GET /api/events`

Query parameters: `probe_id`, `protocol` (`http`/`dns`), `since_ms` (`received_at_ms >= since_ms`), `limit` (default `1000`, returns the latest `N`).

```json
{
  "events": [
    {
      "event_id": "ev_000001_ab12cd",
      "probe_id": "p1a2b3c4d5e",
      "protocol": "http",
      "method": "POST",
      "path": "/c/p1a2b3c4d5e",
      "query": "mode=verify",
      "host": "127.0.0.1:9091",
      "remote_ip": "127.0.0.1",
      "user_agent": "okhttp/4.12",
      "headers": {"User-Agent": "okhttp/4.12", "Accept": "*/*"},
      "request_body": "{\"type\":\"url_verification\",\"challenge\":\"ch_7788\"}",
      "request_body_truncated": false,
      "hop": 1,
      "served_kind": "png",
      "received_at_ms": 1760000001300,
      "latency_ms": 66
    }
  ],
  "count": 1
}
```

- HTTP events capture raw `query` and up to 4 KiB of `request_body` (`request_body_truncated: true` when clipped).
- `HEAD` requests return an exact `Content-Length` without writing a body.
- When `custom_body` is used without an explicit `content_type`, the engine infers MIME type from `kind` (e.g. `json` -> `application/json`).
- DNS events record `protocol: "dns"`, `query_name`, and `query_type`.
- `latency_ms` = `received_at_ms` - most recent `dispatched_at_ms` (or creation time if never dispatched).

## `POST /api/deliver`

```json
{
  "concurrency": 4,
  "requests": [
    {
      "probe_id": "p1a2b3c4d5e",
      "method": "POST",
      "url": "http://127.0.0.1:8000/api/avatar",
      "headers": {"Content-Type": "application/json"},
      "body": "{\"avatar_source\":\"http://127.0.0.1:9091/c/p1a2b3c4d5e.png\"}",
      "timeout_ms": 8000,
      "insecure_tls": false
    }
  ]
}
```

- Up to 64 requests per batch; `concurrency` 1–16 (default `4`); `timeout_ms` 500–30000 (default `8000`).
- Only `http`/`https` URLs are allowed; invalid entries fail individually without aborting the batch.
- **Never follows target `3xx` redirects**; returns status and `Location` directly.
- Ignores environment HTTP proxies; connects directly.
- Response body capped at 256 KiB (`body_truncated=true` if exceeded).
- Requests carrying `probe_id` call `MarkDispatched` immediately before sending.

Response:

```json
{
  "results": [
    {
      "index": 0,
      "probe_id": "p1a2b3c4d5e",
      "ok": true,
      "status": 200,
      "headers": {"Content-Type": "application/json"},
      "body": "{\"ok\":true}",
      "elapsed_ms": 23,
      "dispatched_at_ms": 1760000001234
    }
  ]
}
```

## `GET /api/probes`, `GET /api/probes/{id}`, `GET /api/state`

- `GET /api/probes` -> `{"probes": [...]}`
- `GET /api/probes/{id}` -> `{"id", "probe", "url", "redirect_url"}`
- `GET /api/state` -> `{"base_url", "probes": [...], "events": [...]}`

## CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--http-listen` | `127.0.0.1:9091` | OOB HTTP listener address |
| `--dns-listen` | `127.0.0.1:15353` | UDP DNS listener address (`""` disables) |
| `--control-listen` | `127.0.0.1:9092` | Control API (loopback only) |
| `--advertise` | empty | Public base URL written into generated callback URLs |
| `--dns-answer` | `127.0.0.1` | IPv4 returned for DNS `A` queries |

On startup, `morphoobd` prints one `{"event":"ready", ...}` JSON line to stdout so parent processes can discover ephemeral ports.
