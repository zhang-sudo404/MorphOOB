# morphoobd 控制 API

默认控制地址 `http://127.0.0.1:9092`（代码层强制仅允许绑定回环地址，无鉴权；不要暴露到公网）。所有请求/响应均为 JSON。

## GET /healthz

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

## POST /api/probes

请求：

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

- `id` 省略时生成 `p` + 10 位 hex；允许 `[A-Za-z0-9_-]{1,64}`，重复返回 409。
- `profile.kind` 可为 `text | png | jpeg | gif | svg | json | xml | rss | html | redirect`。
- 省略 `profile` 等价于 `{"kind":"text"}`；`canary_token` 省略时生成 `MOB_XXXXXXXX`。
- `custom_body` ≤ 64KB；`extra_headers` / `content_type` / `canary_token` / `redirect_target` 均禁止 CR/LF；`redirect_target` 只能是所属探针的 `/h2/<id>[.ext]` 或空。

响应（201）：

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

回调 URL 约定：

- `/c/<id>[.ext]`：按 profile 返回；`ext` 仅用于绕过扩展名校验（如 `.png`）。
- `/r/<id>[.ext]`：强制 302 → `{base_url}/h2/<id>[.ext]`（永远同服务器，保留扩展名）。
- `/h2/<id>[.ext]`：第二跳，按探针当前 profile 返回（若 profile 为 `redirect` 则回退为 text canary 避免死循环）；事件 `hop=2`。
- 只有已注册 probe 的回调才写入事件（未知 id 仍得到响应，但不产生事件）。

## PATCH /api/probes/{id}

```json
{"profile": {"kind": "json"}}
```

只更新 profile；未传 `canary_token` 时保留原 token；`morph_history` 追加新 kind。返回结构同注册响应的 `id/probe/url/redirect_url`。错误：404 不存在，400 非法 profile。

## POST /api/probes/{id}/dispatched

手动刷新派发时间戳。响应：

```json
{"id": "p1a2b3c4d5e", "dispatched_at_ms": 1760000001234}
```

## GET /api/events

查询参数：`probe_id`、`protocol`（`http`/`dns`）、`since_ms`（`received_at_ms ≥ since_ms`）、`limit`（默认 1000，保留最新的 N 条）。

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

HTTP 回调同时记录原始 `query` 与最多 4KB 的 `request_body`（超出时 `request_body_truncated: true`），`HEAD` 请求返回对应响应形态的精确 `Content-Length` 且不写响应体；当使用 `custom_body` 且未显式指定 `content_type` 时，引擎按 `kind` 自动填充对应 MIME 类型（如 `json -> application/json`）。DNS 事件含 `protocol: "dns"`、`query_name`、`query_type`（A/AAAA/…），无 UA。`latency_ms` = 回调时间 − 该 probe 最近一次派发时间（未派发过则用注册时间）。

## POST /api/deliver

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

- 每批最多 64 条；`concurrency` 1–16（默认 4）；`timeout_ms` 500–30000（默认 8000）。
- URL 仅支持 `http`/`https`；批次内逐条校验，非法 URL 不会让整批失败。
- **不跟随目标 3xx**，直接返回 3xx 与 `Location`。
- 不使用环境变量代理；直连目标。
- 响应体最多读取 256KB，超出时 `body_truncated=true`。
- 带 `probe_id` 时先 `MarkDispatched` 再发包，`dispatched_at_ms` 返回该时间。

响应：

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

## GET /api/probes、/api/probes/{id}、/api/state

- `GET /api/probes` → `{"probes":[...]}`
- `GET /api/probes/{id}` → `{"id","probe","url","redirect_url"}`
- `GET /api/state` → `{"base_url","probes":[全部],"events":[全部]}`

## 命令行参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--http-listen` | `127.0.0.1:9091` | OOB HTTP 监听 |
| `--dns-listen` | `127.0.0.1:15353` | UDP DNS 监听；空字符串禁用 |
| `--control-listen` | `127.0.0.1:9092` | 控制 API（保持回环） |
| `--advertise` | 空 | 写入回调 URL 的基址（Docker/NAT/隧道） |
| `--dns-answer` | `127.0.0.1` | DNS A 记录应答 IPv4 |

启动后 stdout 输出一行 `{"event":"ready", ...}`，供父进程解析动态端口。
