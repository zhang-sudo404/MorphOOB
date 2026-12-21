# MorphOOB 架构与闭环

## 1. 组件分工

| 组件 | 文件 | 职责 |
|---|---|---|
| Go 引擎入口 | `go-core/cmd/morphoobd/main.go` | 解析参数、启动 HTTP/DNS/控制三个监听、输出一行 `ready` JSON、优雅退出 |
| OOB 服务器 | `go-core/internal/oob/server.go` | 探针注册与变形、`/c/<id>` `/r/<id>` `/h2/<id>` 路由、DNS 解析、事件遥测、派发时间戳 |
| 响应渲染 | `go-core/internal/oob/responder.go` | 10 种响应形态；二进制资源为真实合法文件；redirect 只能指向同服务器 `/h2/<id>` |
| 投递器 | `go-core/internal/oob/deliver.go` | 并发、超时、忽略环境代理、不跟随目标 3xx、响应体 256KB 截断、每发记录开始时间 |
| 控制 API | `go-core/internal/oob/control.go` | 本地 JSON API，供 Python/其他语言驱动 |
| 静动融合发现与工作区 | `python/src/morphoob/discover*.py` + `workspace.py` | 通用可点击 DOM 快照 + `POST` API 导航护栏 + `auth_wall_detected` 识别 + i18n/语言包过滤 + 子路径/`<base href>`/HTML `<form>`/`$.ajax` 提取 + `FrontendWorkspace` 只读代码检查工具集 |
| 规格解析 | `python/src/morphoob/spec.py` | OpenAPI 3 / Swagger 2 / HAR → `ApiEndpoint[]`（字段路径、示例、skeleton） |
| 工具驱动规划器 | `python/src/morphoob/planner.py` | 工作区多轮工具调用补全变量/零字段端点 + 启发式与语义 `CarrierPlan[]`（严格源码落地校验） |
| 场景知识库 | `python/src/morphoob/playbook.py` + `playbooks/builtin.yaml` | 内置 18 类真实出站契约卡片（支持 YAML/JSON 自定义扩展），按上下文动态检索 |
| 双向调查 Agent | `python/src/morphoob/investigator.py` | 受限 ReAct 循环（上限 20 步），同时驱动目标、动态 OOB 变形与工作区 tools；支持同源/源码 grounded 的 `revise_candidate_spec`（最多 2 次） |
| 多波次协调器 | `python/src/morphoob/coordinator.py` | `CampaignCoordinator` 管理 `quick`/`thorough` 预算：收集 401/403/404/405 反馈、登录墙止损、前缀/方法回溯重测与扩展波次 |
| 公共回调能力声明 | `python/src/morphoob/public_oob.py` | `PublicOobProvider` 声明 `supports_morph=False` / `supports_redirect=False`，跳过无效 302 与变形工具 |
| 确定性修复器 | `python/src/morphoob/repair.py` | 纯规则模式下的媒体类型/后缀/缺失字段修复兜底 |
| 编排器 | `python/src/morphoob/orchestrator.py` | 注册 → 首轮探测 → 干净命中早停 / 进入双端 ReAct 调查 → 302 校验 → 等回调 → 确定性定级 |
| 定向 Agent | `python/src/morphoob/triage.py` | 假回调评分、Full-Read / Redirect / Blind / DNS 判定、技术栈推断 |
| 修复代码 | `python/src/morphoob/remediation.py` | Python / Node / Go / Java 安全抓取模板 |
| 报告 | `python/src/morphoob/report.py` | JSON / Markdown / standalone HTML / SARIF 2.1.0 |
| MCP | `python/src/morphoob/mcp_server.py` | 8 个 Tool；stdio / SSE / Streamable HTTP |

## 2. 计划模型（CarrierPlan）

```text
CarrierPlan
 ├─ endpoint_id     "POST /api/import/profile"
 ├─ steps[]         1 个（单步）或 2 个（configure → trigger）
 │    ├─ method / path / path_params
 │    ├─ query / headers / content_type
 │    └─ body        来自 schema skeleton 或 HAR 请求体
 ├─ inject
 │    ├─ step_index  往哪一步注入
 │    ├─ location    query | json | form | header
 │    ├─ path        字段路径，支持 a.b[0].c
 │    ├─ carrier     direct_url | markdown_image | html_img | svg_image
 │    └─ template    e.g. ![canary]({url})
 ├─ profile          初始 OOB 响应（图片语义接口直接给 png）
 ├─ url_suffix       e.g. ".png"
 └─ confidence / source / reason
```

规划来源：

1. **启发式**：字段名 token（url/webhook/avatar/destination…）、`format: uri`、示例为 http URL、描述含“链接/地址/回调/头像/抓取”、图片业务上下文（预设 png + `.png`）、富文本字段 + 渲染/导出/预览接口上下文（Markdown / HTML 载体）、保存接口 + 测试/触发接口的路径相似度（两步链）。
2. **LLM**：把紧凑的接口清单（id/method/path/summary/description/content_type/fields/body_example）+ 业务提示交给模型；模型只能从给定 `endpoint_id` 与 `fields[].path` 里选，输出经严格校验：未知 endpoint / 未知字段 / location 与 content-type 不匹配 / carrier 非法都会丢弃并写入 `warnings`。

去重键：`(endpoint_id, step_index, location, path, carrier, [(method,path)...])`，同键保留置信度高者。

## 3. 单计划状态机

```text
register_probe(profile) ──> probe_id / canary / oob_base
        │
        ▼
 initial pass: 对 steps 依次 deliver
        │
        ├─ 2xx/3xx 全部成功 ──────────────────────────────┐
        │                                                 │
        ├─ 400/406/415/422 ──> RepairAgent.decide          │
        │        │  profile 变化 → PATCH /api/probes/{id} │
        │        │  url_suffix 变化 → 下次构造 URL 时使用   │
        │        │  body/query/header patch → 合并          │
        │        └─ 重跑起点 = min(失败步骤, 改动步骤, 注入步骤如果改了后缀) │
        │                 （最多 max_repair_rounds 轮）      │
        └─ 其他状态/网络错误 → 停止                        │
                                                          ▼
                           evidence = 响应体/响应头中是否出现 canary
                                                          │
                    前序成功、无 evidence 且 redirect_check 开启：
                    保持现有 profile（如 png/json），直接以 /r/<id>[.ext] 重跑全部步骤
                                                          │
                    sleep(callback_wait) → GET /api/events  │
                                                          ▼
                                   TriageAgent → Finding → Report
```

关键细节：

- **SPA 首屏等待、压缩 JS 零串味还原与 LLM 审计增强**：`discover_browser.py` 在 `goto` / `navigate` / `go_back` 后等待 `networkidle`（默认 5000ms，`--networkidle-wait-ms` 可调，超时回退 `DOMContentLoaded + settle`），点击/填表后最多再等 1500ms；`page_timeout_ms` 默认 25000（`--page-timeout-ms`），首屏 `goto` 超时只写 warning 并**保留已截获 JS/HTML 继续**。LLM 导航 prompt 注入 `page_text`、`visited_urls`、`failed_urls`、`recent_actions`、`document_statuses`、从非 vendor JS 提取的 `discovered_spa_routes` 以及连续无进展 `stall_hint`；超时或最终 4xx/5xx（含 `302 → 500`）的 URL 进入 `failed_nav_urls`，再次 navigate 被代码拦截。`discover_static.py` 以括号平衡本地窗口（`_local_call_window`）隔离相邻函数（兼容 `function(...)` 与箭头函数 `=>`，单行压缩包零串味），解析 `axios.create({baseURL})` / `axios.defaults.baseURL` / 压缩逗号表达式前缀 `d=(...,"/api")`，且短变量路由常量不会被误吃为前缀；支持中间变量 `var e=d+"/home/..."`、多段 receiver `r.a.post(e, c.a.stringify(a))`、配置对象 `request({url,method,data})` 与裸 wrapper `post("/path", data)`，表单序列化自动标 `application/x-www-form-urlencoded` + `body_form`。LLM 可用时 `_collect_llm_js_snippets` 将 `vendor`/`manifest`/`polyfill` 降权到业务包之后，按四档采集业务 JS 窗口（含追踪 `this.loginForm` 等引用对象定义体，最多 2 批 ≤28 片/约 18KB 且跨批保留前缀声明），`_llm_extract_js_endpoints` 对最后一个有效非占位字面段做严格防幻觉校验（拒绝 `{id}`/`v1` 绕过），融合时干净替换正则旧 body 字段（不覆盖真实浏览器/OpenAPI）。planner 识别全小写连写 URL 后缀（图片类如 `avatarurl`/`imageurl` 自动配 `png` + `.png`）与认证语境词根，LLM 规划按信号排序后再截断并允许在静态 JS 端点上纠正 JSON ⇄ Form 编码。`BidirectionalInvestigator` 新增本地零网络工具 **`search_js_context`** 查阅已缓存前端 JS 源码；`send_target_request` 同时识别 `content_type` 与 `headers["Content-Type"]`、仅对匹配端点且含 body 请求继承编码、发包后立即返回非阻塞 `oob_accepted_count`，首轮上下文直接附带 `content_type` / `request_headers` / `initial_encoding_hint`。`discover` / `--url` 默认通过 `progress` 向 stderr 输出实时进度。
- **浏览器发现防破坏策略（`--action-policy safe|deferred`）**：`discover_browser.py` 自动识别状态变更（删除/重置/支付等）与登出类控件。默认 `safe` 策略跳过这些控件并在 `surface.json` 的 `skipped_controls` 中逐项记录 `url`/`label`/`risk_kind`；`deferred` 策略先完成所有常规界面探索并保存会话 Cookie / `storage_state` 供后续静态分析与扫描复用，最后才按「先状态变更、最末登出」顺序最多补点 8 个延后控件以补齐残留 API 覆盖。
- **双端自适应模式（启用 LLM 且 `--adaptive-agent` 开启）**：首轮探测后，仅在已确认 `full_read` 或干净 `2xx` + 非 `HEAD` 可信回调时早停（零多余 LLM 轮次）；其余一切失败、HTTP 200 软报错、无回调或仅 `HEAD` 预检场景自动进入 `BidirectionalInvestigator`（最多 `max_agent_steps` 轮），Agent 结合 `inspect_oob_events`（含回调 `query` 与 `request_body`）、`morph_probe_response`、`send_target_request`（代码级锁死在授权 `base_url` 同源）、`lookup_surface_endpoints` 与 `search_playbooks` 完成动态协同；最终结论仍全部交由 `triage.py` 确定性裁决。
- **派发时间戳**：`/api/deliver` 中每条请求带 `probe_id` 时，Go 在发包前把该 probe 的 `dispatched_at_ms` 更新为当前毫秒；回调延迟 = 回调时间 − 最近一次派发时间。两步链中触发步骤也带 `probe_id`，因此延迟从真正的触发时刻算起。
- **两步链取 id**：configure 响应为 JSON 时，解析 `id` / `*_id` / `uuid` 标量，供 `{id}` 等路径占位符替换；找不到时回退到 spec 示例或 `"1"`。
- **修复合并**：`body_patch` 的 key 可以是点路径（`config.event_type`）或嵌套对象；嵌套对象与现有值深度合并。`$CANARY_URL` 占位符替换为当前探针地址。
- **修复轮次**：configure 失败会重跑整条链；只有 trigger 失败且只改 trigger 请求体时，不重发 configure。若改了 `url_suffix`，则从注入步骤重新保存。
- **302 校验**：`/r/<id>[.ext]` 永远 302 到同服务器 `/h2/<id>[.ext]`，不指向任何第三方/内网地址；`/h2` 命中记为 `hop=2` 且保留已变形的媒体响应形态（如 PNG/JSON）。仅在前序成功且不存在 `full_read` 证据时执行该轮。
- **并发**：`--workers` 并发处理计划；同一计划内部步骤串行。Go `/api/deliver` 支持最多 64 条请求、16 并发。
- **投递出口（`--deliver-from engine|local`）**：默认 `engine` 走 `EngineClient.deliver_one` → 引擎 `POST /api/deliver`；`local` 用 `engine.LocalDeliverer`（支持 `--trust-env` 透传代理设置）在本机以 httpx 发包（语义同 Go 投递器），但 `mark_dispatched` 与探针遥测仍走引擎或公共回调适配。
- **公共回调 provider（`--oob-provider dnslog|webhook.site`）**：`public_oob.py` 提供与 `EngineClient` 同形接口并显式声明 `supports_morph = False` / `supports_redirect = False`，因此 `orchestrator.py` 自动跳过冗余 `/r/` 轮次、`investigator.py` 告知模型该模式只读，大幅减少限流与无效调用。

## 4. 定级优先级

1. 响应中出现 canary token（正文或响应头）→ `full_read`（0.98）
2. 采纳回调用存在 `hop ≥ 2` → `redirect_following`（0.90）
3. 采纳回调用存在 `protocol=http` → `blind_http`（0.85）
4. 采纳回调用存在 `protocol=dns` → `dns_only`（0.75）
5. 有回调但全部被评分过滤 → `false_positive_filtered`（0.80）
6. 请求全部报错且无 HTTP 状态 → `error`
7. 其余 → `no_callback`

LLM 复核只生成说明文字，不改变上述分类与置信度。修复代码只在 1–4 类（正命中）时生成。

## 5. 假回调评分

- 预览/链接机器人：`slackbot|telegrambot|discordbot|twitterbot|facebookexternalhit|linkedinbot|whatsapp|skypeuripreview|pinterest|embedly|quora link preview|redditbot|mastodon|vkshare|outbrain|nuzzel|alwayspreview|linkpreview|link preview` → +80
- 扫描器/网关：`urlscan|virustotal|proofpoint|mimecast|barracuda|zscaler|cloudflare-traffic-manager|google-inspectiontool` → +80
- 通用 crawler/bot/spider → +70
- 普通浏览器 UA → +35
- 延迟 > 60s → +40；> 300s → +80
- `HEAD`/`OPTIONS` → +10
- 来源网段：`MORPHOOB_FAKE_CB_CIDRS` 配置的扫描器/预览网关 CIDR → +80；回调来源与目标基址的回环属性不一致 → +20
- 阈值 70；过滤事件保留在 `filtered_events` 中，报告单独列出风险分与原因。

## 6. 扩展点

- 新响应形态：`responder.go` 的 `validKinds` + `Render`，Python 侧 `models.ProfileKind`、`repair.KIND_SUFFIX`、`mcp_server.ALLOWED_KINDS`。
- 新载体语义：`planner.py` 的 token 集合与上下文正则；LLM prompt 的 carrier 枚举。
- 新假回调指纹：`triage.py` 的 UA 正则与评分权重。
- 新语言修复模板：`remediation.py` 的 `TEMPLATES` 与 `triage.detect_stack`。
