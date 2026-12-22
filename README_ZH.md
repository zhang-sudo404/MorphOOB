# MorphOOB

面向 SSRF / 出站回调验证的自托管审计工具：零依赖 Go 动态 OOB 引擎 + Python 自适应审计 CLI 与 MCP Server。

[English](README.md) · [简体中文](README_ZH.md)

> **免责声明**：仅用于已获明确授权的安全测试、自有资产自查与本地教学靶场，严禁用于未授权目标。

## 特性

- **Go 动态 OOB 引擎（`morphoobd`）**：内置 HTTP（`/c`、`/r`、`/h2`）与 UDP DNS 监听、10 种动态响应形态（PNG/JPEG/GIF/SVG/JSON/XML/RSS/HTML/text 及同机 302 跳转），控制 API 强制绑定回环地址。
- **发现与工作区**：Playwright CDP 双路拦截（API + 懒加载 JS）、静态 JS/HTML/`<form>`/`$.ajax` 提取、OpenAPI/Swagger 与 HAR 回放，自动过滤语言包噪声。
- **自适应验证**：支持 `query`、`JSON`、`form`、`header`、raw XML/SOAP seed 与两步 `save → trigger` 链；可选 LLM ReAct 调查，最终级别由确定性规则基于 OOB 证据裁决（`full_read` / `redirect_following` / `blind_http` / `dns_only`）。
- **假回调过滤**：按 UA、延迟、方法与来源评分，假回调单独留证不计命中。
- **默认安全**：同源硬锁、不跟随目标 `3xx`、敏感 Header 自动脱敏、支持 `--read-only`、`--action-policy safe|deferred`、`--llm-max-calls`、`--llm-mode conservative|explore`（默认保守；可选 `--allow-destructive-paths`），无隐藏遥测。
- **报告与集成**：仿 `subfinder` 风格 ASCII Banner 与 4 档输出（`-s/-q`、`-v`、`-vv/--debug`、`-nc`、`-nb`、`scan --json`）及 `[LLM]`/`[AGT]` 高亮，JSON / Markdown / 转义 HTML / SARIF 2.1.0 与 8 工具 MCP Server（`morphoob mcp`）。

> 定位说明：MorphOOB 专注于 SSRF / 出站回调验证，不是通用 CVE 扫描器或完整 nuclei 引擎（随包 `nuclei_ssrf_index.json.gz` 仅含 403 条元数据索引，默认固定上游 commit）。

## 安装

需要 Go >= 1.22 与 Python >= 3.10。

```bash
git clone https://github.com/zhang-sudo404/MorphOOB.git MorphOOB
cd MorphOOB

# 编译 Go 引擎（Windows 用 scripts\build.ps1）
make build

# 安装 Python 包（只要核心离线能力可改用 "."）
python3 -m pip install -e ".[all]"
morphoob config
```

## 快速开始

先用内置本地回环靶场体验（零外部请求）：

```bash
# 终端 1
python3 examples/lab/lab_server.py --port 8000

# 终端 2
morphoob scan \
  --spec examples/lab/lab-openapi.yaml \
  --base-url http://127.0.0.1:8000 \
  --seed-file examples/lab/lab_seed.yaml \
  --no-builtin-seeds --no-auto-templates --no-llm \
  --out out/lab-report
```

示例报告见 [docs/examples/report.md](docs/examples/report.md)。

常用命令：

```bash
# URL 自动发现并扫描（复杂站点可加 --profile thorough）
morphoob scan --url https://target.example.com --profile quick --out out/scan

# 人工登录接管 + 复用登录态
morphoob discover --url https://target.example.com/login --interactive-login --save-storage-state out/auth.json
morphoob scan --url https://target.example.com --storage-state out/auth.json --out out/scan

# Docker（默认镜像以非 root UID 10001 运行且不含 Playwright，需加 --no-browser）
# Linux 下请确保 ./out 对 UID 10001 可写（或追加 --user "$(id -u):$(id -g)"）
docker build -t morphoob:local .
docker run --rm -v "${PWD}/out:/app/out" morphoob:local scan --url http://host.docker.internal:8000 --no-browser --no-llm --out /app/out/scan
```

## 配置与 OOB 路由

- **LLM（可选）**：复制 `.env.example` 为 `.env`，填写 `MORPHOOB_LLM_BASE_URL` / `MORPHOOB_LLM_MODEL` / `MORPHOOB_LLM_API_KEY`。启用后，端点元数据、JS/HTML 片段、脱敏响应摘要和回调元数据会发往你配置的 API；传 `--no-llm` 完全离线。
- **OOB 接入方式**（目标与回调地址之间的网络连通——防火墙、路由、代理、反向代理或 DNS 委派——由用户按自身环境自行配置）：
  - 本地 / 局域网 / Docker：`--http-listen 0.0.0.0:9091 --oob-advertise http://<HOST>:9091`
  - 远端引擎（控制 API 映射至本机回环）：`--engine-url http://127.0.0.1:9092`（如需从本机发包加 `--deliver-from local`，见 `scripts/remote-morphoobd.sh`）
  - 反向代理 / 自备转发：仅暴露回调端口 `9091`（切勿暴露控制端口 `9092`），通过 `--oob-advertise https://<CALLBACK_URL>` 传入
  - 可选公共盲回调（无变形 / 无 302 校验）：`--oob-provider webhook.site` 或 `--oob-provider dnslog`
- **自动模板**：公网目标默认从固定的 `projectdiscovery/nuclei-templates` commit 按需拉取选中 YAML（可用 `MORPHOOB_TEMPLATE_RAW_BASE` 换源或 `--no-auto-templates` 关闭）；内网/本地目标需显式传 `--template-dir`。

## 开发与测试

```bash
make test    # Go vet、Go 单测与 Python 全量 unittest
make bench   # 本地离线基准测试
```

## 文档

- [docs/USER_MANUAL_ZH.md](docs/USER_MANUAL_ZH.md) — 中文详细使用手册
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/ARCHITECTURE_EN.md](docs/ARCHITECTURE_EN.md) — 架构与判定规则（中 / 英）
- [docs/CONTROL_API.md](docs/CONTROL_API.md) · [docs/CONTROL_API_EN.md](docs/CONTROL_API_EN.md) — Go 引擎控制 API（中 / 英）
- [SECURITY.md](SECURITY.md) — 授权边界、数据流与安全护栏
- [CONTRIBUTING.md](CONTRIBUTING.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md)

## 贡献者

- **zhang-sudo404** — 项目作者与维护者
- **Gemini** — AI 工程协作贡献（CLI 输出层、`explore` 模式、测试与文档）

## 许可证

MIT — 详见 [LICENSE](LICENSE)、[NOTICE.md](NOTICE.md) 与 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。
