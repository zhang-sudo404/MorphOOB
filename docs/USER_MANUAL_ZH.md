# MorphOOB 纯小白完整使用手册（GitHub 用户版）

> **适合谁读**：哪怕你没用过 Go、没写过安全脚本、不了解 SSRF / OOB / HAR / Playwright，只要跟着这份手册一步一步复制命令，10 分钟就能对**已获授权的 Web 站点或本地测试环境**完成一次完整的出站回调安全审计，并拿到带修复代码的中文报告。

> [!CAUTION]
> **合法与授权红线（务必先读）**
> 1. **仅限授权测试**：只对你自己拥有、本地搭建、或已取得明确书面授权的 Web 应用使用 MorphOOB，严禁对任何未授权公网站点执行测试。
> 2. **工具本身严格克制**：MorphOOB 只使用指向你可控监听器的良性金丝雀地址（`/c/<id>`、`/r/<id> → 同机 /h2/<id>`），不主动探测内网敏感服务、不执行破坏性操作；Go 控制 API 强制仅绑定本机回环（`127.0.0.1`）。
> 3. **妥善保管凭据文件**：`.env`（大模型 API Key）和 `--save-storage-state` 保存的登录态文件（如 `auth.json`）包含真实凭据，**切勿提交到 GitHub 或发给他人**（报告与 HAR 导出已自动脱敏为 `***`）。

---

## 目录

1. [1 分钟搞懂：MorphOOB 是干嘛的？](#1-1-分钟搞懂morphoob-是干嘛的)
2. [第一步：从零安装环境与编译（约 3 分钟）](#2-第一步从零安装环境与编译约-3-分钟)
3. [第二步：选模式——免费离线模式 vs 接大模型增强模式](#3-第二步选模式免费离线模式-vs-接大模型增强模式)
4. [第三步：选对网络连通方式（新手最容易踩坑的一步！）](#4-第三步选对网络连通方式新手最容易踩坑的一步)
5. [第四步：4 种最常见实战用法（直接抄命令）](#5-第四步4-种最常见实战用法直接抄命令)
6. [第五步：怎么看懂扫描结果和 4 份报告](#6-第五步怎么看懂扫描结果和-4-份报告)
7. [第六步：进阶功能（自定义场景库 / 常用参数 / MCP）](#7-第六步进阶功能自定义场景库--常用参数--mcp)
8. [第七步：新手高频排错 FAQ](#8-第七步新手高频排错-faq)

---

## 1. 1 分钟搞懂：MorphOOB 是干嘛的？

很多网站都有“让服务器替你访问一个网址”的功能，比如：
- 上传头像链接、网站图标、远程图片导入
- 配置 Webhook 回调地址、消息通知、日历订阅、RSS 导入
- 聊天框链接预览卡片（OpenGraph Unfurl）
- Markdown / HTML 导出 PDF、截图渲染

如果后端没有对用户传入的 URL 做白名单和重定向限制，就可能存在 **OWASP A10（SSRF，服务端请求伪造）** 风险。

**MorphOOB 的工作方式很简单**：
1. 它在你机器上开一个**带“变身”功能的本地门铃（Go 引擎 `morphoobd`）**——不仅能记录“目标服务器有没有来敲门”，还能按目标要求实时变身成合法 PNG/JPEG/GIF/SVG 图片、合法 JSON/XML/RSS/HTML，或安全的同机 302 跳转；
2. 它的 **Python 智能管线** 会先帮你找到网站里隐藏的 URL 入口（支持直接逛网页自动发现、读 OpenAPI 文档、或回放浏览器 HAR 抓包），再把门铃地址塞进去测试；
3. 如果目标报错“必须 `.png`”“缺字段”“需要回显 Webhook `challenge`”或“先创建 workspace”，MorphOOB 会自动修请求并实时让门铃变身重试；
4. 最后它会**过滤掉聊天预览爬虫等假回调**，给出确定性结论和直接能抄的修复代码（Python / Node / Go / Java）。

---

## 2. 第一步：从零安装环境与编译（约 3 分钟）

### 2.1 安装基础软件（如已安装可跳过）
你需要电脑上有这 3 个免费基础工具：
- **Git**：用于拉取代码
- **Go ≥ 1.22**：用于编译 Go 门铃引擎（https://go.dev/dl/ ）
- **Python ≥ 3.10**：用于运行 CLI 与 Agent（https://www.python.org/downloads/ ，Windows 安装时勾选 *Add Python to PATH*）

打开终端（Windows 打开 **PowerShell**；macOS / Linux 打开 **Terminal**）确认版本：
```powershell
git --version
go version
python --version
```

### 2.2 下载项目并安装 Python 依赖
```powershell
git clone https://github.com/zhang-sudo404/MorphOOB.git
cd MorphOOB
```

安装依赖（选一种就行）：

- **推荐（全功能一次性装齐：含浏览器发现 + 大模型 + MCP）**：
  ```powershell
  pip install -e ".[all]"
  ```
- **极简离线版（只要核心规则扫描，不装 Playwright 和 OpenAI）**：
  ```powershell
  pip install -e .
  ```

> **关于浏览器内核**：如果你电脑上**已经安装了系统版 Chrome 或 Microsoft Edge**，MorphOOB 默认使用 `--browser-channel auto` 自动复用，**不需要**额外下载几百 MB 的浏览器！如果机器上没有装 Chrome/Edge（比如纯净 Linux 服务器），再补跑一行：
> ```powershell
> python -m playwright install chromium
> ```

### 2.3 编译 Go 引擎（约 2 秒）

- **Windows（PowerShell）**：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Test
  ```
  看到 `built: ...\go-core\bin\morphoobd.exe` 和 `morphoobd 0.1.0` 就说明编译成功且 Go 单元测试全过。

- **macOS / Linux**：
  ```bash
  cd go-core
  go build -o bin/morphoobd ./cmd/morphoobd
  go test ./... -count=1
  cd ..
  ```

### 2.4 10 秒验货（确认安装没问题）

- **Windows（推荐使用自带包装脚本，自动处理中文编码）**：
  ```powershell
  .\scripts\morphoob.ps1 --version
  .\scripts\morphoob.ps1 engine --version
  ```
- **macOS / Linux（或已 `pip install -e .` 的 Windows）**：
  ```bash
  morphoob --version
  morphoob engine --version
  ```
正常应输出 `morphoob 0.1.0` 和 `morphoobd 0.1.0`。

> 后面章节的命令均以 `morphoob` 展示；如果你在 Windows 上没有把 `pip` 脚本目录加入 `PATH`，把命令开头的 `morphoob` 替换成 `.\scripts\morphoob.ps1` 即可，参数完全一样。

---

## 3. 第二步：选模式——免费离线模式 vs 接大模型增强模式

### 模式 A：纯规则离线模式（0 费用，新手上手首选）
不用配任何 API Key，直接运行或在命令后加 `--no-llm` 即可。
- **能做到什么**：浏览器自动发现 + 静态 JS/OpenAPI/GraphQL 深挖、隐藏嵌套字段/Header/Markdown 富文本/两步链规划、遇到 HTTP `400/406/415/422` 自动补缺参/加后缀/实时变形为 PNG/JSON/XML 等、同机安全 302 两跳检查、假回调过滤、四格式报告与修复代码。

### 模式 B：接大模型增强模式（推荐，解锁复杂场景）
任意 OpenAI 兼容接口都支持（如 DeepSeek、OpenAI 或自建兼容网关）。开启后会解锁：
- 更精准的业务语义规划（识别隐晦字段与渲染格式）
- **双端协同 ReAct 自适应调查**：自动应对 HTTP 200 软错误（如 `{"code":4001,"msg":"请先创建 workspace"}`）、动态创建前置资源、Webhook POST/GET Challenge 双向握手、`HEAD` 预检等复杂契约（干净命中的简单接口会自动 `early_exit`，0 额外轮次，很省 Token）
- 报告中附带中文研判说明（**最终风险定级仍 100% 由确定性代码裁决，AI 绝不会乱报假漏洞**）

**最安全的配置方式（使用本地 `.env`，不会被 Git 提交）**：
1. 在仓库根目录复制 `.env.example` 为 `.env`：
   - Windows：`Copy-Item .env.example .env`
   - macOS / Linux：`cp .env.example .env`
2. 用记事本打开 `.env`，填好这 3 行保存（以 DeepSeek 为例）：
   ```dotenv
   MORPHOOB_LLM_BASE_URL=https://api.deepseek.com/v1
   MORPHOOB_LLM_MODEL=deepseek-chat
   MORPHOOB_LLM_API_KEY=你的API_Key
   ```
3. 以后运行 `morphoob` 时会自动读取 `.env`；临时不想花 Token 时加 `--no-llm` 即可随时切回纯规则模式。

---

## 4. 第三步：选对网络连通方式（新手最容易踩坑的一步！）

在开扫之前，先想清楚一个最核心的问题：**“被测网站服务器能不能访问到你电脑上的 MorphOOB 门铃地址？”**

按你测试目标的位置，直接对号入座：

| 你的授权目标在哪里？ | 额外需要加的参数 | 原理解释（大白话） |
| :--- | :--- | :--- |
| **1. 本机直接跑的服务**<br>（如 `http://127.0.0.1:8000`） | **什么都不用加**（默认即可） | 目标和门铃都在本机，直接互相访问 `127.0.0.1` |
| **2. 本机 Docker 容器里的服务** | `--http-listen 0.0.0.0:9091` <br>`--oob-advertise http://host.docker.internal:9091` | 容器里的 `127.0.0.1` 是容器自己，必须用 `host.docker.internal`（Linux Docker 用网桥 IP 如 `172.17.0.1`）才能连回宿主机 |
| **3. 公司内网 / 局域网测试机**<br>（如 `http://192.168.1.50:8080`） | `--http-listen 0.0.0.0:9091` <br>`--oob-advertise http://<你电脑局域网IP>:9091` | 告诉目标访问你电脑的局域网 IP；记得在系统防火墙临时放行 `9091` 端口 |
| **4. 公网可访问的授权测试站**<br>（如 `https://staging.yourcompany.com`） | `--http-listen 127.0.0.1:9091` <br>`--oob-advertise https://<公网可达回调地址>` | 公网目标无法直连本机回环或内网地址；请按自身网络环境准备任意目标可达的回调入口（如自备公网主机部署 `morphoobd`、反向代理或自行配置的转发方案）转发至回调端口 `9091`，也可改用可选参数 `--oob-provider`（无动态变形/302）。MorphOOB 不绑定任何特定隧道厂商或地区 |

> [!IMPORTANT]
> 只要你传了 `--oob-advertise`，就**必须同时给 `--http-listen` 指定明确端口**（如 `9091`，不能留默认随机端口 `:0`），并且两者端口要对应上。控制 API（`--control-listen`）保持默认 `127.0.0.1` 即可，千万不要暴露出去。

---

## 5. 第四步：4 种最常见实战用法（直接抄命令）

### 用法 1：先“预演”不发包（新手第一条安全体验命令）
在正式扫描前，可以用 `plan` 子命令只看 MorphOOB 打算测哪些接口和字段，**一发测试请求都不会打给目标**：
```powershell
morphoob plan --spec ./examples/demo-openapi.yaml --base-url http://127.0.0.1:8000 --no-llm
```
你会看到类似 `P001 POST /api/avatar | json:avatar_source | profile=png suffix=.png` 的清晰清单和中文理由。

---

### 用法 2：什么文档都没有，直接给网站 URL 自动探索并扫描（最常用！）

#### 2A. 目标不需要登录（公开授权测试页）
```powershell
morphoob scan --url http://127.0.0.1:8000 --out ./out/first-scan
```
MorphOOB 会自动起无头浏览器逛页面 → 拦截真实 API 请求和动态加载的 JS 代码 → 静态挖掘未点到的隐藏接口 + 探测 OpenAPI/GraphQL → 自动生成测试计划并完成全套回调验证。

> - 工作区与多架构适应：自动过滤语言包/i18n JS、支持部署子路径（`<base href>` / `/subapp/`）、传统 MPA HTML `<form>` / `<a href>` / `$.ajax`，浏览器能点击自定义 `div`/`span` 菜单控件并拦截对纯 `POST` API 误导航；开启大模型时，`planner` 与 `investigator` 都可直接查阅工作区源码补全变量体或按源码依据修订错位前缀（配合 `--profile thorough` 进行多波次覆盖扩展与 401/403 登录墙自动止损）。如极复杂动态表单仍拿不到字段，用 `--interactive-login` 真实点一次或导出 HAR 最稳。

#### 2B. 目标需要登录 / 验证码 / 短信 MFA（黄金两步法，强烈推荐！）
不用费劲把账号密码写进脚本，直接让 MorphOOB 弹窗让你**像平时上网一样手动登录一次**，登录后交给它自动接管：

**第 1 步：弹窗人工登录 + 发现接口 + 保存登录态**
```powershell
morphoob discover --url https://staging.example.com/login `
  --interactive-login `
  --save-storage-state ./out/auth.json `
  --action-policy safe `
  --out ./out/surface
```
1. 电脑会弹出一个真实的 Chrome / Edge 窗口；
2. 你在浏览器里正常输入账号、密码、过图形验证码或扫码/MFA，直到进入登录后的业务主页；
3. 切回终端窗口**按一下回车（Enter）**，MorphOOB 就会接管这个已登录的页面开始自动探索，并把登录态（含 `HttpOnly` Cookie）存进 `./out/auth.json`，把发现的接口清单存进 `./out/surface/surface.json`。

**第 2 步：复用保存好的登录态，全自动扫描**
```powershell
morphoob scan --url https://staging.example.com/dashboard `
  --storage-state ./out/auth.json `
  --business-hint "头像导入 / Webhook 通知 / 文档导出" `
  --out ./out/auth-scan
```
如果目标在公网或 Docker，别忘了按[第三步](#4-第三步选对网络连通方式新手最容易踩坑的一步)加上 `--http-listen` 和 `--oob-advertise`！

> **小白必看：`--action-policy safe` 和 `deferred` 有什么区别？**
> - **`--action-policy safe`（默认，最稳妥）**：浏览器自动逛网页时，看到带“删除、销毁、注销、清空、重置、支付、退出登录”等字样的按钮会**全部跳过不点**，并把跳过的控件原样记录到 `surface.json` 的 `skipped_controls` 字段里，绝不删你数据、也不会把当前登录态踢掉线。
> - **`--action-policy deferred`（仅限独立测试环境想追求更高覆盖率时用）**：先安全逛完所有正常功能并把有效 Cookie 快照存下来，**在最后收尾阶段**先点状态变更按钮、**最后一步才点退出登录**，这样既能顺带录到这些按钮背后的接口，又不会影响后续扫描继续使用有效登录态。

---

### 用法 3：手头有 OpenAPI / Swagger 文档（接口最全、速度最快）
如果你是开发/测试人员，手头有 `openapi.yaml`、`openapi.json` 或 `swagger.json`：
```powershell
morphoob scan --spec ./openapi.yaml `
  --base-url http://127.0.0.1:8000 `
  --header "Authorization: Bearer <你的测试Token>" `
  --business-hint "头像上传 / 链接预览 / Webhook 回调" `
  --out ./out/api-scan
```
- 需要多个请求头时，重复传 `--header` 即可（例如再加一个 `--header "X-Tenant-Id: demo"`）。
- 如果只想先预览计划不发包，加 `--plan-only`。

---

### 用法 4：没有文档，但我可以自己用浏览器点一遍操作（HAR 回放法）
当网站交互很复杂、自动探索点不全时，这是**最省心、最精准**的办法：
1. 用 Chrome / Edge 打开授权测试网站并登录；
2. 按 `F12` 打开开发者工具，点到 **Network（网络）** 面板，勾选 **Preserve log（保留日志）**；
3. 像普通用户一样把你想测的业务功能点一遍（比如改头像 URL、保存 Webhook、点测试连接、导出文档）；
4. 在 Network 列表任意请求上点右键 → 选择 **Save all as HAR with content**，保存为 `traffic.har`；
5. 直接交给 MorphOOB 精准回放测试：
```powershell
morphoob scan --har ./traffic.har `
  --base-url https://staging.example.com `
  --out ./out/har-scan
```
*(MorphOOB 会自动沿用 HAR 里的请求结构与认证头去发包，但在写入报告前会自动把所有 `Cookie` / `Authorization` 脱敏成 `***`。)*

---

## 6. 第五步：怎么看懂扫描结果和 4 份报告

扫描完成后，打开你指定的 `--out` 目录，会看到 **4 份同源报告**：

| 文件名 | 给谁看 / 怎么用 |
| :--- | :--- |
| **`morphoob-report.html`** | **首选！直接双击用浏览器打开**——暗色可视化单文件报告，离线就能看，带证据高亮、双端调查轨迹和一键可读的修复代码 |
| `morphoob-report.md` | Markdown 文本版，方便直接贴进飞书、钉钉、Notion、Jira 工单或 PR 评审 |
| `morphoob-report.json` | 完整结构化数据，方便二次脚本处理 |
| `morphoob-report.sarif` | 国际标准 SARIF 2.1.0，可直接对接 GitHub Code Scanning / 企业 CI |

### 6.1 一张表读懂 7 种结论分类（优先级从高到低）

| 报告里的分类 | 风险级别 | 人话解释 | 你该怎么做？ |
| :--- | :---: | :--- | :--- |
| **`full_read`** | **高危 (high)** | 目标服务器不仅访问了你的金丝雀地址，还把金丝雀里的随机暗号原样回显到了响应体或响应头里（说明攻击者可能完整读取服务器拿回来的内容） | **优先修复！** 直接看报告附带的安全抓取代码，加域名白名单、禁内网 IP、禁重定向 |
| **`redirect_following`** | **中危 (medium)** | 目标访问 `/r/<id>` 收到 302 跳转后，傻傻跟着跳转到了同机 `/h2/<id>`（`hop=2`）——说明后端没有禁用或二次校验 HTTP 重定向 | **需要修复！** 禁止自动跟随 3xx 重定向，或在每一跳重定向前都重新做 IP/白名单校验 |
| **`blind_http`** | **中危 (medium)** | 门铃收到了目标服务器的真实 HTTP 回调，但页面没把内容吐回来（“盲外连”） | 核对业务是否真的允许访问任意外部 URL；若不需要，收紧目标白名单并屏蔽私网段 |
| **`dns_only`** | **低危 (low)** | 只收到了目标发出的 DNS 解析查询，没有后续 HTTP 请求 | 说明做了域名解析但可能拦截了外连，评估是否需要限制解析域名 |
| **`false_positive_filtered`** | **信息 (info)** | 门铃确实响了，但来敲门的是 Slackbot/TelegramBot 等链接预览爬虫、安全网关或延迟异常来源（风险分 ≥ 70），**已被自动过滤不算漏洞** | 放心忽略（报告底部仍保留了原始过滤证据供复核） |
| **`no_callback`** | **信息 (info)** | 请求发完了，等待窗口内没收到任何回调（或被目标鉴权/白名单拦截返回 4xx） | 检查是不是缺登录态（例如返回了 401/403）或确实已被安全防护 |
| **`error`** | **信息 (info)** | 网络连接失败、超时或目标无法访问 | 检查 `--base-url` 是否拼错、本地服务是否启动、自签证书是否忘了加 `--insecure-tls` |

### 6.2 怎么看报告里的“双端调查轨迹”和“修复代码”
- **调查轨迹（`agent_trace`）**：如果开启了大模型，报告会逐轮展示 Agent 看到了什么报错/回调、把门铃变形成什么格式、发了哪一步前置请求，每一步透明可追溯。
- **修复代码**：只要命中前 4 类正结果，报告会自动识别目标后端技术栈（或按 `--stack python|node|go|java` 指定），附上一份完整的安全出站代码模板（包含域名白名单 + 全解析 IP 拦截私网 + 禁重定向 + 超时与响应体大小上限），可直接发给研发同事参考加固。

---

## 7. 第六步：进阶功能（自定义场景库 / 常用参数 / MCP）

### 7.1 常用调优参数速查
| 参数 | 什么时候需要调它？ | 默认值 |
| :--- | :--- | :---: |
| `--callback-wait 8` | 目标接口返回 `202 Accepted`（异步队列后台任务），等 3 秒还没收到回调时，把等待时间拉长到 `6–10` 秒 | `3.0` 秒 |
| `--workers 2` | 测试环境服务器性能较弱、怕并发太高打挂时，把并发调小到 `1` 或 `2`（最高 `16`） | `4` |
| `--max-candidates 48` | 接口特别多的大站点，放宽单次扫描的计划上限（`--profile thorough` 默认至少 48） | `24` |
| `--profile thorough` | 启用多波次扫描：首波次命中不足或 404/405 时按前端工作区回溯修复并扩展剩余端点（另有 `--max-duration` 控制全局墙钟上限，0 按档位 180s/900s） | `quick` |
| `--max-agent-steps 12` | 复杂多步业务流程给双端 Agent 多一点探索步数（1–20；`thorough` 至少 12） | `6` |
| `--insecure-tls` | 内网测试环境使用自签名 HTTPS 证书导致连接报 TLS 错误时加上 | 关 |
| `--no-redirect-check` | 只想测基础连通、不需要发额外 `/r/ → /h2/` 302 检查轮时关闭 | 开启 |
| `--stack go` | 强制让报告生成指定语言（`python`/`node`/`go`/`java`）的修复模板 | `auto` |
| `--business-hint "..."` | 用一句话告诉规划器这个网站的业务场景（如 `"头像导入 / RSS 订阅 / PDF 导出"`），能显著提高隐藏入口命中率 | 空 |

### 7.2 挂载自定义场景知识库（`--playbooks`）
MorphOOB 内置了 18 类常见出站契约卡片（Webhook POST/GET Challenge、HTTP 200 软错误、严格图片、OpenGraph、RSS/XML、OIDC/SAML、日历 ICS、CSV 导入、AI/RAG 等）。如果你的企业内部有专属协议，可以新建一个 `my-playbooks.yaml`：
```yaml
playbooks:
  - id: internal_report_exporter
    title: 公司内部报表异步导出
    summary: POST /api/reports/export 返回 202 与 job_id，需轮询 /api/jobs/{id} 并在响应头返回特定格式。
    signals: [reports/export, job_id, custom_pdf]
    recommended_actions:
      - Call morph_probe_response with kind='png' and url_suffix='.png'
      - Call inspect_oob_events with wait_seconds=3
    oob_profiles: [png, html]
```
扫描时带上 `--playbooks ./my-playbooks.yaml` 即可动态生效，无需改源码。

### 7.3 接入标准 AI 客户端（MCP Server）
如果你平时在用 Claude Desktop、Cursor 等支持 MCP 的工具，可以把 MorphOOB 当成 8 个工具直接挂进去调用：
- 参考配置样例：[examples/mcp-config.stdio.json](../examples/mcp-config.stdio.json)
- 或启动网络传输模式：
  ```powershell
  morphoob mcp --transport sse --host 127.0.0.1 --port 8765
  # 或 Streamable HTTP：
  morphoob mcp --transport streamable-http --host 127.0.0.1 --port 8765
  ```

---

## 8. 第七步：新手高频排错 FAQ

1. **提示 `morphoobd binary not found`**
   - 原因：还没编译 Go 引擎，或可执行文件不在默认路径。
   - 解决：先按[第 2.3 节](#23-编译-go-引擎约-2-秒)编译 `go-core/bin/morphoobd(.exe)`，或者传 `--engine-bin <路径>`。

2. **扫本机 Docker 容器里的靶场，状态码都是 `200`，但回调全是 `0`（`no_callback`）**
   - 原因：忘了配 `--oob-advertise`，你把 `http://127.0.0.1:xxxx` 传给了容器，容器访问的是它自己内部。
   - 解决：加上 `--http-listen 0.0.0.0:9091 --oob-advertise http://host.docker.internal:9091`。

3. **扫公网授权站永远收不到回调**
   - 原因：公网目标服务器连不到你的内网/本机 IP。
   - 解决：按自身网络环境提供一个目标可达的回调地址（例如自备公网主机运行 `morphoobd`、反向代理或自行配置的端口转发）指向 OOB HTTP 端口 `9091`，通过 `--oob-advertise` 传入；若仅需盲测连通，也可选用 `--oob-provider webhook.site` 或 `dnslog`。

4. **日志出现 `[warn] LLM planner unavailable ... AuthenticationError 401`**
   - 原因：`.env` 或系统环境变量里的 API Key 失效/填错/余额不足。
   - 表现：MorphOOB **不会崩溃**，会自动降级为纯规则模式继续跑完；把 `.env` 中的 `MORPHOOB_LLM_API_KEY` 换成有效 Key 即可恢复大模型增强。

5. **目标接口全都返回 `401 Unauthorized` 或 `403 Forbidden`**
   - 原因：没有携带有效登录态。
   - 解决：用 `--url` 模式时加 `--interactive-login` 手动登录；用 `--spec` 模式时加 `--header "Authorization: Bearer <TOKEN>"` 或 `--header "Cookie: sid=..."`。

6. **浏览器探索时卡住或提示找不到浏览器**
   - 原因：系统里没装 Chrome 或 Edge，且未下载 Playwright 内置 Chromium。
   - 解决：运行 `python -m playwright install chromium`，或用 `--no-browser` 切回纯静态发现模式（依然支持 OpenAPI/GraphQL/JS 挖掘）。

7. **自签名 HTTPS 测试站报 `x509: certificate signed by unknown authority`**
   - 解决：在命令里加 `--insecure-tls`（仅限测试环境使用）。

8. **为什么 `--control-listen 0.0.0.0:9092` 会报错被拒绝？**
   - 这是刻意的安全设计！Go 控制 API 无鉴权，代码层强制禁止绑定非回环地址以防被局域网他人滥用。需要对外开放的是 `--http-listen`（OOB 回调端口），不是 `--control-listen`。

9. **测试完了怎么安全清理？**
   - MorphOOB 每次扫描退出时会自动停止它拉起的 `morphoobd` 子进程。
   - 如需彻底清理敏感文件，记得删除临时保存的 `auth.json`（`storage_state`）；如果曾临时修改过防火墙放行 `9091` 端口，测完后关闭该规则即可。
