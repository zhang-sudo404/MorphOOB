# MorphOOB SSRF 审计报告

- 生成时间（UTC）：`2026-12-20T10:57:16.897778+00:00`
- 目标：`http://127.0.0.1:8000`
- 规格来源：`examples/lab/lab-openapi.yaml`
- 投递出口：`engine`（引擎主机发包）
- LLM：未启用（纯规则模式）
- 候选计划：7 个；过滤假回调：0 条
- 结论分布：full_read=2、no_callback=1、redirect_following=4

## 结论总览

| 计划 | 入口 | 注入字段 / 载体 | 结论 | 级别 | 置信度 | 修复轮数 | 回调(采纳/过滤) |
|---|---|---|---|---|---|---|---|
| P001 | POST /xml/import |  / direct_url | Redirect-Following（未拦截 302 重定向） | medium | 0.90 | 0 | 3 / 0 |
| P002 | GET /avatar | X-Avatar-Url / direct_url | Redirect-Following（未拦截 302 重定向） | medium | 0.90 | 0 | 3 / 0 |
| P003 | POST /preview | image_url / direct_url | Redirect-Following（未拦截 302 重定向） | medium | 0.90 | 0 | 3 / 0 |
| P004 | GET /fetch | url / direct_url | Full-Read（响应回显金丝雀内容） | high | 0.98 | 0 | 1 / 0 |
| P005 | POST /api/webhooks | destination / direct_url | 未触发回调 | info | 0.70 | 0 | 0 / 0 |
| P006 | POST /proxy | target_url / direct_url | Full-Read（响应回显金丝雀内容） | high | 0.98 | 0 | 1 / 0 |
| P007 | POST /api/webhooks | destination / direct_url | Redirect-Following（未拦截 302 重定向） | medium | 0.90 | 0 | 3 / 0 |

## P004 · Full-Read（响应回显金丝雀内容）

- 级别 / 置信度：**high** / 0.98
- 计划：`GET /fetch · url · direct_url`（source=heuristic, confidence=0.82）
- 规划理由：字段 url 位于查询参数，命中 URL 语义（url）。
- Probe：`p603740dfe9`，canary：`MOB_694E4E92`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/p603740dfe9`
- 研判：目标响应（step 1, HTTP 200）回显了只在金丝雀响应中出现的 token MOB_694E4E92，证明服务端完整读取了带外内容。

回显证据：

```text
fetched:morphoob-canary:MOB_694E4E92
```

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:main | GET http://127.0.0.1:8000/fetch?url=http%3A%2F%2F127.0.0.1%3A31822%2Fc%2Fp603740dfe9 | 200 | 4 | text | resp: fetched:morphoob-canary:MOB_694E4E92 |

### 采纳的服务端回调

| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |
|---|---|---|---|---|---|---|---|
| http | 1 | GET | /c/p603740dfe9 | 127.0.0.1 | Python-urllib/3.11 | 4 | text |

### 被过滤的假回调

（无）

### 修复建议（python）

- 只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。
- 抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。
- 关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。
- 限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。

```python
import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
```

## P006 · Full-Read（响应回显金丝雀内容）

- 级别 / 置信度：**high** / 0.98
- 计划：`POST /proxy · target_url · direct_url`（source=heuristic, confidence=0.82）
- 规划理由：字段 target_url 位于表单请求体，命中 URL 语义（target、url）。
- Probe：`p73a63cf313`，canary：`MOB_886BACD9`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/p73a63cf313`
- 研判：目标响应（step 1, HTTP 200）回显了只在金丝雀响应中出现的 token MOB_886BACD9，证明服务端完整读取了带外内容。

回显证据：

```text
proxied:morphoob-canary:MOB_886BACD9
```

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:main | POST http://127.0.0.1:8000/proxy | 200 | 2 | text | resp: proxied:morphoob-canary:MOB_886BACD9 |

### 采纳的服务端回调

| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |
|---|---|---|---|---|---|---|---|
| http | 1 | GET | /c/p73a63cf313 | 127.0.0.1 | Python-urllib/3.11 | 2 | text |

### 被过滤的假回调

（无）

### 修复建议（python）

- 只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。
- 抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。
- 关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。
- 限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。

```python
import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
```

## P001 · Redirect-Following（未拦截 302 重定向）

- 级别 / 置信度：**medium** / 0.90
- 计划：`[seed] lab-xml-import POST /xml/import`（source=seed, confidence=0.88）
- 规划理由：协议/产品种子命中：Local demo lab raw XML SSRF surface (POST /xml/import)
- Probe：`p21f0d16d60`，canary：`MOB_5CF6EF4C`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/p21f0d16d60`
- 研判：目标服务端跟随了 OOB 服务器 /r/<id> 的 302，跳转到同服务器的 /h2/<id>，触发 hop=2 回调；未拦截重定向。

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:seed | POST http://127.0.0.1:8000/xml/import | 200 | 3 | text | resp: <result>ok</result> |
| 2 | redirect_check | 1 | 1:seed | POST http://127.0.0.1:8000/xml/import | 200 | 16 | text/r | safe /r/<id> -> /h2/<id> redirect check resp: <result>ok</result> |

### 采纳的服务端回调

| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |
|---|---|---|---|---|---|---|---|
| http | 1 | GET | /c/p21f0d16d60 | 127.0.0.1 | Python-urllib/3.11 | 4 | text |
| http | 1 | GET | /r/p21f0d16d60 | 127.0.0.1 | Python-urllib/3.11 | 4 | redirect |
| http | 2 | GET | /h2/p21f0d16d60 | 127.0.0.1 | Python-urllib/3.11 | 16 | text |

### 被过滤的假回调

（无）

### 修复建议（python）

- 只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。
- 抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。
- 关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。
- 限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。

```python
import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
```

## P002 · Redirect-Following（未拦截 302 重定向）

- 级别 / 置信度：**medium** / 0.90
- 计划：`GET /avatar · X-Avatar-Url · direct_url`（source=heuristic, confidence=0.85）
- 规划理由：字段 X-Avatar-Url 位于自定义请求头，命中 URL 语义（avatar、url）；结合图片业务语义，初始金丝雀响应为 PNG 并追加 .png 后缀。
- Probe：`p67e2c0a0b4`，canary：`MOB_8C10B068`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/p67e2c0a0b4.png`
- 研判：目标服务端跟随了 OOB 服务器 /r/<id> 的 302，跳转到同服务器的 /h2/<id>，触发 hop=2 回调；未拦截重定向。

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:main | GET http://127.0.0.1:8000/avatar | 200 | 2 | png.png | resp: {"status":"ok"} |
| 2 | redirect_check | 1 | 1:main | GET http://127.0.0.1:8000/avatar | 200 | 15 | png.png/r | safe /r/<id> -> /h2/<id> redirect check resp: {"status":"ok"} |

### 采纳的服务端回调

| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |
|---|---|---|---|---|---|---|---|
| http | 1 | GET | /c/p67e2c0a0b4.png | 127.0.0.1 | Python-urllib/3.11 | 2 | png |
| http | 1 | GET | /r/p67e2c0a0b4.png | 127.0.0.1 | Python-urllib/3.11 | 3 | redirect |
| http | 2 | GET | /h2/p67e2c0a0b4.png | 127.0.0.1 | Python-urllib/3.11 | 15 | png |

### 被过滤的假回调

（无）

### 修复建议（python）

- 只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。
- 抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。
- 关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。
- 限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。

```python
import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
```

## P003 · Redirect-Following（未拦截 302 重定向）

- 级别 / 置信度：**medium** / 0.90
- 计划：`POST /preview · image_url · direct_url`（source=heuristic, confidence=0.85）
- 规划理由：字段 image_url 位于JSON 请求体，命中 URL 语义（image、url）；结合图片业务语义，初始金丝雀响应为 PNG 并追加 .png 后缀。
- Probe：`p7518a2e201`，canary：`MOB_F9F30E3D`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/p7518a2e201.png`
- 研判：目标服务端跟随了 OOB 服务器 /r/<id> 的 302，跳转到同服务器的 /h2/<id>，触发 hop=2 回调；未拦截重定向。

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:main | POST http://127.0.0.1:8000/preview | 200 | 3 | png.png | resp: {"preview":"generated"} |
| 2 | redirect_check | 1 | 1:main | POST http://127.0.0.1:8000/preview | 200 | 23 | png.png/r | safe /r/<id> -> /h2/<id> redirect check resp: {"preview":"generated"} |

### 采纳的服务端回调

| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |
|---|---|---|---|---|---|---|---|
| http | 1 | GET | /c/p7518a2e201.png | 127.0.0.1 | Python-urllib/3.11 | 3 | png |
| http | 1 | GET | /r/p7518a2e201.png | 127.0.0.1 | Python-urllib/3.11 | 12 | redirect |
| http | 2 | GET | /h2/p7518a2e201.png | 127.0.0.1 | Python-urllib/3.11 | 24 | png |

### 被过滤的假回调

（无）

### 修复建议（python）

- 只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。
- 抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。
- 关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。
- 限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。

```python
import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
```

## P007 · Redirect-Following（未拦截 302 重定向）

- 级别 / 置信度：**medium** / 0.90
- 计划：`POST /api/webhooks → POST /api/webhooks/test · destination · two_step`（source=heuristic, confidence=0.73）
- 规划理由：两步触发链：先向 POST /api/webhooks 的 destination 写入金丝雀地址并保存，再调用 POST /api/webhooks/test（测试/触发入口）让服务端发起外连。
- Probe：`pd2a6399400`，canary：`MOB_9CA7BE74`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/pd2a6399400`
- 研判：目标服务端跟随了 OOB 服务器 /r/<id> 的 302，跳转到同服务器的 /h2/<id>，触发 hop=2 回调；未拦截重定向。

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:configure | POST http://127.0.0.1:8000/api/webhooks | 200 | 1 | text | resp: {"id": "h3", "saved": true} |
| 2 | initial | 0 | 2:trigger | POST http://127.0.0.1:8000/api/webhooks/test | 200 | 12 | text | resp: {"dispatched":true} |
| 3 | redirect_check | 1 | 1:configure | POST http://127.0.0.1:8000/api/webhooks | 200 | 1 | text/r | safe /r/<id> -> /h2/<id> redirect check resp: {"id": "h4", "saved": true} |
| 4 | redirect_check | 1 | 2:trigger | POST http://127.0.0.1:8000/api/webhooks/test | 200 | 22 | text/r | safe /r/<id> -> /h2/<id> redirect check resp: {"dispatched":true} |

### 采纳的服务端回调

| 协议 | Hop | 方法 | 路径/查询名 | 来源 IP | User-Agent | 延迟ms | 返回形态 |
|---|---|---|---|---|---|---|---|
| http | 1 | GET | /c/pd2a6399400 | 127.0.0.1 | Python-urllib/3.11 | 12 | text |
| http | 1 | GET | /r/pd2a6399400 | 127.0.0.1 | Python-urllib/3.11 | 11 | redirect |
| http | 2 | GET | /h2/pd2a6399400 | 127.0.0.1 | Python-urllib/3.11 | 23 | text |

### 被过滤的假回调

（无）

### 修复建议（python）

- 只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。
- 抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。
- 关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。
- 限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。

```python
import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
```

## P005 · 未触发回调

- 级别 / 置信度：**info** / 0.70
- 计划：`POST /api/webhooks · destination · direct_url`（source=heuristic, confidence=0.82）
- 规划理由：字段 destination 位于JSON 请求体，命中 URL 语义（destination）。
- Probe：`pbdd320d3d7`，canary：`MOB_3A7414D8`
- 金丝雀注入基址：`http://127.0.0.1:31822/c/pbdd320d3d7`
- 研判：最后一次请求返回 HTTP 200，但在等待窗口内没有收到回调。

### 请求 / 修复轨迹

| # | 阶段 | 轮次 | 步骤 | 请求 | HTTP | 耗时ms | OOB 形态 | 备注 / 响应片段 |
|---|---|---|---|---|---|---|---|---|
| 1 | initial | 0 | 1:main | POST http://127.0.0.1:8000/api/webhooks | 200 | 1 | text | resp: {"id": "h1", "saved": true} |
| 2 | redirect_check | 1 | 1:main | POST http://127.0.0.1:8000/api/webhooks | 200 | 1 | text/r | safe /r/<id> -> /h2/<id> redirect check resp: {"id": "h2", "saved": true} |

### 采纳的服务端回调

（无）

### 被过滤的假回调

（无）
