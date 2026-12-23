# ipnat

一个轻量级跨平台端口转发器，支持 TCP/UDP 转发、IP 安全策略（白名单与按 IP 分流）、应用协议识别与协议路由，配置支持 YAML / JSON / 命令行参数。

## 功能特性

- **TCP / UDP 转发**：支持监听地址与默认目标地址，TCP 双向复制并在 EOF 时半关闭连接，UDP 按客户端维护会话（30 秒空闲超时）。
- **IP 安全策略**：全局 IP/CIDR 白名单（设置后默认拒绝其他来源），支持按来源 IP 顺序匹配规则并转发到不同目标端口。
- **协议路由**：在单监听端口上识别 TCP 应用层协议（SSH、HTTP、TLS/HTTPS、FTP、MySQL、Redis、PostgreSQL、SMTP、RDP、POP3、IMAP、VNC 等），按协议转发到不同目标端口；可与 IP 策略组合（IP + 协议联合命中）。
- **配置方式**：YAML（`.yaml`/`.yml`）、JSON（`.json`）或纯命令行参数；命令行可覆盖配置文件中的同名项并追加规则。
- **跨平台**：`build.cmd` 一键编译 Windows / Linux / macOS 共 6 个目标（含 `linux/arm64`）。

## 能解决的痛点

| 痛点 | ipnat 的解决方式 |
| --- | --- |
| 数据库、SSH、管理端口直接暴露在公网，容易被扫描与暴力破解 | 全局 `allow` 白名单（IP/CIDR）默认拒绝其他来源，连接建立前即拦截并记录日志，不接触后端服务 |
| 防火墙/安全组只允许开放少量端口，内网却有多个服务需要访问 | 单个监听端口通过协议识别自动分流到不同目标端口，减少对外暴露端口数量与端口映射维护成本 |
| 不同来源（办公网、VPN、分支、合作方）需要访问不同后端实例 | `rules` 按来源 IP/CIDR 顺序匹配，支持「IP + 协议」联合命中，无需为每个来源单独起一个转发进程 |
| 同一入口需要承载多种协议，传统转发器只能按端口固定映射 | 非破坏性预读首包识别 SSH / HTTP / TLS / FTP / MySQL 等协议并回放数据，按协议路由到不同端口 |
| 需要同时维护 nginx、HAProxy、iptables 等多套工具，配置分散 | 单个静态二进制、零外部运行依赖，一份 YAML/JSON 或命令行参数即可描述白名单、IP 分流与协议路由 |
| 简单转发脚本在连接关闭后不半关闭对端，导致连接挂起、后端 fd 泄漏 | TCP 双向复制在 EOF 时执行 `CloseWrite`，UDP 会话按空闲超时自动清理 |

## 应用场景

1. **内网服务统一入口 / 内网穿透**：出口防火墙只放行一个端口，按协议把 SSH、HTTP/HTTPS、MySQL、Redis 等流量分发到内网不同主机与端口，同时用 IP 白名单限制来源。
2. **远程运维与跳板前置**：仅允许运维网段访问 SSH，并通过 `protocol: ssh` 规则把不同团队/机房的来源 IP 路由到各自的目标 SSH 端口，避免暴露多台机器。
3. **数据库与管理端口安全访问**：只放行应用服务器或跳板机 IP 访问 MySQL / PostgreSQL / Redis，其他来源直接拒绝，无需修改数据库自身监听与账号策略。
4. **跨网络/混合云分流**：总部、分支机构、云上 VPC 与本地 IDC 之间部署一个转发节点，按来源网段把流量分流到不同环境的目标端口。
5. **开发/测试多环境映射**：同一端口按来源 IP 映射到开发、测试、预发等不同后端；用 YAML 管理多套规则，切换环境只需改配置。
6. **受限网络下的单端口多协议复用**：只允许一个 TCP 端口通过时，在该端口上复用 HTTP、SSH、TLS 等客户端先发数据的协议；FTP、MySQL 等服务端先发横幅的协议可通过 IP 绑定协议或独立监听端口提供。

## 编译

需要 Go 1.20+（本项目使用 `gopkg.in/yaml.v3 v3.0.1`，见 `go.mod`）。

```bash
# Windows 一键编译全部 6 个平台，产物输出到 build/
build.cmd

# 或单独编译当前平台
go build -o ipnat main.go
```

产物命名：`build/ipnat-<os>-<arch>`（Windows 为 `.exe`）：

| 平台 | 文件 |
| --- | --- |
| Windows x64 | `ipnat-windows-amd64.exe` |
| Windows x86 | `ipnat-windows-386.exe` |
| Linux x64 | `ipnat-linux-amd64` |
| Linux ARM64 | `ipnat-linux-arm64` |
| macOS Intel | `ipnat-darwin-amd64` |
| macOS Apple Silicon | `ipnat-darwin-arm64` |

## 快速开始

### 1. 简单端口转发

```bash
ipnat-windows-amd64.exe -listen :8080 -target 192.168.1.10:80
```

### 2. 仅允许指定 IP 访问，并按 IP 分流

```bash
ipnat-windows-amd64.exe -listen :8080 -protocol tcp \
  -allow 192.168.0.0/16,10.0.0.1 \
  -rule "192.168.1.0/24=127.0.0.1:8081" \
  -rule "10.0.0.0/8=127.0.0.1:8082"
```

### 3. 使用 YAML 配置（推荐）

```bash
ipnat-windows-amd64.exe -config policy.yaml
```

`policy.yaml` 示例：

```yaml
listen: ":8080"
protocol: tcp
target: 127.0.0.1:9000            # 默认目标（无策略命中时）
sniff_timeout: 500ms              # 协议识别等待时长，默认 500ms

allow:                            # 全局 IP 白名单；不设置表示允许所有 IP
  - 192.168.0.0/16
  - 10.0.0.1

routes:                           # 应用协议 -> 目标地址（仅 TCP）
  ssh: 127.0.0.1:22
  http: 127.0.0.1:80
  https: 127.0.0.1:443
  ftp: 127.0.0.1:21
  mysql: 127.0.0.1:3306
  redis: 127.0.0.1:6379
  postgres: 127.0.0.1:5432

rules:                            # 按顺序匹配，首条命中生效
  - name: office-ssh
    allow: [192.168.1.0/24]
    protocol: ssh                 # 可选：限定应用协议
    target: 127.0.0.1:2222
  - name: db-client
    allow: [10.0.0.5]
    protocol: mysql
    target: 127.0.0.1:3307
  - name: fallback
    allow: [10.0.0.0/8]
    target: 127.0.0.1:8082
```

JSON 配置字段与 YAML 完全相同，例如 `policy.json`：

```json
{
  "listen": ":8080",
  "protocol": "tcp",
  "target": "127.0.0.1:9000",
  "sniff_timeout": "500ms",
  "allow": ["192.168.0.0/16"],
  "routes": { "ssh": "127.0.0.1:22", "http": "127.0.0.1:80" },
  "rules": [
    { "name": "office", "allow": ["192.168.1.0/24"], "target": "127.0.0.1:8081" }
  ]
}
```

## 配置字段

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `listen` | string | 监听地址，默认 `:8080` |
| `protocol` | string | 传输协议 `tcp` 或 `udp`，默认 `tcp` |
| `target` | string | 默认目标地址 `host:port` |
| `allow` | []string | 全局允许的客户端 IP 或 CIDR；非空时默认拒绝其他 IP |
| `rules` | []object | 有序规则列表；`name` 名称、`allow` 客户端 IP/CIDR（空为任意）、`protocol` 可选应用协议、`target` 目标地址 |
| `routes` | map | 应用协议到目标地址的映射，仅 TCP 生效 |
| `sniff_timeout` | string | 协议识别超时，如 `500ms`、`2s`，默认 `500ms` |

## 策略匹配优先级

单个 TCP 连接按以下顺序决策：

1. **全局 `allow`**：不在白名单内直接拒绝并记录日志。
2. **`rules` 顺序匹配**：同时满足来源 IP 与（若指定）应用协议的第一条规则生效，使用其 `target`。
3. **`routes[协议]`**：按识别出的协议转发到对应目标。
4. **默认 `target`**：未命中任何协议或特定规则时转发到默认目标。
5. 以上均无匹配则拒绝连接。

未配置 `allow`、`rules`、`routes` 时，行为与基础端口转发器一致；不配置 `routes` 且规则不带 `protocol` 时，不会进行协议预读。

## 协议路由说明

**客户端先发数据（可直接识别）**：`ssh`（`SSH-2.0-`）、`http`（HTTP/1.x 请求行、HTTP/2 前言）、`tls`/`https`（ClientHello）、`redis`、`postgres`、`rdp`，以及 SMTP/FTP 的客户端命令。预读的字节会被完整回放给目标，不丢失数据。

**服务端先发横幅**：`ftp`（`220`）、`mysql`（握手包）、`smtp`、`pop3`、`imap`、`vnc`。客户端连接后通常先静默等待服务端横幅，此时代理会：

- 若来源 IP 命中了带 `protocol` 的规则（如 `protocol: ftp` 或 `protocol: mysql`），直接按该协议路由到对应目标；
- 否则尝试向已配置的候选目标探测服务端横幅，匹配后将该目标连接交给客户端并回放横幅。

> **注意**：FTP 与 MySQL 都是「服务端先发横幅」，同一个监听端口上仅靠嗅探无法区分两个静默客户端。如需同时提供这两种服务，建议用带 `protocol` 的 IP 规则为不同来源绑定，或为它们分别启动不同监听端口的实例。协议名称兼容常见别名：`https`→`tls`、`msyql`→`mysql`、`postgresql`→`postgres`。

## 命令行参数

| 参数 | 说明 |
| --- | --- |
| `-config` | 配置文件路径，支持 `.yaml` / `.yml` / `.json` |
| `-listen` | 监听地址，默认 `:8080` |
| `-target` | 默认目标地址 `host:port` |
| `-protocol` | 传输协议 `tcp` / `udp`，默认 `tcp` |
| `-allow` | 允许客户端 IP/CIDR，可逗号分隔或重复传入 |
| `-rule` | 规则 `allow=target` 或 `protocol:allow=target`，`allow` 可用 `*` 表示任意 IP，可重复传入 |
| `-route` | 协议路由 `proto=target`，可重复传入，如 `-route "ssh=127.0.0.1:22"` |
| `-sniff-timeout` | 协议识别超时，如 `500ms`、`2s` |

命令行示例：

```bash
ipnat-windows-amd64.exe -listen :8080 \
  -allow 192.168.0.0/16 \
  -route "ssh=127.0.0.1:22" \
  -route "http=127.0.0.1:80" \
  -route "mysql=127.0.0.1:3306" \
  -rule "ssh:192.168.1.0/24=127.0.0.1:2222"
```

命令行 `-listen` / `-protocol` / `-target` 会覆盖配置文件中的同名项；`-allow` / `-rule` / `-route` 追加到配置文件之后（`rules` 按文件在前、命令在后的顺序匹配）。

## 日志示例

启动时打印监听信息、白名单、全部策略与协议路由；每条连接记录命中的策略名与协议：

```text
Listening on: 127.0.0.1:9600 (tcp)
Global IP allow list: 127.0.0.0/30
Policy [ssh-special]: 127.0.0.3/32 (ssh) -> 127.0.0.1:9608
Protocol route [http] -> 127.0.0.1:9602
New TCP connection [proto:http] http/tcp: 127.0.0.3:64230 -> 127.0.0.1:9602
TCP access denied: 127.0.0.4:64250 (client IP 127.0.0.4 is not in the allow list)
```

UDP 拒绝日志做了 1 秒节流，避免被拒绝的数据包刷满日志。

## 测试

临时端到端测试脚本位于 `.tmp_debug/`（基于本机回环地址 `127.0.0.0/30` 模拟多来源 IP）：

```bash
go build -o build/ipnat-windows-amd64.exe main.go
python .tmp_debug/test_policy.py   # JSON/YAML/YML/CLI 的 IP 策略与分流测试
python .tmp_debug/test_proto.py    # 协议路由、服务端横幅与 IP 绑定测试
```
