# vless-mac — macOS 命令行 VLESS + REALITY + Vision 客户端

[English](README.md) | **中文文档** | **版本：** `2.2.7`

基于纯 Go（`CGO_ENABLED=0`）编写的 macOS 命令行 **VLESS + REALITY + XTLS-RPRX-Vision** 客户端，对标 `shadowsocks-client` for macOS 的命令行交互体验与系统级网络集成（支持系统代理、PAC、Transparent TUN + Fake-IP DNS、后台守护进程与热切换）。

## 核心功能

- **VLESS v0 + REALITY + Vision 协议栈**：
  - 使用 `uTLS`（`HelloChrome_Auto`）构造 TLS 指纹，原生支持 `X25519MLKEM768` + `X25519` 密钥交换，完整兼容 Xray-core v26.9.8+ 与 `xtls/reality` 服务端。
  - 完整实现 REALITY `SessionId` AEAD 封装、Ed25519 HMAC-SHA512 服务端证书校验，以及可选 **FIPS 204 ML-DSA-65** 后量子证书验签（支持 `mldsa65_verify` 配置与 `vless://` 中的 `&pqv=...` 参数，基于 Go 1.27+ 标准库 `crypto/mldsa`）。
  - 客户端 `xtls-rprx-vision` 流控状态机（填充/解填充、内层 TLS 1.3 嗅探、直通 raw TCP 切换，并兼容 Go 1.27+ 的 `rawInput` 内存布局）。
- **本地双入口代理**：
  - **Mixed 混合端口**（默认 `127.0.0.1:7890`）：自动识别 SOCKS5、HTTP 代理、HTTPS `CONNECT`，并内置动态 `/proxy.pac` 服务。
  - **独立 SOCKS5 端口**（默认 `127.0.0.1:1080`）：支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。
- **规则分流引擎**：
  - 支持 `rule`（规则）、`global`（全局）、`pac`、`direct`（直连）四种模式。
  - 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`FINAL`（`PROXY` / `DIRECT` / `REJECT`）。
- **macOS 系统代理集成**：
  - 自动通过 `networksetup` 配置 HTTP / HTTPS / SOCKS5 或 PAC 自动代理，退出时自动按备份完整还原。
  - 通过 `launchctl` 同步 GUI 环境变量（`sudo` 运行时自动通过 `launchctl asuser $SUDO_UID` 写入当前桌面用户会话）。
- **macOS 透明代理 TUN 模式（`--tun`）**：
  - 创建原生 `utunN` 虚拟网卡（本端 `198.18.0.1/15`，对端 `198.18.0.2`，MTU `1380`），内置纯 Go 用户态 TCP/IP 协议栈（`gvisor/pkg/tcpip`）。
  - 内置 Fake-IP DNS（系统 DNS 指向对端 `198.18.0.2:53`）：代理域名分配 `198.18.0.0/15` 且对 `AAAA`/`SVCB`/`HTTPS` 返回空 `NOERROR` 防止 DNS 泄露与 IPv6/QUIC 旁路；`DIRECT` 域名直连解析并记录真实 IPv4 映射。
  - `utun` 与本地 Mixed/SOCKS5 入口统一共享 Fake-IP 反查还原真实域名，并在 TUN 启停时自动刷新 macOS `mDNSResponder` 缓存。
  - 对代理目标自动拒绝 UDP 443（QUIC），让 Chrome、Safari、Gemini App 等毫秒级回退到更稳定的 HTTP/2 over TCP + Vision。
  - 出站连接自动绑定物理网卡（`IP_BOUND_IF` / `IPV6_BOUND_IF`）并在物理网卡添加 `-ifscope` 默认路由，配合独立 `DIRECT` DNS 解析器，确保国内直连不环路；内置基于墙上时钟的休眠唤醒自愈与路由漂移定时巡检。
- **守护进程与 Unix Socket 控制面**：
  - 即使以 `sudo` 启动 TUN，也会自动识别 `SUDO_USER` 的 `~/.vless-mac` 目录并将 `control.sock` 属主改回当前用户，后续 `status` / `mode` / `node` / `stop` 均无需 `sudo`。

## 目录结构

```text
vless-reality-client/
├── main.go                       # CLI 入口与全部子命令
├── Makefile                      # macOS 本机编译规则
├── configs/
│   └── config.example.json       # 多节点 + 分流规则配置示例
└── internal/
    ├── config/config.go          # JSON 配置加载、vless:// 分享链接解析
    ├── router/router.go          # 分流规则引擎与动态 PAC 生成器
    ├── protocol/
    │   ├── reality.go            # uTLS + REALITY 握手与证书验签
    │   ├── vision.go             # 客户端 xtls-rprx-vision 流控状态机
    │   └── vless.go              # VLESS v0 TCP/UDP 拨号器
    ├── inbound/
    │   ├── socks5.go             # SOCKS5 TCP + UDP ASSOCIATE 服务
    │   └── mixed.go              # Mixed SOCKS5 / HTTP / CONNECT / /proxy.pac 服务
    ├── macos/
    │   ├── netif_darwin.go       # 默认出口网卡探测与 IP_BOUND_IF 绑定
    │   ├── sysproxy.go           # networksetup + launchctl 代理备份与恢复
    │   └── launch.go             # 带代理环境变量/Chromium 参数启动 macOS 应用
    ├── tun/
    │   ├── fakedns.go            # 内置 Fake-IP DNS 服务（198.18.0.0/15）
    │   └── utun_darwin.go        # macOS utun + gVisor 协议栈 + ifscope 路由/DNS 管理
    └── daemon/
        ├── daemon.go             # 守护进程生命周期、统一 Fake-IP 反查与直连解析器
        └── control.go            # Unix Socket JSON-RPC 控制端与服务端
```

## 编译方式

在 macOS 本机终端直接编译（需已安装 Go，例如 `brew install go`）：

```bash
cd /Users/st/Downloads/GWF/vless-reality-client
make                 # 本机原生编译 -> bin/vless-mac
make install         # 编译并安装到 ~/.local/bin/vless-mac
# make build-arm64   # Apple Silicon (darwin/arm64) -> bin/vless-mac
# make build-amd64   # Intel Mac (darwin/amd64)     -> bin/vless-mac-amd64
```

## 快速上手

### 1. 导入 `vless://` 分享链接

直接导入服务端生成的分享链接：

```bash
./bin/vless-mac import 'vless://<UUID>@<VPS_IP>:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=<PUBLIC_KEY>&sid=<SHORT_ID>&type=tcp#MyServer'
```

默认写入当前目录的 `./config.json`（权限 `0600`），如需写入指定路径可加 `-c ~/.vless-mac/config.json`；如文件已存在则追加节点。若链接带有可选的 `&pqv=<MLDSA65_VERIFY>` 参数，会自动写入 `mldsa65_verify` 启用后量子验签（不带则向后兼容）。

### 2. 系统代理模式（无需 `sudo`）

```bash
# 前台运行（Ctrl+C 自动还原系统代理）
./bin/vless-mac run --system-proxy --mode rule

# 或后台守护运行
./bin/vless-mac start --system-proxy --mode rule
./bin/vless-mac status
./bin/vless-mac test
./bin/vless-mac stop
```

### 3. 透明代理 TUN 模式（需要 `sudo`）

`sudo` 启动时会自动定位到当前用户的 `~/.vless-mac` 状态目录并将控制套接字权限交还给当前用户，无需手动传 `--state-dir`：

```bash
sudo ./bin/vless-mac start --tun --system-proxy --mode rule

# 后续控制命令均无需 sudo：
./bin/vless-mac status
./bin/vless-mac mode global
./bin/vless-mac mode rule
./bin/vless-mac node list
./bin/vless-mac node use bwg
./bin/vless-mac test
./bin/vless-mac stop
```

## 常用命令速查

| 命令 | 说明 |
| --- | --- |
| `vless-mac import '<vless://...>' [-c 路径]` | 解析并导入 VLESS + REALITY 链接到配置（默认 `./config.json`） |
| `vless-mac run [参数]` | 前台运行（按 `Ctrl+C` 优雅退出并还原代理/DNS/路由） |
| `vless-mac start [参数]` | 后台守护模式启动 |
| `vless-mac stop` | 停止后台守护进程并还原网络配置 |
| `vless-mac status` | 查看 PID、当前节点、分流模式、端口、系统代理与 TUN 状态 |
| `vless-mac node list` | 列出所有已配置节点 |
| `vless-mac node use <序号\|名称>` | 不断开进程热切换节点 |
| `vless-mac mode <rule\|global\|pac\|direct>` | 实时热切换分流模式 |
| `vless-mac proxy <on\|pac\|off>` | 开启全局系统代理、PAC 代理或关闭系统代理 |
| `vless-mac tun <on\|off>` | 运行时开关 TUN（需守护进程以 root 启动） |
| `vless-mac launch <App> [--restart] [--new] [--system-proxy]` | 注入代理环境变量启动指定 macOS 应用（Chromium 系自动附加代理参数） |
| `vless-mac test [url]` | 通过本地混合代理测试端到端连通性与延迟 |
| `vless-mac service <install\|uninstall>` | 安装或卸载用户级 LaunchAgent 开机自启 |
| `vless-mac --version` | 查看客户端版本号（`2.2.7`） |

### 常用启动参数（`run` / `start`）

- `-c, --config <路径>`：指定配置文件路径（默认 `./config.json` 或 `~/.vless-mac/config.json`）
- `-u, --uri <vless://...>`：免配置文件直接通过分享链接启动
- `--node <序号|名称>`：启动时指定初始激活节点
- `-l, --mixed-port <端口>`：本地混合 HTTP/SOCKS5/PAC 端口（默认 `7890`）
- `-S, --socks-port <端口>`：独立 SOCKS5 TCP/UDP 端口（默认 `1080`）
- `--mode <rule|global|pac|direct>`：初始分流模式
- `--system-proxy`：启动时开启 macOS 全局 HTTP/HTTPS/SOCKS5 系统代理
- `--pac`：启动时开启 macOS PAC 自动代理
- `--tun`：启动时开启 macOS `utun` 透明代理（需 `sudo`）
- `--allow-lan`：监听 `0.0.0.0` / `::` 允许局域网设备共享代理
- `--state-dir <目录>`：指定状态目录（默认 `~/.vless-mac`，`sudo` 下自动识别原用户目录）
- `-v, --verbose`：输出路由与拨号调试日志

## 安全与异常恢复

- 正常退出（`Ctrl+C`、`SIGTERM` 或 `vless-mac stop`）时会自动恢复：
  - `networksetup` 的 Web / Secure Web / SOCKS / PAC 系统代理状态；
  - 桌面用户会话中的 `launchctl` 代理环境变量；
  - TUN 模式接管的系统 DNS、DNS 缓存、`-ifscope` 路由与主机旁路路由。
- 若进程被强制 `kill -9`，可手动执行以下清理：
  - 重置 DNS：`sudo networksetup -setdnsservers Wi-Fi empty`
  - 在「系统设置 → 网络 → 代理」中关闭残留代理开关。

## 依赖与维护升级建议

`vless-mac` 为纯静态单文件编译产物（`CGO_ENABLED=0`），运行时不依赖外部动态库。平时稳定运行期间**无需追新**，按以下优先级按需维护即可：

- **按需跟进（约半年关注一次，或遇到异常/安全通告时升级）**：
  - `utls`（`refraction-networking/utls`）：Chrome 大版本变更 TLS 1.3 指纹/后量子扩展，或遇到指纹识别异常时更新。
  - `x/crypto` 与 Go 编译器本身：Go 官方发布 `crypto/tls` 或 `x/crypto` 高危安全漏洞（CVE）时升级重编；跨 Go 大版本（如 Go 1.28+）升级后，请执行端到端测试验证 `internal/protocol/vision.go` 对 `input` / `rawInput` 反射读取是否兼容。
- **建议锁定版本（没问题不要随便升）**：
  - `gvisor`：无稳定语义化版本且内部 API 变动频繁，只要 TUN 模式正常请保持 `go.mod` 中锁定版本，**切勿执行 `go get -u ./...`**。
  - `x/sys`：仅用到稳定的 macOS BSD/utun 系统调用接口，通常无需单独升级。

定向升级示例（只升 `utls` 与密码库，不动 `gvisor`）：

```bash
cp bin/vless-mac bin/vless-mac.bak
go get -u github.com/refraction-networking/utls golang.org/x/crypto
make
```
