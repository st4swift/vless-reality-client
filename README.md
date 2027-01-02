# vless-mac — VLESS + REALITY + Vision CLI Client for macOS

**English** | [中文文档 (README.cn.md)](README.cn.md) | **Version:** `2.2.7`

A lightweight, pure-Go (`CGO_ENABLED=0`) command-line **VLESS + REALITY + XTLS-RPRX-Vision** client for macOS, modeled after the CLI ergonomics and macOS system integration of `shadowsocks-client` for macOS.

## Features

- **VLESS v0 + REALITY + Vision**:
  - `uTLS` (`HelloChrome_Auto`) fingerprint with `X25519MLKEM768` + `X25519` key share compatible with Xray-core v26.9.8+ and `xtls/reality`.
  - REALITY `SessionId` AEAD sealing, Ed25519 HMAC-SHA512 certificate verification, and optional **FIPS 204 ML-DSA-65** post-quantum certificate verification (`mldsa65_verify` / `&pqv=...` URI param, using Go 1.27+ stdlib `crypto/mldsa`).
  - Client-side `xtls-rprx-vision` padding/unpadding, inner TLS 1.3 record sniffing, and raw TCP direct handoff (`conn` buffer draining compatible with Go 1.27+).
- **Local Inbounds**:
  - **Mixed port** (default `127.0.0.1:7890`): auto-detects SOCKS5, HTTP proxy, HTTPS `CONNECT`, and serves dynamic `/proxy.pac`.
  - **SOCKS5 port** (default `127.0.0.1:1080`): supports `CONNECT` (TCP) and `UDP ASSOCIATE` (DNS / UDP forwarding).
- **Rule Router**:
  - Modes: `rule`, `global`, `pac`, `direct`.
  - Rules: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and `FINAL` (`PROXY`, `DIRECT`, `REJECT`).
- **macOS System Proxy**:
  - Automatic `networksetup` configuration (HTTP/HTTPS/SOCKS5 or Auto Proxy PAC URL) with state backup and automatic restoration on exit.
  - Syncs `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `grpc_proxy` into the logged-in user's GUI session via `launchctl` (automatically using `launchctl asuser $SUDO_UID` when launched with `sudo`).
- **macOS Transparent TUN (`--tun`)**:
  - Native `utunN` interface (`198.18.0.1/15`, peer `198.18.0.2`, MTU `1380`) + pure-Go user-space TCP/IP stack (`gvisor/pkg/tcpip`).
  - Embedded Fake-IP DNS server (`198.18.0.2:53`) mapping proxied domains to `198.18.0.0/15`, returning empty `NOERROR` for `AAAA`/`SVCB`/`HTTPS` on proxied domains (preventing domestic DNS leaks and IPv6/QUIC bypass), and recording real IPv4s for `DIRECT` domains.
  - Unified Fake-IP reverse lookup across both `utun` and local Mixed/SOCKS5 inbounds, plus automatic `mDNSResponder` DNS cache flush on TUN start/stop.
  - Rejects proxied QUIC (UDP 443) in TUN mode so browsers and native apps (Chrome, Safari, Gemini App) immediately fall back to HTTP/2 over TCP + Vision.
  - Physical outbound interface binding (`IP_BOUND_IF` / `IPV6_BOUND_IF`), interface-scoped (`-ifscope`) default route on the physical NIC for `DIRECT` traffic, dedicated direct DNS resolver, server-IP bypass routes, DNS backup/restore, and wall-clock sleep/wake self-healing + periodic route-drift watchdog.
- **Daemon & Control CLI**:
  - Unix domain socket (`control.sock`, auto-chowned to `SUDO_UID`/`SUDO_GID`, and `SUDO_USER` home directory auto-detected for `--state-dir`).
  - Full command set: `run`, `start`, `stop`, `status`, `node`, `mode`, `proxy`, `tun`, `launch`, `import`, `test`, `service`.

## Architecture

```text
vless-reality-client/
├── main.go                       # CLI entry point and subcommands
├── Makefile                      # Native macOS build targets
├── configs/
│   └── config.example.json       # Sample multi-node + rules configuration
└── internal/
    ├── config/config.go          # JSON config, vless:// URI parser, defaults
    ├── router/router.go          # Rule engine + dynamic PAC generator
    ├── protocol/
    │   ├── reality.go            # uTLS + REALITY handshake & cert verification
    │   ├── vision.go             # Client-side xtls-rprx-vision state machine
    │   └── vless.go              # VLESS v0 TCP/UDP dialer
    ├── inbound/
    │   ├── socks5.go             # SOCKS5 TCP + UDP ASSOCIATE server
    │   └── mixed.go              # Mixed SOCKS5 / HTTP / CONNECT / /proxy.pac server
    ├── macos/
    │   ├── netif_darwin.go       # Default route detection & IP_BOUND_IF socket control
    │   ├── sysproxy.go           # networksetup + launchctl proxy backup/restore
    │   └── launch.go             # Launch GUI apps with proxy env / Chrome flags
    ├── tun/
    │   ├── fakedns.go            # Embedded Fake-IP DNS server (198.18.0.0/15)
    │   └── utun_darwin.go        # macOS utun + gVisor netstack + ifscope route/DNS manager
    └── daemon/
        ├── daemon.go             # Daemon lifecycle, unified Fake-IP lookup, direct resolver
        └── control.go            # Unix socket JSON-RPC client & server
```

## Build

Requires Go installed on macOS (e.g. `brew install go`):

```bash
cd /Users/st/Downloads/GWF/vless-reality-client
make                 # Native macOS build -> bin/vless-mac
make install         # Build and install -> ~/.local/bin/vless-mac
# make build-arm64   # Apple Silicon (darwin/arm64) -> bin/vless-mac
# make build-amd64   # Intel Mac (darwin/amd64)     -> bin/vless-mac-amd64
```

## Quick Start

### 1. Import a `vless://` link

```bash
./bin/vless-mac import 'vless://<UUID>@<HOST>:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=<PUBLIC_KEY>&sid=<SHORT_ID>&type=tcp#MyServer'
```

By default, `import` writes (or appends a node to) `./config.json` with `0600` permissions (pass `-c ~/.vless-mac/config.json` to write to another path). If the URI includes `&pqv=<MLDSA65_VERIFY>`, `mldsa65_verify` is populated automatically for post-quantum certificate verification (omitting it remains fully backward-compatible).

### 2. Run in System Proxy mode (no `sudo` required)

```bash
# Foreground
./bin/vless-mac run --system-proxy --mode rule

# Or background daemon
./bin/vless-mac start --system-proxy --mode rule
./bin/vless-mac status
./bin/vless-mac test
./bin/vless-mac stop
```

### 3. Run in Transparent TUN mode (`sudo` required)

`vless-mac` automatically resolves `SUDO_USER`'s `~/.vless-mac` state directory and chowns `control.sock` back to your user:

```bash
sudo ./bin/vless-mac start --tun --system-proxy --mode rule

# Subsequent control commands do NOT require sudo:
./bin/vless-mac status
./bin/vless-mac mode global
./bin/vless-mac mode rule
./bin/vless-mac node list
./bin/vless-mac node use bwg
./bin/vless-mac test
./bin/vless-mac stop
```

## CLI Reference

| Command | Description |
| --- | --- |
| `vless-mac import '<vless://...>' [-c path]` | Parse and save a VLESS+REALITY share link into config (default `./config.json`) |
| `vless-mac run [flags]` | Run proxy in foreground (`Ctrl+C` restores system proxy/DNS/routes) |
| `vless-mac start [flags]` | Start background daemon |
| `vless-mac stop` | Gracefully stop daemon and restore network settings |
| `vless-mac status` | Show daemon PID, active node, mode, ports, proxy, and TUN state |
| `vless-mac node list` | List all configured server nodes |
| `vless-mac node use <index\|name>` | Hot-switch active server node without restarting |
| `vless-mac mode <rule\|global\|pac\|direct>` | Hot-switch routing mode |
| `vless-mac proxy <on\|pac\|off>` | Toggle macOS System Proxy (Global HTTP/SOCKS or PAC URL) |
| `vless-mac tun <on\|off>` | Toggle TUN transparent proxy (daemon must run as root) |
| `vless-mac launch <App> [--restart] [--new] [--system-proxy]` | Launch a macOS app with proxy env vars (and Chromium flags if applicable) |
| `vless-mac test [url]` | Test end-to-end connectivity through local mixed proxy |
| `vless-mac service <install\|uninstall>` | Install or remove user LaunchAgent (`~/Library/LaunchAgents`) |
| `vless-mac --version` | Show client version (`2.2.7`) |

### Common Flags (`run` / `start`)

- `-c, --config <path>`: Config file path (default `./config.json` or `~/.vless-mac/config.json`)
- `-u, --uri <vless://...>`: Run directly from a `vless://` URI without a config file
- `--node <index|name>`: Select initial server node by index or name
- `-l, --mixed-port <port>`: Local mixed HTTP/SOCKS5/PAC port (default `7890`)
- `-S, --socks-port <port>`: Standalone SOCKS5 TCP/UDP port (default `1080`)
- `--mode <rule|global|pac|direct>`: Initial routing mode
- `--system-proxy`: Enable macOS HTTP/HTTPS/SOCKS5 system proxy on startup
- `--pac`: Enable macOS Auto Proxy (PAC) on startup
- `--tun`: Enable macOS `utun` transparent proxy on startup (requires `sudo`)
- `--allow-lan`: Listen on `0.0.0.0` / `::` instead of loopback
- `--state-dir <dir>`: Runtime state directory (default `~/.vless-mac`, auto-resolved under `sudo`)
- `-v, --verbose`: Enable debug routing and dial logging

## Safety & Cleanup

- On `SIGINT`, `SIGTERM`, or `vless-mac stop`, the daemon automatically restores:
  - macOS `networksetup` Web Proxy, Secure Web Proxy, SOCKS Proxy, and Auto Proxy URL.
  - `launchctl` environment variables in the desktop user session.
  - System DNS servers, DNS cache, `-ifscope` route, and bypass routes created for TUN mode.
- If the process was force-killed (`kill -9`), you can manually reset DNS with `sudo networksetup -setdnsservers Wi-Fi empty` and disable proxies in **System Settings → Network → Proxies**.

## Dependencies & Maintenance

`vless-mac` compiles into a static single binary (`CGO_ENABLED=0`) with zero external runtime shared libraries. When everything is running smoothly, you do **not** need to chase upstream updates. Follow these targeted maintenance guidelines:

- **Update on demand (e.g., every 6 months or when needed)**:
  - `utls` (`refraction-networking/utls`): update when major Chrome releases change TLS 1.3 fingerprints / post-quantum extensions or when fingerprint issues arise.
  - `x/crypto` & Go toolchain: update when Go publishes high-severity `crypto/tls` or `x/crypto` security advisories (CVEs). When upgrading across major Go versions (e.g., Go 1.28+), run an end-to-end `vless-mac test` to verify `internal/protocol/vision.go` reflection access to `input` / `rawInput` remains compatible.
- **Keep pinned (avoid blind upgrades)**:
  - `gvisor`: does not use stable semver tags and frequently introduces breaking API changes (`go` branch). Keep the pinned version in `go.mod` unless a TUN bug requires updating; **do not** run `go get -u ./...`.
  - `x/sys`: only used for stable macOS BSD/utun socket constants (`AF_SYSTEM`, `IP_BOUND_IF`, `IPV6_BOUND_IF`).

Targeted upgrade example (updates `utls` and `x/crypto` without touching `gvisor`):

```bash
cp bin/vless-mac bin/vless-mac.bak
go get -u github.com/refraction-networking/utls golang.org/x/crypto
make
```
