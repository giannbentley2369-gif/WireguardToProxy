# WireGuard to Proxy

[![CI](https://github.com/giannbentley2369-gif/WireguardToProxy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/giannbentley2369-gif/WireguardToProxy/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![WireGuard Userspace](https://img.shields.io/badge/wireguard--go-on--demand-88171A?logo=wireguard&logoColor=white)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

An ultra-low-memory, self-hosted single-binary service and WebUI that turns dozens or hundreds of WireGuard `.conf` files into local **SOCKS5 + HTTP** proxies.

Every imported `.conf` gets a permanent authenticated **SOCKS5 + HTTP** listener on a stable port, backed by an **on-demand userspace WireGuard + gVisor** stack that wakes in milliseconds on the first connection and automatically returns to zero-RAM standby when idle.

- **Ultra-low resource usage**: ~10–15 MiB total container RAM when idle across 100+ configured proxies (0.00% idle CPU), ~18–25 MiB with 5–6 concurrently active tunnels, inside a ~20 MB static Alpine image.
- **Userspace only**: no kernel WireGuard, no TUN device, no routing-table or firewall changes, no `NET_ADMIN`.
- **Loopback by default**: the WebUI and every proxy bind `127.0.0.1` unless you set `WGPROXY_LISTEN_HOST` (see [VPS deployment](#vps-deployment)).
- **Upstream-proxy aware**: tunnels can dial through an outer VPN client's SOCKS5 port (`UDP ASSOCIATE`), or directly on a VPS.

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [VPS deployment](#vps-deployment)
- [Architecture](#architecture)
- [Usage](#usage)
- [Configuration reference](#configuration-reference)
- [Data directory and backups](#data-directory-and-backups)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## Features

- **On-Demand (Lazy) Tunnels**: all proxy ports stay bound and ready (`~2 KiB` per port), waking only the specific WireGuard tunnel receiving traffic and releasing its memory back to the OS (`MADV_DONTNEED`) after a configurable idle timeout (default `180s`; `0` keeps all tunnels permanently awake).
- **Zero-Disruption Updates**: adding, editing, testing, or disabling one proxy never restarts or interrupts active connections on other tunnels.
- **Dashboard**: proxy name, stable local port, enable toggle, status (`OK` / `Dead` / `Unknown` + live active/standby tooltip), exit IP, country/city, latency, and last check. Search, filters, sorting, and bulk actions.
- **Import**: `.conf` files, `.zip` archives, or pasted text. Duplicate `(PrivateKey, PeerPublicKey)` pairs are rejected automatically.
- **Ephemeral Health Testing**: **Test** and **Test all** check exit IP and latency over each proxy's real SOCKS5 port and immediately put idle tunnels back into standby once tested (without leaving 100 stacks in RAM), followed by batched `ip-api.com` GeoIP lookup.
- **Direct Bypass Domains**: optional domain list (e.g. `content.googleapis.com`) routed directly without waking or entering the WireGuard tunnel.
- **Export**: download or script `proxies.txt` as `socks5://USER:PASS@HOST:PORT` or `http://…`, filtered by status, country, or selection.

## Quick start

Requirements: Linux with **Docker Engine** and the Compose plugin (`x86_64` or `arm64`).

```bash
git clone https://github.com/giannbentley2369-gif/WireguardToProxy.git
cd WireguardToProxy
mkdir -p data
docker compose up -d --build
```

Open <http://127.0.0.1:8080>, add configs on **Add configs**, then use any proxy:

```bash
curl -x socks5h://wgproxy:PASSWORD@127.0.0.1:20000 https://api.ipify.org
```

The proxy username and password are generated on first start and displayed on the dashboard.
To run directly on a VPS without an outer VPN client, clear **Settings → Upstream proxy → Host** (direct mode).

## VPS deployment

Create a `.env` file next to `docker-compose.yml` (git-ignored), replacing `203.0.113.10` with your server's IP or domain:

```dotenv
# Bind the WebUI and every proxy on all interfaces (default: 127.0.0.1).
WGPROXY_LISTEN_HOST=0.0.0.0
# Address written into exported proxies.txt lines and "Copy URL".
WGPROXY_PUBLIC_HOST=203.0.113.10
# Addresses you open the WebUI with; any other Host header is refused.
WGPROXY_ALLOWED_HOSTS=203.0.113.10,localhost,127.0.0.1
# Optional comma-separated domains bypassed directly on the host.
WGPROXY_DIRECT_DOMAINS=
# WebUI login. Single quotes keep characters such as $ literal.
WGPROXY_WEBUI_USERNAME=admin
WGPROXY_WEBUI_PASSWORD='a long random passphrase'
```

Run `docker compose up -d --build` and open `http://203.0.113.10:8080`.

## Architecture

```
 application ──► LISTEN_HOST:20000   Mixed listener (SOCKS5 CONNECT / UDP ASSOCIATE + HTTP Proxy)
                    │  wakes tunnel on demand (<5 ms); sleeps after idle_timeout (default 180s)
                    │  destination names resolved inside this tunnel (DNS from .conf or fallback)
                    ▼
                 In-process wireguard-go (BatchSize=1) + compact gVisor netstack
                    │  direct UDP socket, or SOCKS5 UDP ASSOCIATE via upstream_host:upstream_port
                    ▼
                 WireGuard peer ──► destination
```

### Why memory stays tiny

1. **Single static Go process**: replaces Python/FastAPI/Uvicorn and multi-shard `sing-box` subprocesses with one compiled Go binary (`embedded` WebUI + SQLite WAL with a 256 KiB page cache + `GOGC=35`).
2. **On-Demand tunnel lifecycle**: idle proxies hold only a lightweight TCP listener (`net.Listener`), allocating zero `wireguard-go` queues, zero `gVisor` NICs, and zero background keepalive timers until a client actually connects. When idle for `idle_timeout` seconds, `stack.Close(); stack.Wait()` deterministically tears down the userspace stack and `debug.FreeOSMemory()` releases pages back to the kernel.
3. **Unbatched custom `conn.Bind` (`BatchSize = 1`)**: avoids `StdNetBind`'s `128 × 64 KiB` (`~8 MiB` per tunnel) UDP GRO/GSO batch buffers while sustaining hundreds of Mbps per active tunnel.

## Usage

### Using the proxies

Every proxy accepts **SOCKS5** (`CONNECT` and `UDP ASSOCIATE`) and **HTTP** (`CONNECT` and plain HTTP requests) on the **same port** with the same credentials. Prefer `socks5h://` in tools like `curl` so host names are resolved inside the tunnel rather than locally.

### Exporting via CLI / scripts

```bash
curl -u "admin:$WGPROXY_WEBUI_PASSWORD" -o proxies.txt "http://127.0.0.1:8080/api/export?country=US&status=ok"
```

## Configuration reference

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `WGPROXY_WEBUI_PORT` | `8080` | WebUI port on `WGPROXY_LISTEN_HOST`. |
| `WGPROXY_LISTEN_HOST` | `127.0.0.1` | Bind IP for the WebUI and all proxy ports (`0.0.0.0` or `::` for all interfaces). |
| `WGPROXY_PUBLIC_HOST` | *(empty)* | Host/IP written into exports and **Copy URL** (overrides Settings). |
| `WGPROXY_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated Host header allowlist for the WebUI. |
| `WGPROXY_DIRECT_DOMAINS` | *(empty)* | Comma-separated domains bypassed directly without entering the tunnel. |
| `WGPROXY_WEBUI_USERNAME` | `admin` | WebUI username when `WGPROXY_WEBUI_PASSWORD` is set. |
| `WGPROXY_WEBUI_PASSWORD` | *(empty)* | WebUI password (8–256 chars). Overrides Settings-page password. |
| `PUID` / `PGID` | `1000` | Unprivileged UID/GID owning `/data` and running `wgproxy`. |
| `WGPROXY_LOG_LEVEL` | `info` | Application log level. |
| `WGPROXY_DATA_DIR` | `/data` | Persistent data directory. |

### Settings (WebUI → Settings)

| Setting | Default | Notes |
| --- | --- | --- |
| Upstream host / port | `127.0.0.1` / `2080` | Empty host = direct mode. |
| Proxy username / password | `wgproxy` / random | Required by every local proxy listener. |
| Public host/IP for export | empty | Overridden by `WGPROXY_PUBLIC_HOST` if set. |
| Port range | `20000`–`20999` | Used for newly imported configs. |
| Bootstrap DNS | `1.1.1.1` (`udp`) | Resolves WireGuard endpoint host names (`udp` or `tcp`). |
| Tunnel DNS fallback | `1.1.1.1` | Used inside tunnels whose `.conf` has no `DNS =`. |
| Direct bypass domains | empty | Comma-separated domains routed directly on the host. |
| On-demand idle timeout | `180` s | Seconds of inactivity before an idle tunnel sleeps (`0` = always awake). |
| Default MTU / keepalive | `1280` / `25` s | MTU acts as ceiling; `0` keepalive disables `PersistentKeepalive`. |
| `GOMEMLIMIT` | `64MiB` | Soft Go runtime memory target; empty disables it. |
| Exit IP URL / timeout / parallel | `https://api.ipify.org` / `15` s / `15` | Used by **Test** and **Test all**. |

## Data directory and backups

```
data/
├── wgproxy.db        SQLite (WAL): configs, port assignments, settings, credentials, test results
└── secret.key        HMAC secret signing WebUI session cookies
```

Existing `wgproxy.db` and `secret.key` files from earlier versions are 100% compatible with zero migration required.

## Security notes

- **Host allowlist & CSRF**: blocks DNS-rebinding attacks; mutating requests require `X-Requested-With: wgproxy` and same-origin `Origin`, enforced alongside a strict `Content-Security-Policy`.
- **Authentication**: `scrypt` password hashes, constant-time comparisons, HMAC-signed `HttpOnly; SameSite=Strict` cookies, HTTP Basic auth support for scripts, and per-client (`/64` for IPv6) sliding-window rate limiting.
- **Container hardening**: drops all Linux capabilities after `entrypoint.sh` sets `/data` ownership (`su-exec`), runs with `read_only: true` and `no-new-privileges: true`.

## Troubleshooting

- **Forgot the WebUI password**: run `docker compose exec wireguard-to-proxy wgproxy reset-ui-password` to clear a password set on the Settings page.
- **"Invalid Host header"**: add the IP or domain you open the WebUI with to `WGPROXY_ALLOWED_HOSTS` in `.env` and run `docker compose up -d`.

## Development

```bash
go vet ./...
CGO_ENABLED=1 go test -v -race ./...
WGPROXY_DATA_DIR=./data go run ./cmd/wgproxy serve
```

```
cmd/wgproxy/          CLI entry point (serve, healthcheck, reset-ui-password)
internal/
├── config/           environment & host-address parsing
├── wgconf/           wg-quick .conf parser & validator
├── db/               SQLite WAL persistence
├── settings/         validated runtime settings
├── ports/            port allocation & conflict repair
├── importer/         .conf / .zip upload & deduplication
├── logs/             rate-limited ring buffer & SSE pub/sub
├── security/         scrypt auth, sessions, CSRF/Host middleware, rate limiter
├── netstack/         on-demand wireguard-go + gVisor stack, custom Bind, SOCKS5/HTTP proxy, supervisor
├── upstream/         upstream SOCKS5 TCP/UDP client, monitor & diagnostics
├── tester/           ephemeral exit-IP/latency checker & batched GeoIP lookup
└── web/              HTTP API, embedded HTML templates & vanilla ES module frontend
```

## License

[MIT](LICENSE)
