# pathprobe

[![CI](https://github.com/ArhitektorCode/pathprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/ArhitektorCode/pathprobe/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/ArhitektorCode/pathprobe)](https://github.com/ArhitektorCode/pathprobe/releases)

**English** | [Русский](README_RU.md)

**Single-binary network path, Path MTU, UDP shaping, TLS/16KB cutoff, DNS integrity, and Reality SNI diagnostics CLI written in Go.**

`pathprobe` diagnoses end-to-end transport restrictions in seconds without external dependencies, Docker, or config files. It works both **client-only** (against public endpoints or CIDR ranges) and in **paired mode** (`serve` on your VPS ↔ `check` from your client or entry node).

![pathprobe terminal demo](docs/demo.gif)

---

## Why `pathprobe`?

When a tunnel or network link stalls, drops after a few seconds, or crawls at dial-up speeds, the root cause is usually one of five things:

1. **Path MTU / PMTU blackhole** (PPPoE, LTE, or nested tunnels silently dropping large UDP/TCP packets).
2. **Stateful TLS payload cutoff** (connection succeeds on handshake, then stalls or resets after 16–32 KB or 64 KB).
3. **Time-delayed UDP shaping or blocking** (initial UDP handshake passes, then packets are dropped or throttled after 2–5 seconds).
4. **DNS hijacking / sinkholing** (system resolver returns spoofed or bogon IPs compared to DoH).
5. **Unsuitable or low-quality TLS 1.3 SNI endpoint** (no TLS 1.3, expired certificate, HTTP `5xx`, 16 KB cutoff on the chosen SNI, or lower-ranked endpoints missing `h2` / using cross-host redirects).

`pathprobe` checks all of these from one static binary and prints an actionable verdict (exact WireGuard MTU, TCP MSS, and transport guidance), plus `--json` and GitHub-Flavored Markdown (`--md`) reports.

---

## Installation

### 1. Prebuilt binaries (recommended)

Download the archive for your OS/architecture from [GitHub Releases](https://github.com/ArhitektorCode/pathprobe/releases), extract it, and place `pathprobe` on your `PATH`.

Example for Linux (`amd64`):

```bash
VERSION="0.2.0"
curl -fsSL "https://github.com/ArhitektorCode/pathprobe/releases/download/v${VERSION}/pathprobe_${VERSION}_linux_amd64.tar.gz" \
  | tar -xz pathprobe
chmod +x pathprobe
./pathprobe version
```

### 2. Via `go install` (Go 1.26+)

```bash
go install github.com/ArhitektorCode/pathprobe/cmd/pathprobe@latest
```

### 3. Build from source

```bash
git clone https://github.com/ArhitektorCode/pathprobe.git
cd pathprobe
CGO_ENABLED=0 go build -trimpath -o pathprobe ./cmd/pathprobe
```

Cross-compile a Linux VPS binary from Windows (PowerShell):

```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -trimpath -o pathprobe-linux ./cmd/pathprobe
```

---

## How to Use

### Mode 1: Quick ISP / Local Network Check (`diag`)

Run client-side diagnostics with zero server setup:

```bash
pathprobe diag
pathprobe diag --verbose
pathprobe diag --only tls16k,quic --json
```

What `diag` checks:
- **`tls16k`** — streams 64 KB in 4 KB chunks over HTTPS/TLS with a per-chunk stall watchdog to catch 16–32 KB middlebox cutoffs and post-16 KB speed throttling.
- **`dns`** — compares your system IPv4 resolver against RFC 8484 DNS-over-HTTPS (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) to detect spoofing, bogon injection, `NXDOMAIN` tampering, and shared sinkhole IPs.
- **`quic`** — tests real QUIC / HTTP/3 reachability over `UDP:443`, separating handshake timeouts from post-handshake stream stalls and HTTP errors.

Example output (`pathprobe diag --verbose`):

```text
pathprobe diag  v0.2.0 | 2026-12-22 06:30:06 UTC
------------------------------------------------------------------------------
PROBE   STATUS  TIME    SUMMARY
tls16k  [OK]    6419ms  all 4/4 HTTPS targets transferred 64KB cleanly
dns     [OK]    1879ms  system DNS matches DoH on 5/5 domains
quic    [OK]    1556ms  QUIC/HTTP3 passed on 3/3 targets

Details: tls16k
  TARGET            OUTCOME  TLS/ALPN          BYTES        TTFB    16K/AFTER KB/s  NOTE
  cloudflare-speed  ok       TLS 1.3/http/1.1  65536/65536  1595ms  41007/1380
  jsdelivr-cdn      ok       TLS 1.3/h2        65536/65536  485ms   689/164
  google-cdn        ok       TLS 1.3/h2        65536/65536  620ms   490/279
  hetzner-vps       ok       TLS 1.3/http/1.1  65536/65536  2206ms  98/59

Verdict: Network path looks clean across all executed checks.
  - HTTPS/TLS streams transfer cleanly past the 16-32KB boundary.
  - System DNS responses align with encrypted DoH reference queries.
  - QUIC / HTTP/3 over UDP:443 is reachable without blocking.
```

---

### Mode 2: Reality-Compatible SNI Scanner (`sni`)

Scan domains, IPs, `host:port` pairs, CIDR subnets (such as your VPS `/24`), or a file of targets:

```bash
# Scan specific domains
pathprobe sni www.microsoft.com www.apple.com

# Scan a /24 subnet around your VPS IP and show top 10 ranked candidates
pathprobe sni 203.0.113.0/24 --top 10

# Scan from a file (one domain/IP/CIDR per line, '#' comments supported)
pathprobe sni -f candidates.txt --all --verbose

# Export as Markdown or JSON
pathprobe sni 203.0.113.0/28 --md
pathprobe sni -f candidates.txt --json
```

How `sni` evaluates each target:
1. If given an IP/CIDR, discovers certificate SANs first and then re-verifies the certificate strictly against the chosen SNI hostname.
2. Rejects targets that lack **TLS 1.3**, have an invalid or expiring (`<24h`) certificate chain, return HTTP `5xx` (or no HTTP response), or fail/stall during payload transfer.
3. Streams at least `--min-bytes` (default `32 KB`) from your current network to verify the SNI is **not** subject to a 16–32 KB middlebox cutoff.
4. Ranks passing candidates from `0` to `100` based on **ALPN `h2`** bonus, RTT, payload completion, certificate lifetime, and clean same-host HTTP status (penalizing cross-host redirects).

---

### Mode 3: Paired Client ↔ VPS Path Diagnostics (`serve` & `check`)

This mode measures the **exact network path between your client (or entry node) and your specific VPS** — no Docker, no config files, and automatic shutdown after inactivity.

#### Step 1. Open one port (TCP + UDP) on the VPS

By default `pathprobe serve` listens on **both TCP and UDP port `47900`**. Make sure your VPS firewall / cloud security group allows it while testing:

```bash
# Example for UFW (Debian/Ubuntu)
sudo ufw allow 47900/tcp
sudo ufw allow 47900/udp
```

*(You can remove these rules after testing, or choose any open port via `--listen :PORT`.)*

#### Step 2. Start the temporary agent on the VPS

```bash
./pathprobe serve
```

The agent generates a random one-time authentication token and an ephemeral ECDSA P-256 TLS certificate, then prints a ready-to-copy client command:

```text
pathprobe serve v0.2.0
  Listen (TCP/TLS + UDP): [::]:47900
  Token:                  a8f19c4e72b041d5e91f0c3a6d482b10
  TLS SHA-256 Pin:        219b2ae8351cd30636f695bc2f5bd0dc25eb91b35789cfbefc6ece88ee0e8e33
  Idle auto-shutdown:     10m0s

Run on your client:
  pathprobe check <SERVER_IP>:47900 --token a8f19c4e72b041d5e91f0c3a6d482b10 --pin 219b2ae8351cd30636f695bc2f5bd0dc25eb91b35789cfbefc6ece88ee0e8e33

Press Ctrl+C to stop.
```

#### Step 3. Run `check` from your local machine (or entry server)

Replace `<SERVER_IP>` with your VPS IP or hostname and run the command printed by `serve`:

```bash
pathprobe check 203.0.113.10:47900 \
  --token a8f19c4e72b041d5e91f0c3a6d482b10 \
  --pin 219b2ae8351cd30636f695bc2f5bd0dc25eb91b35789cfbefc6ece88ee0e8e33 \
  --verbose
```

*(You can also pass the token via the `PATHPROBE_TOKEN` environment variable to keep it out of shell history.)*

Example output:

```text
pathprobe check  target 203.0.113.10:47900 | v0.2.0 | 2026-12-22 06:30:09 UTC
------------------------------------------------------------------------------
PROBE       STATUS  TIME     SUMMARY
pmtu        [OK]    24ms     working Path MTU = 1500 bytes (WireGuard MTU <= 1440, TCP MSS <= 1460)
udp         [OK]    13004ms  UDP clean over 12s: 120/120 packets (0.0% loss, avg 34.2ms, p95 39.1ms, jitter 1.4ms)
tcppayload  [OK]    185ms    transferred 256KB over TLS 1.3 cleanly (TTFB 36ms, avg 1680 KB/s)

Details: pmtu
  MTU   UDP PAYLOAD  OUTCOME  RTT
  1200  1172B        ok       34ms
  1500  1472B        ok       35ms

Details: udp (per-window timeline)
  WINDOW  RECV/SENT  LOSS  AVG RTT  P95 RTT  JITTER
  0.0s    10/10      0.0%  34.0ms   38.5ms   1.3ms
  1.0s    10/10      0.0%  34.5ms   39.1ms   1.5ms
  ...

Details: tcppayload
  TARGET              OUTCOME  TLS      PIN       BYTES          TTFB  16K/AFTER KB/s  NOTE
  203.0.113.10:47900  ok       TLS 1.3  verified  262144/262144  36ms  820/1840

Verdict: End-to-end path to VPS looks clean across all executed checks.
  - UDP Path MTU is 1500 bytes (WireGuard MTU 1440, TCP MSS 1460).
  - UDP stream remained stable over the full measurement window.
  - TCP/TLS payload stream completed cleanly without cutoff.

Recommendations:
  * UDP path supports WireGuard/AmneziaWG/Hysteria2; configure WireGuard MTU=1440 and TCP MSS=1460.
```

#### Step 4. How to act on the verdict

| Finding | What it means | Recommended action |
| --- | --- | --- |
| `pmtu`: Path MTU `< 1480` (e.g. `1380`) | PPPoE, mobile carrier, or tunnel overhead reduces path MTU | Set WireGuard `MTU = <suggested_wg_mtu>` (e.g. `1320`) and enable TCP MSS clamping (`--clamp-mss-to-pmtu`). |
| `udp`: Delayed cutoff after 2–5s, `tcppayload`: `[OK]` | Stateful UDP DPI drops sustained UDP flows while TCP passes | Avoid raw WireGuard/QUIC on this hop; use TCP transports (`VLESS+Reality`, `XHTTP`). |
| `udp`: 100% loss | UDP port blocked by ISP or VPS firewall | Verify UDP port is open on the VPS; if still blocked, use TCP-based transports. |
| `tcppayload`: Cutoff in `16-32KB` or `64KB` zone | Direct TLS/TCP to this VPS IP is interrupted mid-stream | Use Reality with a clean SNI from `pathprobe sni`, try split HTTP (`XHTTP`), or test another VPS ASN. |
| All three `[OK]` | Clean end-to-end IP path | WireGuard, AmneziaWG, Hysteria2, and TCP transports will all work reliably with the reported MTU. |

---

### Mode 4: Exporting Reports (`--json` & `--md`)

Every diagnostic command (`diag`, `sni`, `check`) supports structured output:

```bash
# Paste-ready GitHub-Flavored Markdown report for issues / chats
pathprobe check 203.0.113.10:47900 --token "$PATHPROBE_TOKEN" --pin "$PIN" --md > report.md

# Machine-readable JSON for automation or monitoring
pathprobe diag --json | jq '.overall_status, .verdict'
```

*(Note: `--json` and `--md` are mutually exclusive.)*

---

## Command & Flag Reference

### Global Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--json` | `false` | Output structured JSON instead of terminal tables |
| `--md` | `false` | Output GitHub-Flavored Markdown tables |
| `--no-color` | `false` | Disable ANSI colors (also respects `NO_COLOR`) |
| `-v, --verbose` | `false` | Show detailed per-target / per-window tables even for `[OK]` probes |

### `pathprobe diag`

| Flag | Default | Description |
| --- | --- | --- |
| `--only` | `tls16k,dns,quic` | Comma-separated subset of probes to run |
| `--timeout` | `5s` | Per-target connect / request timeout |
| `--chunk-timeout` | `4s` | Per-chunk read stall timeout in `tls16k` |
| `--target-bytes` | `65536` | Payload bytes to stream in `tls16k` |
| `--tls-targets` | built-in list | Custom HTTPS URLs for `tls16k` |
| `--dns-domains` | 5 stable domains | Custom domains for system DNS vs DoH comparison |
| `--doh-url` | `https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query`, `https://9.9.9.9/dns-query` | Custom RFC 8484 DoH endpoint URLs |
| `--quic-targets` | built-in list | Custom HTTPS URLs for QUIC/HTTP3 probe |
| `--sequential` | `false` | Run probes sequentially instead of concurrently |

### `pathprobe sni [target...]`

| Flag | Default | Description |
| --- | --- | --- |
| `-f, --file` | — | File with target domains, IPs, or CIDRs (one per line) |
| `--port` | `443` | Default TCP port when target omits `:port` |
| `--concurrency` | `32` | Maximum concurrent probe workers |
| `--timeout` | `6s` | Per-target connect + TLS handshake timeout |
| `--chunk-timeout` | `3s` | Per-chunk stall timeout during payload check |
| `--min-bytes` | `32768` | Minimum payload bytes streamed to rule out 16 KB cutoff |
| `--max-hosts` | `1024` | Safety cap on expanded CIDR/target hosts |
| `--top` | `10` | Top ranked suitable candidates to show (ignored with `--all`) |
| `--all` | `false` | Display rejected candidates and rejection reasons |

### `pathprobe serve`

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `:47900` | TCP/TLS + UDP listen address (`host:port`) |
| `--token` | random 32-hex | Shared auth token (auto-generated if omitted) |
| `--idle-timeout` | `10m` | Auto-exit after inactivity (`0` disables auto-exit) |
| `--max-payload` | `4194304` (4 MiB) | Maximum allowed `/v1/payload` response size |
| `--max-udp-pps` | `400` | Token-bucket UDP reply rate limit (packets/sec) |

### `pathprobe check <host[:port]>`

| Flag | Default | Description |
| --- | --- | --- |
| `--token` | `$PATHPROBE_TOKEN` | Auth token printed by `pathprobe serve` (required) |
| `--pin` | — | Expected SHA-256 hex TLS certificate fingerprint from `serve` |
| `--port` | `47900` | Default port when target omits `:port` |
| `--only` | `pmtu,udp,tcppayload` | Comma-separated subset of probes to run |
| `--timeout` | `5s` | Connect / TLS handshake timeout |
| `--chunk-timeout` | `4s` | Per-chunk stall timeout for `tcppayload` |
| `--min-mtu` | `1200` | Lower MTU bound for PMTU search (`576..1600`) |
| `--max-mtu` | `1500` | Upper MTU bound for PMTU search (`576..1600`) |
| `--udp-duration` | `12s` | Total duration of time-windowed UDP probe |
| `--udp-interval` | `100ms` | Interval between UDP probe packets |
| `--payload-bytes` | `262144` (256 KB) | Payload bytes to stream in `tcppayload` |
| `--concurrent` | `false` | Run paired probes concurrently (off by default to prevent cross-probe noise) |
| `--skip-preflight` | `false` | Skip fast `/v1/health` auth & pin check before probes |

---

## Comparison with Existing Tools

| Capability | `pathprobe` | `RealiTLScanner` | `iperf3` | `mtr` | Ad-hoc `curl` scripts |
| --- | :---: | :---: | :---: | :---: | :---: |
| Single static binary (Linux/macOS/Windows) | Yes | Yes | Separate pkgs | Separate pkgs | Needs shell/curl |
| Reality SNI scan (TLS 1.3 + H2 + **>32KB cutoff check**) | Yes | Partial (no 16KB check) | No | No | Manual |
| TLS 16–32 KB / 64 KB stall & reset detector | Yes | No | No | No | Partial |
| System DNS vs DoH spoofing/bogon/sinkhole check | Yes | No | No | No | No |
| QUIC / HTTP/3 reachability probe | Yes | No | No | No | Partial |
| Paired DF binary-search Path MTU + WG MTU/MSS | Yes | No | No | No | No |
| Time-windowed UDP delayed-drop & shaping probe | Yes | No | Summary only | ICMP/UDP hops | No |
| Actionable verdict + JSON + Markdown output | Yes | CSV | JSON | Text/JSON | No |

---

## Architecture & Security

```text
cmd/pathprobe/          CLI entrypoints (Cobra: diag, sni, serve, check, version)
internal/
  probe/                Common Probe interface, Result types, concurrent/sequential runner
  agent/                Ephemeral paired server (TCP/TLS + HMAC-authenticated UDP)
  probes/
    tls16k/             Streaming 4 KB-chunk HTTPS/TLS cutoff detector
    dns/                System IPv4 DNS vs RFC 8484 DoH comparator
    quic/               QUIC / HTTP/3 handshake & stream probe (quic-go)
    sni/                Concurrent CIDR/domain TLS 1.3 + H2 + payload SNI scanner
    pmtu/               OS-specific DF socket options (Linux/Windows/macOS) + binary search
    udp/                Per-second windowed UDP loss, p95 RTT, jitter & shaping detector
    tcppayload/         Pinned paired TLS/TCP streaming payload probe
  report/               Cross-probe verdict engine, ANSI-safe tables, JSON & Markdown renderers
```

Security design of `pathprobe serve`:
- **No UDP amplification:** unauthenticated UDP datagrams are silently dropped; authenticated PMTU ACKs are fixed 28 bytes and UDP echoes never exceed the request size, all bounded by a token-bucket rate limiter (`--max-udp-pps`).
- **Authenticated endpoints:** HTTP requests require `X-PathProbe-Token` verified with constant-time SHA-256 comparison; UDP packets carry a truncated HMAC-SHA256 tag.
- **MITM protection via pinning:** `serve` generates an ephemeral ECDSA P-256 certificate and prints its SHA-256 digest (`--pin`), verified strictly inside `VerifyPeerCertificate`.
- **Resource bounds & auto-exit:** HTTP `ReadTimeout`/`WriteTimeout`, concurrency semaphore, payload size cap (`--max-payload`), and automatic shutdown after `--idle-timeout` (default `10m`).

---

## Development & Testing

All unit and end-to-end tests run completely offline using local mock TCP/TLS/HTTP3/UDP servers:

```bash
# Run tests with race detector (Linux/macOS)
go test -race -count=1 ./...

# Run tests on Windows without CGO/gcc
CGO_ENABLED=0 go test -v -count=1 ./...

# Static analysis
go vet ./...
golangci-lint run
```

To record a terminal GIF demo (requires [VHS](https://github.com/charmbracelet/vhs)):

```bash
vhs docs/demo.tape
```

## License

[MIT](LICENSE) — Copyright (c) 2026 ArhitektorCode.
