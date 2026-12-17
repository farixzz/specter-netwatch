# 👻 Specter (NetWatch)

> A cross-platform **network intelligence & defense** console — discover and fingerprint every device, monitor live DNS queries for trackers and suspicious beacons, sync exact DHCP hostnames from your router, audit LAN vulnerabilities, track live bandwidth hogs, send instant intruder push alerts, wake sleeping PCs, enforce access controls, and map your Wi-Fi signal from a single tactical web dashboard.

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-informational?style=flat-square)](https://github.com)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white)](docker-compose.yml)
[![CI](https://img.shields.io/badge/Tests-45%20Passing-brightgreen?style=flat-square)](.github/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

---

## ✨ Features at a Glance

| Feature | Description |
|---|---|
| 📡 **ARP Network Scanner** | Discovers every device on your LAN (IP, MAC, hostname, vendor) via Scapy |
| 🏷️ **5-Signal Device Fingerprinting** | Classifies devices with icons (📱 Phones, 📺 TVs, 🖥️ PCs, 🍎 Macs, 🌐 Routers, 🖨️ Printers, 🎮 Consoles) using OUI, hostname regex, ICMP TTL, mDNS services, and TCP port signatures |
| 💡 **Smart Name Suggestions** | Multi-protocol name discovery (mDNS, NetBIOS, UDP SSDP/UPnP, DHCP leases, router HTTP titles) + 1-click suggested aliases persisted in SQLite |
| 🛡️ **Security Audit & Health Score** | 1-click LAN vulnerability scanner scoring your network **0–100 (A+ to F)** with a score-over-time trend chart, actionable **Block / Port Scan** buttons, and Markdown report export |
| 📈 **Live Bandwidth Monitor** | Real-time per-device download/upload speeds (`KB/s`, `MB/s`), 60-second dual-line throughput chart, relative share bars, and `🔥 TOP HOG` detection |
| 🌐 **DNS Query & Connection Monitor** | Real-time port-53 DNS query sniffer with SSE streaming, clickable filter cards (**Total**, **Unique Domains**, **Trackers / Telemetry**, **Suspicious / Flagged**), high-entropy beacon heuristics, and CSV export |
| 🔌 **Authenticated Router Integration** | Self-service adapters for **OpenWrt (ubus)**, **MikroTik (RouterOS v7 REST)**, **Ubiquiti UniFi / UDM**, and **AdGuard Home / Generic JSON** using your own admin credentials to sync exact DHCP hostnames and optional native router-level MAC blocking |
| 🚨 **Intruder Push Alerts** | Mark devices as **🛡️ Trusted** vs. **⚠️ Unknown** and fire instant **Discord, Telegram, or ntfy.sh** push notifications when an unrecognized MAC joins your Wi-Fi |
| ⚡ **Wake-on-LAN & Ping Latency** | 1-click UDP Magic Packet wake (`netwatch wake` or dashboard `⚡`) + color-coded live RTT latency pills (`ms`) |
| 🔒 **Device Blocking & Scheduling** | Cut IPv4 (ARP) + IPv6 (NDP) traffic via detached background daemons, timed pauses, and recurring schedules (including overnight bedtime windows) |
| 🌡️ **Wi-Fi Signal Heatmap** | Sketch or upload a floor plan, walk room-to-room recording live Wi-Fi signal strength, and export as PNG |
| 🗺️ **Network Topology & Tools** | Interactive canvas topology map, TCP port scanner, visual traceroute, and per-device sighting timeline |
| 🔐 **Built-In API Security** | Safe `127.0.0.1` default binding, optional `--token` / `NETWATCH_API_TOKEN` authentication, and restricted CORS |

---

## 🖼️ Screenshots

### Dashboard
![Specter Dashboard](docs/dashboard.png)

> Real-time stats, security health score, recent activity feed, live SSE event stream, and device management.

### Wi-Fi Signal Heatmap
![Specter Heatmap](docs/heatmap.png)

> Draw your floor plan with the built-in wall-sketch tool, walk room-to-room recording exact Wi-Fi signal strength, and export as a full PNG coverage map.

---

## 🚀 Quick Start

### 1. Prerequisites

| OS | Requirement |
|---|---|
| **Windows** | Install [Npcap](https://npcap.com/#download) (check *"Install Npcap in WinPcap API-compatible mode"*). Run PowerShell as **Administrator** for scan, block, monitor, and bandwidth capture. |
| **Linux** | Raw sockets (`sudo`). Optionally `sudo apt install traceroute`. |
| **macOS** | Run with `sudo` (BPF devices are built-in). |

### 2. Install

```bash
git clone https://github.com/farixzz/specter-netwatch.git
cd specter-netwatch
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### 3. Launch the Web Dashboard

```bash
# Local-only mode (safe default: 127.0.0.1:5000)
python run_web.py

# Linux / macOS (with raw socket privileges)
sudo python run_web.py

# Expose on your LAN with API token protection
python run_web.py --host 0.0.0.0 --port 5000 --token your-secret-token
```

Open **http://localhost:5000** in your browser.

### 4. Or Run with Docker Compose (Linux / Raspberry Pi)

```bash
NETWATCH_API_TOKEN=your-secret-token docker compose up -d --build
```

> Host networking (`network_mode: host`) with `NET_ADMIN` + `NET_RAW` is pre-configured in [`docker-compose.yml`](docker-compose.yml) so ARP scanning, mDNS, SSDP, Wake-on-LAN, and bandwidth capture work directly on your physical LAN.

---

## 🔐 Security & Authentication

By default, Specter binds to **`127.0.0.1:5000`** so other devices on your Wi-Fi cannot access or trigger blocks. When exposing the dashboard to your LAN (`--host 0.0.0.0`), enable API token protection:

| Option / Env Var | Default | Purpose |
|---|---|---|
| `--host` / `NETWATCH_HOST` | `127.0.0.1` | Bind address (`0.0.0.0` for LAN access) |
| `--port` / `NETWATCH_PORT` | `5000` | HTTP server port |
| `--token` / `NETWATCH_API_TOKEN` | *(disabled)* | Protects all `/api/*` endpoints (`X-API-Token`, `Authorization: Bearer`, or `?token=` for SSE) |
| `NETWATCH_CORS_ORIGINS` | `localhost` / `127.0.0.1` | Comma-separated allowed CORS origins |

When a token is enabled, the web dashboard automatically prompts with an unlock modal and stores the token in `localStorage`.

---

## 🚨 Intruder Push Alerts Setup

1. Click **`🚨 Alerts`** in the top-right bar of the dashboard.
2. Enable **Push Alerts** and configure one or more channels:
   - **Discord:** Paste a channel Webhook URL.
   - **Telegram:** Paste your Bot Token (from `@BotFather`) and Chat ID.
   - **ntfy.sh (easiest, no account needed):** Enter any private topic name (e.g. `my-home-wifi-9421`) and subscribe to it in the free ntfy mobile app.
3. Click **🧪 Send Test Alert** → **💾 Save Settings**.
4. In the **Devices** tab, click **`⚠️ Unknown`** on your own devices to mark them **`🛡️ Trusted`**.
5. Start **Live Monitor** — any unrecognized device joining your Wi-Fi triggers an instant push notification.

---

## 🖥️ CLI Usage

Both `specter` and `netwatch` commands are installed via `pip install -e .`:

```bash
# Discover all devices on your LAN (ARP + fingerprinting)
sudo netwatch scan

# List every device ever seen (from SQLite history)
netwatch hosts

# Wake a sleeping PC/NAS via Wake-on-LAN (by MAC or known IP)
netwatch wake AA:BB:CC:DD:EE:FF

# Port scan a device
netwatch ports 192.168.1.42 --ports 1-1024

# Traceroute
netwatch traceroute 8.8.8.8

# Block a device indefinitely (IPv4 ARP + IPv6 NDP)
sudo netwatch block 192.168.1.42

# Pause internet for 30 minutes, then auto-restore
sudo netwatch pause 192.168.1.42 --minutes 30

# Unblock a device immediately
sudo netwatch unblock 192.168.1.42

# See all currently active blocks
netwatch blocks

# Watch the network live and alert on new/leaving devices
sudo netwatch monitor --interval 30

# Full sighting history for a specific device
netwatch timeline 192.168.1.42
```

---

## 🔬 How Blocking Works

```
  Target Device                  Specter                     Router
       │                            │                          │
       │◄── "Router is at MY MAC" ──│                          │
       │                            │◄── "Target is at MY MAC"─┤
       │                            │                          │
       │──── sends all traffic ────►│  (drops it, no forward)  │
       │                            │                          │
       │◄── ARP/NDP heal packets ───│─────────────────────────►│
```

Specter runs a **detached background daemon per blocked device** (tracked in `~/.netwatch_blocks/`) handling both **IPv4 ARP** and **IPv6 NDP** poisoning. Blocks survive terminal closures, and caches are automatically healed on unblock.

> ⚠️ **Legal Notice:** Only use on networks you own or have explicit permission to manage.

---

## 🏗️ Architecture

```
netwatch/
├── api.py          # Flask REST API, SSE streams, token auth & schedule watcher
├── scanner.py      # ARP discovery (Scapy) + parallel fingerprinting + alias lookup
├── fingerprint.py  # 5-signal OS/device classifier + smart name suggestions
├── audit.py        # Non-destructive LAN vulnerability auditor & 0–100 health score
├── bandwidth.py    # Live Scapy packet-byte counter, 60s history & top-hog detector
├── dns_monitor.py  # Real-time DNS query capture, tracker/beacon classifier & SSE ring buffer
├── router_api.py   # Authenticated OpenWrt, MikroTik, UniFi & Generic JSON DHCP/MAC adapters
├── alerts.py       # Zero-dependency Discord, Telegram & ntfy.sh push dispatcher
├── blocker.py      # Detached block/pause/unblock orchestrator with stale-PID & router tracking
├── daemon.py       # Background network access control worker process
├── monitor.py      # Continuous LAN diff & CLI monitor
├── db.py           # SQLite storage in WAL mode (sightings, actions, aliases, schedules, audits, trust, settings)
├── utils.py        # mDNS, NetBIOS, UDP SSDP/UPnP, DHCP leases, WoL & ping latency
├── portscan.py     # Concurrent TCP connect port scanner & interactive hardening guides
├── traceroute.py   # Cross-platform traceroute (tracert / traceroute)
├── vendor.py       # OUI MAC-to-vendor lookup (offline + cached online)
└── cli.py          # Command-line interface (`specter` / `netwatch`)

web/
├── index.html      # Single-page tactical console shell (11 panels)
├── style.css       # Tactical cyber-command dark theme (Vanilla CSS)
└── app.js          # Full SPA: SSE, DNS sniffer, router sync, audit sparkline, bandwidth chart, heatmap, topology

tests/              # 45 automated unit tests (db, api, auth, schedules, audit, bandwidth, DNS, router, blocker, WoL, alerts)
Dockerfile          # Container image for Linux / Raspberry Pi
docker-compose.yml  # One-command host-network deployment
run_web.py          # Dashboard launcher with CLI flags (--host, --port, --token)
```

---

## 🧪 Running Tests

```bash
python -m unittest discover -s tests -v
```

CI automatically runs syntax checks and the full test suite on every push via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## 💾 Data Storage & Extending

- **SQLite database:** `~/.netwatch.db` (WAL mode — sightings, actions, custom aliases, schedules, persisted audit history, trusted devices, router config, and alert settings)
- **Active block state:** `~/.netwatch_blocks/*.json`
- **Router integration:** Click **`ROUTER`** in the top bar to connect your own OpenWrt, MikroTik, UniFi, or AdGuard Home endpoint, or extend `RouterClient` in `netwatch/router_api.py`.

---

## 📄 License

MIT — see [LICENSE](LICENSE).

<p align="center">
  Built for network defenders, homelabbers, parents, and security researchers. 🛡️
</p>
