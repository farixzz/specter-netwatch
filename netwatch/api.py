"""
Flask REST API + Server-Sent Events backend for the Specter dashboard.

Start via:
    python run_web.py              (recommended — opens browser automatically)
    python -m netwatch.api         (headless)

All privileged endpoints (scan, block, pause, unblock, monitor) return HTTP 403
when the server is not running as Administrator / root.
"""
import hmac
import json
import os
import queue
import re
import subprocess
import threading
from datetime import datetime
from typing import List, Optional

from flask import Flask, Response, jsonify, request, send_from_directory
from flask_cors import CORS

from . import alerts, audit, bandwidth, blocker, db, dns_monitor, fingerprint as fp_mod, portscan, router_api, scanner, traceroute, utils

# ---------------------------------------------------------------------------
# App setup & security hardening
# ---------------------------------------------------------------------------
_WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web")

app = Flask("specter", static_folder=_WEB_DIR, static_url_path="")

_raw_cors = os.environ.get("NETWATCH_CORS_ORIGINS", "").strip()
_cors_origins = (
    [o.strip() for o in _raw_cors.split(",") if o.strip()]
    if _raw_cors
    else [r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"]
)
CORS(app, resources={r"/api/*": {"origins": _cors_origins}})


def set_api_token(token: Optional[str]) -> None:
    """Configure an API token required for all /api/* requests (None disables)."""
    clean = (token or "").strip()
    app.config["API_TOKEN"] = clean or None


def get_api_token() -> Optional[str]:
    """Return the active API token from app.config or NETWATCH_API_TOKEN env."""
    if "API_TOKEN" in app.config:
        return app.config["API_TOKEN"]
    env_tok = os.environ.get("NETWATCH_API_TOKEN", "").strip()
    return env_tok or None


def _extract_request_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    header_tok = request.headers.get("X-API-Token", "").strip()
    if header_tok:
        return header_tok
    return request.args.get("token", "").strip()


@app.before_request
def _auth_guard():
    if request.method == "OPTIONS":
        return None
    if not request.path.startswith("/api/"):
        return None
    if request.path == "/api/auth/status":
        return None
    expected = get_api_token()
    if not expected:
        return None
    provided = _extract_request_token()
    if not provided or not hmac.compare_digest(provided, expected):
        return jsonify({
            "ok": False,
            "error": "Unauthorized — valid API token required.",
            "auth_required": True,
        }), 401
    return None


@app.route("/api/auth/status")
def api_auth_status():
    expected = get_api_token()
    if not expected:
        return _ok({"auth_required": False, "authenticated": True})
    provided = _extract_request_token()
    authed = bool(provided and hmac.compare_digest(provided, expected))
    return _ok({"auth_required": True, "authenticated": authed})

# ---------------------------------------------------------------------------
# Monitor state (shared across threads)
# ---------------------------------------------------------------------------
_monitor_thread: Optional[threading.Thread] = None
_monitor_stop = threading.Event()
_monitor_clients: List[queue.Queue] = []
_monitor_lock = threading.Lock()


def _broadcast(event_type: str, data: dict) -> None:
    """Push an SSE message to all connected monitor clients."""
    msg = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
    with _monitor_lock:
        dead = []
        for q in _monitor_clients:
            try:
                q.put_nowait(msg)
            except queue.Full:
                dead.append(q)
        for q in dead:
            _monitor_clients.remove(q)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _ok(data=None, **kwargs):
    payload = {"ok": True}
    if data is not None:
        payload["data"] = data
    payload.update(kwargs)
    return jsonify(payload)


def _err(msg: str, code: int = 400):
    return jsonify({"ok": False, "error": msg}), code


def _admin_check(feature: str):
    """Return an error response if not running elevated, else None."""
    if not utils.is_admin():
        hint = (
            "Re-run the server in an elevated (Run as Administrator) terminal."
            if utils.is_windows()
            else "Re-run the server with sudo."
        )
        print(f"\n[!] Rejected request for '{feature}': Server is NOT running as Administrator.\n    {hint}\n")
        return _err(
            f"'{feature}' needs raw socket / ARP access. {hint}", 403
        )
    return None


def _resolve(identifier: str):
    """Resolve a CLI-style target (IP or MAC) to (ip, mac)."""
    if ":" in identifier or (
        "-" in identifier and len(identifier) == 17
    ):
        mac = identifier.replace("-", ":").lower()
        for row in db.known_devices():
            if row[0].lower() == mac:
                return row[1], mac
        raise ValueError(
            f"Unknown MAC '{mac}'. Run a scan first so netwatch knows its IP."
        )
    else:
        ip = identifier
        mac = blocker.get_mac_for_ip(ip)
        if not mac:
            raise ValueError(
                f"Couldn't resolve a MAC for {ip}. Is the device online?"
            )
        return ip, mac


# ---------------------------------------------------------------------------
# Static — serve the SPA
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory(_WEB_DIR, "index.html")


# ---------------------------------------------------------------------------
# GET /api/status
# ---------------------------------------------------------------------------
@app.route("/api/status")
def api_status():
    hosts = db.known_devices()
    blocks = blocker.list_active_blocks()
    # A device is "online" if it responds to ping or is in the ARP cache
    all_ips = [row[1] for row in hosts]
    live_ips = utils.get_live_ips(all_ips)
    online_count = sum(1 for row in hosts if row[1] in live_ips)
    return _ok({
        "local_ip":      utils.get_local_ip(),
        "gateway":       utils.get_default_gateway(),
        "subnet":        utils.get_subnet_cidr(),
        "known_count":   len(hosts),
        "online_count":  online_count,
        "active_blocks": len(blocks),
        "is_admin":      utils.is_admin(),
        "platform":      "windows" if utils.is_windows() else "unix",
        "server_time":   datetime.now().isoformat(),
        "monitor_running": bool(
            _monitor_thread and _monitor_thread.is_alive()
        ),
        "security_score": audit.get_latest_audit().score if audit.get_latest_audit() else None,
        "security_grade": audit.get_latest_audit().grade if audit.get_latest_audit() else None,
        "security_status": audit.get_latest_audit().status if audit.get_latest_audit() else None,
    })



# ---------------------------------------------------------------------------
# GET /api/diagnose  — checks all prerequisites for blocking
# ---------------------------------------------------------------------------
@app.route("/api/diagnose")
def api_diagnose():
    import glob, os
    report = {}

    # 1. Admin
    report["is_admin"] = utils.is_admin()

    # 2. Scapy + Npcap
    try:
        from scapy.all import conf as scapy_conf, get_if_hwaddr
        report["scapy_ok"] = True
        try:
            iface = scapy_conf.iface
            mac   = get_if_hwaddr(iface)
            report["scapy_iface"] = str(iface)
            report["scapy_mac"]   = str(mac)
        except Exception as e:
            report["scapy_iface_error"] = str(e)
    except Exception as e:
        report["scapy_ok"]    = False
        report["scapy_error"] = str(e)

    # 3. Gateway
    gw = utils.get_default_gateway()
    report["gateway"] = gw or "NOT FOUND"

    # 4. IP routing (Windows forwarding defeats the block)
    if utils.is_windows():
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters")
            val, _ = winreg.QueryValueEx(key, "IPEnableRouter")
            report["ip_routing_enabled"] = bool(val)
        except Exception:
            report["ip_routing_enabled"] = "unknown"

    # 5. Daemon log tail (last 20 lines)
    log_dir = os.path.expanduser("~/.netwatch_blocks")
    logs = glob.glob(os.path.join(log_dir, "*_daemon.log"))
    if logs:
        latest = max(logs, key=os.path.getmtime)
        try:
            with open(latest) as f:
                lines = f.readlines()
            report["daemon_log_file"] = latest
            report["daemon_log_tail"] = "".join(lines[-20:])
        except Exception as e:
            report["daemon_log_error"] = str(e)
    else:
        report["daemon_log_tail"] = "No daemon log found — block may not have been attempted yet."

    return _ok(report)


# ---------------------------------------------------------------------------
# POST /api/scan
# ---------------------------------------------------------------------------
@app.route("/api/scan", methods=["POST"])
def api_scan():
    err = _admin_check("scan")
    if err:
        return err
    body = request.get_json(silent=True) or {}
    cidr          = body.get("cidr") or None
    timeout       = int(body.get("timeout", 3))
    resolve_names = bool(body.get("resolve_names", True))
    online_vendor = bool(body.get("online_vendor", False))
    try:
        devices = scanner.arp_scan(
            cidr=cidr, timeout=timeout,
            resolve_names=resolve_names, online_vendor=online_vendor,
        )
    except Exception as exc:
        return _err(str(exc))

    result = []
    aliases = db.get_aliases()
    for d in devices:
        db.record_sighting(d.ip, d.mac, d.hostname, d.vendor_name,
                           d.device_type, d.os_hint)
        custom_name = aliases.get(d.mac.lower(), "")
        display_name = custom_name or d.hostname or ""
        suggested = (
            d.suggested_name or
            fp_mod.suggest_name(d.vendor_name, d.device_type, d.os_hint, d.is_gateway)
        ) if not display_name else ""

        result.append({
            "ip":             d.ip,
            "mac":            d.mac,
            "hostname":       display_name,
            "custom_name":    custom_name,
            "suggested_name": suggested,
            "vendor":         d.vendor_name or "",
            "is_gateway":     d.is_gateway,
            "device_type":    d.device_type or fp_mod.TYPE_UNKNOWN,
            "os_hint":        d.os_hint or "",
            "icon":           d.device_icon or fp_mod.ICONS.get(
                                  d.device_type or fp_mod.TYPE_UNKNOWN,
                                  fp_mod.ICONS[fp_mod.TYPE_UNKNOWN]
                              ),
        })
    return _ok(result)


# ---------------------------------------------------------------------------
# GET /api/wifi/signal
# ---------------------------------------------------------------------------
@app.route("/api/wifi/signal")
def api_wifi_signal():
    """Fetch current Wi-Fi signal strength across Windows, Linux, and macOS."""
    try:
        if utils.is_windows():
            out = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                text=True,
                errors="ignore",
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.MULTILINE)
            signal = re.search(r"^\s*Signal\s*:\s*(\d+)%", out, re.MULTILINE)
            if signal:
                return _ok({
                    "ssid": ssid.group(1).strip() if ssid else "Unknown",
                    "signal": int(signal.group(1)),
                })
            return _err("No active Wi-Fi connection found.", 404)

        # Linux: try nmcli first, then /proc/net/wireless
        if os.path.exists("/proc/net/wireless") or os.name == "posix":
            try:
                out = subprocess.check_output(
                    ["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL", "dev", "wifi"],
                    text=True, errors="ignore", stderr=subprocess.DEVNULL,
                )
                for line in out.splitlines():
                    if line.startswith("yes:"):
                        parts = line.split(":")
                        if len(parts) >= 3 and parts[-1].isdigit():
                            return _ok({
                                "ssid": ":".join(parts[1:-1]) or "Wi-Fi",
                                "signal": max(0, min(100, int(parts[-1]))),
                            })
            except Exception:
                pass

            if os.path.exists("/proc/net/wireless"):
                with open("/proc/net/wireless", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                for line in lines[2:]:
                    cols = line.split()
                    if len(cols) >= 3:
                        qual = float(cols[2].rstrip("."))
                        pct = int(round(min(100.0, max(0.0, (qual / 70.0) * 100.0))))
                        return _ok({"ssid": cols[0].rstrip(":"), "signal": pct})

        return _err("No active Wi-Fi interface detected on this host.", 404)
    except Exception as exc:
        return _err(f"Failed to check Wi-Fi: {str(exc)}", 500)


# ---------------------------------------------------------------------------
# GET /api/hosts
# ---------------------------------------------------------------------------
@app.route("/api/hosts")
def api_hosts():
    rows = db.known_devices()
    all_ips = [row[1] for row in rows]
    live_ips = utils.get_live_ips(all_ips)
    gateway  = utils.get_default_gateway()
    aliases  = db.get_aliases()
    trusted_macs = db.get_trusted_macs()
    latencies = utils.measure_latencies(list(live_ips), timeout=0.6) if live_ips else {}

    result = []
    for mac, ip, host, vendor, last_seen, device_type, os_hint in rows:
        is_gw = bool(gateway and ip == gateway)
        cname = aliases.get(mac.lower(), "")
        display_name = cname or host or ""
        sug = fp_mod.suggest_name(vendor, device_type, os_hint, is_gw) if not display_name else ""

        result.append({
            "mac":            mac,
            "ip":             ip,
            "hostname":       display_name,
            "custom_name":    cname,
            "suggested_name": sug,
            "vendor":         vendor or "",
            "last_seen":      last_seen,
            "online":         bool(ip in live_ips),
            "latency_ms":     latencies.get(ip),
            "trusted":        bool(is_gw or mac.lower() in trusted_macs),
            "is_gateway":     is_gw,
            "device_type":    device_type or fp_mod.TYPE_UNKNOWN,
            "os_hint":        os_hint or "",
            "icon":           fp_mod.ICONS.get(
                                  device_type or fp_mod.TYPE_UNKNOWN,
                                  fp_mod.ICONS[fp_mod.TYPE_UNKNOWN]
                              ),
        })
    return _ok(result)


# ---------------------------------------------------------------------------
# POST /api/wol  — send Wake-on-LAN magic packet
# ---------------------------------------------------------------------------
@app.route("/api/wol", methods=["POST"])
def api_wol():
    body      = request.get_json(silent=True) or {}
    mac       = body.get("mac", "").strip()
    ip        = body.get("ip", "").strip()
    broadcast = body.get("broadcast", "255.255.255.255").strip() or "255.255.255.255"
    try:
        port = int(body.get("port", 9))
    except (TypeError, ValueError):
        return _err("'port' must be an integer")

    if not mac:
        return _err("'mac' is required")
    try:
        norm_mac = utils.send_wol(mac, broadcast=broadcast, port=port)
    except ValueError as exc:
        return _err(str(exc), 400)
    except Exception as exc:
        return _err(f"Failed to send Wake-on-LAN packet: {exc}", 500)

    db.record_action(norm_mac, "wol", ip, note=f"broadcast={broadcast}:{port} via-web")
    return _ok({"mac": norm_mac, "broadcast": broadcast, "port": port, "sent": True})


# ---------------------------------------------------------------------------
# POST /api/ping  — measure single-host ping latency (ms)
# ---------------------------------------------------------------------------
@app.route("/api/ping", methods=["POST"])
def api_ping():
    body = request.get_json(silent=True) or {}
    ip   = body.get("ip", "").strip()
    if not ip:
        return _err("'ip' is required")
    ms = utils.ping_latency_ms(ip, timeout=0.8)
    return _ok({"ip": ip, "reachable": ms is not None, "latency_ms": ms})


# ---------------------------------------------------------------------------
# POST /api/resolve  — re-resolve a device's hostname using all methods
# ---------------------------------------------------------------------------
@app.route("/api/resolve", methods=["POST"])
def api_resolve():
    body = request.get_json(silent=True) or {}
    ip   = body.get("ip", "").strip()
    mac  = body.get("mac", "").strip()
    if not ip:
        return _err("'ip' is required")

    # Run all 4 resolution methods (may take a few seconds)
    hostname = utils.resolve_hostname(ip)

    # Persist to DB if we found something
    if hostname and mac:
        db.update_hostname(mac, hostname)

    return _ok({"ip": ip, "mac": mac, "hostname": hostname or ""})


# ---------------------------------------------------------------------------
# POST /api/fingerprint  — re-fingerprint a device on demand
# ---------------------------------------------------------------------------
@app.route("/api/fingerprint", methods=["POST"])
def api_fingerprint():
    body     = request.get_json(silent=True) or {}
    ip       = body.get("ip",  "").strip()
    mac      = body.get("mac", "").strip().lower()
    hostname = body.get("hostname", "").strip()
    vendor   = body.get("vendor",   "").strip()
    if not ip:
        return _err("'ip' is required")

    try:
        fp = fp_mod.fingerprint(ip, mac, hostname, vendor)
    except Exception as exc:
        return _err(str(exc))

    # Persist result
    if mac:
        db.update_fingerprint(mac, fp.device_type, fp.os_hint)

    return _ok({
        "ip":          ip,
        "mac":         mac,
        "device_type": fp.device_type,
        "os_hint":     fp.os_hint,
        "confidence":  fp.confidence,
        "icon":        fp.icon,
        "label":       fp.label,
    })


# ---------------------------------------------------------------------------
# GET /api/audit  — retrieve latest or run audit
# POST /api/audit — run fresh security audit
# ---------------------------------------------------------------------------
@app.route("/api/audit", methods=["GET", "POST"])
def api_audit():
    force_run = (request.method == "POST") or (request.args.get("force") == "1")
    latest = audit.get_latest_audit()

    if force_run or latest is None:
        try:
            report = audit.run_security_audit(timeout=0.4)
            return _ok(report.to_dict())
        except Exception as exc:
            return _err(f"Audit failed: {str(exc)}", 500)

    return _ok(latest.to_dict())


# ---------------------------------------------------------------------------
# GET /api/audit/history?limit=20  — recent audit score history
# ---------------------------------------------------------------------------
@app.route("/api/audit/history")
def api_audit_history():
    try:
        limit = max(1, min(100, int(request.args.get("limit", 20))))
    except ValueError:
        limit = 20
    return _ok(db.list_audits(limit=limit))


# ---------------------------------------------------------------------------
# POST /api/ports
# ---------------------------------------------------------------------------

@app.route("/api/ports", methods=["POST"])
def api_ports():
    body   = request.get_json(silent=True) or {}
    target = body.get("target", "").strip()
    if not target:
        return _err("'target' is required")
    ports_spec = body.get("ports") or None
    timeout    = float(body.get("timeout", 0.5))
    ports      = portscan.parse_port_range(ports_spec) if ports_spec else None
    try:
        open_ports = portscan.scan_ports(target, ports=ports, timeout=timeout)
    except Exception as exc:
        return _err(str(exc))
    return _ok([portscan.get_port_info(p, s) for p, s in open_ports.items()])


# ---------------------------------------------------------------------------
# POST /api/traceroute
# ---------------------------------------------------------------------------
@app.route("/api/traceroute", methods=["POST"])
def api_traceroute():
    body     = request.get_json(silent=True) or {}
    target   = body.get("target", "").strip()
    if not target:
        return _err("'target' is required")
    max_hops = int(body.get("max_hops", 30))
    try:
        hops = traceroute.traceroute(target, max_hops=max_hops)
    except RuntimeError as exc:
        return _err(str(exc))
    return _ok([{"hop": h, "ip": ip, "rtt": rtt} for h, ip, rtt in hops])


# ---------------------------------------------------------------------------
# POST /api/block
# ---------------------------------------------------------------------------
@app.route("/api/block", methods=["POST"])
def api_block():
    body   = request.get_json(silent=True) or {}
    target = body.get("target", "").strip()
    if not target:
        return _err("'target' is required")

    rt_cfg = db.get_router_settings(include_password=True)
    use_router = bool(rt_cfg.get("enabled") and rt_cfg.get("prefer_router_block"))

    if not use_router:
        err = _admin_check("block")
        if err:
            return err

    try:
        ip, mac = _resolve(target)
        gateway = utils.get_default_gateway()
        if gateway and ip == gateway:
            return _err(
                f"Cannot block {ip} — that is your router/gateway. "
                "Choose a client device instead.", 400
            )
        if use_router:
            client = _build_router_from_cfg(rt_cfg)
            if client.supports_block:
                client.login()
                client.block_mac(mac)
                blocker.record_router_block(ip, mac)
                db.record_action(mac, "block", ip, note=f"router={client.name} via-web")
                return _ok({"ip": ip, "mac": mac, "pid": None, "method": "router", "type": "block"})

        err = _admin_check("block")
        if err:
            return err
        pid = blocker.start_block(ip, mac, duration=None)
        db.record_action(mac, "block", ip, note=f"pid={pid} via-web")
    except Exception as exc:
        return _err(str(exc))
    return _ok({"ip": ip, "mac": mac, "pid": pid, "method": "local", "type": "block"})


# ---------------------------------------------------------------------------
# POST /api/pause
# ---------------------------------------------------------------------------
@app.route("/api/pause", methods=["POST"])
def api_pause():
    err = _admin_check("pause")
    if err:
        return err
    body    = request.get_json(silent=True) or {}
    target  = body.get("target", "").strip()
    minutes = float(body.get("minutes", 15))
    if not target:
        return _err("'target' is required")
    try:
        ip, mac = _resolve(target)
        pid     = blocker.start_block(ip, mac, duration=minutes * 60)
        db.record_action(mac, "pause", ip,
                         note=f"minutes={minutes} pid={pid} via-web")
    except Exception as exc:
        return _err(str(exc))
    return _ok({"ip": ip, "mac": mac, "pid": pid,
                "type": "pause", "minutes": minutes})


# ---------------------------------------------------------------------------
# POST /api/rename
# ---------------------------------------------------------------------------
@app.route("/api/rename", methods=["POST"])
def api_rename():
    body = request.get_json(silent=True) or {}
    mac = body.get("mac", "").strip().lower()
    name = body.get("name", "").strip()
    if not mac:
        return _err("'mac' is required")
    try:
        db.set_alias(mac, name)
    except Exception as exc:
        return _err(str(exc))
    return _ok({"mac": mac, "name": name})


# ---------------------------------------------------------------------------
# POST /api/unblock
# ---------------------------------------------------------------------------
@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    body   = request.get_json(silent=True) or {}
    target = body.get("target", "").strip()
    if not target:
        return _err("'target' is required")

    rt_cfg = db.get_router_settings(include_password=True)
    use_router = bool(rt_cfg.get("enabled") and rt_cfg.get("prefer_router_block"))

    if not use_router:
        err = _admin_check("unblock")
        if err:
            return err

    try:
        ip, mac = _resolve(target)
        stopped = False
        if use_router:
            try:
                client = _build_router_from_cfg(rt_cfg)
                if client.supports_block:
                    client.login()
                    client.unblock_mac(mac)
                    stopped = True
            except Exception:
                pass
        local_stopped = blocker.stop_block(mac)
        stopped = stopped or local_stopped
        if stopped:
            db.record_action(mac, "unblock", ip, note="via-web")
    except Exception as exc:
        return _err(str(exc))
    return _ok({"ip": ip, "mac": mac, "was_blocked": stopped})


# ---------------------------------------------------------------------------
# GET /api/blocks
# ---------------------------------------------------------------------------
@app.route("/api/blocks")
def api_blocks():
    return _ok(blocker.list_active_blocks())


# ---------------------------------------------------------------------------
# GET /api/timeline?target=&limit=
# ---------------------------------------------------------------------------
@app.route("/api/timeline")
def api_timeline():
    target = request.args.get("target", "").strip()
    limit  = int(request.args.get("limit", 100))
    if not target:
        return _err("'target' query param is required")
    rows = db.timeline_for(target, limit=limit)
    return _ok([
        {"ts": ts, "ip": ip, "mac": mac, "hostname": host or ""}
        for ts, ip, mac, host in rows
    ])


# ---------------------------------------------------------------------------
# GET /api/actions?limit=
# ---------------------------------------------------------------------------
@app.route("/api/actions")
def api_actions():
    limit = int(request.args.get("limit", 50))
    rows  = db.recent_actions(limit=limit)
    return _ok([
        {"ts": ts, "mac": mac, "ip": ip or "",
         "action": action, "note": note or ""}
        for ts, mac, ip, action, note in rows
    ])


# ---------------------------------------------------------------------------
# Monitor — background loop
# ---------------------------------------------------------------------------
def _monitor_loop(interval: int, cidr: Optional[str],
                  resolve_names: bool, online_vendor: bool,
                  scan_timeout: int) -> None:
    _broadcast("status", {"running": True,
                           "message": "Monitor started"})
    known_macs_ever = {row[0].lower() for row in db.known_devices()}
    previously_online: set = set()

    while not _monitor_stop.is_set():
        try:
            devices = scanner.arp_scan(
                cidr=cidr, timeout=scan_timeout,
                resolve_names=resolve_names, online_vendor=online_vendor,
            )
        except Exception as exc:
            _broadcast("error", {"message": f"Scan error: {exc}"})
            _monitor_stop.wait(interval)
            continue

        current     = {d.mac.lower(): d for d in devices}
        current_set = set(current)
        joined      = current_set - previously_online
        left        = previously_online - current_set

        for mac in sorted(joined):
            d      = current[mac]
            is_new = mac not in known_macs_ever
            is_trusted = bool(d.is_gateway or db.is_trusted(mac))
            db.record_sighting(
                d.ip, d.mac, d.hostname, d.vendor_name,
                d.device_type, d.os_hint,
            )
            if is_new:
                known_macs_ever.add(mac)
            label = d.hostname or d.vendor_name or "unknown"
            _broadcast("device_joined", {
                "ip":      d.ip,
                "mac":     d.mac,
                "label":   label,
                "vendor":  d.vendor_name or "",
                "is_new":  is_new,
                "trusted": is_trusted,
                "ts":      datetime.now().isoformat(),
            })
            alerts.notify_device_joined(
                ip=d.ip,
                mac=d.mac,
                label=label,
                vendor=d.vendor_name or "",
                device_type=d.device_type or "",
                is_new=is_new,
                is_trusted=is_trusted,
            )

        for mac in sorted(left):
            _broadcast("device_left", {
                "mac": mac,
                "ts":  datetime.now().isoformat(),
            })

        _broadcast("heartbeat", {
            "online_count": len(current_set),
            "ts":           datetime.now().isoformat(),
        })

        previously_online = current_set
        _monitor_stop.wait(interval)

    _broadcast("status", {"running": False, "message": "Monitor stopped"})


# ---------------------------------------------------------------------------
# GET /api/monitor/stream  — SSE
# ---------------------------------------------------------------------------
@app.route("/api/monitor/stream")
def api_monitor_stream():
    q: queue.Queue = queue.Queue(maxsize=200)
    with _monitor_lock:
        _monitor_clients.append(q)

    def generate():
        yield f"event: connected\ndata: {json.dumps({'ok': True})}\n\n"
        try:
            while True:
                try:
                    msg = q.get(timeout=25)
                    yield msg
                except queue.Empty:
                    yield ": ping\n\n"   # keep-alive
        except GeneratorExit:
            pass
        finally:
            with _monitor_lock:
                try:
                    _monitor_clients.remove(q)
                except ValueError:
                    pass

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":    "no-cache",
            "X-Accel-Buffering": "no",
            "Connection":       "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# POST /api/monitor/start
# ---------------------------------------------------------------------------
@app.route("/api/monitor/start", methods=["POST"])
def api_monitor_start():
    global _monitor_thread
    err = _admin_check("monitor")
    if err:
        return err
    if _monitor_thread and _monitor_thread.is_alive():
        return _err("Monitor is already running", 409)

    body          = request.get_json(silent=True) or {}
    interval      = int(body.get("interval", 30))
    cidr          = body.get("cidr") or None
    resolve_names = bool(body.get("resolve_names", True))
    online_vendor = bool(body.get("online_vendor", False))
    scan_timeout  = int(body.get("scan_timeout", 3))

    _monitor_stop.clear()
    _monitor_thread = threading.Thread(
        target=_monitor_loop,
        args=(interval, cidr, resolve_names, online_vendor, scan_timeout),
        daemon=True,
    )
    _monitor_thread.start()
    return _ok({"started": True, "interval": interval})


# ---------------------------------------------------------------------------
# POST /api/monitor/stop
# ---------------------------------------------------------------------------
@app.route("/api/monitor/stop", methods=["POST"])
def api_monitor_stop():
    global _monitor_thread
    if not (_monitor_thread and _monitor_thread.is_alive()):
        return _err("Monitor is not running", 409)
    _monitor_stop.set()
    _monitor_thread.join(timeout=5)
    return _ok({"stopped": True})


# ---------------------------------------------------------------------------
# GET /api/monitor/status
# ---------------------------------------------------------------------------
@app.route("/api/monitor/status")
def api_monitor_status():
    running = bool(_monitor_thread and _monitor_thread.is_alive())
    return _ok({"running": running})


# ---------------------------------------------------------------------------
# Schedule Watcher (background thread)
# ---------------------------------------------------------------------------
import json as _json
import time as _time

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def is_schedule_active(days: List[int], start_time: str, end_time: str,
                       now: Optional[datetime] = None) -> bool:
    """Return True if `now` falls inside the schedule window.

    Handles both same-day windows (e.g. 09:00 -> 17:00) and overnight
    wrap-around windows (e.g. 22:00 -> 07:00) where the early-morning portion
    belongs to the previous day's schedule entry.
    """
    if not days or start_time == end_time:
        return False
    now = now or datetime.now()
    current_day  = now.weekday()          # 0=Mon … 6=Sun
    current_time = now.strftime("%H:%M")

    if start_time < end_time:
        return current_day in days and start_time <= current_time < end_time

    # Overnight window (e.g. 22:00 -> 07:00)
    prev_day = (current_day - 1) % 7
    if current_time >= start_time:
        return current_day in days
    if current_time < end_time:
        return prev_day in days
    return False


def _schedule_watcher():
    """Run every 60 s. Enforce block schedules by calling blocker start/stop."""
    import json as _j
    _currently_enforced: set = set()   # schedule IDs that are actively blocking

    while True:
        try:
            now = datetime.now()

            for s in db.list_schedules():
                if not s["enabled"]:
                    if s["id"] in _currently_enforced:
                        blocker.stop_block(s["mac"])
                        _currently_enforced.discard(s["id"])
                    continue

                days = _j.loads(s["days"])
                in_window = is_schedule_active(days, s["start_time"], s["end_time"], now)

                if in_window and s["id"] not in _currently_enforced:
                    try:
                        blocker.start_block(s["ip"], s["mac"], duration=None)
                        db.record_action(s["mac"], "block", s["ip"],
                                         note=f"schedule-id={s['id']}")
                        _currently_enforced.add(s["id"])
                    except Exception:
                        pass

                elif not in_window and s["id"] in _currently_enforced:
                    blocker.stop_block(s["mac"])
                    db.record_action(s["mac"], "unblock", s["ip"],
                                     note=f"schedule-end-id={s['id']}")
                    _currently_enforced.discard(s["id"])

        except Exception:
            pass

        _time.sleep(60)


# Start schedule watcher in background
_sched_watcher = threading.Thread(target=_schedule_watcher, daemon=True)
_sched_watcher.start()


# ---------------------------------------------------------------------------
# GET /api/schedules
# ---------------------------------------------------------------------------
@app.route("/api/schedules")
def api_schedules_list():
    return _ok(db.list_schedules())


# ---------------------------------------------------------------------------
# POST /api/schedules
# ---------------------------------------------------------------------------
@app.route("/api/schedules", methods=["POST"])
def api_schedules_create():
    body  = request.get_json(silent=True) or {}
    mac   = body.get("mac", "").strip().lower()
    ip    = body.get("ip", "").strip()
    label = body.get("label", "").strip()
    days  = body.get("days", [0, 1, 2, 3, 4, 5, 6])
    start = body.get("start_time", "").strip()
    end   = body.get("end_time", "").strip()
    if not mac or not ip or not start or not end:
        return _err("mac, ip, start_time, end_time are required")
    if not _TIME_RE.match(start) or not _TIME_RE.match(end):
        return _err("start_time and end_time must be in HH:MM (24-hour) format")
    if start == end:
        return _err("start_time and end_time cannot be identical")
    if not isinstance(days, list) or not all(isinstance(d, int) and 0 <= d <= 6 for d in days):
        return _err("days must be a list of integers 0 (Mon) through 6 (Sun)")
    sid = db.create_schedule(mac, ip, label, json.dumps(days), start, end)
    return _ok({"id": sid})


# ---------------------------------------------------------------------------
# DELETE /api/schedules/<id>
# ---------------------------------------------------------------------------
@app.route("/api/schedules/<int:sid>", methods=["DELETE"])
def api_schedules_delete(sid):
    db.delete_schedule(sid)
    return _ok({"deleted": sid})


# ---------------------------------------------------------------------------
# PATCH /api/schedules/<id>/toggle
# ---------------------------------------------------------------------------
@app.route("/api/schedules/<int:sid>/toggle", methods=["PATCH"])
def api_schedules_toggle(sid):
    body    = request.get_json(silent=True) or {}
    enabled = bool(body.get("enabled", True))
    db.toggle_schedule(sid, enabled)
    return _ok({"id": sid, "enabled": enabled})


# ---------------------------------------------------------------------------
# Live Bandwidth Monitor — REST + SSE
# ---------------------------------------------------------------------------
@app.route("/api/bandwidth/status")
def api_bandwidth_status():
    return _ok(bandwidth.monitor.status())


@app.route("/api/bandwidth/start", methods=["POST"])
def api_bandwidth_start():
    err = _admin_check("bandwidth")
    if err:
        return err
    body = request.get_json(silent=True) or {}
    promisc = bool(body.get("promisc", True))
    iface = body.get("iface") or None
    try:
        res = bandwidth.monitor.start(promisc=promisc, iface=iface)
        if res.get("already_running"):
            return _err("Bandwidth monitor is already running", 409)
        return _ok(res)
    except Exception as exc:
        return _err(f"Failed to start bandwidth monitor: {exc}", 500)


@app.route("/api/bandwidth/stop", methods=["POST"])
def api_bandwidth_stop():
    res = bandwidth.monitor.stop()
    return _ok(res)


@app.route("/api/bandwidth/reset", methods=["POST"])
def api_bandwidth_reset():
    bandwidth.monitor.reset()
    return _ok({"reset": True})


@app.route("/api/bandwidth/stream")
def api_bandwidth_stream():
    q = bandwidth.monitor.subscribe()

    def generate():
        yield f"event: bandwidth\ndata: {json.dumps(bandwidth.monitor.status())}\n\n"
        try:
            while True:
                try:
                    msg = q.get(timeout=20)
                    yield msg
                except queue.Empty:
                    yield ": ping\n\n"
        except GeneratorExit:
            pass
        finally:
            bandwidth.monitor.unsubscribe(q)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":     "no-cache",
            "X-Accel-Buffering": "no",
            "Connection":        "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# POST /api/trust  — mark a device as Trusted or Unknown
# ---------------------------------------------------------------------------
@app.route("/api/trust", methods=["POST"])
def api_trust():
    body    = request.get_json(silent=True) or {}
    mac     = body.get("mac", "").strip().lower()
    trusted = bool(body.get("trusted", True))
    ip      = body.get("ip", "").strip()
    if not mac:
        return _err("'mac' is required")
    db.set_trusted(mac, trusted)
    db.record_action(mac, "trust" if trusted else "untrust", ip, note="via-web")
    return _ok({"mac": mac, "trusted": trusted})


# ---------------------------------------------------------------------------
# GET / POST /api/alerts/settings  &  POST /api/alerts/test
# ---------------------------------------------------------------------------
@app.route("/api/alerts/settings", methods=["GET", "POST"])
def api_alert_settings():
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        saved = db.save_alert_settings(body)
        return _ok(saved)
    return _ok(db.get_alert_settings())


@app.route("/api/alerts/test", methods=["POST"])
def api_alerts_test():
    body = request.get_json(silent=True) or None
    cfg = db.save_alert_settings(body) if body else db.get_alert_settings()
    res = alerts.dispatch_alert(
        title="✅ Specter Alert Test",
        message="Your intruder & new-device push notifications are working!",
        fields={
            "Host": utils.get_local_ip() or "localhost",
            "Gateway": utils.get_default_gateway() or "—",
        },
        is_test=True,
        settings=cfg,
    )
    return _ok(res)


# ---------------------------------------------------------------------------
# Live DNS Query & Connection Monitor — REST + SSE
# ---------------------------------------------------------------------------
@app.route("/api/dns/status")
def api_dns_status():
    return _ok(dns_monitor.monitor.status())


@app.route("/api/dns/start", methods=["POST"])
def api_dns_start():
    err = _admin_check("dns_monitor")
    if err:
        return err
    body = request.get_json(silent=True) or {}
    promisc = bool(body.get("promisc", True))
    iface = body.get("iface") or None
    try:
        res = dns_monitor.monitor.start(promisc=promisc, iface=iface)
        if res.get("already_running"):
            return _err("DNS monitor is already running", 409)
        return _ok(res)
    except Exception as exc:
        return _err(f"Failed to start DNS monitor: {exc}", 500)


@app.route("/api/dns/stop", methods=["POST"])
def api_dns_stop():
    return _ok(dns_monitor.monitor.stop())


@app.route("/api/dns/reset", methods=["POST"])
def api_dns_reset():
    dns_monitor.monitor.reset()
    return _ok({"reset": True})


@app.route("/api/dns/stream")
def api_dns_stream():
    q = dns_monitor.monitor.subscribe()

    def generate():
        yield f"event: dns_snapshot\ndata: {json.dumps(dns_monitor.monitor.status())}\n\n"
        try:
            while True:
                try:
                    msg = q.get(timeout=20)
                    yield msg
                except queue.Empty:
                    yield ": ping\n\n"
        except GeneratorExit:
            pass
        finally:
            dns_monitor.monitor.unsubscribe(q)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":     "no-cache",
            "X-Accel-Buffering": "no",
            "Connection":        "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# Authenticated Router Plugin — Settings, Test & DHCP Lease Sync
# ---------------------------------------------------------------------------
def _build_router_from_cfg(cfg: dict) -> router_api.RouterClient:
    host = (cfg.get("host") or utils.get_default_gateway() or "").strip()
    if not host:
        raise ValueError("Router host/IP is required")
    return router_api.get_router(
        cfg.get("driver", "openwrt"),
        host=host,
        username=cfg.get("username", ""),
        password=cfg.get("password", ""),
        verify_ssl=bool(cfg.get("verify_ssl", False)),
        endpoint=cfg.get("endpoint", ""),
    )


@app.route("/api/router/settings", methods=["GET", "POST"])
def api_router_settings():
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        saved = db.save_router_settings(body)
        return _ok({
            **saved,
            "drivers": router_api.list_drivers(),
            "default_gateway": utils.get_default_gateway() or "",
        })
    cfg = db.get_router_settings(include_password=False)
    return _ok({
        **cfg,
        "drivers": router_api.list_drivers(),
        "default_gateway": utils.get_default_gateway() or "",
    })


@app.route("/api/router/test", methods=["POST"])
def api_router_test():
    body = request.get_json(silent=True) or None
    if body:
        db.save_router_settings(body)
    cfg = db.get_router_settings(include_password=True)
    try:
        client = _build_router_from_cfg(cfg)
        client.login()
        leases = client.get_dhcp_leases()
        return _ok({
            "connected": True,
            "driver": client.name,
            "leases_found": len(leases),
            "sample": leases[:5],
        })
    except Exception as exc:
        return _err(f"Router connection failed: {exc}", 400)


@app.route("/api/router/sync", methods=["POST"])
def api_router_sync():
    cfg = db.get_router_settings(include_password=True)
    if not cfg.get("host") and not utils.get_default_gateway():
        return _err("Configure your router host/IP in Router Settings first.", 400)
    try:
        client = _build_router_from_cfg(cfg)
        client.login()
        leases = client.get_dhcp_leases()
    except Exception as exc:
        return _err(f"Router DHCP sync failed: {exc}", 400)

    known = {row[0].lower() for row in db.known_devices()}
    updated = 0
    added = 0
    for item in leases:
        mac  = item.get("mac", "").lower()
        ip   = item.get("ip", "")
        host = item.get("hostname", "")
        if not mac or not host:
            continue
        if mac in known:
            db.update_hostname(mac, host)
            updated += 1
        elif ip:
            db.record_sighting(ip, mac, host, "")
            known.add(mac)
            added += 1

    return _ok({
        "leases_total": len(leases),
        "updated": updated,
        "added": added,
    })


# ---------------------------------------------------------------------------
# Dev entry-point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    host = os.environ.get("NETWATCH_HOST", "127.0.0.1")
    port = int(os.environ.get("NETWATCH_PORT", "5000"))
    app.run(host=host, port=port, debug=False, threaded=True)
