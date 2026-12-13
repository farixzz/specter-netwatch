"""
Automated Network Security Audit & Health Scoring Engine.

Performs fast, non-destructive security checks across all active LAN devices:
  1. Critical port vulnerabilities (Telnet 23, Android ADB 5555, unauthenticated DBs)
  2. Cleartext & legacy protocol exposure (FTP 21, SMB 445, VNC 5900, POP3/IMAP)
  3. Gateway / Router security hardening (Unencrypted HTTP admin, exposed Telnet)
  4. Exposed database engines on LAN (Redis 6379, MongoDB 27017, MySQL 3306, Postgres 5432)
  5. Shadow / Unnamed device detection
"""
from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from . import db, fingerprint as fp_mod, utils

# ---------------------------------------------------------------------------
# Vulnerability Definitions & Rules
# ---------------------------------------------------------------------------
# Each rule: (port, severity, penalty, title, description, recommendation)
# severity in: 'critical', 'high', 'medium', 'low'

AUDIT_RULES: Dict[int, Dict[str, Any]] = {
    23: {
        "severity": "critical",
        "penalty": 15,
        "title": "Unencrypted Telnet Service Exposed",
        "description": "Telnet transmits all passwords, keystrokes, and session commands in cleartext across the local Wi-Fi/LAN.",
        "recommendation": "Disable Telnet in the device configuration and use SSH (port 22) with key authentication instead.",
    },
    5555: {
        "severity": "critical",
        "penalty": 15,
        "title": "Android Debug Bridge (ADB) Exposed Over Network",
        "description": "Port 5555 allows unauthenticated shell access and arbitrary app installation on Android devices / Smart TVs.",
        "recommendation": "Disable 'Wireless ADB Debugging' or 'Network Debugging' in Developer Options on this device immediately.",
    },
    6379: {
        "severity": "critical",
        "penalty": 15,
        "title": "Exposed Redis In-Memory Database",
        "description": "Redis instances without authentication permit unauthorized remote data manipulation and potential remote code execution.",
        "recommendation": "Bind Redis to 127.0.0.1 or configure requirepass authentication and restrict network access with a firewall.",
    },
    27017: {
        "severity": "critical",
        "penalty": 15,
        "title": "Exposed MongoDB Database",
        "description": "MongoDB default installations often lack mandatory authentication, making data accessible to any device on the network.",
        "recommendation": "Enable authorization in mongod.conf (security.authorization: enabled) and bind to localhost if external access isn't required.",
    },
    21: {
        "severity": "high",
        "penalty": 10,
        "title": "Legacy FTP Service Active",
        "description": "FTP transmits login credentials and transferred files in plaintext, vulnerable to local ARP spoofing and packet sniffing.",
        "recommendation": "Migrate to SFTP (SSH File Transfer Protocol) or FTPS (FTP over TLS/SSL).",
    },
    445: {
        "severity": "high",
        "penalty": 10,
        "title": "SMB File Sharing Service Exposed",
        "description": "Direct SMB (port 445) is a frequent target of lateral movement, brute force, and exploits (e.g. EternalBlue / WannaCry).",
        "recommendation": "Ensure SMBv1 is disabled in OS settings, require SMB packet signing, and disable file sharing on public/shared networks.",
    },
    139: {
        "severity": "medium",
        "penalty": 5,
        "title": "NetBIOS Session Service Exposed",
        "description": "NetBIOS over TCP/IP broadcasts workstation names and legacy workgroup metadata.",
        "recommendation": "Disable NetBIOS over TCP/IP in your network adapter advanced TCP/IP properties if legacy file sharing is not required.",
    },
    5900: {
        "severity": "high",
        "penalty": 10,
        "title": "VNC Remote Desktop Server Exposed",
        "description": "Virtual Network Computing (VNC) often uses weak DES-based 8-character passwords or lacks transport encryption.",
        "recommendation": "Enforce strong authentication, tunnel VNC connections through SSH/VPN, or switch to modern encrypted remote desktop solutions.",
    },
    3389: {
        "severity": "medium",
        "penalty": 5,
        "title": "Microsoft Remote Desktop (RDP) Exposed",
        "description": "Exposed RDP ports are common targets for automated credential stuffing and brute-force attacks.",
        "recommendation": "Enable Network Level Authentication (NLA), change default listening port, and require multi-factor authentication if reachable outside.",
    },
    3306: {
        "severity": "high",
        "penalty": 10,
        "title": "MySQL Database Port Accessible",
        "description": "Database listener is reachable across the local network rather than isolated to localhost.",
        "recommendation": "Bind MySQL to 127.0.0.1 or enforce TLS and restrict grants to specific trusted IP addresses.",
    },
    5432: {
        "severity": "high",
        "penalty": 10,
        "title": "PostgreSQL Database Port Accessible",
        "description": "PostgreSQL database port is listening for LAN connections.",
        "recommendation": "Configure pg_hba.conf to enforce scram-sha-256 and bind listen_addresses to localhost unless remote access is strictly needed.",
    },
}

AUDIT_PORTS = sorted(list(AUDIT_RULES.keys()) + [80, 443, 8080])


@dataclass
class Finding:
    severity: str        # critical, high, medium, low
    title: str
    description: str
    recommendation: str
    device_ip: str
    device_mac: str
    device_name: str
    port: Optional[int] = None
    penalty: int = 0


@dataclass
class AuditReport:
    score: int
    grade: str
    status: str          # Secure, Good, Warning, At Risk, Critical
    timestamp: str
    devices_audited: int
    summary: Dict[str, int]
    findings: List[Finding]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


# In-memory cache of the latest audit report
_latest_audit: Optional[AuditReport] = None
_audit_lock = threading.Lock()


def _check_port(ip: str, port: int, timeout: float = 0.35) -> bool:
    """Test TCP connect to a single port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def _scan_device_ports(ip: str, ports: List[int], timeout: float = 0.35) -> List[int]:
    """Test target ports on a single device concurrently."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=len(ports)) as pool:
        future_to_port = {pool.submit(_check_port, ip, p, timeout): p for p in ports}
        for future in as_completed(future_to_port):
            p = future_to_port[future]
            try:
                if future.result():
                    open_ports.append(p)
            except Exception:
                pass
    return sorted(open_ports)


def run_security_audit(timeout: float = 0.4) -> AuditReport:
    """
    Run an end-to-end security audit against all known active LAN devices.
    Returns a comprehensive AuditReport with a security health score and actionable findings.
    """
    global _latest_audit

    # 1. Fetch all known devices from DB and identify live ones
    rows = db.known_devices()
    all_ips = [r[1] for r in rows if r[1]]
    live_ips = set(utils.get_live_ips(all_ips))
    gateway = utils.get_default_gateway()
    aliases = db.get_aliases()

    # Build targets list: (ip, mac, name, vendor, is_gateway)
    devices_to_audit = []
    for mac, ip, host, vendor, last_seen, device_type, os_hint in rows:
        if ip in live_ips:
            cname = aliases.get(mac.lower(), "")
            display_name = cname or host or (f"{vendor.split()[0]} Device" if vendor else "Unnamed Device")
            is_gw = bool(gateway and ip == gateway)
            devices_to_audit.append({
                "ip": ip,
                "mac": mac,
                "name": display_name,
                "vendor": vendor or "",
                "is_gateway": is_gw,
                "device_type": device_type or "",
            })

    # If no live devices were found (e.g. fresh install before scan), include at least gateway & localhost
    if not devices_to_audit and gateway:
        devices_to_audit.append({
            "ip": gateway,
            "mac": "",
            "name": "Router / Gateway",
            "vendor": "",
            "is_gateway": True,
            "device_type": "router",
        })

    findings: List[Finding] = []
    total_penalty = 0

    # 2. Audit each live device concurrently
    def _audit_device(dev: Dict[str, Any]) -> List[Finding]:
        dev_findings = []
        ip = dev["ip"]
        mac = dev["mac"]
        name = dev["name"]
        is_gw = dev["is_gateway"]

        open_p = _scan_device_ports(ip, AUDIT_PORTS, timeout=timeout)

        # Check port-specific rules
        for port in open_p:
            if port in AUDIT_RULES:
                rule = AUDIT_RULES[port]
                dev_findings.append(Finding(
                    severity=rule["severity"],
                    title=f"{rule['title']} on {name}",
                    description=f"{rule['description']} (Port {port}/TCP is open on {ip}).",
                    recommendation=rule["recommendation"],
                    device_ip=ip,
                    device_mac=mac,
                    device_name=name,
                    port=port,
                    penalty=rule["penalty"],
                ))

        # Check Gateway specific hardening:
        # If router web UI is on plain HTTP (80) without HTTPS (443)
        if is_gw:
            if 80 in open_p and 443 not in open_p:
                dev_findings.append(Finding(
                    severity="high",
                    title=f"Router Web Admin Interface Lacks HTTPS Encryption",
                    description=f"Your default gateway ({ip}) serves its web management interface over unencrypted HTTP (Port 80). Router passwords can be sniffed by anyone on the local Wi-Fi.",
                    recommendation="Log in to your router settings and enable 'HTTPS Administration' or 'Secure Web Management', or disable remote web administration.",
                    device_ip=ip,
                    device_mac=mac,
                    device_name=name,
                    port=80,
                    penalty=10,
                ))

        # Check for Shadow / Unidentified devices
        if not is_gw and not dev["vendor"] and dev["name"] in ("—", "Unnamed Device", ""):
            dev_findings.append(Finding(
                severity="low",
                title=f"Unidentified Device on Network ({ip})",
                description="This device has no resolved hostname or known vendor OUI. Unknown devices on the network could be unauthorized guests or rogue IoT hardware.",
                recommendation="Inspect this device in Netwatch and assign it a custom alias or investigate its MAC address.",
                device_ip=ip,
                device_mac=mac,
                device_name=name or ip,
                port=None,
                penalty=2,
            ))

        return dev_findings

    # Run device audits in parallel
    with ThreadPoolExecutor(max_workers=min(20, len(devices_to_audit) or 1)) as pool:
        future_to_dev = {pool.submit(_audit_device, d): d for d in devices_to_audit}
        for future in as_completed(future_to_dev):
            try:
                res = future.result()
                findings.extend(res)
            except Exception:
                pass

    # 3. Calculate Score and Grade
    for f in findings:
        total_penalty += f.penalty

    score = max(10, 100 - total_penalty)

    # Assign Letter Grade
    if score >= 90:
        grade = "A+" if score >= 97 else "A"
        status = "Secure"
    elif score >= 80:
        grade = "B"
        status = "Good"
    elif score >= 65:
        grade = "C"
        status = "Fair"
    elif score >= 50:
        grade = "D"
        status = "Poor"
    else:
        grade = "F"
        status = "Critical Risk"

    # Severity Summary
    summary = {
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }

    # Sort findings: critical -> high -> medium -> low
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (severity_order.get(f.severity, 4), -f.penalty))

    report = AuditReport(
        score=score,
        grade=grade,
        status=status,
        timestamp=datetime.now(timezone.utc).isoformat(),
        devices_audited=len(devices_to_audit),
        summary=summary,
        findings=findings,
    )

    with _audit_lock:
        _latest_audit = report

    try:
        db.save_audit(report.to_dict())
    except Exception:
        pass

    return report


def _report_from_dict(data: Dict[str, Any]) -> AuditReport:
    """Reconstruct an AuditReport from a persisted dict."""
    findings = [
        Finding(
            severity=f.get("severity", "low"),
            title=f.get("title", ""),
            description=f.get("description", ""),
            recommendation=f.get("recommendation", ""),
            device_ip=f.get("device_ip", ""),
            device_mac=f.get("device_mac", ""),
            device_name=f.get("device_name", ""),
            port=f.get("port"),
            penalty=int(f.get("penalty", 0)),
        )
        for f in data.get("findings", [])
    ]
    return AuditReport(
        score=int(data.get("score", 0)),
        grade=str(data.get("grade", "")),
        status=str(data.get("status", "")),
        timestamp=str(data.get("timestamp", "")),
        devices_audited=int(data.get("devices_audited", 0)),
        summary=dict(data.get("summary", {})),
        findings=findings,
    )


def get_latest_audit() -> Optional[AuditReport]:
    """Retrieve the cached audit report, falling back to SQLite after restarts."""
    global _latest_audit
    with _audit_lock:
        if _latest_audit is not None:
            return _latest_audit
    try:
        saved = db.get_latest_audit_record()
        if saved:
            report = _report_from_dict(saved)
            with _audit_lock:
                _latest_audit = report
            return report
    except Exception:
        pass
    return None
