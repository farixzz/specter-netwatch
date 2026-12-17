"""
Real-time DNS Query & Connection Monitor.

Passively captures UDP/TCP port 53 DNS queries using Scapy, classifies queried
domains (Tracker/Telemetry, Suspicious/DynDNS, Cloud/CDN, Normal), and streams
live events to the Specter dashboard over Server-Sent Events (SSE).

Pure-Python `DnsTracker` is decoupled from Scapy so classification and
aggregation logic are 100% unit-testable without raw sockets.
"""
from __future__ import annotations

import json
import queue
import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

from . import db, fingerprint as fp_mod, utils

# ---------------------------------------------------------------------------
# DNS QTYPE map
# ---------------------------------------------------------------------------
_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

# ---------------------------------------------------------------------------
# Domain Classification Rules (Defensive Telemetry / Tracker / Risk Tagging)
# ---------------------------------------------------------------------------
_TRACKER_PATTERNS = (
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googleadservices.com",
    "app-measurement.com",
    "crashlytics.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "hotjar.com",
    "scorecardresearch.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "adnxs.com",
    "pubmatic.com",
    "rubiconproject.com",
    "adsrvr.org",
    "tiktokv.com",
    "byteoversea.com",
    "samsungcloudsolution",
    "lgsmartad.com",
    "netflix.com.telemetry",
    "telemetry.",
    "metrics.",
    "analytics.",
    "adservice.",
    "ads.",
    "pixel.",
    "track.",
    "tracker.",
    "events.data.microsoft.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
)

_SUSPICIOUS_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".pw", ".su", ".cc", ".buzz", ".click",
)

_DYNDNS_PATTERNS = (
    "duckdns.org",
    "no-ip.org",
    "no-ip.biz",
    "ddns.net",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "serveo.net",
    "localtunnel.me",
)

_CLOUD_PATTERNS = (
    "amazonaws.com",
    "cloudfront.net",
    "cloudflare.com",
    "cloudflare-dns.com",
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "microsoft.com",
    "windowsupdate.com",
    "azure.com",
    "office365.com",
    "github.com",
    "githubusercontent.com",
    "fastly.net",
    "akamaiedge.net",
    "akamaihd.net",
)


def classify_domain(domain: str) -> Tuple[str, str]:
    """Classify a domain into (category, reason).

    Categories: 'suspicious', 'tracker', 'cloud', 'normal'.
    """
    d = (domain or "").strip().rstrip(".").lower()
    if not d:
        return "normal", ""

    # 1. Dynamic DNS / tunneling / risky TLDs / DGA-like long labels
    for pat in _DYNDNS_PATTERNS:
        if d == pat or d.endswith("." + pat):
            return "suspicious", f"Dynamic DNS / tunnel ({pat})"

    for tld in _SUSPICIOUS_TLDS:
        if d.endswith(tld):
            return "suspicious", f"High-risk TLD ({tld})"

    labels = d.split(".")
    if labels:
        first = labels[0]
        digits = sum(ch.isdigit() for ch in first)
        if len(first) >= 28 and digits >= 6:
            return "suspicious", "High-entropy / DGA-like subdomain"

    # 2. Ad / telemetry / IoT tracker domains
    for pat in _TRACKER_PATTERNS:
        if pat.endswith("."):
            if d.startswith(pat) or ("." + pat) in d:
                return "tracker", f"Telemetry / analytics prefix ({pat.rstrip('.')})"
        elif d == pat or d.endswith("." + pat) or pat in d:
            return "tracker", f"Known tracker / telemetry ({pat})"

    # 3. Major cloud / platform infrastructure
    for pat in _CLOUD_PATTERNS:
        if d == pat or d.endswith("." + pat):
            return "cloud", f"Cloud / platform ({pat})"

    return "normal", ""


class DnsTracker:
    """Thread-safe in-memory store for captured DNS queries & domain stats."""

    def __init__(self, max_events: int = 250):
        self._lock = threading.Lock()
        self._events: deque = deque(maxlen=max_events)
        self._domains: Dict[str, Dict[str, Any]] = {}
        self._counts = {"total": 0, "tracker": 0, "suspicious": 0, "cloud": 0, "normal": 0}

    def record_query(
        self,
        src_ip: str,
        domain: str,
        qtype: str = "A",
        ts: Optional[float] = None,
        device_meta: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        clean = (domain or "").strip().rstrip(".").lower()
        if not clean or clean.endswith(".in-addr.arpa") or clean.endswith(".ip6.arpa") or clean == "localhost":
            return None

        now = ts if ts is not None else time.time()
        category, reason = classify_domain(clean)
        info = (device_meta or {}).get(src_ip, {})
        dtype = info.get("device_type") or fp_mod.TYPE_UNKNOWN

        event = {
            "ts":          round(now, 2),
            "src_ip":      src_ip,
            "hostname":    info.get("hostname", ""),
            "icon":        fp_mod.ICONS.get(dtype, fp_mod.ICONS[fp_mod.TYPE_UNKNOWN]),
            "domain":      clean,
            "qtype":       qtype or "A",
            "category":    category,
            "reason":      reason,
        }

        with self._lock:
            self._events.appendleft(event)
            self._counts["total"] += 1
            self._counts[category] = self._counts.get(category, 0) + 1

            entry = self._domains.get(clean)
            if entry is None:
                entry = {
                    "domain":   clean,
                    "count":    0,
                    "category": category,
                    "reason":   reason,
                    "clients":  set(),
                    "last_seen": round(now, 2),
                }
                self._domains[clean] = entry
            entry["count"] += 1
            entry["clients"].add(src_ip)
            entry["last_seen"] = round(now, 2)

        return event

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._domains.clear()
            self._counts = {"total": 0, "tracker": 0, "suspicious": 0, "cloud": 0, "normal": 0}

    def snapshot(self, top_n: int = 30) -> Dict[str, Any]:
        with self._lock:
            top = sorted(
                self._domains.values(),
                key=lambda x: (x["count"], x["last_seen"]),
                reverse=True,
            )[:top_n]
            top_out = [
                {
                    "domain":    d["domain"],
                    "count":     d["count"],
                    "category":  d["category"],
                    "reason":    d["reason"],
                    "clients":   len(d["clients"]),
                    "last_seen": d["last_seen"],
                }
                for d in top
            ]
            return {
                "counts":         dict(self._counts),
                "unique_domains": len(self._domains),
                "events":         list(self._events),
                "top_domains":    top_out,
            }


# ---------------------------------------------------------------------------
# Singleton Live DNS Sniffer Manager
# ---------------------------------------------------------------------------

class DnsMonitor:
    """Manages Scapy AsyncSniffer on port 53 + live SSE broadcast."""

    def __init__(self):
        self._lock = threading.Lock()
        self._running = False
        self._promisc = True
        self._started_at: Optional[float] = None
        self._sniffer = None
        self._tracker = DnsTracker()
        self._clients: List[queue.Queue] = []
        self._clients_lock = threading.Lock()
        self._meta_cache: Dict[str, Dict[str, Any]] = {}
        self._meta_ts: float = 0.0

    def _refresh_device_meta(self) -> Dict[str, Dict[str, Any]]:
        now = time.monotonic()
        if now - self._meta_ts < 10.0 and self._meta_cache:
            return self._meta_cache
        try:
            aliases = db.get_aliases()
            meta: Dict[str, Dict[str, Any]] = {}
            for mac, ip, host, vendor, _last_seen, device_type, _os_hint in db.known_devices():
                if not ip:
                    continue
                cname = aliases.get(mac.lower(), "")
                meta[ip] = {
                    "mac":         mac,
                    "hostname":    cname or host or "",
                    "vendor":      vendor or "",
                    "device_type": device_type or fp_mod.TYPE_UNKNOWN,
                }
            self._meta_cache = meta
            self._meta_ts = now
        except Exception:
            pass
        return self._meta_cache

    def _broadcast(self, event_type: str, payload: dict) -> None:
        msg = f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"
        with self._clients_lock:
            dead = []
            for q in self._clients:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._clients.remove(q)

    def _on_packet(self, pkt) -> None:
        try:
            from scapy.all import DNS, DNSQR, IP
            if IP not in pkt or DNS not in pkt:
                return
            dns = pkt[DNS]
            if dns.qr != 0 or not dns.qd:
                return
            q = dns.qd
            if isinstance(q, DNSQR) or hasattr(q, "qname"):
                raw_name = q.qname
                domain = raw_name.decode("utf-8", errors="ignore") if isinstance(raw_name, bytes) else str(raw_name)
                qtype = _QTYPES.get(getattr(q, "qtype", 1), str(getattr(q, "qtype", "A")))
                src_ip = pkt[IP].src
                ev = self._tracker.record_query(
                    src_ip=src_ip,
                    domain=domain,
                    qtype=qtype,
                    device_meta=self._refresh_device_meta(),
                )
                if ev:
                    snap = self._tracker.snapshot(top_n=100)
                    self._broadcast("dns_query", {
                        "event":          ev,
                        "counts":         snap["counts"],
                        "unique_domains": snap["unique_domains"],
                        "top_domains":    snap["top_domains"],
                    })
        except Exception:
            pass

    def start(self, promisc: bool = True, iface: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if self._running:
                return {"already_running": True}
            self._promisc = bool(promisc)
            from scapy.all import AsyncSniffer
            kwargs: Dict[str, Any] = {
                "filter": "udp port 53 or tcp port 53",
                "prn": self._on_packet,
                "store": False,
                "promisc": self._promisc,
            }
            if iface:
                kwargs["iface"] = iface
            sniffer = AsyncSniffer(**kwargs)
            sniffer.start()
            self._sniffer = sniffer
            self._running = True
            self._started_at = time.time()
            self._broadcast("dns_status", {"running": True, "promisc": self._promisc})
            return {"started": True, "promisc": self._promisc}

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            if not self._running:
                return {"was_running": False}
            self._running = False
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
            self._broadcast("dns_status", {"running": False})
            return {"stopped": True}

    def reset(self) -> None:
        self._tracker.reset()
        self._broadcast("dns_snapshot", self.status())

    def status(self) -> Dict[str, Any]:
        snap = self._tracker.snapshot(top_n=100)
        snap["running"] = self._running
        snap["promisc"] = self._promisc
        snap["started_at"] = self._started_at
        return snap

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=150)
        with self._clients_lock:
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._clients_lock:
            try:
                self._clients.remove(q)
            except ValueError:
                pass


monitor = DnsMonitor()
