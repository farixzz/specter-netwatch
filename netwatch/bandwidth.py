"""
Real-time LAN bandwidth & top-talker monitor.

Captures packet byte counts per LAN IP using Scapy (non-blocking background
sniffer) and computes 1-second rolling RX/TX rates plus cumulative totals.

Separates pure-Python accounting (`BandwidthTracker`) from the Scapy capture
thread so rate math and top-talker logic are 100% unit-testable without
requiring raw sockets.
"""
from __future__ import annotations

import ipaddress
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from . import db, fingerprint as fp_mod, utils

# Minimum rate (bytes/sec) to badge the #1 consumer as a "Bandwidth Hog" (100 KB/s)
HOG_THRESHOLD_BPS = 100 * 1024


@dataclass
class _HostCounters:
    ip: str
    rx_window: int = 0
    tx_window: int = 0
    total_rx: int = 0
    total_tx: int = 0
    packets: int = 0
    last_rx_bps: float = 0.0
    last_tx_bps: float = 0.0
    last_seen: float = 0.0


class BandwidthTracker:
    """Thread-safe per-IP byte counter with 1-second rate snapshots."""

    def __init__(self, subnet_cidr: Optional[str] = None, history_len: int = 60):
        self._lock = threading.Lock()
        self._hosts: Dict[str, _HostCounters] = {}
        self._history: deque = deque(maxlen=history_len)
        self._network = None
        if subnet_cidr:
            try:
                self._network = ipaddress.ip_network(subnet_cidr, strict=False)
            except ValueError:
                self._network = None

    def _is_local_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
            return False
        if str(addr) == "255.255.255.255":
            return False
        if self._network is not None:
            return addr in self._network
        return addr.is_private

    def record_packet(self, src_ip: str, dst_ip: str, size: int, now: Optional[float] = None) -> None:
        """Record a single IP packet's byte length for local LAN participants."""
        if size <= 0:
            return
        ts = now if now is not None else time.time()
        src_local = self._is_local_ip(src_ip)
        dst_local = self._is_local_ip(dst_ip)
        if not src_local and not dst_local:
            return

        with self._lock:
            if src_local:
                h = self._hosts.get(src_ip)
                if h is None:
                    h = _HostCounters(ip=src_ip)
                    self._hosts[src_ip] = h
                h.tx_window += size
                h.total_tx += size
                h.packets += 1
                h.last_seen = ts

            if dst_local:
                h = self._hosts.get(dst_ip)
                if h is None:
                    h = _HostCounters(ip=dst_ip)
                    self._hosts[dst_ip] = h
                h.rx_window += size
                h.total_rx += size
                h.packets += 1
                h.last_seen = ts

    def reset(self) -> None:
        """Clear all per-host counters and throughput history."""
        with self._lock:
            self._hosts.clear()
            self._history.clear()

    def snapshot(
        self,
        elapsed_sec: float = 1.0,
        device_meta: Optional[Dict[str, Dict[str, Any]]] = None,
        record_history: bool = True,
    ) -> Dict[str, Any]:
        """Compute current rates (bytes/sec), reset 1s windows, and return sorted report."""
        dt = max(elapsed_sec, 0.1)
        meta = device_meta or {}
        now = time.time()

        total_rx_bps = 0.0
        total_tx_bps = 0.0
        devices_out: List[Dict[str, Any]] = []

        with self._lock:
            for ip, h in self._hosts.items():
                if record_history:
                    rx_bps = h.rx_window / dt
                    tx_bps = h.tx_window / dt
                    h.last_rx_bps = rx_bps
                    h.last_tx_bps = tx_bps
                    h.rx_window = 0
                    h.tx_window = 0
                else:
                    rx_bps = h.last_rx_bps
                    tx_bps = h.last_tx_bps

                total_bps = rx_bps + tx_bps
                total_rx_bps += rx_bps
                total_tx_bps += tx_bps

                info = meta.get(ip, {})
                dtype = info.get("device_type") or fp_mod.TYPE_UNKNOWN
                devices_out.append({
                    "ip":          ip,
                    "mac":         info.get("mac", ""),
                    "hostname":    info.get("hostname", ""),
                    "vendor":      info.get("vendor", ""),
                    "device_type": dtype,
                    "icon":        fp_mod.ICONS.get(dtype, fp_mod.ICONS[fp_mod.TYPE_UNKNOWN]),
                    "is_gateway":  bool(info.get("is_gateway", False)),
                    "rx_bps":      round(rx_bps, 1),
                    "tx_bps":      round(tx_bps, 1),
                    "total_bps":   round(total_bps, 1),
                    "total_rx":    h.total_rx,
                    "total_tx":    h.total_tx,
                    "total_bytes": h.total_rx + h.total_tx,
                    "packets":     h.packets,
                    "is_top_hog":  False,
                })

            # Sort by live speed first, then cumulative bytes
            devices_out.sort(key=lambda d: (d["total_bps"], d["total_bytes"]), reverse=True)

            if devices_out and devices_out[0]["total_bps"] >= HOG_THRESHOLD_BPS:
                devices_out[0]["is_top_hog"] = True

            if record_history:
                self._history.append({
                    "ts":     round(now, 1),
                    "rx_bps": round(total_rx_bps, 1),
                    "tx_bps": round(total_tx_bps, 1),
                })

            history_list = list(self._history)

        return {
            "ts":           round(now, 1),
            "total_rx_bps": round(total_rx_bps, 1),
            "total_tx_bps": round(total_tx_bps, 1),
            "total_bps":    round(total_rx_bps + total_tx_bps, 1),
            "device_count": len(devices_out),
            "devices":      devices_out,
            "history":      history_list,
        }


# ---------------------------------------------------------------------------
# Singleton Live Sniffer Manager
# ---------------------------------------------------------------------------

class BandwidthMonitor:
    """Manages the Scapy AsyncSniffer + 1-second SSE broadcast loop."""

    def __init__(self):
        self._lock = threading.Lock()
        self._running = False
        self._started_at: Optional[float] = None
        self._promisc = True
        self._sniffer = None
        self._tick_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._tracker = BandwidthTracker()
        self._clients: List[queue.Queue] = []
        self._clients_lock = threading.Lock()
        self._meta_cache: Dict[str, Dict[str, Any]] = {}
        self._meta_ts: float = 0.0

    def _refresh_device_meta(self) -> Dict[str, Dict[str, Any]]:
        """Cache IP -> device metadata from SQLite (refreshed every 10s)."""
        now = time.monotonic()
        if now - self._meta_ts < 10.0 and self._meta_cache:
            return self._meta_cache
        try:
            gateway = utils.get_default_gateway()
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
                    "is_gateway":  bool(gateway and ip == gateway),
                }
            self._meta_cache = meta
            self._meta_ts = now
        except Exception:
            pass
        return self._meta_cache

    def _on_packet(self, pkt) -> None:
        try:
            from scapy.all import IP
            if IP in pkt:
                ip_layer = pkt[IP]
                self._tracker.record_packet(ip_layer.src, ip_layer.dst, len(pkt))
        except Exception:
            pass

    def _broadcast(self, event_type: str, payload: dict) -> None:
        import json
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

    def _tick_loop(self) -> None:
        last = time.monotonic()
        while not self._stop_event.wait(1.0):
            now = time.monotonic()
            elapsed = now - last
            last = now
            snap = self._tracker.snapshot(
                elapsed_sec=elapsed,
                device_meta=self._refresh_device_meta(),
                record_history=True,
            )
            snap["running"] = True
            snap["promisc"] = self._promisc
            self._broadcast("bandwidth", snap)

    def start(self, promisc: bool = True, iface: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if self._running:
                return {"already_running": True}

            subnet = utils.get_subnet_cidr()
            self._tracker = BandwidthTracker(subnet_cidr=subnet)
            self._promisc = bool(promisc)
            self._stop_event.clear()

            from scapy.all import AsyncSniffer, conf
            if iface:
                sniffer = AsyncSniffer(
                    iface=iface,
                    filter="ip",
                    prn=self._on_packet,
                    store=False,
                    promisc=self._promisc,
                )
            else:
                sniffer = AsyncSniffer(
                    filter="ip",
                    prn=self._on_packet,
                    store=False,
                    promisc=self._promisc,
                )
            sniffer.start()
            self._sniffer = sniffer
            self._running = True
            self._started_at = time.time()

            self._tick_thread = threading.Thread(target=self._tick_loop, daemon=True)
            self._tick_thread.start()

            self._broadcast("bw_status", {"running": True, "promisc": self._promisc})
            return {"started": True, "subnet": subnet, "promisc": self._promisc}

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            if not self._running:
                return {"was_running": False}
            self._running = False
            self._stop_event.set()
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
            self._broadcast("bw_status", {"running": False})
            return {"stopped": True}

    def reset(self) -> None:
        self._tracker.reset()
        snap = self.status()
        self._broadcast("bandwidth", snap)

    def status(self) -> Dict[str, Any]:
        snap = self._tracker.snapshot(
            elapsed_sec=1.0,
            device_meta=self._refresh_device_meta(),
            record_history=False,
        )
        snap["running"] = self._running
        snap["promisc"] = self._promisc
        snap["started_at"] = self._started_at
        return snap

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._clients_lock:
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._clients_lock:
            try:
                self._clients.remove(q)
            except ValueError:
                pass


# Module-level singleton used by the API
monitor = BandwidthMonitor()
