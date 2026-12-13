"""
Device type / OS fingerprinting.

Combines five fast, no-admin signals to classify every LAN device:
  1. OUI vendor prefix    — instant, from MAC / vendor string
  2. Hostname patterns    — instant, regex on resolved hostname
  3. TTL from ICMP reply  — ~1 s, single ping
  4. mDNS service types   — ~1.5 s max, unicast to device:5353
  5. TCP port signatures  — ~0.5 s, key ports probed in parallel

All slow probes run in parallel daemon threads.
Maximum wall-clock time per device  2 s.
"""
from __future__ import annotations

import re
import socket
import struct
import subprocess
import threading
import time as _time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import utils


# ---------------------------------------------------------------------------
# Device type constants & display metadata
# ---------------------------------------------------------------------------
TYPE_PHONE      = "phone"
TYPE_TABLET     = "tablet"
TYPE_PC         = "pc"
TYPE_MAC        = "mac"
TYPE_ROUTER     = "router"
TYPE_TV         = "tv"
TYPE_PRINTER    = "printer"
TYPE_GAME       = "game_console"
TYPE_IOT        = "iot"
TYPE_NAS        = "nas"
TYPE_UNKNOWN    = "unknown"

ICONS: Dict[str, str] = {
    TYPE_PHONE:   "\U0001f4f1",   # 📱
    TYPE_TABLET:  "\U0001f4f1",   # 📱
    TYPE_PC:      "\U0001f5a5\ufe0f",   # 🖥️
    TYPE_MAC:     "\U0001f34e",   # 🍎
    TYPE_ROUTER:  "\U0001f310",   # 🌐
    TYPE_TV:      "\U0001f4fa",   # 📺
    TYPE_PRINTER: "\U0001f5a8\ufe0f",   # 🖨️
    TYPE_GAME:    "\U0001f3ae",   # 🎮
    TYPE_IOT:     "\U0001f50c",   # 🔌
    TYPE_NAS:     "\U0001f4be",   # 💾
    TYPE_UNKNOWN: "\u2753",       # ❓
}

LABELS: Dict[str, str] = {
    TYPE_PHONE:   "Phone",
    TYPE_TABLET:  "Tablet",
    TYPE_PC:      "PC",
    TYPE_MAC:     "Mac",
    TYPE_ROUTER:  "Router",
    TYPE_TV:      "Smart TV",
    TYPE_PRINTER: "Printer",
    TYPE_GAME:    "Game Console",
    TYPE_IOT:     "IoT",
    TYPE_NAS:     "NAS",
    TYPE_UNKNOWN: "Unknown",
}


@dataclass
class DeviceFingerprint:
    device_type: str = TYPE_UNKNOWN
    os_hint:     str = ""
    confidence:  int = 0
    icon:        str = "\u2753"
    label:       str = "Unknown"


# ---------------------------------------------------------------------------
# Signal 1 — OUI / Vendor name scoring
# ---------------------------------------------------------------------------
# (vendor_substr_lower, device_type, os_hint, score)
_OUI_RULES: List[Tuple[str, str, str, int]] = [
    ("apple",       TYPE_PHONE,   "iOS",     40),   # phone/tablet/mac — hostname refines
    ("google",      TYPE_IOT,     "",        50),
    ("nest",        TYPE_IOT,     "",        60),
    ("amazon",      TYPE_IOT,     "",        50),
    ("raspberry",   TYPE_IOT,     "Linux",   70),
    ("tp-link",     TYPE_ROUTER,  "",        60),
    ("d-link",      TYPE_ROUTER,  "",        60),
    ("netgear",     TYPE_ROUTER,  "",        65),
    ("asus",        TYPE_ROUTER,  "",        50),
    ("cisco",       TYPE_ROUTER,  "",        70),
    ("ubiquiti",    TYPE_ROUTER,  "",        75),
    ("mikrotik",    TYPE_ROUTER,  "",        75),
    ("samsung",     TYPE_PHONE,   "Android", 35),
    ("xiaomi",      TYPE_PHONE,   "Android", 40),
    ("oneplus",     TYPE_PHONE,   "Android", 60),
    ("oppo",        TYPE_PHONE,   "Android", 60),
    ("realme",      TYPE_PHONE,   "Android", 60),
    ("huawei",      TYPE_PHONE,   "Android", 55),
    ("motorola",    TYPE_PHONE,   "Android", 55),
    ("roku",        TYPE_TV,      "",        75),
    ("microsoft",   TYPE_PC,      "Windows", 55),
    ("sony",        TYPE_GAME,    "",        40),
    ("nintendo",    TYPE_GAME,    "",        80),
    ("epson",       TYPE_PRINTER, "",        80),
    ("canon",       TYPE_PRINTER, "",        75),
    ("brother",     TYPE_PRINTER, "",        80),
    ("lexmark",     TYPE_PRINTER, "",        80),
    ("xerox",       TYPE_PRINTER, "",        80),
    ("ricoh",       TYPE_PRINTER, "",        80),
    ("synology",    TYPE_NAS,     "",        90),
    ("qnap",        TYPE_NAS,     "",        90),
    ("espressif",   TYPE_IOT,     "",        70),   # ESP8266/ESP32
    ("tuya",        TYPE_IOT,     "",        70),
    ("shelly",      TYPE_IOT,     "",        75),
    ("philips",     TYPE_IOT,     "",        50),
]


def _score_oui(vendor: str) -> Dict[str, int]:
    """Return {device_type: score} from vendor/OUI name."""
    scores: Dict[str, int] = {}
    if not vendor:
        return scores
    v = vendor.lower()
    for kw, dtype, _os, score in _OUI_RULES:
        if kw in v:
            scores[dtype] = max(scores.get(dtype, 0), score)
    return scores


# ---------------------------------------------------------------------------
# Signal 2 — Hostname pattern matching
# ---------------------------------------------------------------------------
# (regex, device_type, os_hint, score)
_HOSTNAME_RULES: List[Tuple[str, str, str, int]] = [
    (r"iphone",             TYPE_PHONE,   "iOS",     90),
    (r"ipad",               TYPE_TABLET,  "iOS",     90),
    (r"ipod",               TYPE_PHONE,   "iOS",     85),
    (r"android",            TYPE_PHONE,   "Android", 80),
    (r"galaxy",             TYPE_PHONE,   "Android", 85),
    (r"pixel",              TYPE_PHONE,   "Android", 80),
    (r"oneplus",            TYPE_PHONE,   "Android", 85),
    (r"redmi",              TYPE_PHONE,   "Android", 85),
    (r"huawei",             TYPE_PHONE,   "Android", 80),
    (r"motorola",           TYPE_PHONE,   "Android", 80),
    (r"nokia",              TYPE_PHONE,   "Android", 75),
    (r"oppo",               TYPE_PHONE,   "Android", 80),
    (r"vivo",               TYPE_PHONE,   "Android", 80),
    (r"realme",             TYPE_PHONE,   "Android", 80),
    (r"macbook",            TYPE_MAC,     "macOS",   90),
    (r"imac",               TYPE_MAC,     "macOS",   90),
    (r"mac.?mini",          TYPE_MAC,     "macOS",   90),
    (r"mac.?pro",           TYPE_MAC,     "macOS",   90),
    (r"macstudio",          TYPE_MAC,     "macOS",   90),
    (r"desktop",            TYPE_PC,      "Windows", 60),
    (r"laptop",             TYPE_PC,      "",        55),
    (r"\bpc\b",             TYPE_PC,      "Windows", 60),
    (r"workstation",        TYPE_PC,      "",        60),
    (r"windows",            TYPE_PC,      "Windows", 70),
    (r"lenovo",             TYPE_PC,      "",        65),
    (r"thinkpad",           TYPE_PC,      "Windows", 80),
    (r"thinkbook",          TYPE_PC,      "Windows", 80),
    (r"\bdell\b",           TYPE_PC,      "Windows", 70),
    (r"inspiron",           TYPE_PC,      "Windows", 75),
    (r"latitude",           TYPE_PC,      "Windows", 75),
    (r"pavilion",           TYPE_PC,      "Windows", 75),
    (r"raspberrypi",        TYPE_IOT,     "Linux",   90),
    (r"raspberry",          TYPE_IOT,     "Linux",   85),
    (r"roku",               TYPE_TV,      "",        90),
    (r"firetv",             TYPE_TV,      "",        90),
    (r"fire.?tv",           TYPE_TV,      "",        90),
    (r"chromecast",         TYPE_TV,      "",        90),
    (r"appletv",            TYPE_TV,      "tvOS",    90),
    (r"apple.?tv",          TYPE_TV,      "tvOS",    90),
    (r"bravia",             TYPE_TV,      "",        90),
    (r"hisense",            TYPE_TV,      "",        85),
    (r"tcl",                TYPE_TV,      "",        75),
    (r"print",              TYPE_PRINTER, "",        65),
    (r"printer",            TYPE_PRINTER, "",        85),
    (r"epson",              TYPE_PRINTER, "",        90),
    (r"hp.?jet",            TYPE_PRINTER, "",        90),
    (r"laserjet",           TYPE_PRINTER, "",        90),
    (r"canon",              TYPE_PRINTER, "",        75),
    (r"brother",            TYPE_PRINTER, "",        85),
    (r"playstation",        TYPE_GAME,    "",        90),
    (r"\bps[345]\b",        TYPE_GAME,    "",        85),
    (r"xbox",               TYPE_GAME,    "",        90),
    (r"nintendo",           TYPE_GAME,    "",        90),
    (r"synology",           TYPE_NAS,     "",        90),
    (r"qnap",               TYPE_NAS,     "",        90),
    (r"\bnas\b",            TYPE_NAS,     "",        70),
    (r"router",             TYPE_ROUTER,  "",        80),
    (r"gateway",            TYPE_ROUTER,  "",        65),
    (r"access.?point",      TYPE_ROUTER,  "",        80),
    (r"ubnt",               TYPE_ROUTER,  "",        85),
    (r"openwrt",            TYPE_ROUTER,  "Linux",   90),
]


def _score_hostname(hostname: str) -> Dict[str, int]:
    """Return {device_type: score} from hostname string."""
    scores: Dict[str, int] = {}
    if not hostname:
        return scores
    h = hostname.lower()
    for pattern, dtype, _os, score in _HOSTNAME_RULES:
        if re.search(pattern, h):
            scores[dtype] = max(scores.get(dtype, 0), score)
    return scores


def _get_os_hint_from_hostname(hostname: str) -> str:
    """Return the OS hint from the first matching hostname rule."""
    if not hostname:
        return ""
    h = hostname.lower()
    for pattern, _dtype, os_hint, _score in _HOSTNAME_RULES:
        if os_hint and re.search(pattern, h):
            return os_hint
    return ""


# ---------------------------------------------------------------------------
# Signal 3 — TTL from ICMP echo reply
# ---------------------------------------------------------------------------

def _get_ttl(ip: str, timeout: float = 1.5) -> int:
    """Return the TTL observed in a ping reply, or 0 on failure."""
    try:
        if utils.is_windows():
            out = subprocess.check_output(
                ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip],
                text=True, errors="ignore", timeout=timeout + 1,
                creationflags=0x08000000,   # CREATE_NO_WINDOW
            )
        else:
            out = subprocess.check_output(
                ["ping", "-c", "1", "-W", str(int(timeout)), ip],
                text=True, errors="ignore", timeout=timeout + 1,
            )
        m = re.search(r"[Tt][Tt][Ll]=(\d+)", out)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return 0


def _score_ttl(ip: str) -> Dict[str, int]:
    """
    Map observed TTL to likely OS family.

    Canonical default TTLs: Windows=128, Linux/macOS/iOS/Android=64, Cisco=255.
    Devices on a LAN are typically 1 hop away, so observed TTL = original − 1.
    """
    ttl = _get_ttl(ip)
    if ttl == 0:
        return {}
    if 63 <= ttl <= 65:    # Linux / macOS / iOS / Android
        return {TYPE_PHONE: 20, TYPE_MAC: 20, TYPE_IOT: 15}
    if 127 <= ttl <= 129:  # Windows
        return {TYPE_PC: 30}
    if 253 <= ttl <= 255:  # Cisco / network gear
        return {TYPE_ROUTER: 40}
    return {}


# ---------------------------------------------------------------------------
# Signal 4 — mDNS service-type probe
# ---------------------------------------------------------------------------
_MDNS_SERVICE_RULES: List[Tuple[str, str, str, int]] = [
    ("_airplay._tcp",         TYPE_TV,      "tvOS",    85),
    ("_raop._tcp",            TYPE_TV,      "tvOS",    75),
    ("_companion-link._tcp",  TYPE_PHONE,   "iOS",     85),
    ("_apple-mobdev._tcp",    TYPE_PHONE,   "iOS",     90),
    ("_apple-mobdev2._tcp",   TYPE_PHONE,   "iOS",     90),
    ("_ipp._tcp",             TYPE_PRINTER, "",        80),
    ("_ipps._tcp",            TYPE_PRINTER, "",        80),
    ("_pdl-datastream._tcp",  TYPE_PRINTER, "",        85),
    ("_printer._tcp",         TYPE_PRINTER, "",        80),
    ("_googlecast._tcp",      TYPE_TV,      "",        90),
    ("_spotify-connect._tcp", TYPE_TV,      "",        55),
    ("_nvstream._tcp",        TYPE_TV,      "",        80),
    ("_smb._tcp",             TYPE_PC,      "",        35),
    ("_afpovertcp._tcp",      TYPE_MAC,     "macOS",   80),
    ("_device-info._tcp",     TYPE_PHONE,   "iOS",     25),
    ("_sleep-proxy._udp",     TYPE_MAC,     "macOS",   70),
    ("_xbox._tcp",            TYPE_GAME,    "",        90),
    ("_nfs._tcp",             TYPE_NAS,     "",        60),
]


def _encode_dns_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        enc = label.encode("ascii")
        out += bytes([len(enc)]) + enc
    return out + b"\x00"


def _decode_dns_name(data: bytes, offset: int) -> str:
    labels: list = []
    visited: set = set()
    while offset < len(data):
        if offset in visited:
            break
        visited.add(offset)
        n = data[offset]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            offset = ((n & 0x3F) << 8) | data[offset + 1]
            continue
        offset += 1
        labels.append(data[offset: offset + n].decode("ascii", errors="replace"))
        offset += n
    return ".".join(labels)


def _extract_ptr_records(data: bytes, out: List[str]) -> None:
    """Parse PTR record targets from a DNS/mDNS response into `out`."""
    try:
        if len(data) < 12:
            return
        qdcount = struct.unpack("!H", data[4:6])[0]
        ancount = struct.unpack("!H", data[6:8])[0]
        offset = 12
        for _ in range(qdcount):
            while offset < len(data):
                n = data[offset]
                if n == 0:             offset += 1; break
                if n & 0xC0 == 0xC0:  offset += 2; break
                offset += n + 1
            offset += 4
        for _ in range(ancount):
            while offset < len(data):
                n = data[offset]
                if n == 0:             offset += 1; break
                if n & 0xC0 == 0xC0:  offset += 2; break
                offset += n + 1
            if offset + 10 > len(data):
                break
            rtype = struct.unpack("!H", data[offset:     offset + 2])[0]
            rdlen = struct.unpack("!H", data[offset + 8: offset + 10])[0]
            offset += 10
            if rtype == 12:   # PTR
                name = _decode_dns_name(data, offset)
                if name:
                    out.append(name)
            offset += rdlen
    except Exception:
        pass


def _query_mdns_services(ip: str, timeout: float = 1.5) -> List[str]:
    """
    Send a unicast mDNS PTR query for _services._dns-sd._udp.local to the
    device on port 5353.  Returns advertised service type strings.
    """
    packet = (
        struct.pack("!HHHHHH", 0x5678, 0x0000, 1, 0, 0, 0)
        + _encode_dns_name("_services._dns-sd._udp.local")
        + struct.pack("!HH", 12, 1)   # QTYPE=PTR, QCLASS=IN
    )
    services: List[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 5353))
        deadline = _time.monotonic() + timeout
        while True:
            rem = deadline - _time.monotonic()
            if rem <= 0:
                break
            sock.settimeout(rem)
            try:
                data, _ = sock.recvfrom(4096)
                _extract_ptr_records(data, services)
            except socket.timeout:
                break
            except Exception:
                continue
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return services


def _score_mdns(ip: str) -> Tuple[Dict[str, int], str]:
    """Return (scores, os_hint) from mDNS service-type probing."""
    services = _query_mdns_services(ip)
    scores: Dict[str, int] = {}
    os_hint = ""
    for svc in services:
        sl = svc.lower()
        for pattern, dtype, hint, score in _MDNS_SERVICE_RULES:
            if pattern in sl:
                scores[dtype] = max(scores.get(dtype, 0), score)
                if hint and not os_hint:
                    os_hint = hint
    return scores, os_hint


# ---------------------------------------------------------------------------
# Signal 5 — TCP port signatures
# ---------------------------------------------------------------------------
# port: (device_type, os_hint, score)
_PORT_RULES: Dict[int, Tuple[str, str, int]] = {
    62078: (TYPE_PHONE,   "iOS",     90),   # iPhone lockdownd / sync
    7000:  (TYPE_TV,      "tvOS",    75),   # AirPlay
    7100:  (TYPE_TV,      "tvOS",    65),   # AirPlay mirror
    8009:  (TYPE_TV,      "",        85),   # Chromecast control
    9100:  (TYPE_PRINTER, "",        90),   # RAW / JetDirect
    515:   (TYPE_PRINTER, "",        85),   # LPD
    631:   (TYPE_PRINTER, "",        70),   # IPP
    5985:  (TYPE_PC,      "Windows", 70),   # WinRM
    3389:  (TYPE_PC,      "Windows", 75),   # RDP
    445:   (TYPE_PC,      "Windows", 55),   # SMB
    548:   (TYPE_MAC,     "macOS",   80),   # AFP
    3260:  (TYPE_NAS,     "",        80),   # iSCSI
    554:   (TYPE_TV,      "",        50),   # RTSP
    5555:  (TYPE_PHONE,   "Android", 85),   # Android ADB
    27183: (TYPE_GAME,    "",        90),   # PlayStation Network
    3074:  (TYPE_GAME,    "",        85),   # Xbox Live
    1935:  (TYPE_TV,      "",        45),   # RTMP
}

_FP_PORTS: List[int] = sorted(_PORT_RULES.keys())


def _probe_ports(ip: str, ports: List[int], timeout: float = 0.5) -> List[int]:
    """Check which ports are open in parallel threads. Returns open port list."""
    open_ports: List[int] = []
    lock = threading.Lock()

    def _check(port: int) -> None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) == 0:
                    with lock:
                        open_ports.append(port)
        except Exception:
            pass

    threads = [
        threading.Thread(target=_check, args=(p,), daemon=True)
        for p in ports
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout + 0.3)
    return open_ports


def _score_ports(
    ip: str, known_open: Optional[List[int]] = None
) -> Tuple[Dict[str, int], str]:
    """Return (scores, os_hint) from TCP port probing."""
    if known_open is not None:
        to_check = [p for p in _FP_PORTS if p in known_open]
    else:
        to_check = _FP_PORTS

    open_ports = _probe_ports(ip, to_check)
    scores: Dict[str, int] = {}
    os_hint = ""
    for port in open_ports:
        if port in _PORT_RULES:
            dtype, hint, score = _PORT_RULES[port]
            scores[dtype] = max(scores.get(dtype, 0), score)
            if hint and not os_hint:
                os_hint = hint
    return scores, os_hint


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def fingerprint(
    ip: str,
    mac: str = "",
    hostname: str = "",
    vendor: str = "",
    open_ports: Optional[List[int]] = None,
) -> DeviceFingerprint:
    """
    Classify a LAN device using all available signals.

    Instant signals (OUI, hostname) are evaluated immediately.
    Slow signals (TTL ping, mDNS, port probe) run in parallel daemon threads.
    Maximum wall-clock wait  2 s regardless of the number of devices being
    fingerprinted concurrently elsewhere.

    Args:
        ip:         Device IPv4 address.
        mac:        Device MAC address (used for OUI lookup fallback).
        hostname:   Resolved hostname (from utils.resolve_hostname).
        vendor:     Vendor string (from vendor.lookup).
        open_ports: Optional list of already-known open ports; if provided,
                    only those ports are checked against signatures (faster).

    Returns:
        DeviceFingerprint with device_type, os_hint, confidence, icon, label.
    """
    # ── Instant signals ────────────────────────────────────────────────────
    oui_scores   = _score_oui(vendor)
    host_scores  = _score_hostname(hostname)
    host_os_hint = _get_os_hint_from_hostname(hostname)

    # ── Slow signals — all three run in parallel ───────────────────────────
    ttl_scores:  Dict[str, int] = {}
    mdns_scores: Dict[str, int] = {}
    mdns_os  = ""
    port_scores: Dict[str, int] = {}
    port_os  = ""
    lock = threading.Lock()

    def _run_ttl():
        nonlocal ttl_scores
        s = _score_ttl(ip)
        with lock:
            ttl_scores = s

    def _run_mdns():
        nonlocal mdns_scores, mdns_os
        s, o = _score_mdns(ip)
        with lock:
            mdns_scores = s
            mdns_os = o

    def _run_ports():
        nonlocal port_scores, port_os
        s, o = _score_ports(ip, open_ports)
        with lock:
            port_scores = s
            port_os = o

    threads = [
        threading.Thread(target=_run_ttl,   daemon=True),
        threading.Thread(target=_run_mdns,  daemon=True),
        threading.Thread(target=_run_ports, daemon=True),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=2.0)

    # ── Combine scores ──────────────────────────────────────────────────────
    combined: Dict[str, int] = {}
    for scores in (oui_scores, host_scores, ttl_scores, mdns_scores, port_scores):
        for dtype, score in scores.items():
            combined[dtype] = combined.get(dtype, 0) + score

    if not combined:
        return DeviceFingerprint(
            device_type=TYPE_UNKNOWN, os_hint="", confidence=0,
            icon=ICONS[TYPE_UNKNOWN], label=LABELS[TYPE_UNKNOWN],
        )

    best_type  = max(combined, key=lambda k: combined[k])
    confidence = min(combined[best_type], 100)

    # ── OS hint (priority: hostname > mDNS > port scan) ────────────────────
    os_hint = host_os_hint or mdns_os or port_os

    # ── Refinements ─────────────────────────────────────────────────────────
    # Apple OUI + mac-like hostname → reclassify as Mac not phone
    if best_type == TYPE_PHONE and re.search(r"mac", (hostname or ""), re.IGNORECASE):
        best_type = TYPE_MAC
        os_hint   = "macOS"

    return DeviceFingerprint(
        device_type=best_type,
        os_hint=os_hint,
        confidence=confidence,
        icon=ICONS.get(best_type, "\u2753"),
        label=LABELS.get(best_type, "Unknown"),
    )


def suggest_name(vendor: str = "", device_type: str = "", os_hint: str = "", is_gateway: bool = False) -> str:
    """Generate a realistic, helpful suggested name for unnamed devices."""
    if is_gateway or device_type == TYPE_ROUTER:
        vfirst = vendor.split()[0] if vendor else ""
        return f"{vfirst} Router" if vfirst else "Wi-Fi Router"

    vlow = (vendor or "").lower()
    tlow = (device_type or "").lower()
    oslow = (os_hint or "").lower()

    if "apple" in vlow:
        if tlow == TYPE_MAC or "mac" in oslow:
            return "Apple Mac"
        if tlow == TYPE_TABLET or "ipad" in oslow:
            return "Apple iPad"
        if tlow == TYPE_PHONE or "ios" in oslow:
            return "Apple iPhone"
        if tlow == TYPE_TV:
            return "Apple TV"
        return "Apple Device"

    if "samsung" in vlow:
        if tlow == TYPE_TV:
            return "Samsung Smart TV"
        if tlow == TYPE_PHONE:
            return "Samsung Galaxy"
        if tlow == TYPE_TABLET:
            return "Samsung Galaxy Tab"
        return "Samsung Device"

    if "xiaomi" in vlow or "redmi" in vlow or "poco" in vlow:
        return "Xiaomi Smartphone" if tlow == TYPE_PHONE else "Xiaomi Device"

    if "oneplus" in vlow:
        return "OnePlus Phone"

    if "google" in vlow:
        if tlow == TYPE_PHONE or "pixel" in vlow:
            return "Google Pixel"
        if tlow in (TYPE_TV, TYPE_IOT):
            return "Chromecast / Google Nest"
        return "Google Device"

    if "amazon" in vlow:
        if tlow == TYPE_TV or "fire" in vlow:
            return "Fire TV Stick"
        return "Amazon Echo / Alexa"

    if "sony" in vlow:
        if tlow == TYPE_GAME:
            return "PlayStation"
        if tlow == TYPE_TV:
            return "Sony TV"
        return "Sony Device"

    if "microsoft" in vlow:
        if tlow == TYPE_GAME:
            return "Xbox"
        return "Windows PC"

    if "roku" in vlow:
        return "Roku Streaming Player"

    if any(p in vlow for p in ("hp", "hewlett", "canon", "epson", "brother", "xerox")):
        vfirst = vendor.split()[0] if vendor else ""
        return f"{vfirst} Printer" if vfirst else "Network Printer"

    if "raspberry" in vlow:
        return "Raspberry Pi"

    if any(b in vlow for b in ("tp-link", "netgear", "d-link", "cisco", "ubiquiti", "mikrotik", "asus", "linksys", "zte", "huawei")):
        vfirst = vendor.split()[0] if vendor else ""
        return f"{vfirst} Router / AP"

    if any(pc in vlow for pc in ("dell", "lenovo", "intel", "acer", "asus", "msi")) and tlow in (TYPE_PC, ""):
        vfirst = vendor.split()[0] if vendor else ""
        return f"{vfirst} PC"

    if vendor:
        vfirst = vendor.split()[0]
        type_str = LABELS.get(device_type, "")
        if type_str and type_str != "Unknown":
            return f"{vfirst} {type_str}"
        return f"{vfirst} Device"

    if device_type and device_type != TYPE_UNKNOWN:
        return f"{LABELS.get(device_type, 'Unknown')} Device"

    return ""

