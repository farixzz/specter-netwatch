"""
Small cross-platform helpers: figure out the local subnet, the default
gateway, whether we're running elevated, and generic pretty-printing.

Hostname resolution uses a two-step fallback:
  1. Standard reverse DNS via socket.gethostbyaddr  (works for most PCs)
  2. mDNS PTR query via raw UDP to 224.0.0.251:5353 (finds .local names
     advertised by phones, IoT devices, Raspberry Pi, etc.)
"""
import ctypes
import ipaddress
import os
import platform
import socket
import struct
import subprocess
import sys
import threading
import time as _time


# ---------------------------------------------------------------------------
# Hostname resolution cache (thread-safe, 5-minute TTL)
# ---------------------------------------------------------------------------
_hostname_cache: dict = {}
_hostname_cache_lock = threading.Lock()
_HOSTNAME_CACHE_TTL = 300  # seconds — re-resolve every 5 minutes


def _cache_get(ip: str) -> str:
    """Return cached hostname for ip, or '' if missing / expired."""
    with _hostname_cache_lock:
        entry = _hostname_cache.get(ip)
        if entry and _time.monotonic() < entry[1]:
            return entry[0]
    return ""


def _cache_set(ip: str, hostname: str) -> None:
    """Store hostname in the cache with a rolling TTL."""
    with _hostname_cache_lock:
        _hostname_cache[ip] = (hostname, _time.monotonic() + _HOSTNAME_CACHE_TTL)


def is_windows() -> bool:
    return platform.system().lower() == "windows"


def is_admin() -> bool:
    """True if running as root (Linux/Mac) or elevated Administrator (Windows)."""
    try:
        if is_windows():
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except Exception:
        return False


def require_admin(feature: str):
    """Print a clear error and exit if we don't have the privileges a
    feature needs (raw sockets / ARP send require admin/root)."""
    if not is_admin():
        hint = (
            "Re-run this command in an elevated ('Run as Administrator') "
            "terminal."
            if is_windows()
            else "Re-run this command with sudo."
        )
        print(f"[!] '{feature}' needs raw socket access. {hint}")
        sys.exit(1)


def get_local_ip() -> str:
    """Return the primary local IPv4 address (the one used to reach the
    internet), without actually sending traffic anywhere."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def get_netmask_for_ip(target_ip: str) -> str:
    """Best-effort netmask lookup for the interface owning target_ip."""
    try:
        import netifaces

        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET, [])
            for a in addrs:
                if a.get("addr") == target_ip:
                    return a.get("netmask", "255.255.255.0")
    except Exception:
        pass
    return "255.255.255.0"


def get_subnet_cidr() -> str:
    """Return something like '192.168.1.0/24' for the current network."""
    ip = get_local_ip()
    mask = get_netmask_for_ip(ip)
    iface = ipaddress.IPv4Interface(f"{ip}/{mask}")
    return str(iface.network)


def get_default_gateway() -> str:
    """Best-effort default gateway lookup, cross-platform."""
    try:
        import netifaces

        gws = netifaces.gateways()
        default = gws.get("default", {}).get(netifaces.AF_INET)
        if default:
            return default[0]
    except Exception:
        pass

    # Fallback: parse OS routing tables.
    try:
        if is_windows():
            out = subprocess.check_output(["route", "print"], text=True, errors="ignore")
            for line in out.splitlines():
                if "0.0.0.0" in line:
                    parts = line.split()
                    # Format: 0.0.0.0  0.0.0.0  <gateway> ...
                    if len(parts) >= 3:
                        gateway = parts[2]
                        # Validate it's a valid IPv4 address
                        try:
                            ipaddress.IPv4Address(gateway)
                            return gateway
                        except (ipaddress.AddressValueError, ValueError):
                            continue
        else:
            out = subprocess.check_output(["ip", "route"], text=True, errors="ignore")
            for line in out.splitlines():
                if line.startswith("default"):
                    return line.split()[2]
    except Exception:
        pass
    return ""


def _std_dns_lookup(ip: str) -> str:
    """Standard reverse-DNS via the OS resolver (fast, works for most PCs)."""
    try:
        name = socket.gethostbyaddr(ip)[0]
        if name and name != ip:
            return name
    except Exception:
        pass
    return ""


def _read_hosts_file(ip: str) -> str:
    """Look up ip in /etc/hosts (or the Windows equivalent) — zero network I/O."""
    path = (
        r"C:\Windows\System32\drivers\etc\hosts"
        if is_windows()
        else "/etc/hosts"
    )
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0] == ip:
                    return parts[1]
    except Exception:
        pass
    return ""


def _read_dhcp_leases(ip: str) -> str:
    """
    Read the hostname that a device announced to the DHCP server.

    Phones and tablets almost always register their real device name
    (e.g. 'Johns-iPhone', 'Galaxy-S24') when requesting an address.
    This is the single most reliable source for mobile-device names.

    Supported formats / paths:
      dnsmasq   — /var/lib/misc/dnsmasq.leases, /tmp/dhcp.leases (OpenWrt)
      ISC dhcpd — /var/lib/dhcp/dhcpd.leases  (client-hostname field)
    """
    import re as _re

    # ── dnsmasq: "<expiry> <mac> <ip> <hostname> <client-id>" ─────────────
    dnsmasq_paths = [
        "/var/lib/misc/dnsmasq.leases",
        "/tmp/dhcp.leases",                       # OpenWrt / DD-WRT
        "/var/lib/dhcpcd/dnsmasq.leases",
        "/run/dnsmasq/dnsmasq-dhcp.leases",
        "/var/lib/dnsmasq/dnsmasq.leases",
    ]
    for path in dnsmasq_paths:
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.strip().split()
                    # Fields: expiry mac ip hostname client-id
                    if len(parts) >= 4 and parts[2] == ip:
                        name = parts[3]
                        if name and name != "*":
                            return name
        except Exception:
            continue

    # ── ISC dhcpd: lease blocks with client-hostname field ────────────────
    for path in ("/var/lib/dhcp/dhcpd.leases", "/var/lib/dhcpd/dhcpd.leases"):
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                content = f.read()
            pattern = r'lease\s+' + _re.escape(ip) + r'\s*\{([^}]+)\}'
            for block in _re.findall(pattern, content, _re.DOTALL):
                m = _re.search(r'client-hostname\s+"([^"]+)"', block)
                if m:
                    return m.group(1).strip()
        except Exception:
            continue

    return ""


def resolve_hostname(ip: str) -> str:
    """
    Best-effort hostname resolution for an IP address.

    All strategies run in parallel; the first non-empty result wins.
    Maximum wall-clock wait ≈ 3.5 s.

    Priority (fastest / most reliable first):
      1. In-memory cache          — instant for recently-resolved IPs
      2. Hosts file               — /etc/hosts or Windows hosts file
      3. DHCP lease files         — phones/tablets register name with DHCP
      4. Standard reverse DNS     — OS resolver PTR (most PCs)
      5. mDNS multicast PTR       — .local names (phones, Pi, smart TVs …)
      6. mDNS unicast PTR         — direct query to device:5353 (iPhones, Android)
      7. NetBIOS Node Status      — Windows PCs, printers, NAS (port 137)
      8. UPnP/SSDP friendly name  — smart TVs, routers, Chromecast, Alexa …
    """
    # 1. Cache hit — return immediately without any I/O
    cached = _cache_get(ip)
    if cached:
        return cached

    # 2-8. Launch all methods as daemon threads; stop on first success.
    result_holder: list = [""]
    found = threading.Event()

    def _try_method(fn):
        if found.is_set():
            return
        try:
            name = fn()
            if name and not found.is_set():
                result_holder[0] = name
                found.set()
        except Exception:
            pass

    methods = [
        lambda: _read_hosts_file(ip),
        lambda: _read_dhcp_leases(ip),
        lambda: _std_dns_lookup(ip),
        lambda: _mdns_ptr_lookup(ip),
        lambda: _mdns_unicast_lookup(ip),
        lambda: _netbios_name_lookup(ip),
        lambda: _upnp_friendly_name(ip),
    ]

    threads = [
        threading.Thread(target=_try_method, args=(m,), daemon=True)
        for m in methods
    ]
    for t in threads:
        t.start()

    found.wait(timeout=3.5)

    result = result_holder[0]
    if result:
        _cache_set(ip, result)
    return result


def _netbios_name_lookup(ip: str, timeout: float = 1.0) -> str:
    """
    Send a NetBIOS Node Status Request to port 137 and extract the
    workstation/server name from the response.  Works for:
      - Windows PCs (shows their computer name)
      - NAS boxes running Samba
      - Printers with NetBIOS enabled
    No admin privileges required.
    """
    # NetBIOS Node Status Request packet
    packet = (
        b"\xff\xfe"          # Transaction ID
        b"\x00\x00"          # Flags: query
        b"\x00\x01"          # Questions: 1
        b"\x00\x00"          # Answer RRs: 0
        b"\x00\x00"          # Authority RRs: 0
        b"\x00\x00"          # Additional RRs: 0
        # Encoded "*" (wildcard) name: 20 bytes of 'CA' + null
        b"\x20"
        b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        b"\x00"
        b"\x00\x21"          # QTYPE: NBSTAT
        b"\x00\x01"          # QCLASS: IN
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(1024)
        sock.close()
        # Response: 56 bytes header + name table
        # Byte 56 = number of names
        if len(data) < 57:
            return ""
        num_names = data[56]
        # Each entry is 18 bytes: 15-char name + type + flags(2)
        for i in range(num_names):
            base = 57 + i * 18
            if base + 16 > len(data):
                break
            raw   = data[base: base + 15]
            ntype = data[base + 15]
            flags = int.from_bytes(data[base + 16: base + 18], "big")
            # Type 0x00 = workstation, not a group name (bit 15 of flags = 0)
            if ntype == 0x00 and not (flags & 0x8000):
                name = raw.decode("ascii", errors="ignore").rstrip()
                if name:
                    return name
    except Exception:
        pass
    return ""


def _ssdp_unicast_probe(ip: str, timeout: float = 1.0) -> str:
    """Send unicast SSDP M-SEARCH to UDP 1900 and extract friendlyName or modelName."""
    import re as _re
    import urllib.request
    msg = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(msg, (ip, 1900))
        data, _ = sock.recvfrom(4096)
        sock.close()
        text = data.decode("utf-8", errors="ignore")
        m = _re.search(r"LOCATION:\s*([^\r\n]+)", text, _re.IGNORECASE)
        if m:
            loc_url = m.group(1).strip()
            req = urllib.request.Request(loc_url, headers={"User-Agent": "Specter/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(8192).decode("utf-8", errors="ignore")
                fn = _re.search(r"<friendlyName>([^<]{1,64})</friendlyName>", body, _re.IGNORECASE)
                if fn:
                    return fn.group(1).strip()
                mn = _re.search(r"<modelName>([^<]{1,64})</modelName>", body, _re.IGNORECASE)
                if mn:
                    return mn.group(1).strip()
    except Exception:
        pass
    return ""


def _upnp_friendly_name(ip: str, timeout: float = 1.5) -> str:
    """
    Attempt to discover device friendly name via:
      1. Real UDP SSDP M-SEARCH on port 1900 (Smart TVs, Roku, Chromecast, speakers)
      2. UPnP XML descriptor files on common HTTP ports
      3. Router / device web interface title (TP-Link, Netgear, ASUS, etc.)
    """
    import re as _re
    import urllib.request
    import urllib.error

    # 1. SSDP unicast probe
    ssdp_name = _ssdp_unicast_probe(ip, timeout=1.0)
    if ssdp_name:
        return ssdp_name

    # 2. UPnP HTTP XML descriptors and Web UI title
    ports = [80, 8080, 49152, 8008]
    paths = ["/description.xml", "/rootDesc.xml", "/upnp/IGD.xml", "/"]

    generic_titles = {
        "", "home", "index", "router", "login", "welcome", "sign in",
        "404 not found", "403 forbidden", "document moved", "bad request",
        "web server", "apache", "nginx", "iis windows", "error", "dashboard"
    }

    for port in ports:
        for path in paths:
            url = f"http://{ip}:{port}{path}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Specter/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = resp.read(4096).decode("utf-8", errors="ignore")
                    m = _re.search(r"<friendlyName>([^<]{1,64})</friendlyName>", body, _re.IGNORECASE)
                    if m:
                        return m.group(1).strip()
                    m = _re.search(r"<modelName>([^<]{1,64})</modelName>", body, _re.IGNORECASE)
                    if m:
                        return m.group(1).strip()
                    if path == "/":
                        m = _re.search(r"<title>([^<]{1,64})</title>", body, _re.IGNORECASE)
                        if m:
                            title = m.group(1).strip()
                            clean_title = _re.sub(r"\s+", " ", title).strip()
                            if clean_title.lower() not in generic_titles:
                                return clean_title
            except Exception:
                continue
    return ""



# ---------------------------------------------------------------------------
# mDNS helpers (raw UDP, no external library needed)
# ---------------------------------------------------------------------------

def _encode_dns_name(name: str) -> bytes:
    """Encode a dotted-label DNS name in wire format."""
    out = b""
    for label in name.rstrip(".").split("."):
        enc = label.encode("ascii")
        out += bytes([len(enc)]) + enc
    return out + b"\x00"


def _decode_dns_name(data: bytes, offset: int) -> str:
    """Decode a DNS name from wire format, following compression pointers."""
    labels: list = []
    visited: set = set()
    while offset < len(data):
        if offset in visited:
            break
        visited.add(offset)
        n = data[offset]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:          # compression pointer
            if offset + 1 >= len(data):
                break
            offset = ((n & 0x3F) << 8) | data[offset + 1]
            continue
        offset += 1
        labels.append(data[offset: offset + n].decode("ascii", errors="replace"))
        offset += n
    return ".".join(labels)


def _parse_mdns_ptr(data: bytes) -> str:
    """Return the first PTR record's target name from a DNS/mDNS response."""
    try:
        if len(data) < 12:
            return ""
        flags    = struct.unpack("!H", data[2:4])[0]
        if not (flags & 0x8000):       # not a response packet
            return ""
        qdcount  = struct.unpack("!H", data[4:6])[0]
        ancount  = struct.unpack("!H", data[6:8])[0]
        if ancount == 0:
            return ""

        offset = 12
        # Skip questions
        for _ in range(qdcount):
            while offset < len(data):
                n = data[offset]
                if n == 0:             offset += 1; break
                if n & 0xC0 == 0xC0:  offset += 2; break
                offset += n + 1
            offset += 4               # QTYPE + QCLASS

        # Parse answer RRs
        for _ in range(ancount):
            # Skip RR owner name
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

            if rtype == 12:            # PTR record
                return _decode_dns_name(data, offset)
            offset += rdlen
    except Exception:
        pass
    return ""


def _parse_mdns_a_hostname(data: bytes, target_ip: str) -> str:
    """
    Scan all RRs in a DNS/mDNS response for an A record whose RDATA matches
    `target_ip`.  If found, return the record's owner name — that IS the device
    hostname.  Useful when a device (e.g. iPhone, modern Android) replies with
    its own A record rather than answering a PTR query.
    """
    try:
        if len(data) < 12:
            return ""
        qdcount = struct.unpack("!H", data[4:6])[0]
        ancount = struct.unpack("!H", data[6:8])[0]
        nscount = struct.unpack("!H", data[8:10])[0]
        arcount = struct.unpack("!H", data[10:12])[0]

        packed_ip = socket.inet_aton(target_ip)

        offset = 12
        # Skip questions
        for _ in range(qdcount):
            while offset < len(data):
                n = data[offset]
                if n == 0:             offset += 1; break
                if n & 0xC0 == 0xC0:  offset += 2; break
                offset += n + 1
            offset += 4  # QTYPE + QCLASS

        # Parse all answer + authority + additional RRs
        for _ in range(ancount + nscount + arcount):
            owner_name = _decode_dns_name(data, offset)
            # Advance past the owner name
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

            if rtype == 1 and rdlen == 4:   # A record
                if data[offset: offset + 4] == packed_ip and owner_name:
                    clean = owner_name.rstrip(".")
                    if clean.lower().endswith(".local"):
                        clean = clean[:-6]
                    return clean

            offset += rdlen
    except Exception:
        pass
    return ""


def _mdns_ptr_lookup(ip: str, timeout: float = 1.5) -> str:
    """
    Send an mDNS PTR query for `ip` and return the resolved hostname,
    or '' if no response is received within `timeout` seconds.

    Uses the QU (Unicast-Response) bit so the answering device can reply
    directly to us instead of multicasting, which means we do not need
    to join the 224.0.0.251 multicast group.
    """
    parts = ip.split(".")
    if len(parts) != 4:
        return ""

    # Reverse-DNS name: 1.2.3.4  ->  4.3.2.1.in-addr.arpa
    arpa = ".".join(reversed(parts)) + ".in-addr.arpa"

    # DNS query: ID=0 (mDNS convention), QU bit set (0x8001)
    packet = (
        struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
        + _encode_dns_name(arpa)
        + struct.pack("!HH", 12, 0x8001)   # QTYPE=PTR, QCLASS=IN|QU
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # Prefer binding to 5353 so we also receive multicast replies;
        # fall back to any port if another mDNS daemon holds 5353.
        try:
            sock.bind(("", 5353))
            mreq = socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            sock.bind(("", 0))            # unicast-only fallback

        sock.sendto(packet, ("224.0.0.251", 5353))

        deadline = _time.monotonic() + timeout
        while True:
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            except Exception:
                continue

            name = _parse_mdns_ptr(data)
            if not name:
                name = _parse_mdns_a_hostname(data, ip)
            if name:
                # Strip trailing dot and .local suffix for clean display
                clean = name.rstrip(".")
                if clean.lower().endswith(".local"):
                    clean = clean[:-6]
                return clean
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass

    return ""


def _mdns_unicast_lookup(ip: str, timeout: float = 1.5) -> str:
    """
    Send an mDNS PTR query **directly** (unicast) to the device on port 5353.

    Many phones and IoT devices (especially iPhones and modern Android) ignore
    the multicast group but respond to unicast queries sent straight to them.
    Also inspects A records in the response — if the device replies with its own
    A record the owner name IS its hostname.

    No admin privileges required.
    """
    parts = ip.split(".")
    if len(parts) != 4:
        return ""

    arpa = ".".join(reversed(parts)) + ".in-addr.arpa"

    # Standard DNS query (ID=0x1234, no QU bit — plain unicast to device)
    packet = (
        struct.pack("!HHHHHH", 0x1234, 0x0000, 1, 0, 0, 0)
        + _encode_dns_name(arpa)
        + struct.pack("!HH", 12, 1)   # QTYPE=PTR, QCLASS=IN
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 5353))
        data, _ = sock.recvfrom(4096)
        name = _parse_mdns_ptr(data)
        if not name:
            name = _parse_mdns_a_hostname(data, ip)
        if name:
            clean = name.rstrip(".")
            if clean.lower().endswith(".local"):
                clean = clean[:-6]
            return clean
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return ""


# ---------------------------------------------------------------------------
# ARP cache reader (instant, no admin needed, no network traffic)
# ---------------------------------------------------------------------------

def get_arp_cache_ips() -> set:
    """Read the OS ARP cache and return a set of IP addresses that are
    currently in it.  This is instant and does not require admin privileges.
    Note: only contains IPs the PC has recently spoken to directly."""
    ips = set()
    try:
        if is_windows():
            out = subprocess.check_output(
                ["arp", "-a"], text=True, errors="ignore",
                creationflags=0x08000000,  # CREATE_NO_WINDOW
            )
        else:
            out = subprocess.check_output(
                ["arp", "-a"], text=True, errors="ignore",
            )
        import re
        for line in out.splitlines():
            # Match IPv4 addresses in the output
            m = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
            if m:
                ip = m.group(1)
                # Skip broadcast and multicast
                if ip.endswith('.255') or ip.startswith('224.') or ip.startswith('239.'):
                    continue
                ips.add(ip)
    except Exception:
        pass
    return ips


def _ping_ip(ip: str, timeout: float = 0.6) -> bool:
    """Return True if the host at `ip` responds to a ping within `timeout` seconds.
    Uses a single ICMP echo with minimal count — no admin needed on Windows."""
    try:
        if is_windows():
            result = subprocess.run(
                ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=0x08000000,  # CREATE_NO_WINDOW
                timeout=timeout + 1,
            )
        else:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", str(int(timeout)), ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout + 1,
            )
        return result.returncode == 0
    except Exception:
        return False


def get_live_ips(known_ips: list, timeout: float = 0.6) -> set:
    """Return the set of IPs from `known_ips` that are currently reachable.

    Strategy (fast, no admin needed):
      1. Read the OS ARP cache instantly — covers IPs the PC talked to recently.
      2. Ping every IP NOT in the ARP cache in parallel — catches all other
         online devices (phones, TVs, etc.) the PC hasn't spoken to recently.
    """
    live = get_arp_cache_ips()
    gateway = get_default_gateway()
    if gateway:
        live.add(gateway)

    # IPs we know about but aren't confirmed alive yet
    to_ping = [ip for ip in known_ips if ip and ip not in live]

    if not to_ping:
        return live

    lock = threading.Lock()

    def _check(ip):
        if _ping_ip(ip, timeout):
            with lock:
                live.add(ip)

    threads = [threading.Thread(target=_check, args=(ip,), daemon=True) for ip in to_ping]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout + 1.5)

    return live


# ---------------------------------------------------------------------------
# IPv6 neighbor table reader
# ---------------------------------------------------------------------------

def get_ipv6_neighbors() -> dict:
    """Read the OS IPv6 neighbor table and return a dict of
    {ipv4_hint -> ipv6_link_local} by matching MAC addresses.
    Also returns {mac -> ipv6_link_local} for direct MAC lookup.

    On Windows uses: netsh interface ipv6 show neighbors
    On Linux uses:   ip -6 neigh
    """
    import re
    mac_to_ipv6 = {}
    try:
        if is_windows():
            out = subprocess.check_output(
                ["netsh", "interface", "ipv6", "show", "neighbors"],
                text=True, errors="ignore",
                creationflags=0x08000000,
            )
            # Lines like: fe80::...  d6-7f-dd-67-2d-65  Reachable
            for line in out.splitlines():
                line = line.strip()
                # Match IPv6 address then MAC
                m = re.match(
                    r'(fe80:[0-9a-f:%]+)\s+([0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2})',
                    line, re.IGNORECASE
                )
                if m:
                    ipv6 = m.group(1).lower()
                    mac  = m.group(2).replace('-', ':').lower()
                    mac_to_ipv6[mac] = ipv6
        else:
            out = subprocess.check_output(
                ["ip", "-6", "neigh"], text=True, errors="ignore",
            )
            for line in out.splitlines():
                m = re.match(
                    r'(fe80:[0-9a-f:]+)\s+dev\s+\S+\s+lladdr\s+([0-9a-f:]{17})',
                    line, re.IGNORECASE
                )
                if m:
                    mac_to_ipv6[m.group(2).lower()] = m.group(1).lower()
    except Exception:
        pass
    return mac_to_ipv6


def mac_to_link_local(mac: str) -> str:
    """Derive the EUI-64 based IPv6 link-local address from a MAC address.
    This works for devices that have NOT randomized their IPv6 address.
    For randomized MACs this will be wrong, but we try the neighbor table first."""
    try:
        parts = mac.replace('-', ':').lower().split(':')
        if len(parts) != 6:
            return ''
        # Insert ff:fe in the middle and flip the U/L bit
        parts[0] = format(int(parts[0], 16) ^ 0x02, '02x')
        eui64 = parts[:3] + ['ff', 'fe'] + parts[3:]
        # Build the link-local address
        groups = [eui64[i] + eui64[i+1] for i in range(0, 8, 2)]
        return 'fe80::' + ':'.join(groups)
    except Exception:
        return ''


# ---------------------------------------------------------------------------
# Wake-on-LAN (WoL) Magic Packet & Ping Latency
# ---------------------------------------------------------------------------

def build_wol_packet(mac: str) -> bytes:
    """Build a standard 102-byte Wake-on-LAN magic packet for `mac`.

    Accepts colon-separated, dash-separated, or bare 12-hex-digit MACs.
    Raises ValueError if the MAC address is invalid.
    """
    cleaned = mac.strip().replace(":", "").replace("-", "").replace(".", "")
    if len(cleaned) != 12:
        raise ValueError(f"Invalid MAC address: {mac!r}")
    try:
        mac_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid MAC address: {mac!r}") from exc
    return b"\xff" * 6 + mac_bytes * 16


def send_wol(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> str:
    """Broadcast a Wake-on-LAN magic packet over UDP. Returns normalized MAC."""
    packet = build_wol_packet(mac)
    cleaned = mac.strip().replace("-", ":").lower()
    if ":" not in cleaned and len(cleaned) == 12:
        cleaned = ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, int(port)))
    return cleaned


def _parse_ping_rtt_ms(output: str):
    """Extract round-trip latency in ms from Windows/Linux/macOS ping output."""
    import re as _re
    if not output:
        return None
    # Windows sub-millisecond: "time<1ms"
    if _re.search(r"time\s*<\s*1\s*ms", output, _re.IGNORECASE):
        return 0.5
    # Windows "time=12ms", Linux/macOS "time=12.4 ms"
    m = _re.search(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", output, _re.IGNORECASE)
    if m:
        return round(float(m.group(1)), 1)
    return None


def ping_latency_ms(ip: str, timeout: float = 0.7):
    """Ping `ip` once and return RTT in milliseconds, or None if unreachable."""
    try:
        if is_windows():
            cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
            kwargs = {"creationflags": 0x08000000}
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
            kwargs = {}
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="ignore",
            timeout=timeout + 1.0,
            **kwargs,
        )
        if res.returncode != 0:
            return None
        return _parse_ping_rtt_ms(res.stdout)
    except Exception:
        return None


def measure_latencies(ips: list, timeout: float = 0.7) -> dict:
    """Measure ping RTT (ms) for multiple IPs concurrently. Returns {ip: ms|None}."""
    unique_ips = [ip for ip in dict.fromkeys(ips) if ip]
    if not unique_ips:
        return {}
    results: dict = {}
    lock = threading.Lock()

    def _probe(target_ip: str):
        ms = ping_latency_ms(target_ip, timeout=timeout)
        with lock:
            results[target_ip] = ms

    threads = [threading.Thread(target=_probe, args=(ip,), daemon=True) for ip in unique_ips]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout + 1.2)
    return results
