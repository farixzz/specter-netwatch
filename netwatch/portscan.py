"""
Simple, dependency-free TCP connect() port scanner. Doesn't need root
because it uses regular sockets rather than raw SYN packets.
"""
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465,
    587, 631, 993, 995, 1723, 3306, 3389, 5000, 5432, 5900, 6379,
    8000, 8080, 8443, 8888, 9000, 9090, 27017,
]

# A tiny set of well-known service names so output is readable without
# pulling in a full nmap-service-probes database.
_SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
    465: "smtps", 587: "smtp-submission", 631: "ipp", 993: "imaps",
    995: "pop3s", 1723: "pptp", 3306: "mysql", 3389: "rdp",
    5000: "upnp/http-alt", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}


def _check_port(ip: str, port: int, timeout: float) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def scan_ports(ip: str, ports: List[int] = None, timeout: float = 0.5,
                max_workers: int = 100) -> Dict[int, str]:
    """Return {port: service_name} for every open port found."""
    ports = ports or COMMON_PORTS
    open_ports: Dict[int, str] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_check_port, ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            port = futures[future]
            try:
                if future.result():
                    open_ports[port] = _SERVICE_NAMES.get(port, "unknown")
            except Exception:
                continue

    return dict(sorted(open_ports.items()))


def parse_port_range(spec: str) -> List[int]:
    """Parse '22,80,1000-1010' style strings into a list of ints."""
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(chunk))
    return sorted(ports)


# ---------------------------------------------------------------------------
# Port Knowledge Base — Purpose, Risk & Step-by-Step Hardening Guides
# ---------------------------------------------------------------------------
PORT_GUIDE = {
    21: {
        "risk": "high",
        "purpose": "File Transfer Protocol (FTP) — transfers files and login credentials in plaintext.",
        "note": "Vulnerable to password sniffing on local Wi-Fi.",
        "steps": [
            "Stop and disable the FTP server (e.g., vsftpd, FileZilla Server, or IIS FTP) if you don't need it.",
            "Switch to SFTP (over SSH port 22) or FTPS (FTP over TLS) for encrypted transfers.",
            "Block inbound TCP port 21 in your OS firewall.",
        ],
    },
    22: {
        "risk": "low",
        "purpose": "Secure Shell (SSH) — encrypted remote terminal access and SFTP file transfer.",
        "note": "Safe when hardened with SSH keys; risky with weak passwords.",
        "steps": [
            "Disable password authentication in /etc/ssh/sshd_config (PasswordAuthentication no) and use SSH keys.",
            "Disable root login (PermitRootLogin no).",
            "Restrict port 22 to trusted LAN IPs via firewall if remote access isn't needed.",
        ],
    },
    23: {
        "risk": "critical",
        "purpose": "Telnet — legacy unencrypted remote shell transmitting passwords and commands in cleartext.",
        "note": "Should be disabled immediately on every device.",
        "steps": [
            "Disable Telnet in the device's web admin panel or OS services (Windows: Turn Windows features off -> Telnet).",
            "Use SSH (port 22) instead for remote management.",
            "Verify port 23 is closed by rescanning from another device.",
        ],
    },
    53: {
        "risk": "low",
        "purpose": "Domain Name System (DNS) — resolves domain names to IP addresses.",
        "note": "Normal on routers, Pi-hole, or AdGuard Home servers.",
        "steps": [
            "Confirm this host is intended to act as a local DNS resolver (router / Pi-hole).",
            "Ensure it is not exposed as an open resolver to the public internet.",
        ],
    },
    80: {
        "risk": "medium",
        "purpose": "HTTP — unencrypted web server or device admin interface.",
        "note": "Logins sent over HTTP can be intercepted on shared Wi-Fi.",
        "steps": [
            "Enable HTTPS (port 443) and redirect HTTP traffic to HTTPS where supported.",
            "On routers, enable 'HTTPS Administration' and disable WAN/remote web management.",
        ],
    },
    135: {
        "risk": "medium",
        "purpose": "Windows MSRPC endpoint mapper — coordinates internal Windows services and COM/DCOM.",
        "note": "Normal on Windows on a trusted home network; block inbound on public Wi-Fi.",
        "steps": [
            "Switch your Windows Wi-Fi/Ethernet profile from Private to Public (Settings -> Network & internet -> active connection).",
            "Do NOT disable the RPC service itself (Windows depends on it) — let Windows Defender Firewall block inbound port 135.",
            "Rescan from another device on the LAN to confirm inbound traffic is blocked (self-scans bypass inbound rules).",
        ],
    },
    139: {
        "risk": "medium",
        "purpose": "NetBIOS Session Service (NetBIOS-SSN) — legacy Windows file and printer sharing.",
        "note": "Safe on a trusted home LAN, but unnecessary for modern networks and risky on public Wi-Fi.",
        "steps": [
            "Switch your network profile to Public in Settings -> Network & internet.",
            "Open Control Panel -> Network and Sharing Center -> Change adapter settings -> right-click adapter -> Properties -> IPv4 -> Advanced -> WINS tab -> select 'Disable NetBIOS over TCP/IP'.",
            "Click OK on all dialogs; port 139 stops listening on that interface immediately.",
        ],
    },
    443: {
        "risk": "low",
        "purpose": "HTTPS — TLS-encrypted web server or management interface.",
        "note": "Standard encrypted web port.",
        "steps": [
            "Keep TLS certificates and web server software up to date.",
            "Use strong admin passwords if this hosts a router or NAS login page.",
        ],
    },
    445: {
        "risk": "high",
        "purpose": "SMB (Server Message Block) — modern Windows file sharing, network drives, and printer sharing.",
        "note": "Normal on a trusted home LAN, but a top target for ransomware and lateral movement on public Wi-Fi.",
        "steps": [
            "Set your Windows network profile to Public (Settings -> Network & internet -> active connection) to block inbound SMB via Windows Defender Firewall.",
            "Open Control Panel -> Network and Sharing Center -> Change advanced sharing settings -> turn OFF 'Network discovery' and 'File and printer sharing'.",
            "Ensure legacy SMBv1 is disabled (Windows Features -> uncheck 'SMB 1.0/CIFS File Sharing Support').",
            "Rescan from a different device to verify port 445 is filtered/closed.",
        ],
    },
    631: {
        "risk": "low",
        "purpose": "Internet Printing Protocol (IPP / CUPS) — network printer discovery and job submission.",
        "note": "Normal on network printers and Linux/macOS print servers.",
        "steps": [
            "If this host isn't sharing a printer, disable the CUPS service or bind it to localhost (127.0.0.1).",
        ],
    },
    3306: {
        "risk": "high",
        "purpose": "MySQL / MariaDB database server listener.",
        "note": "Database ports should rarely be exposed across the entire LAN.",
        "steps": [
            "Set bind-address = 127.0.0.1 in my.cnf / my.ini if only local apps need the database.",
            "Enforce strong user passwords and restrict firewall access on TCP 3306 to trusted IPs only.",
        ],
    },
    3389: {
        "risk": "high",
        "purpose": "Microsoft Remote Desktop Protocol (RDP) — full graphical remote control of Windows.",
        "note": "Frequent target for credential stuffing and brute-force attacks.",
        "steps": [
            "If you don't use Remote Desktop, turn it OFF in Settings -> System -> Remote Desktop.",
            "If needed, require Network Level Authentication (NLA), use a strong account password, and never port-forward 3389 directly to the internet (use a VPN instead).",
        ],
    },
    5000: {
        "risk": "low",
        "purpose": "HTTP-Alt / UPnP / local dev web server (such as Flask or Synology DSM).",
        "note": "Check whether an app or dashboard is intentionally listening here.",
        "steps": [
            "Bind local-only apps to 127.0.0.1 instead of 0.0.0.0 when LAN access isn't required.",
            "Enable token/password authentication if exposed to your local network.",
        ],
    },
    5432: {
        "risk": "high",
        "purpose": "PostgreSQL database server listener.",
        "note": "Keep database ports isolated from untrusted LAN devices.",
        "steps": [
            "Set listen_addresses = 'localhost' in postgresql.conf if remote access isn't required.",
            "Enforce scram-sha-256 authentication in pg_hba.conf and restrict TCP 5432 in the firewall.",
        ],
    },
    5555: {
        "risk": "critical",
        "purpose": "Android Debug Bridge (ADB) over TCP — allows unauthenticated shell access and app installation.",
        "note": "High risk on Android phones, tablets, and Fire TV / Android TV sticks.",
        "steps": [
            "Open Settings -> Developer Options on the Android device.",
            "Turn OFF 'Wireless debugging' / 'ADB debugging over network' immediately.",
            "Rescan to confirm port 5555 is closed.",
        ],
    },
    5900: {
        "risk": "high",
        "purpose": "VNC (Virtual Network Computing) — remote screen sharing.",
        "note": "Often uses weak passwords or lacks transport encryption.",
        "steps": [
            "Disable VNC / Screen Sharing if not actively used.",
            "If required, tunnel VNC over SSH or VPN rather than exposing port 5900 directly on the LAN.",
        ],
    },
    6379: {
        "risk": "critical",
        "purpose": "Redis in-memory data store — often runs without authentication by default.",
        "note": "Exposed Redis instances can be read, wiped, or abused for remote code execution.",
        "steps": [
            "Set 'bind 127.0.0.1 ::1' and 'protected-mode yes' in redis.conf.",
            "Configure a strong 'requirepass' password and block inbound TCP 6379 in your firewall.",
        ],
    },
    8080: {
        "risk": "medium",
        "purpose": "Alternative HTTP web server, proxy, or router/IoT admin panel.",
        "note": "Unencrypted HTTP traffic on an alternate port.",
        "steps": [
            "Confirm which application is listening on 8080 and disable it if unused.",
            "Use HTTPS and authentication for any admin interface.",
        ],
    },
    8443: {
        "risk": "low",
        "purpose": "Alternative HTTPS web server or controller dashboard.",
        "note": "Encrypted, typically used by router/NAS/controller web panels.",
        "steps": [
            "Ensure strong authentication is enabled and software is kept up to date.",
        ],
    },
    27017: {
        "risk": "critical",
        "purpose": "MongoDB database server listener.",
        "note": "Unauthenticated MongoDB instances expose all stored collections to the LAN.",
        "steps": [
            "Set 'net.bindIp: 127.0.0.1' and 'security.authorization: enabled' in mongod.conf.",
            "Block inbound TCP 27017 in your firewall unless explicitly required.",
        ],
    },
}


def get_port_info(port: int, service: str = "") -> dict:
    """Return structured port metadata (purpose, risk, note, hardening steps)."""
    svc = service or _SERVICE_NAMES.get(port, "unknown")
    entry = PORT_GUIDE.get(port)
    if entry:
        return {
            "port": port,
            "service": svc,
            "risk": entry["risk"],
            "purpose": entry["purpose"],
            "note": entry["note"],
            "steps": list(entry["steps"]),
        }
    return {
        "port": port,
        "service": svc,
        "risk": "low",
        "purpose": f"TCP port {port} ({svc}) is accepting connections on this host.",
        "note": "Verify which local application owns this port if unexpected.",
        "steps": [
            f"Identify the listening process (Windows: 'netstat -ano | findstr :{port}', Linux/macOS: 'sudo lsof -i :{port}').",
            "Close or firewall the port if the service is not intentionally shared on the LAN.",
        ],
    }
