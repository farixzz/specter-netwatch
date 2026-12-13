"""
Discover devices on the local subnet via ARP requests.

Requires raw socket access (root / Administrator) and scapy, which in turn
needs libpcap (Linux/Mac) or Npcap (Windows) installed on the host.
"""
from dataclasses import dataclass, field
from typing import List

from . import db, utils, vendor, fingerprint as fp_mod


@dataclass
class Device:
    ip: str
    mac: str
    hostname: str = ""
    vendor_name: str = ""
    is_gateway: bool = False
    device_type: str = ""
    os_hint: str = ""
    device_icon: str = ""
    confidence: int = 0
    custom_name: str = ""
    suggested_name: str = ""


def arp_scan(cidr: str = None, timeout: int = 3, resolve_names: bool = True,
             online_vendor: bool = False) -> List[Device]:
    """
    Broadcast an ARP 'who-has' for every address in `cidr` and collect the
    replies. Returns a list of Device objects. Must be run as root/admin.
    """
    utils.require_admin("scan")

    # Imported lazily so the rest of the CLI works even if scapy / npcap
    # aren't installed yet (e.g. `netwatch --help`).
    from scapy.all import ARP, Ether, srp

    cidr = cidr or utils.get_subnet_cidr()
    gateway_ip = utils.get_default_gateway()
    aliases = db.get_aliases()

    arp = ARP(pdst=cidr)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    answered, _ = srp(packet, timeout=timeout, verbose=False)

    devices = []
    for _, received in answered:
        ip = received.psrc
        mac = received.hwsrc
        alias = aliases.get(mac.lower(), "")
        hostname = alias or (utils.resolve_hostname(ip) if resolve_names else "")
        vname = vendor.lookup(mac, allow_online=online_vendor)
        devices.append(
            Device(
                ip=ip,
                mac=mac,
                hostname=hostname,
                vendor_name=vname,
                is_gateway=(ip == gateway_ip),
                custom_name=alias,
            )
        )

    # ── Fingerprint all devices in parallel (TTL, mDNS, ports) ─────────────
    if resolve_names and devices:
        import threading as _threading

        def _fp(d: Device) -> None:
            try:
                fp = fp_mod.fingerprint(d.ip, d.mac, d.hostname, d.vendor_name)
                d.device_type = fp.device_type
                d.os_hint     = fp.os_hint
                d.device_icon = fp.icon
                d.confidence  = fp.confidence
                if not d.hostname:
                    d.suggested_name = fp_mod.suggest_name(
                        d.vendor_name, d.device_type, d.os_hint, d.is_gateway
                    )
            except Exception:
                pass

        fp_threads = [
            _threading.Thread(target=_fp, args=(d,), daemon=True)
            for d in devices
        ]
        for t in fp_threads:
            t.start()
        for t in fp_threads:
            t.join(timeout=3.0)   # all devices fingerprinted concurrently

    devices.sort(key=lambda d: tuple(int(o) for o in d.ip.split(".")))
    return devices
