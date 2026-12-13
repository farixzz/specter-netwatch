"""
Continuous monitoring loop: repeatedly ARP-scans the LAN, diffs against
the previous scan, and prints an alert whenever a device joins or
leaves -- with an extra flag for devices that have *never* been seen
before (new-to-the-network, not just newly-online).

Optionally posts each alert to a webhook (Slack/Discord-compatible JSON
payload) so you can get pinged outside the terminal.
"""
import json
import sys
import time
import urllib.request
from datetime import datetime

from . import db, scanner, utils


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _send_webhook(url: str, text: str):
    payload = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )
    try:
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        print(f"[!] Webhook post failed: {e}", file=sys.stderr)


def _alert(message: str, bell: bool, webhook: str = None):
    line = f"[{_timestamp()}] {message}"
    print(("\a" if bell else "") + line)
    if webhook:
        _send_webhook(webhook, line)


def run(interval: int = 30, cidr: str = None, resolve_names: bool = True,
         online_vendor: bool = False, bell: bool = True, webhook: str = None,
         scan_timeout: int = 3):
    utils.require_admin("monitor")

    known_macs_ever = {row[0].lower() for row in db.known_devices()}
    previously_online = set()

    print(f"[*] Monitoring {cidr or utils.get_subnet_cidr()} every {interval}s. "
          f"Press Ctrl+C to stop.\n")

    try:
        while True:
            try:
                devices = scanner.arp_scan(
                    cidr=cidr, timeout=scan_timeout,
                    resolve_names=resolve_names, online_vendor=online_vendor,
                )
            except Exception as e:
                print(f"[!] Scan failed ({e}), retrying next cycle.", file=sys.stderr)
                time.sleep(interval)
                continue

            current = {d.mac.lower(): d for d in devices}
            current_macs = set(current.keys())

            joined = current_macs - previously_online
            left = previously_online - current_macs

            for mac in sorted(joined):
                d = current[mac]
                db.record_sighting(d.ip, d.mac, d.hostname, d.vendor_name)
                label = d.hostname or d.vendor_name or "unknown device"
                if mac not in known_macs_ever:
                    _alert(
                        f"NEW DEVICE joined: {d.ip} ({d.mac}) [{label}] "
                        f"-- never seen on this network before",
                        bell, webhook,
                    )
                    known_macs_ever.add(mac)
                else:
                    _alert(f"Device online: {d.ip} ({d.mac}) [{label}]", bell, webhook)

            for mac in sorted(left):
                _alert(f"Device went offline: {mac}", bell=False, webhook=webhook)

            previously_online = current_macs
            time.sleep(interval)

    except KeyboardInterrupt:
        print("\n[*] Monitor stopped.")
