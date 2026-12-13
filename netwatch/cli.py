"""
netwatch - a CLI for discovering, inspecting, and (on your own network)
managing devices on your LAN.

Run `netwatch --help` or `netwatch <command> --help` for details.
"""
import argparse
import sys

from tabulate import tabulate

from . import blocker, db, monitor, portscan, scanner, traceroute, utils


def _resolve_target(identifier: str):
    """Accept either an IP or a MAC on the CLI and return (ip, mac),
    resolving whichever half is missing via a fresh ARP scan / request."""
    if ":" in identifier or "-" in identifier:
        mac = identifier.replace("-", ":").lower()
        # Find its current IP from known_devices / a fresh scan.
        for row in db.known_devices():
            if row[0].lower() == mac:
                return row[1], mac
        print("[!] Don't know that MAC's current IP yet -- run 'netwatch scan' first.")
        sys.exit(1)
    else:
        ip = identifier
        mac = blocker.get_mac_for_ip(ip)
        if not mac:
            print(f"[!] Couldn't resolve a MAC address for {ip}. Is it online?")
            sys.exit(1)
        return ip, mac


def cmd_scan(args):
    print(f"[*] Scanning {args.cidr or utils.get_subnet_cidr()} ...")
    devices = scanner.arp_scan(
        cidr=args.cidr, timeout=args.timeout,
        resolve_names=not args.no_resolve, online_vendor=args.online_vendor,
    )
    if not devices:
        print("No devices responded. Try again, or pass --cidr explicitly.")
        return

    rows = []
    for d in devices:
        db.record_sighting(d.ip, d.mac, d.hostname, d.vendor_name)
        tag = " (gateway)" if d.is_gateway else ""
        rows.append([d.ip + tag, d.mac, d.hostname or "-", d.vendor_name or "-"])

    print(tabulate(rows, headers=["IP", "MAC", "Hostname", "Vendor"]))
    print(f"\n{len(devices)} device(s) found.")


def cmd_hosts(args):
    rows = db.known_devices()
    if not rows:
        print("No history yet -- run 'netwatch scan' first.")
        return
    table = [[row[0], row[1], row[2] or "-", row[3] or "-", row[4]]
             for row in rows]
    print(tabulate(table, headers=["MAC", "Last IP", "Hostname", "Vendor", "Last seen (UTC)"]))


def cmd_ports(args):
    ports = portscan.parse_port_range(args.ports) if args.ports else None
    print(f"[*] Scanning ports on {args.target} ...")
    open_ports = portscan.scan_ports(args.target, ports=ports, timeout=args.timeout)
    if not open_ports:
        print("No open ports found (in the scanned range).")
        return
    rows = [[p, name] for p, name in open_ports.items()]
    print(tabulate(rows, headers=["Port", "Service (guess)"]))


def cmd_traceroute(args):
    print(f"[*] Tracing route to {args.target} ...")
    try:
        hops = traceroute.traceroute(args.target, max_hops=args.max_hops)
    except RuntimeError as e:
        print(f"[!] {e}")
        sys.exit(1)
    rows = [[h, ip, rtt] for h, ip, rtt in hops]
    print(tabulate(rows, headers=["Hop", "IP", "RTT"]))


def cmd_block(args):
    ip, mac = _resolve_target(args.target)
    print(f"[*] Blocking {ip} ({mac}) via ARP spoofing until 'netwatch unblock' is run...")
    pid = blocker.start_block(ip, mac, duration=None)
    db.record_action(mac, "block", ip, note=f"pid={pid}")
    print(f"[+] Blocking. Daemon PID {pid}. Run 'netwatch unblock {args.target}' to restore.")


def cmd_pause(args):
    ip, mac = _resolve_target(args.target)
    seconds = args.minutes * 60
    print(f"[*] Pausing internet for {ip} ({mac}) for {args.minutes} minute(s)...")
    pid = blocker.start_block(ip, mac, duration=seconds)
    db.record_action(mac, "pause", ip, note=f"minutes={args.minutes} pid={pid}")
    print(f"[+] Paused. Will auto-resume in {args.minutes} minute(s), or run "
          f"'netwatch unblock {args.target}' to resume early.")


def cmd_unblock(args):
    ip, mac = _resolve_target(args.target)
    if blocker.stop_block(mac):
        db.record_action(mac, "unblock", ip)
        print(f"[+] {ip} ({mac}) restored.")
    else:
        print(f"[i] {ip} ({mac}) wasn't currently blocked/paused.")


def cmd_blocks(args):
    active = blocker.list_active_blocks()
    if not active:
        print("No active blocks/pauses.")
        return
    rows = [[b["target_ip"], b["target_mac"], b.get("duration") or "indefinite"]
            for b in active]
    print(tabulate(rows, headers=["IP", "MAC", "Duration (s)"]))


def cmd_timeline(args):
    rows = db.timeline_for(args.target, limit=args.limit)
    if not rows:
        print("No history for that IP/MAC yet.")
        return
    print(tabulate(rows, headers=["Time (UTC)", "IP", "MAC", "Hostname"]))


def cmd_monitor(args):
    monitor.run(
        interval=args.interval, cidr=args.cidr,
        resolve_names=not args.no_resolve, online_vendor=args.online_vendor,
        bell=not args.no_bell, webhook=args.webhook, scan_timeout=args.timeout,
    )


def cmd_wake(args):
    target = args.target.strip()
    mac = target
    if ":" not in target and "-" not in target:
        found = None
        for row in db.known_devices():
            if row[1] == target:
                found = row[0]
                break
        if not found:
            print(f"[!] No known MAC for IP '{target}'. Pass a MAC address or run 'netwatch scan' first.")
            sys.exit(1)
        mac = found
    try:
        norm_mac = utils.send_wol(mac, broadcast=args.broadcast, port=args.port)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)
    db.record_action(norm_mac, "wol", note=f"broadcast={args.broadcast}:{args.port}")
    print(f"[+] Sent Wake-on-LAN magic packet to {norm_mac} ({args.broadcast}:{args.port})")


def build_parser():
    p = argparse.ArgumentParser(prog="netwatch", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Discover devices on the local network")
    s.add_argument("--cidr", help="Subnet to scan, e.g. 192.168.1.0/24 (auto-detected by default)")
    s.add_argument("--timeout", type=int, default=3)
    s.add_argument("--no-resolve", action="store_true", help="Skip reverse DNS hostname lookups")
    s.add_argument("--online-vendor", action="store_true",
                    help="Allow an online MAC-vendor lookup for unknown OUIs")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("hosts", help="List every device ever seen")
    s.set_defaults(func=cmd_hosts)

    s = sub.add_parser("ports", help="Scan a host for open TCP ports")
    s.add_argument("target", help="IP address to scan")
    s.add_argument("--ports", help="e.g. '22,80,1000-2000' (defaults to a common-port list)")
    s.add_argument("--timeout", type=float, default=0.5)
    s.set_defaults(func=cmd_ports)

    s = sub.add_parser("traceroute", help="Trace the route to a host")
    s.add_argument("target")
    s.add_argument("--max-hops", type=int, default=30)
    s.set_defaults(func=cmd_traceroute)

    s = sub.add_parser("block", help="Block a device's internet access (ARP spoof, until unblocked)")
    s.add_argument("target", help="IP or MAC address (must be visible in 'netwatch hosts')")
    s.set_defaults(func=cmd_block)

    s = sub.add_parser("pause", help="Temporarily cut a device's internet access")
    s.add_argument("target")
    s.add_argument("--minutes", type=float, default=15)
    s.set_defaults(func=cmd_pause)

    s = sub.add_parser("unblock", help="Restore a blocked/paused device")
    s.add_argument("target")
    s.set_defaults(func=cmd_unblock)

    s = sub.add_parser("blocks", help="List currently active blocks/pauses")
    s.set_defaults(func=cmd_blocks)

    s = sub.add_parser("monitor", help="Watch the network and alert on devices joining/leaving")
    s.add_argument("--interval", type=int, default=30, help="Seconds between scans")
    s.add_argument("--cidr", help="Subnet to scan (auto-detected by default)")
    s.add_argument("--timeout", type=int, default=3, help="ARP scan timeout per cycle")
    s.add_argument("--no-resolve", action="store_true", help="Skip reverse DNS lookups")
    s.add_argument("--online-vendor", action="store_true", help="Allow online MAC-vendor lookups")
    s.add_argument("--no-bell", action="store_true", help="Don't ring the terminal bell on new devices")
    s.add_argument("--webhook", help="Slack/Discord-compatible webhook URL for alerts")
    s.set_defaults(func=cmd_monitor)

    s = sub.add_parser("timeline", help="Show history for an IP or MAC")
    s.add_argument("target")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(func=cmd_timeline)

    s = sub.add_parser("wake", help="Send a Wake-on-LAN magic packet to a MAC or known IP")
    s.add_argument("target", help="MAC address or known IP address")
    s.add_argument("--broadcast", default="255.255.255.255", help="Broadcast address (default: 255.255.255.255)")
    s.add_argument("--port", type=int, default=9, help="UDP port (default: 9)")
    s.set_defaults(func=cmd_wake)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
