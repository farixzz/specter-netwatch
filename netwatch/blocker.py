"""
High-level block/pause/resume API. Spawns and tracks the background
daemon(s) from daemon.py, one per blocked MAC address.

Safety note: this manipulates ARP on the shared LAN. Only use it against
devices on a network you own or are explicitly authorized to manage.
"""
import json
import os
import signal
import subprocess
import sys
import time
from typing import Optional

from . import utils

_STATE_DIR = os.path.join(os.path.expanduser("~"), ".netwatch_blocks")


def _ensure_state_dir():
    os.makedirs(_STATE_DIR, exist_ok=True)


def _pid_file(mac: str) -> str:
    clean = mac.lower().replace(":", "").replace("-", "")
    return os.path.join(_STATE_DIR, clean + ".json")


def _is_pid_running(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    if utils.is_windows():
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == STILL_ACTIVE
                return True
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        except Exception:
            return False
    else:
        try:
            os.kill(int(pid), 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except Exception:
            return False


def _is_entry_active(entry: dict) -> bool:
    if entry.get("method") == "router":
        return True
    dur = entry.get("duration")
    started = entry.get("started")
    if dur and started and (time.time() - float(started)) >= float(dur) + 2.0:
        return False
    return _is_pid_running(entry.get("pid"))


def record_router_block(target_ip: str, target_mac: str) -> None:
    """Track a router-API-enforced block in the local state directory."""
    _ensure_state_dir()
    norm_mac = target_mac.lower().replace("-", ":")
    with open(_pid_file(norm_mac), "w") as f:
        json.dump(
            {
                "pid": None,
                "method": "router",
                "target_ip": target_ip,
                "target_mac": norm_mac,
                "gateway_ip": utils.get_default_gateway() or "",
                "started": time.time(),
                "duration": None,
            },
            f,
        )


def get_mac_for_ip(ip: str, timeout: int = 3) -> Optional[str]:
    """Resolve a single IP's MAC via a targeted ARP request."""
    utils.require_admin("resolve MAC")
    from scapy.all import ARP, Ether, srp

    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    answered, _ = srp(pkt, timeout=timeout, verbose=False)
    for _, received in answered:
        return received.hwsrc
    return None


def is_blocked(mac: str) -> bool:
    path = _pid_file(mac)
    if not os.path.exists(path):
        return False
    try:
        with open(path) as f:
            entry = json.load(f)
        if _is_entry_active(entry):
            return True
        os.remove(path)
    except Exception:
        pass
    return False


def start_block(target_ip: str, target_mac: str, duration: Optional[float] = None,
                 interval: float = 2.0) -> int:
    """
    Start (or restart) an ARP-spoof block against target_ip/target_mac.
    duration=None blocks indefinitely, until `stop_block` is called.
    duration=<seconds> auto-resumes after that many seconds.
    Returns the daemon's PID.
    """
    utils.require_admin("block")
    _ensure_state_dir()

    gateway_ip = utils.get_default_gateway()
    if not gateway_ip:
        raise RuntimeError("Couldn't determine the default gateway IP.")
    gateway_mac = get_mac_for_ip(gateway_ip)
    if not gateway_mac:
        raise RuntimeError(f"Couldn't resolve the gateway's MAC ({gateway_ip}).")

    # If already blocked, stop the previous daemon first so we don't leak
    # processes.
    if is_blocked(target_mac):
        stop_block(target_mac)

    cmd = [
        sys.executable, "-u", "-m", "netwatch.daemon",
        "--target-ip", target_ip,
        "--target-mac", target_mac,
        "--gateway-ip", gateway_ip,
        "--gateway-mac", gateway_mac,
        "--interval", str(interval),
        "--duration", str(duration or 0),
    ]

    creationflags = 0
    start_new_session = True
    if utils.is_windows():
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | 0x08000000  # no window
        start_new_session = False

    import os
    log_dir = os.path.expanduser("~/.netwatch_blocks")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, f"{target_mac.replace(':', '')}_daemon.log")
    
    with open(log_file, "a") as log_f:
        proc = subprocess.Popen(
            cmd,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            start_new_session=start_new_session,
            creationflags=creationflags,
        )

    with open(_pid_file(target_mac), "w") as f:
        json.dump(
            {
                "pid": proc.pid,
                "target_ip": target_ip,
                "target_mac": target_mac,
                "gateway_ip": gateway_ip,
                "started": time.time(),
                "duration": duration,
            },
            f,
        )

    return proc.pid


def stop_block(mac: str) -> bool:
    """Stop an active block/pause for `mac`. Returns True if something
    was actually running."""
    path = _pid_file(mac)
    if not os.path.exists(path):
        return False

    with open(path) as f:
        state = json.load(f)

    pid = state.get("pid")
    if pid:
        try:
            if utils.is_windows():
                # Signal CTRL_BREAK_EVENT first so worker finally-block restores tables
                sig_break = getattr(signal, "CTRL_BREAK_EVENT", None)
                if sig_break is not None:
                    try:
                        os.kill(int(pid), sig_break)
                        time.sleep(0.4)
                    except Exception:
                        pass
                if _is_pid_running(pid):
                    subprocess.run(
                        ["taskkill", "/PID", str(pid), "/F"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
            else:
                os.kill(int(pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
        except Exception:
            pass

    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass
    return True


def list_active_blocks():
    try:
        _ensure_state_dir()
        entries = os.listdir(_STATE_DIR)
    except OSError:
        return []
    blocks = []
    for name in entries:
        if not name.endswith(".json"):
            continue
        full_path = os.path.join(_STATE_DIR, name)
        try:
            with open(full_path) as f:
                data = json.load(f)
            if _is_entry_active(data):
                blocks.append(data)
            else:
                try:
                    os.remove(full_path)
                except OSError:
                    pass
        except Exception:
            continue
    return blocks
