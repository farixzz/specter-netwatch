"""
Traceroute. Shells out to the OS-native tool (tracert on Windows,
traceroute on Linux/Mac) since that avoids needing raw-socket privileges
on Windows and handles ICMP quirks the OS already knows how to deal with.
"""
import re
import shutil
import subprocess
from typing import List, Tuple

from . import utils


def _which_tool() -> str:
    if utils.is_windows():
        return "tracert"
    tool = shutil.which("traceroute")
    return tool or "traceroute"


def traceroute(target: str, max_hops: int = 30) -> List[Tuple[int, str, str]]:
    """
    Run traceroute against `target`. Returns a list of
    (hop_number, ip_or_star, rtt_ms_or_empty) tuples.
    Raises RuntimeError if the underlying binary isn't available.
    """
    tool = _which_tool()
    if utils.is_windows():
        cmd = [tool, "-h", str(max_hops), "-d", target]
    else:
        if not shutil.which("traceroute"):
            raise RuntimeError(
                "The 'traceroute' binary isn't installed. On Debian/Ubuntu: "
                "sudo apt install traceroute"
            )
        cmd = [tool, "-m", str(max_hops), "-n", target]

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=max_hops * 3 + 10
        )
    except FileNotFoundError:
        raise RuntimeError(f"'{tool}' not found on this system.")

    return _parse_output(proc.stdout)


def _parse_output(output: str) -> List[Tuple[int, str, str]]:
    hops = []
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    for line in output.splitlines():
        line = line.strip()
        if not line or not line[0].isdigit():
            continue
        parts = line.split()
        try:
            hop_num = int(parts[0])
        except ValueError:
            continue

        if "*" in line and not ip_re.search(line):
            hops.append((hop_num, "*", ""))
            continue

        ip_match = ip_re.search(line)
        ip = ip_match.group(1) if ip_match else "*"

        rtt_match = re.search(r"([\d.]+)\s*ms", line)
        rtt = f"{rtt_match.group(1)} ms" if rtt_match else ""

        hops.append((hop_num, ip, rtt))
    return hops
