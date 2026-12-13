"""
MAC address -> vendor lookup.

Ships with a small built-in table covering common consumer/IoT vendors so
the tool works fully offline. If you want full coverage, download the
official IEEE OUI list and point OUI_CSV_PATH at it (see README), or allow
the optional online fallback (one HTTPS call per unknown vendor, cached).
"""
import json
import os
import urllib.request
from functools import lru_cache

_HERE = os.path.dirname(os.path.abspath(__file__))
_CACHE_FILE = os.path.join(_HERE, "vendor_cache.json")

# A small starter set of OUID prefixes (first 3 octets, no separators,
# uppercase) -> vendor name. Not exhaustive -- extend freely.
_BUILTIN_OUI = {
    "F4F5D8": "Google",
    "3C5AB4": "Google",
    "DCA632": "Raspberry Pi Foundation",
    "B827EB": "Raspberry Pi Foundation",
    "E45F01": "Raspberry Pi Foundation",
    "AC63BE": "Apple",
    "F0189F": "Apple",
    "A45E60": "Apple",
    "3C0754": "Apple",
    "001A11": "Google",
    "18B430": "Nest Labs",
    "7C2664": "Amazon Technologies",
    "FCA667": "Amazon Technologies",
    "44650D": "Amazon Technologies",
    "B0BE76": "Xiaomi",
    "64B473": "Xiaomi",
    "9C93E4": "Xiaomi",
    "F8A2D6": "TP-Link",
    "A0F3C1": "TP-Link",
    "50C7BF": "TP-Link",
    "001DD8": "D-Link",
    "1C7EE5": "D-Link",
    "00179A": "D-Link",
}


def _load_cache() -> dict:
    if os.path.exists(_CACHE_FILE):
        try:
            with open(_CACHE_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _save_cache(cache: dict):
    try:
        with open(_CACHE_FILE, "w") as f:
            json.dump(cache, f)
    except Exception:
        pass


@lru_cache(maxsize=1)
def _cache() -> dict:
    return _load_cache()


def _online_lookup(oui: str) -> str:
    """Best-effort, non-fatal lookup against a public MAC vendor API.
    Silently returns '' on any failure (offline, rate-limited, etc.)."""
    try:
        url = f"https://api.macvendors.com/{oui}"
        with urllib.request.urlopen(url, timeout=2) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", errors="ignore").strip()
    except Exception:
        pass
    return ""


def lookup(mac: str, allow_online: bool = False) -> str:
    """Return a best-guess vendor name for a MAC address, or '' if unknown."""
    if not mac:
        return ""
    oui = mac.upper().replace(":", "").replace("-", "")[:6]

    if oui in _BUILTIN_OUI:
        return _BUILTIN_OUI[oui]

    cache = _cache()
    if oui in cache:
        return cache[oui]

    if allow_online:
        name = _online_lookup(oui)
        if name:
            cache[oui] = name
            _save_cache(cache)
            return name

    return "Unknown"
