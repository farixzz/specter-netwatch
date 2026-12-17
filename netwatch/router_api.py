"""
Authenticated Router Plugin Engine (OpenWrt, MikroTik, UniFi, AdGuard/JSON).

Lets network owners connect Specter to their *own* router using their own
admin credentials so Specter can:
  1. Pull exact DHCP hostnames for phones, tablets, and IoT devices.
  2. Optionally apply clean router-level MAC blocking instead of ARP spoofing.

Zero external dependencies — uses Python's standard library (`urllib.request`,
`http.cookiejar`, `ssl`, `json`, `base64`).
"""
from __future__ import annotations

import base64
import http.cookiejar
import json
import ssl
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


def _norm_mac(mac: str) -> str:
    return (mac or "").strip().replace("-", ":").lower()


def _make_ssl_ctx(verify_ssl: bool) -> ssl.SSLContext:
    if verify_ssl:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class RouterClient(ABC):
    name: str = "base"
    label: str = "Base Router"
    supports_block: bool = False
    default_scheme: str = "http"

    def __init__(
        self,
        host: str,
        username: str = "",
        password: str = "",
        verify_ssl: bool = False,
        endpoint: str = "",
    ):
        self.host = (host or "").strip().rstrip("/")
        self.username = (username or "").strip()
        self.password = password or ""
        self.verify_ssl = bool(verify_ssl)
        self.endpoint = (endpoint or "").strip()
        self._cj = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=_make_ssl_ctx(self.verify_ssl)),
            urllib.request.HTTPCookieProcessor(self._cj),
        )

    def _base_url(self) -> str:
        if self.host.startswith("http://") or self.host.startswith("https://"):
            return self.host
        return f"{self.default_scheme}://{self.host}"

    def _request_json(
        self,
        method: str,
        url: str,
        payload: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 6.0,
    ) -> Any:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        hdrs = {
            "Accept": "application/json",
            "User-Agent": "Specter-NetWatch/1.0",
        }
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        with self._opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            return json.loads(raw) if raw else {}

    @abstractmethod
    def login(self) -> None:
        ...

    @abstractmethod
    def get_dhcp_leases(self) -> List[Dict[str, str]]:
        """Return list of {'mac': 'aa:bb:..', 'ip': '192.168..', 'hostname': 'Johns-iPhone'}."""
        ...

    def block_mac(self, mac: str) -> None:
        raise NotImplementedError(f"Router-level blocking is not implemented for '{self.name}'.")

    def unblock_mac(self, mac: str) -> None:
        raise NotImplementedError(f"Router-level unblocking is not implemented for '{self.name}'.")


# ---------------------------------------------------------------------------
# 1. OpenWrt (LuCI / ubus JSON-RPC at /ubus)
# ---------------------------------------------------------------------------
class OpenWrtRouter(RouterClient):
    name = "openwrt"
    label = "OpenWrt (LuCI / ubus)"
    supports_block = True
    default_scheme = "http"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._sid: Optional[str] = None

    def _ubus(self, sid: str, obj: str, method: str, params: dict) -> Any:
        url = f"{self._base_url()}/ubus"
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [sid, obj, method, params],
        }
        resp = self._request_json("POST", url, payload=body)
        if "error" in resp:
            raise RuntimeError(f"OpenWrt ubus error: {resp['error']}")
        result = resp.get("result")
        if not isinstance(result, list) or not result:
            raise RuntimeError("Unexpected OpenWrt ubus response")
        code = result[0]
        if code != 0:
            raise RuntimeError(f"OpenWrt ubus call '{obj}.{method}' failed (code {code})")
        return result[1] if len(result) > 1 else {}

    def login(self) -> None:
        data = self._ubus(
            "00000000000000000000000000000000",
            "session",
            "login",
            {"username": self.username or "root", "password": self.password},
        )
        sid = data.get("ubus_rpc_session")
        if not sid:
            raise RuntimeError("OpenWrt login failed — check username/password.")
        self._sid = sid

    def get_dhcp_leases(self) -> List[Dict[str, str]]:
        if not self._sid:
            self.login()
        data = self._ubus(self._sid, "luci-rpc", "getDHCPLeases", {})
        leases = []
        for item in data.get("dhcp_leases", []) or []:
            mac = _norm_mac(item.get("macaddr", ""))
            ip  = (item.get("ipaddr") or "").strip()
            host = (item.get("hostname") or "").strip()
            if mac and host and host != "*":
                leases.append({"mac": mac, "ip": ip, "hostname": host})
        return leases

    def block_mac(self, mac: str) -> None:
        if not self._sid:
            self.login()
        m = _norm_mac(mac)
        rule_name = f"specter_block_{m.replace(':', '')}"
        self._ubus(self._sid, "uci", "add", {
            "config": "firewall",
            "type": "rule",
            "name": rule_name,
            "values": {
                "name": rule_name,
                "src": "lan",
                "dest": "wan",
                "src_mac": m.upper(),
                "target": "REJECT",
                "proto": "all",
            },
        })
        self._ubus(self._sid, "uci", "commit", {"config": "firewall"})

    def unblock_mac(self, mac: str) -> None:
        if not self._sid:
            self.login()
        m = _norm_mac(mac)
        rule_name = f"specter_block_{m.replace(':', '')}"
        self._ubus(self._sid, "uci", "delete", {
            "config": "firewall",
            "section": rule_name,
        })
        self._ubus(self._sid, "uci", "commit", {"config": "firewall"})


# ---------------------------------------------------------------------------
# 2. MikroTik (RouterOS v7+ REST API)
# ---------------------------------------------------------------------------
class MikroTikRouter(RouterClient):
    name = "mikrotik"
    label = "MikroTik (RouterOS v7 REST)"
    supports_block = True
    default_scheme = "https"

    def _auth_header(self) -> Dict[str, str]:
        raw = f"{self.username}:{self.password}".encode("utf-8")
        return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}

    def login(self) -> None:
        url = f"{self._base_url()}/rest/system/identity"
        self._request_json("GET", url, headers=self._auth_header())

    def get_dhcp_leases(self) -> List[Dict[str, str]]:
        url = f"{self._base_url()}/rest/ip/dhcp-server/lease"
        items = self._request_json("GET", url, headers=self._auth_header())
        leases = []
        if isinstance(items, list):
            for item in items:
                mac  = _norm_mac(item.get("mac-address", ""))
                ip   = (item.get("address") or "").strip()
                host = (item.get("host-name") or item.get("comment") or "").strip()
                if mac and host:
                    leases.append({"mac": mac, "ip": ip, "hostname": host})
        return leases

    def block_mac(self, mac: str) -> None:
        m = _norm_mac(mac).upper()
        url = f"{self._base_url()}/rest/ip/firewall/filter/add"
        self._request_json("POST", url, payload={
            "chain": "forward",
            "src-mac-address": m,
            "action": "drop",
            "comment": f"specter-block:{m.lower()}",
        }, headers=self._auth_header())

    def unblock_mac(self, mac: str) -> None:
        m = _norm_mac(mac)
        url = f"{self._base_url()}/rest/ip/firewall/filter"
        rules = self._request_json("GET", url, headers=self._auth_header())
        if isinstance(rules, list):
            for r in rules:
                if r.get("comment") == f"specter-block:{m}" and r.get(".id"):
                    del_url = f"{self._base_url()}/rest/ip/firewall/filter/{r['.id']}"
                    self._request_json("DELETE", del_url, headers=self._auth_header())


# ---------------------------------------------------------------------------
# 3. Ubiquiti UniFi Controller / UDM
# ---------------------------------------------------------------------------
class UniFiRouter(RouterClient):
    name = "unifi"
    label = "Ubiquiti UniFi / UDM"
    supports_block = True
    default_scheme = "https"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._api_prefix = ""

    def login(self) -> None:
        payload = {"username": self.username, "password": self.password}
        # Try UniFi OS (UDM/UDR) first, fall back to classic Controller
        try:
            self._request_json("POST", f"{self._base_url()}/api/auth/login", payload=payload)
            self._api_prefix = "/proxy/network"
        except Exception:
            self._request_json("POST", f"{self._base_url()}/api/login", payload=payload)
            self._api_prefix = ""

    def get_dhcp_leases(self) -> List[Dict[str, str]]:
        url = f"{self._base_url()}{self._api_prefix}/api/s/default/stat/sta"
        resp = self._request_json("GET", url)
        leases = []
        for item in resp.get("data", []) or []:
            mac  = _norm_mac(item.get("mac", ""))
            ip   = (item.get("ip") or "").strip()
            host = (item.get("name") or item.get("hostname") or "").strip()
            if mac and host:
                leases.append({"mac": mac, "ip": ip, "hostname": host})
        return leases

    def block_mac(self, mac: str) -> None:
        url = f"{self._base_url()}{self._api_prefix}/api/s/default/cmd/stamgr"
        self._request_json("POST", url, payload={"cmd": "block-sta", "mac": _norm_mac(mac)})

    def unblock_mac(self, mac: str) -> None:
        url = f"{self._base_url()}{self._api_prefix}/api/s/default/cmd/stamgr"
        self._request_json("POST", url, payload={"cmd": "unblock-sta", "mac": _norm_mac(mac)})


# ---------------------------------------------------------------------------
# 4. AdGuard Home / Generic JSON DHCP Endpoint
# ---------------------------------------------------------------------------
class GenericJsonRouter(RouterClient):
    """Works out of the box with AdGuard Home (`/control/dhcp/status`) or any
    local JSON endpoint returning DHCP leases (`leases` / `static_leases` / list)."""
    name = "generic-json"
    label = "AdGuard Home / Generic JSON"
    supports_block = False
    default_scheme = "http"

    def _headers(self) -> Dict[str, str]:
        if self.username:
            raw = f"{self.username}:{self.password}".encode("utf-8")
            return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
        return {}

    def _target_url(self) -> str:
        path = self.endpoint or "/control/dhcp/status"
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return f"{self._base_url()}/{path.lstrip('/')}"

    def login(self) -> None:
        self._request_json("GET", self._target_url(), headers=self._headers())

    def get_dhcp_leases(self) -> List[Dict[str, str]]:
        data = self._request_json("GET", self._target_url(), headers=self._headers())
        raw_list: List[Any] = []
        if isinstance(data, list):
            raw_list = data
        elif isinstance(data, dict):
            for key in ("leases", "static_leases", "clients", "data"):
                val = data.get(key)
                if isinstance(val, list):
                    raw_list.extend(val)

        leases = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            mac  = _norm_mac(item.get("mac") or item.get("macaddr") or item.get("mac-address") or "")
            ip   = str(item.get("ip") or item.get("ipaddr") or item.get("address") or "").strip()
            host = str(item.get("hostname") or item.get("name") or item.get("host-name") or "").strip()
            if mac and host and host != "*":
                leases.append({"mac": mac, "ip": ip, "hostname": host})
        return leases


ROUTERS = {
    "openwrt":      OpenWrtRouter,
    "mikrotik":     MikroTikRouter,
    "unifi":        UniFiRouter,
    "generic-json": GenericJsonRouter,
}


def list_drivers() -> List[Dict[str, Any]]:
    return [
        {
            "id": cls.name,
            "label": cls.label,
            "supports_block": cls.supports_block,
            "default_scheme": cls.default_scheme,
        }
        for cls in ROUTERS.values()
    ]


def get_router(name: str, **kwargs) -> RouterClient:
    key = (name or "").strip().lower()
    if key not in ROUTERS:
        raise ValueError(
            f"Unknown router driver '{name}'. Available: {', '.join(ROUTERS)}."
        )
    return ROUTERS[key](**kwargs)
