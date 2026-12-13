"""
Optional 'clean' blocking path: talk to your router directly instead of
ARP-spoofing. This is more reliable and doesn't touch other devices'
ARP caches, but every router brand has a different (often undocumented)
API, so this module is a small plugin interface rather than a finished
client.

To wire up your router:
  1. Copy one of the example classes below (or write a new one).
  2. Implement block_mac() / unblock_mac() by driving your router's
     web UI (requests + BeautifulSoup) or its official API/app protocol.
  3. Register it in ROUTERS below.
  4. `netwatch block <ip> --method router --router <name>`

Nothing here talks to the network yet -- these are stubs to fill in.
"""
from abc import ABC, abstractmethod


class RouterClient(ABC):
    name = "base"

    @abstractmethod
    def login(self):
        ...

    @abstractmethod
    def block_mac(self, mac: str):
        ...

    @abstractmethod
    def unblock_mac(self, mac: str):
        ...


class GenericHttpRouter(RouterClient):
    """
    Template for routers whose admin page exposes a simple HTTP form for
    MAC filtering / access control (many TP-Link, Netgear, Asus consumer
    routers do). Fill in the URLs/field names from your router's admin
    page (use your browser's Network tab to see the real request).
    """
    name = "generic-http"

    def __init__(self, host: str, username: str, password: str):
        self.host = host
        self.username = username
        self.password = password
        self.session = None

    def login(self):
        import requests

        self.session = requests.Session()
        # Example only -- replace with your router's real login endpoint
        # and payload shape.
        # self.session.post(f"http://{self.host}/login",
        #                    data={"user": self.username, "pass": self.password})
        raise NotImplementedError(
            "Fill in login() for your specific router model."
        )

    def block_mac(self, mac: str):
        raise NotImplementedError(
            "Fill in block_mac() for your specific router model."
        )

    def unblock_mac(self, mac: str):
        raise NotImplementedError(
            "Fill in unblock_mac() for your specific router model."
        )


ROUTERS = {
    "generic-http": GenericHttpRouter,
}


def get_router(name: str, **kwargs) -> RouterClient:
    if name not in ROUTERS:
        raise ValueError(
            f"Unknown router '{name}'. Available: {', '.join(ROUTERS)}. "
            f"See netwatch/router_api.py to add your own."
        )
    return ROUTERS[name](**kwargs)
