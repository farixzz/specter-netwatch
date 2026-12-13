"""
Push alert dispatcher for intruder & new-device notifications.

Supports Discord Webhooks, Telegram Bot API, and ntfy.sh using only Python's
standard library (`urllib.request`, `json`, `threading`).
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from . import db


def _post_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None,
               timeout: float = 6.0) -> None:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "User-Agent": "Specter-NetWatch/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp.read()


def _send_discord(webhook_url: str, title: str, message: str,
                  fields: Optional[Dict[str, str]] = None, is_test: bool = False) -> None:
    embed: Dict[str, Any] = {
        "title": title,
        "description": message,
        "color": 0x10B981 if is_test else 0xEF4444,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "footer": {"text": "Specter Network Monitor"},
    }
    if fields:
        embed["fields"] = [
            {"name": k, "value": str(v) or "—", "inline": True}
            for k, v in fields.items()
        ]
    _post_json(webhook_url, {"username": "Specter", "embeds": [embed]})


def _send_telegram(bot_token: str, chat_id: str, title: str, message: str,
                   fields: Optional[Dict[str, str]] = None) -> None:
    lines = [f"{title}", "", message]
    if fields:
        lines.append("")
        for k, v in fields.items():
            lines.append(f"• {k}: {v or '—'}")
    text = "\n".join(lines)
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    _post_json(url, {"chat_id": chat_id, "text": text})


def _send_ntfy(server: str, topic: str, title: str, message: str,
               fields: Optional[Dict[str, str]] = None, is_test: bool = False) -> None:
    base = (server or "https://ntfy.sh").rstrip("/")
    url = f"{base}/{topic.lstrip('/')}"
    lines = [message]
    if fields:
        lines.append("")
        for k, v in fields.items():
            lines.append(f"{k}: {v or '—'}")
    body = "\n".join(lines).encode("utf-8")
    # HTTP header values must be latin-1 safe
    safe_title = title.encode("ascii", errors="ignore").decode("ascii").strip() or "Specter Alert"
    headers = {
        "Title": safe_title,
        "Priority": "default" if is_test else "high",
        "Tags": "white_check_mark" if is_test else "rotating_light,shield",
        "User-Agent": "Specter-NetWatch/1.0",
    }
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=6.0) as resp:
        resp.read()


def dispatch_alert(
    title: str,
    message: str,
    fields: Optional[Dict[str, str]] = None,
    is_test: bool = False,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Send an alert to every configured channel and return per-channel status."""
    cfg = settings if settings is not None else db.get_alert_settings()
    results: Dict[str, str] = {}
    sent_any = False

    discord_url = (cfg.get("discord_webhook") or "").strip()
    if discord_url:
        try:
            _send_discord(discord_url, title, message, fields=fields, is_test=is_test)
            results["discord"] = "ok"
            sent_any = True
        except Exception as exc:
            results["discord"] = f"error: {exc}"
    else:
        results["discord"] = "not configured"

    tg_token = (cfg.get("telegram_bot_token") or "").strip()
    tg_chat  = (cfg.get("telegram_chat_id") or "").strip()
    if tg_token and tg_chat:
        try:
            _send_telegram(tg_token, tg_chat, title, message, fields=fields)
            results["telegram"] = "ok"
            sent_any = True
        except Exception as exc:
            results["telegram"] = f"error: {exc}"
    else:
        results["telegram"] = "not configured"

    ntfy_topic  = (cfg.get("ntfy_topic") or "").strip()
    ntfy_server = (cfg.get("ntfy_server") or "https://ntfy.sh").strip()
    if ntfy_topic:
        try:
            _send_ntfy(ntfy_server, ntfy_topic, title, message, fields=fields, is_test=is_test)
            results["ntfy"] = "ok"
            sent_any = True
        except Exception as exc:
            results["ntfy"] = f"error: {exc}"
    else:
        results["ntfy"] = "not configured"

    return {"sent_any": sent_any, "channels": results}


def notify_device_joined(
    ip: str,
    mac: str,
    label: str,
    vendor: str = "",
    device_type: str = "",
    is_new: bool = False,
    is_trusted: bool = False,
    async_send: bool = True,
) -> bool:
    """Evaluate alert policy and dispatch an intruder/new-device notification if needed.

    Returns True if an alert was triggered, False if suppressed by policy.
    """
    cfg = db.get_alert_settings()
    if not cfg.get("enabled"):
        return False
    if is_trusted:
        return False
    if cfg.get("alert_on_new_only") and not is_new:
        return False

    title = "🚨 New Unknown Device Joined!" if is_new else "⚠️ Untrusted Device Connected"
    message = (
        f"**{label or ip}** ({ip}) just connected to your network"
        + (" for the very first time." if is_new else " and is not marked as Trusted.")
    )
    fields = {
        "IP Address": ip,
        "MAC Address": mac,
        "Vendor": vendor or "Unknown",
        "Device Type": device_type or "unknown",
        "Status": "Brand New" if is_new else "Untrusted",
    }

    if async_send:
        threading.Thread(
            target=dispatch_alert,
            args=(title, message, fields, False, cfg),
            daemon=True,
        ).start()
    else:
        dispatch_alert(title, message, fields=fields, is_test=False, settings=cfg)
    return True
