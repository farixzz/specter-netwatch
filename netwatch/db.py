"""
Local SQLite storage for scan history, so `netwatch timeline` can show
when devices joined/left the network over time.
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

DB_PATH = os.path.join(os.path.expanduser("~"), ".netwatch.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    hostname TEXT,
    vendor TEXT,
    device_type TEXT DEFAULT '',
    os_hint TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sightings_mac ON sightings(mac);
CREATE INDEX IF NOT EXISTS idx_sightings_ts ON sightings(ts);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    mac TEXT NOT NULL,
    ip TEXT,
    action TEXT NOT NULL,   -- block / unblock / pause / resume
    note TEXT
);

CREATE TABLE IF NOT EXISTS aliases (
    mac TEXT PRIMARY KEY,
    name TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    mac  TEXT NOT NULL,
    ip   TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    days TEXT NOT NULL DEFAULT '[0,1,2,3,4,5,6]',
    start_time TEXT NOT NULL,
    end_time   TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    status TEXT NOT NULL,
    devices_audited INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL,
    findings_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audits_ts ON audits(ts);

CREATE TABLE IF NOT EXISTS trusted_devices (
    mac TEXT PRIMARY KEY,
    trusted INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with _connect() as conn:
        conn.executescript(_SCHEMA)
        # Safe migration — SQLite raises if the column already exists; that's fine.
        for _col_sql in [
            "ALTER TABLE sightings ADD COLUMN device_type TEXT DEFAULT ''",
            "ALTER TABLE sightings ADD COLUMN os_hint TEXT DEFAULT ''",
        ]:
            try:
                conn.execute(_col_sql)
            except Exception:
                pass   # column already present


def record_sighting(ip: str, mac: str, hostname: str = "", vendor: str = "",
                    device_type: str = "", os_hint: str = ""):
    init_db()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO sightings (ts, ip, mac, hostname, vendor, device_type, os_hint) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), ip, mac.lower(), hostname, vendor,
             device_type, os_hint),
        )


def record_action(mac: str, action: str, ip: str = "", note: str = ""):
    init_db()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO actions (ts, mac, ip, action, note) VALUES (?, ?, ?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), mac.lower(), ip, action, note),
        )


def known_devices() -> List[Tuple]:
    """Return (mac, last_ip, hostname, vendor, last_seen, device_type, os_hint)
    for every MAC ever seen, most recently seen first.
    Prefers custom alias over any previously resolved non-empty hostname."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            SELECT LOWER(s.mac) as mac,
                   (SELECT s2.ip FROM sightings s2
                    WHERE LOWER(s2.mac) = LOWER(s.mac)
                    ORDER BY s2.id DESC LIMIT 1) as ip,
                   COALESCE(NULLIF(a.name, ''), MAX(NULLIF(s.hostname, '')), ''),
                   COALESCE(MAX(NULLIF(s.vendor, '')), ''),
                   MAX(s.ts) as last_seen,
                   COALESCE(MAX(NULLIF(s.device_type, '')), '') as device_type,
                   COALESCE(MAX(NULLIF(s.os_hint, '')), '')    as os_hint
            FROM sightings s
            LEFT JOIN aliases a ON LOWER(s.mac) = LOWER(a.mac)
            GROUP BY LOWER(s.mac)
            ORDER BY last_seen DESC
            """
        )
        return cur.fetchall()

def update_fingerprint(mac: str, device_type: str, os_hint: str = "") -> None:
    """Persist the fingerprint result for all sightings of this MAC."""
    init_db()
    with _connect() as conn:
        conn.execute(
            "UPDATE sightings SET device_type = ?, os_hint = ? WHERE LOWER(mac) = ?",
            (device_type, os_hint, mac.lower()),
        )

def set_alias(mac: str, name: str):
    """Set or clear a custom name for a device."""
    init_db()
    with _connect() as conn:
        if name:
            conn.execute(
                "INSERT INTO aliases (mac, name) VALUES (?, ?) "
                "ON CONFLICT(mac) DO UPDATE SET name = excluded.name",
                (mac.lower(), name)
            )
        else:
            conn.execute("DELETE FROM aliases WHERE LOWER(mac) = ?", (mac.lower(),))


def get_aliases() -> dict[str, str]:
    """Return a mapping of mac.lower() -> alias name."""
    init_db()
    with _connect() as conn:
        cur = conn.execute("SELECT LOWER(mac), name FROM aliases")
        return dict(cur.fetchall())


def get_alias(mac: str) -> Optional[str]:
    """Return custom alias for a MAC, or None."""
    init_db()
    with _connect() as conn:
        cur = conn.execute("SELECT name FROM aliases WHERE LOWER(mac) = ?", (mac.lower(),))
        row = cur.fetchone()
        return row[0] if row else None



def timeline_for(identifier: str, limit: int = 100) -> List[Tuple[str, str, str, str]]:
    """History for a given IP or MAC: (ts, ip, mac, hostname)."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            SELECT ts, ip, mac, hostname FROM sightings
            WHERE mac = ? OR ip = ?
            ORDER BY ts DESC LIMIT ?
            """,
            (identifier, identifier, limit),
        )
        return cur.fetchall()


def recent_actions(limit: int = 50) -> List[Tuple[str, str, str, str, str]]:
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "SELECT ts, mac, ip, action, note FROM actions "
            "ORDER BY ts DESC LIMIT ?",
            (limit,),
        )
        return cur.fetchall()


# ---------------------------------------------------------------------------
# Schedule CRUD
# ---------------------------------------------------------------------------

def create_schedule(mac: str, ip: str, label: str, days: str,
                    start_time: str, end_time: str) -> int:
    """Insert a new schedule. days is a JSON array string, e.g. '[0,1,5,6]'."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO schedules (mac, ip, label, days, start_time, end_time) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (mac.lower(), ip, label, days, start_time, end_time)
        )
        return cur.lastrowid


def list_schedules() -> list:
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "SELECT id, mac, ip, label, days, start_time, end_time, enabled "
            "FROM schedules ORDER BY id"
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


def delete_schedule(schedule_id: int):
    init_db()
    with _connect() as conn:
        conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))


def toggle_schedule(schedule_id: int, enabled: bool):
    init_db()
    with _connect() as conn:
        conn.execute("UPDATE schedules SET enabled = ? WHERE id = ?",
                     (1 if enabled else 0, schedule_id))


def update_hostname(mac: str, hostname: str):
    """Update the hostname on all sightings for this MAC.
    Called after a manual /api/resolve to persist the result."""
    init_db()
    with _connect() as conn:
        conn.execute(
            "UPDATE sightings SET hostname = ? WHERE LOWER(mac) = ?",
            (hostname, mac.lower())
        )


# ---------------------------------------------------------------------------
# Security Audit Persistence
# ---------------------------------------------------------------------------

def save_audit(report: Dict[str, Any]) -> int:
    """Persist a serialized AuditReport dict and return its row id."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO audits (ts, score, grade, status, devices_audited, summary_json, findings_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                int(report.get("score", 0)),
                str(report.get("grade", "")),
                str(report.get("status", "")),
                int(report.get("devices_audited", 0)),
                json.dumps(report.get("summary", {})),
                json.dumps(report.get("findings", [])),
            ),
        )
        return cur.lastrowid


def get_latest_audit_record() -> Optional[Dict[str, Any]]:
    """Return the most recent persisted audit report dict, or None."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            SELECT ts, score, grade, status, devices_audited, summary_json, findings_json
            FROM audits
            ORDER BY id DESC
            LIMIT 1
            """
        )
        row = cur.fetchone()
        if not row:
            return None
        ts, score, grade, status, devices_audited, summary_json, findings_json = row
        return {
            "timestamp": ts,
            "score": score,
            "grade": grade,
            "status": status,
            "devices_audited": devices_audited,
            "summary": json.loads(summary_json) if summary_json else {},
            "findings": json.loads(findings_json) if findings_json else [],
        }


def list_audits(limit: int = 20) -> List[Dict[str, Any]]:
    """Return recent audit summaries (newest first) for trend tracking."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            SELECT id, ts, score, grade, status, devices_audited, summary_json
            FROM audits
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        out = []
        for row in cur.fetchall():
            aid, ts, score, grade, status, devices_audited, summary_json = row
            out.append({
                "id": aid,
                "timestamp": ts,
                "score": score,
                "grade": grade,
                "status": status,
                "devices_audited": devices_audited,
                "summary": json.loads(summary_json) if summary_json else {},
            })
        return out


# ---------------------------------------------------------------------------
# Trusted Devices
# ---------------------------------------------------------------------------

def set_trusted(mac: str, trusted: bool) -> None:
    """Mark a MAC address as trusted (True) or unknown/untrusted (False)."""
    init_db()
    with _connect() as conn:
        if trusted:
            conn.execute(
                "INSERT INTO trusted_devices (mac, trusted, updated_at) VALUES (?, 1, ?) "
                "ON CONFLICT(mac) DO UPDATE SET trusted = 1, updated_at = excluded.updated_at",
                (mac.lower(), datetime.now(timezone.utc).isoformat()),
            )
        else:
            conn.execute("DELETE FROM trusted_devices WHERE LOWER(mac) = ?", (mac.lower(),))


def get_trusted_macs() -> set:
    """Return the set of lowercase MAC addresses marked as trusted."""
    init_db()
    with _connect() as conn:
        cur = conn.execute("SELECT LOWER(mac) FROM trusted_devices WHERE trusted = 1")
        return {row[0] for row in cur.fetchall()}


def is_trusted(mac: str) -> bool:
    """Return True if `mac` is marked as trusted."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "SELECT trusted FROM trusted_devices WHERE LOWER(mac) = ?",
            (mac.lower(),),
        )
        row = cur.fetchone()
        return bool(row and row[0])


# ---------------------------------------------------------------------------
# Alert Settings (SQLite key-value store)
# ---------------------------------------------------------------------------

_DEFAULT_ALERT_SETTINGS: Dict[str, Any] = {
    "enabled": False,
    "alert_on_new_only": False,
    "discord_webhook": "",
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "ntfy_topic": "",
    "ntfy_server": "https://ntfy.sh",
}


def get_setting(key: str, default: str = "") -> str:
    init_db()
    with _connect() as conn:
        cur = conn.execute("SELECT value FROM settings WHERE key = ?", (key,))
        row = cur.fetchone()
        return row[0] if row else default


def set_setting(key: str, value: str) -> None:
    init_db()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def get_alert_settings() -> Dict[str, Any]:
    """Return persisted push alert settings merged with defaults."""
    raw = get_setting("alert_settings", "")
    merged = dict(_DEFAULT_ALERT_SETTINGS)
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                merged.update(parsed)
        except Exception:
            pass
    return merged


def save_alert_settings(data: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize and persist push alert settings in SQLite."""
    current = get_alert_settings()
    updated = {
        "enabled": bool(data.get("enabled", current["enabled"])),
        "alert_on_new_only": bool(data.get("alert_on_new_only", current["alert_on_new_only"])),
        "discord_webhook": str(data.get("discord_webhook", current["discord_webhook"])).strip(),
        "telegram_bot_token": str(data.get("telegram_bot_token", current["telegram_bot_token"])).strip(),
        "telegram_chat_id": str(data.get("telegram_chat_id", current["telegram_chat_id"])).strip(),
        "ntfy_topic": str(data.get("ntfy_topic", current["ntfy_topic"])).strip(),
        "ntfy_server": (str(data.get("ntfy_server", current["ntfy_server"])).strip() or "https://ntfy.sh"),
    }
    set_setting("alert_settings", json.dumps(updated))
    return updated


# ---------------------------------------------------------------------------
# Authenticated Router Integration Settings
# ---------------------------------------------------------------------------

_DEFAULT_ROUTER_SETTINGS: Dict[str, Any] = {
    "enabled": False,
    "driver": "openwrt",
    "host": "",
    "username": "",
    "password": "",
    "endpoint": "",
    "verify_ssl": False,
    "prefer_router_block": False,
}


def get_router_settings(include_password: bool = False) -> Dict[str, Any]:
    """Return saved router settings. Masks password by default for API responses."""
    raw = get_setting("router_settings", "")
    merged = dict(_DEFAULT_ROUTER_SETTINGS)
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                merged.update(parsed)
        except Exception:
            pass
    has_pw = bool(merged.get("password"))
    if not include_password:
        merged["password"] = ""
    merged["has_password"] = has_pw
    return merged


def save_router_settings(data: Dict[str, Any]) -> Dict[str, Any]:
    """Persist router settings; preserves existing password if omitted/blank."""
    current = get_router_settings(include_password=True)
    incoming_pw = data.get("password")
    password = (
        str(incoming_pw)
        if incoming_pw not in (None, "")
        else current.get("password", "")
    )
    if data.get("clear_password"):
        password = ""

    updated = {
        "enabled":             bool(data.get("enabled", current["enabled"])),
        "driver":              str(data.get("driver", current["driver"])).strip().lower() or "openwrt",
        "host":                str(data.get("host", current["host"])).strip(),
        "username":            str(data.get("username", current["username"])).strip(),
        "password":            password,
        "endpoint":            str(data.get("endpoint", current["endpoint"])).strip(),
        "verify_ssl":          bool(data.get("verify_ssl", current["verify_ssl"])),
        "prefer_router_block": bool(data.get("prefer_router_block", current["prefer_router_block"])),
    }
    set_setting("router_settings", json.dumps(updated))
    safe = dict(updated)
    safe["has_password"] = bool(password)
    safe["password"] = ""
    return safe
