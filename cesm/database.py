"""SQLite WAL persistence layer for NetWatch-CESM."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'viewer')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    os_name TEXT NOT NULL,
    os_version TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL,
    agent_version TEXT NOT NULL DEFAULT '1.0.0',
    tools_available_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ONLINE',
    firewall_status TEXT NOT NULL DEFAULT 'unknown',
    risk_score REAL NOT NULL DEFAULT 0.0,
    cpu_percent REAL NOT NULL DEFAULT 0.0,
    memory_percent REAL NOT NULL DEFAULT 0.0,
    disk_percent REAL NOT NULL DEFAULT 0.0,
    uptime_seconds INTEGER NOT NULL DEFAULT 0,
    fim_status TEXT NOT NULL DEFAULT 'VERIFIED',
    is_isolated INTEGER NOT NULL DEFAULT 0,
    agent_secret TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    latest_processes_json TEXT NOT NULL DEFAULT '[]',
    latest_sockets_json TEXT NOT NULL DEFAULT '[]',
    latest_pcap_summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS telemetry_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL REFERENCES endpoints(agent_id) ON DELETE CASCADE,
    recorded_at TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    memory_percent REAL NOT NULL,
    disk_percent REAL NOT NULL,
    process_count INTEGER NOT NULL,
    socket_count INTEGER NOT NULL,
    packet_count INTEGER NOT NULL,
    auth_fail_count INTEGER NOT NULL,
    file_event_count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_agent_time ON telemetry_snapshots(agent_id, recorded_at);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES endpoints(agent_id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    title TEXT NOT NULL,
    highest_severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    alert_count INTEGER NOT NULL DEFAULT 1,
    mitre_tactics_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_agent_status ON incidents(agent_id, status);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES endpoints(agent_id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    source_layer TEXT NOT NULL DEFAULT 'linux_cli',
    severity TEXT NOT NULL,
    risk_points REAL NOT NULL,
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'OPEN',
    analyst_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id, status);

CREATE TABLE IF NOT EXISTS response_commands (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES endpoints(agent_id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    parameters_json TEXT NOT NULL DEFAULT '{}',
    reason TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    output TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    executed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_agent_status ON response_commands(agent_id, status);

CREATE TABLE IF NOT EXISTS threat_intel (
    id TEXT PRIMARY KEY,
    indicator_type TEXT NOT NULL CHECK(indicator_type IN ('ip', 'domain', 'sha256')),
    value TEXT NOT NULL,
    threat_label TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(indicator_type, value)
);

CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_points REAL NOT NULL,
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    category TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    remediation TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS fim_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL REFERENCES endpoints(agent_id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    UNIQUE(agent_id, file_path)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
"""


DEFAULT_THREAT_INTEL = [
    ("ioc-ip-1", "ip", "198.51.100.44", "C2-Beacon-Endpoint", "CRITICAL", "CESM Threat Feed"),
    ("ioc-ip-2", "ip", "203.0.113.99", "SSH-Bruteforce-Scanner", "HIGH", "CESM Threat Feed"),
    ("ioc-dom-1", "domain", "c2-dropper.lab.invalid", "Malicious Payload Staging", "CRITICAL", "MISP Feed"),
    ("ioc-dom-2", "domain", "tunnel.exfil.invalid", "DNS Exfiltration Tunnel", "HIGH", "MISP Feed"),
    (
        "ioc-hash-1",
        "sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "Empty Marker Payload (Test IoC)",
        "MEDIUM",
        "CESM Lab",
    ),
]


class Database:
    """Thread-safe SQLite manager with WAL mode."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        self.init_schema()

    def init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            now = utc_now_iso()
            for ioc_id, ind_type, val, label, sev, src in DEFAULT_THREAT_INTEL:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO threat_intel
                    (id, indicator_type, value, threat_label, severity, source, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ioc_id, ind_type, val.lower(), label, sev, src, now),
                )
            self._conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur.rowcount

    def record_audit(
        self,
        actor: str,
        actor_role: str,
        action: str,
        target: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.execute(
            """
            INSERT INTO audit_logs (actor, actor_role, action, target, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (actor, actor_role, action, target, json.dumps(details or {}), utc_now_iso()),
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
