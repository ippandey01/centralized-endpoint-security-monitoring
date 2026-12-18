"""Telemetry ingestion, risk scoring, incident correlation, and response orchestration."""

from __future__ import annotations

import json
import secrets
from typing import Any, Dict, List

from ..database import Database, utc_now_iso
from ..detection.engine import DetectionEngine
from ..models import TelemetryBatch
from ..wireshark.packet_detector import summarize_packets


SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


class TelemetryIngestionService:
    """Persists endpoint telemetry, triggers detection, correlates incidents, and manages risk."""

    def __init__(self, db: Database, engine: DetectionEngine) -> None:
        self.db = db
        self.engine = engine

    def process_telemetry(self, agent_id: str, batch: TelemetryBatch) -> Dict[str, Any]:
        now = utc_now_iso()
        endpoint = self.db.fetch_one("SELECT * FROM endpoints WHERE agent_id = ?", (agent_id,))
        if endpoint is None:
            raise ValueError(f"Unknown agent_id {agent_id}")

        raw_alerts = self.engine.evaluate_batch(agent_id, batch)
        auth_fail_count = sum(1 for a in batch.auth_events if a.outcome == "FAILURE")
        non_baseline_files = [f for f in batch.file_events if f.event_type != "BASELINE"]
        pcap_summary = batch.pcap_summary or (summarize_packets(batch.packets) if batch.packets else {})

        # Update FIM baselines for incoming file events
        for fe in batch.file_events:
            if fe.event_type == "DELETED":
                self.db.execute(
                    "DELETE FROM fim_baselines WHERE agent_id = ? AND file_path = ?",
                    (agent_id, fe.path),
                )
            elif fe.sha256:
                self.db.execute(
                    """
                    INSERT INTO fim_baselines (agent_id, file_path, sha256, size_bytes, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(agent_id, file_path) DO UPDATE SET
                        sha256=excluded.sha256,
                        size_bytes=excluded.size_bytes,
                        updated_at=excluded.updated_at
                    """,
                    (agent_id, fe.path, fe.sha256, fe.size_bytes, now),
                )

        # Persist snapshots
        self.db.execute(
            """
            INSERT INTO telemetry_snapshots
            (agent_id, recorded_at, cpu_percent, memory_percent, disk_percent,
             process_count, socket_count, packet_count, auth_fail_count, file_event_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                agent_id,
                now,
                batch.cpu_percent,
                batch.memory_percent,
                batch.disk_percent,
                len(batch.processes),
                len(batch.sockets),
                len(batch.packets),
                auth_fail_count,
                len(non_baseline_files),
            ),
        )

        # Correlate alerts into active endpoint incident
        created_alerts: List[Dict[str, Any]] = []
        incident_id: str | None = None
        if raw_alerts:
            open_inc = self.db.fetch_one(
                """
                SELECT * FROM incidents
                WHERE agent_id = ? AND status IN ('OPEN', 'INVESTIGATING')
                ORDER BY updated_at DESC LIMIT 1
                """,
                (agent_id,),
            )
            if open_inc is None:
                incident_id = f"INC-{secrets.token_hex(4).upper()}"
                highest = max(raw_alerts, key=lambda a: SEVERITY_RANK.get(a["severity"], 0))
                tactics = sorted({a["mitre_tactic"] for a in raw_alerts})
                self.db.execute(
                    """
                    INSERT INTO incidents
                    (id, agent_id, hostname, title, highest_severity, status, alert_count, mitre_tactics_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        agent_id,
                        batch.hostname,
                        f"Multi-layer security activity on {batch.hostname}: {highest['rule_name']}",
                        highest["severity"],
                        len(raw_alerts),
                        json.dumps(tactics),
                        now,
                        now,
                    ),
                )
            else:
                incident_id = open_inc["id"]
                existing_tactics = set(json.loads(open_inc["mitre_tactics_json"] or "[]"))
                existing_tactics.update(a["mitre_tactic"] for a in raw_alerts)
                highest_sev = max(
                    [open_inc["highest_severity"], *[a["severity"] for a in raw_alerts]],
                    key=lambda s: SEVERITY_RANK.get(s, 0),
                )
                self.db.execute(
                    """
                    UPDATE incidents
                    SET highest_severity = ?, alert_count = alert_count + ?,
                        mitre_tactics_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (highest_sev, len(raw_alerts), json.dumps(sorted(existing_tactics)), now, incident_id),
                )

            for alert in raw_alerts:
                alert_id = f"ALT-{secrets.token_hex(5).upper()}"
                self.db.execute(
                    """
                    INSERT INTO alerts
                    (id, agent_id, hostname, incident_id, rule_id, rule_name, source_layer,
                     severity, risk_points, mitre_tactic, mitre_technique, title, description,
                     remediation, evidence_json, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                    """,
                    (
                        alert_id,
                        agent_id,
                        batch.hostname,
                        incident_id,
                        alert["rule_id"],
                        alert["rule_name"],
                        alert["source_layer"],
                        alert["severity"],
                        alert["risk_points"],
                        alert["mitre_tactic"],
                        alert["mitre_technique"],
                        alert["title"],
                        alert["description"],
                        alert["remediation"],
                        json.dumps(alert["evidence"]),
                        now,
                        now,
                    ),
                )
                created_alerts.append({"id": alert_id, "agent_id": agent_id, "hostname": batch.hostname, **alert})

        # Compute updated dynamic risk score (decay baseline + open alert pressure)
        open_alerts_row = self.db.fetch_one(
            """
            SELECT COALESCE(SUM(risk_points), 0) AS open_points
            FROM alerts
            WHERE agent_id = ? AND status IN ('OPEN', 'ACKNOWLEDGED', 'INVESTIGATING')
            """,
            (agent_id,),
        )
        open_points = float((open_alerts_row or {}).get("open_points") or 0.0)
        new_risk = min(100.0, round(open_points, 1))

        is_isolated = int(endpoint["is_isolated"])
        if is_isolated:
            ep_status = "ISOLATED"
        elif new_risk >= 40.0:
            ep_status = "AT_RISK"
        else:
            ep_status = "ONLINE"

        fim_status = "TAMPER_ALERT" if any(
            a["source_layer"] == "linux_fim" for a in created_alerts
        ) else endpoint["fim_status"]

        self.db.execute(
            """
            UPDATE endpoints
            SET hostname = ?, os_name = ?, os_version = ?, ip_address = ?, agent_version = ?,
                tools_available_json = ?, status = ?, firewall_status = ?, risk_score = ?,
                cpu_percent = ?, memory_percent = ?, disk_percent = ?, uptime_seconds = ?,
                fim_status = ?, last_seen_at = ?, latest_processes_json = ?,
                latest_sockets_json = ?, latest_pcap_summary_json = ?
            WHERE agent_id = ?
            """,
            (
                batch.hostname,
                batch.os_name,
                batch.os_version,
                batch.ip_address,
                batch.agent_version,
                json.dumps(batch.tools_available or json.loads(endpoint["tools_available_json"] or "[]")),
                ep_status,
                batch.firewall_status,
                new_risk,
                batch.cpu_percent,
                batch.memory_percent,
                batch.disk_percent,
                batch.uptime_seconds,
                fim_status,
                now,
                json.dumps([p.model_dump() for p in batch.processes[:30]]),
                json.dumps([s.model_dump() for s in batch.sockets[:40]]),
                json.dumps(pcap_summary),
                agent_id,
            ),
        )

        return {
            "agent_id": agent_id,
            "hostname": batch.hostname,
            "status": ep_status,
            "risk_score": new_risk,
            "incident_id": incident_id,
            "alerts_generated": created_alerts,
        }

    def recompute_endpoint_risk(self, agent_id: str) -> float:
        endpoint = self.db.fetch_one("SELECT is_isolated FROM endpoints WHERE agent_id = ?", (agent_id,))
        if endpoint is None:
            return 0.0
        row = self.db.fetch_one(
            """
            SELECT COALESCE(SUM(risk_points), 0) AS open_points
            FROM alerts
            WHERE agent_id = ? AND status IN ('OPEN', 'ACKNOWLEDGED', 'INVESTIGATING')
            """,
            (agent_id,),
        )
        score = min(100.0, round(float((row or {}).get("open_points") or 0.0), 1))
        status_val = "ISOLATED" if endpoint["is_isolated"] else ("AT_RISK" if score >= 40.0 else "ONLINE")
        self.db.execute(
            "UPDATE endpoints SET risk_score = ?, status = ? WHERE agent_id = ?",
            (score, status_val, agent_id),
        )
        return score
