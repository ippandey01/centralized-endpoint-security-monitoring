"""FastAPI Central Collector & Correlation Server for NetWatch-CESM."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect, status

from ..config import Settings, load_settings
from ..database import Database, utc_now_iso
from ..detection.engine import DetectionEngine
from ..models import (
    AlertTriageRequest,
    CommandAckRequest,
    EnrollRequest,
    LoginRequest,
    ResponseCommandRequest,
    RuleToggleRequest,
    TelemetryBatch,
    ThreatIntelCreateRequest,
)
from ..security import (
    ReplayGuard,
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_agent_request,
    verify_password,
)
from .ingestion import TelemetryIngestionService


class AlertStreamHub:
    """In-memory WebSocket broadcaster for real-time CLI `cesm watch` clients."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, event: Dict[str, Any]) -> None:
        payload = json.dumps(event)
        async with self._lock:
            targets = list(self._connections)
        dead: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._connections.discard(ws)


def _seed_users(db: Database, settings: Settings) -> None:
    now = utc_now_iso()
    for username, meta in settings.bootstrap_users.items():
        existing = db.fetch_one("SELECT id FROM users WHERE username = ?", (username,))
        if existing is None:
            db.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, hash_password(meta["password"]), meta["role"], now),
            )


def _sanitize_endpoint(row: Dict[str, Any]) -> Dict[str, Any]:
    cleaned = dict(row)
    cleaned.pop("agent_secret", None)
    for json_col, out_key in (
        ("tools_available_json", "tools_available"),
        ("tags_json", "tags"),
        ("latest_processes_json", "latest_processes"),
        ("latest_sockets_json", "latest_sockets"),
        ("latest_pcap_summary_json", "latest_pcap_summary"),
    ):
        raw = cleaned.pop(json_col, None)
        cleaned[out_key] = json.loads(raw) if raw else ([] if json_col != "latest_pcap_summary_json" else {})
    cleaned["is_isolated"] = bool(cleaned.get("is_isolated", 0))
    return cleaned


def create_app(db_override: Optional[Path] = None, settings_override: Optional[Settings] = None) -> FastAPI:
    settings = settings_override or load_settings(db_override=db_override)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(settings.db_path)
        _seed_users(db, settings)
        engine = DetectionEngine(db)
        app.state.settings = settings
        app.state.db = db
        app.state.engine = engine
        app.state.ingestion = TelemetryIngestionService(db, engine)
        app.state.replay_guard = ReplayGuard()
        app.state.ws_hub = AlertStreamHub()
        try:
            yield
        finally:
            db.close()

    app = FastAPI(
        title="NetWatch-CESM Central Security Server",
        version="1.0.0",
        description="Centralized Endpoint Security Monitoring System (Linux CLI + Wireshark/tshark)",
        lifespan=lifespan,
    )

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "service": "netwatch-cesm", "timestamp": utc_now_iso()}

    # --- Authentication ---
    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest) -> Dict[str, Any]:
        db: Database = app.state.db
        user = db.fetch_one("SELECT * FROM users WHERE username = ?", (body.username,))
        if user is None or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        token = create_access_token(user["username"], user["role"], app.state.settings.signing_secret)
        db.record_audit(user["username"], user["role"], "SOC_LOGIN", "auth", {"method": "password"})
        return {"access_token": token, "token_type": "bearer", "username": user["username"], "role": user["role"]}

    @app.get("/api/v1/auth/me")
    def me(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        return user

    # --- Agent Enrollment & Signed Telemetry ---
    @app.post("/api/v1/agents/enroll")
    def enroll_agent(body: EnrollRequest) -> Dict[str, Any]:
        if not hmac.compare_digest(body.enrollment_token, app.state.settings.enrollment_token):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid enrollment token")

        db: Database = app.state.db
        now = utc_now_iso()
        existing = db.fetch_one("SELECT * FROM endpoints WHERE hostname = ?", (body.hostname,))
        if existing is not None:
            agent_id = existing["agent_id"]
            agent_secret = existing["agent_secret"]
            db.execute(
                """
                UPDATE endpoints
                SET os_name = ?, os_version = ?, ip_address = ?, agent_version = ?,
                    tools_available_json = ?, tags_json = ?, last_seen_at = ?
                WHERE agent_id = ?
                """,
                (
                    body.os_name,
                    body.os_version,
                    body.ip_address,
                    body.agent_version,
                    json.dumps(body.tools_available),
                    json.dumps(body.tags),
                    now,
                    agent_id,
                ),
            )
        else:
            agent_id = f"agt-{secrets.token_hex(6)}"
            agent_secret = secrets.token_urlsafe(32)
            db.execute(
                """
                INSERT INTO endpoints
                (agent_id, hostname, os_name, os_version, ip_address, agent_version,
                 tools_available_json, tags_json, status, agent_secret, enrolled_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ONLINE', ?, ?, ?)
                """,
                (
                    agent_id,
                    body.hostname,
                    body.os_name,
                    body.os_version,
                    body.ip_address,
                    body.agent_version,
                    json.dumps(body.tools_available),
                    json.dumps(body.tags),
                    agent_secret,
                    now,
                    now,
                ),
            )

        db.record_audit(body.hostname, "agent", "AGENT_ENROLLED", agent_id, {"ip": body.ip_address})
        return {"agent_id": agent_id, "agent_secret": agent_secret, "enrolled_at": now}

    @app.post("/api/v1/agents/telemetry")
    async def ingest_telemetry(
        batch: TelemetryBatch,
        endpoint: Dict[str, Any] = Depends(verify_agent_request),
    ) -> Dict[str, Any]:
        result = app.state.ingestion.process_telemetry(endpoint["agent_id"], batch)
        if result["alerts_generated"]:
            await app.state.ws_hub.broadcast(
                {
                    "type": "alerts_created",
                    "agent_id": result["agent_id"],
                    "hostname": result["hostname"],
                    "risk_score": result["risk_score"],
                    "alerts": result["alerts_generated"],
                }
            )
        return result

    @app.get("/api/v1/agents/commands")
    def poll_commands(endpoint: Dict[str, Any] = Depends(verify_agent_request)) -> Dict[str, Any]:
        db: Database = app.state.db
        cmds = db.fetch_all(
            """
            SELECT id, action, parameters_json, reason, issued_by, created_at
            FROM response_commands
            WHERE agent_id = ? AND status = 'PENDING'
            ORDER BY created_at ASC
            """,
            (endpoint["agent_id"],),
        )
        for cmd in cmds:
            cmd["parameters"] = json.loads(cmd.pop("parameters_json") or "{}")
            db.execute(
                "UPDATE response_commands SET status = 'DISPATCHED' WHERE id = ?",
                (cmd["id"],),
            )
        return {"commands": cmds}

    @app.post("/api/v1/agents/commands/{command_id}/ack")
    def ack_command(
        command_id: str,
        body: CommandAckRequest,
        endpoint: Dict[str, Any] = Depends(verify_agent_request),
    ) -> Dict[str, Any]:
        db: Database = app.state.db
        cmd = db.fetch_one(
            "SELECT * FROM response_commands WHERE id = ? AND agent_id = ?",
            (command_id, endpoint["agent_id"]),
        )
        if cmd is None:
            raise HTTPException(status_code=404, detail="Command not found")
        now = utc_now_iso()
        db.execute(
            "UPDATE response_commands SET status = ?, output = ?, executed_at = ? WHERE id = ?",
            (body.status, body.output, now, command_id),
        )
        db.record_audit(
            endpoint["hostname"],
            "agent",
            f"COMMAND_{body.status}",
            command_id,
            {"action": cmd["action"], "output": body.output[:300]},
        )
        return {"command_id": command_id, "status": body.status}

    # --- SOC CLI Operations API ---
    @app.get("/api/v1/soc/overview")
    def soc_overview(_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        db: Database = app.state.db
        endpoints = [_sanitize_endpoint(r) for r in db.fetch_all("SELECT * FROM endpoints ORDER BY risk_score DESC")]
        open_alerts = db.fetch_all(
            "SELECT * FROM alerts WHERE status IN ('OPEN', 'ACKNOWLEDGED', 'INVESTIGATING') ORDER BY created_at DESC LIMIT 50"
        )
        sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        tactic_counts: Dict[str, int] = {}
        for alert in open_alerts:
            sev_counts[alert["severity"]] = sev_counts.get(alert["severity"], 0) + 1
            tactic = alert["mitre_tactic"]
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1

        avg_risk = round(sum(e["risk_score"] for e in endpoints) / len(endpoints), 1) if endpoints else 0.0
        return {
            "total_endpoints": len(endpoints),
            "at_risk_endpoints": sum(1 for e in endpoints if e["status"] == "AT_RISK"),
            "isolated_endpoints": sum(1 for e in endpoints if e["is_isolated"]),
            "open_alerts": len(open_alerts),
            "mean_risk_score": avg_risk,
            "severity_breakdown": sev_counts,
            "mitre_tactics": tactic_counts,
            "endpoints": endpoints,
            "recent_alerts": open_alerts[:15],
        }

    @app.get("/api/v1/soc/endpoints")
    def list_endpoints(_user: Dict[str, Any] = Depends(get_current_user)) -> List[Dict[str, Any]]:
        rows = app.state.db.fetch_all("SELECT * FROM endpoints ORDER BY risk_score DESC, hostname ASC")
        return [_sanitize_endpoint(r) for r in rows]

    @app.get("/api/v1/soc/endpoints/{agent_id}")
    def get_endpoint(agent_id: str, _user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        db: Database = app.state.db
        row = db.fetch_one("SELECT * FROM endpoints WHERE agent_id = ?", (agent_id,))
        if row is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        detail = _sanitize_endpoint(row)
        detail["snapshots"] = db.fetch_all(
            "SELECT * FROM telemetry_snapshots WHERE agent_id = ? ORDER BY id DESC LIMIT 20",
            (agent_id,),
        )
        detail["fim_baselines"] = db.fetch_all(
            "SELECT file_path, sha256, size_bytes, updated_at FROM fim_baselines WHERE agent_id = ?",
            (agent_id,),
        )
        detail["alerts"] = db.fetch_all(
            "SELECT * FROM alerts WHERE agent_id = ? ORDER BY created_at DESC LIMIT 30",
            (agent_id,),
        )
        detail["commands"] = db.fetch_all(
            "SELECT * FROM response_commands WHERE agent_id = ? ORDER BY created_at DESC LIMIT 20",
            (agent_id,),
        )
        return detail

    @app.get("/api/v1/soc/alerts")
    def list_alerts(
        severity: Optional[str] = Query(default=None),
        status_filter: Optional[str] = Query(default=None, alias="status"),
        limit: int = Query(default=100, ge=1, le=500),
        _user: Dict[str, Any] = Depends(get_current_user),
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if status_filter:
            clauses.append("status = ?")
            params.append(status_filter.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where} ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        rows = app.state.db.fetch_all(sql, tuple(params))
        for r in rows:
            r["evidence"] = json.loads(r.pop("evidence_json") or "{}")
        return rows

    @app.patch("/api/v1/soc/alerts/{alert_id}")
    def triage_alert(
        alert_id: str,
        body: AlertTriageRequest,
        user: Dict[str, Any] = Depends(require_roles(["admin", "analyst"])),
    ) -> Dict[str, Any]:
        db: Database = app.state.db
        alert = db.fetch_one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        now = utc_now_iso()
        db.execute(
            "UPDATE alerts SET status = ?, analyst_notes = ?, updated_at = ? WHERE id = ?",
            (body.status, body.notes or alert["analyst_notes"], now, alert_id),
        )
        new_risk = app.state.ingestion.recompute_endpoint_risk(alert["agent_id"])
        db.record_audit(
            user["username"],
            user["role"],
            "ALERT_TRIAGED",
            alert_id,
            {"status": body.status, "new_endpoint_risk": new_risk},
        )
        return {"id": alert_id, "status": body.status, "endpoint_risk_score": new_risk}

    @app.post("/api/v1/soc/endpoints/{agent_id}/respond")
    def issue_response_command(
        agent_id: str,
        body: ResponseCommandRequest,
        user: Dict[str, Any] = Depends(require_roles(["admin", "analyst"])),
    ) -> Dict[str, Any]:
        db: Database = app.state.db
        endpoint = db.fetch_one("SELECT * FROM endpoints WHERE agent_id = ?", (agent_id,))
        if endpoint is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")

        cmd_id = f"CMD-{secrets.token_hex(4).upper()}"
        now = utc_now_iso()
        db.execute(
            """
            INSERT INTO response_commands
            (id, agent_id, action, parameters_json, reason, issued_by, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (cmd_id, agent_id, body.action, json.dumps(body.parameters), body.reason, user["username"], now),
        )
        if body.action == "ISOLATE_HOST":
            db.execute("UPDATE endpoints SET is_isolated = 1, status = 'ISOLATED' WHERE agent_id = ?", (agent_id,))
        elif body.action == "UNISOLATE_HOST":
            db.execute("UPDATE endpoints SET is_isolated = 0 WHERE agent_id = ?", (agent_id,))
            app.state.ingestion.recompute_endpoint_risk(agent_id)

        db.record_audit(
            user["username"],
            user["role"],
            f"ISSUED_{body.action}",
            agent_id,
            {"command_id": cmd_id, "parameters": body.parameters, "reason": body.reason},
        )
        return {"command_id": cmd_id, "agent_id": agent_id, "action": body.action, "status": "PENDING"}

    @app.get("/api/v1/soc/rules")
    def list_rules(_user: Dict[str, Any] = Depends(get_current_user)) -> List[Dict[str, Any]]:
        rows = app.state.db.fetch_all("SELECT * FROM detection_rules ORDER BY rule_id ASC")
        for r in rows:
            r["enabled"] = bool(r["enabled"])
            r["config"] = json.loads(r.pop("config_json") or "{}")
        return rows

    @app.patch("/api/v1/soc/rules/{rule_id}")
    def toggle_rule(
        rule_id: str,
        body: RuleToggleRequest,
        user: Dict[str, Any] = Depends(require_roles(["admin"])),
    ) -> Dict[str, Any]:
        db: Database = app.state.db
        updated = db.execute(
            "UPDATE detection_rules SET enabled = ? WHERE rule_id = ?",
            (1 if body.enabled else 0, rule_id),
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Rule not found")
        db.record_audit(user["username"], user["role"], "RULE_TOGGLED", rule_id, {"enabled": body.enabled})
        return {"rule_id": rule_id, "enabled": body.enabled}

    @app.get("/api/v1/soc/intel")
    def list_intel(_user: Dict[str, Any] = Depends(get_current_user)) -> List[Dict[str, Any]]:
        return app.state.db.fetch_all("SELECT * FROM threat_intel ORDER BY created_at DESC")

    @app.post("/api/v1/soc/intel", status_code=201)
    def add_intel(
        body: ThreatIntelCreateRequest,
        user: Dict[str, Any] = Depends(require_roles(["admin", "analyst"])),
    ) -> Dict[str, Any]:
        db: Database = app.state.db
        ioc_id = f"ioc-{secrets.token_hex(4)}"
        now = utc_now_iso()
        try:
            db.execute(
                """
                INSERT INTO threat_intel (id, indicator_type, value, threat_label, severity, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ioc_id, body.indicator_type, body.value.strip().lower(), body.threat_label, body.severity, body.source, now),
            )
        except Exception as exc:
            raise HTTPException(status_code=409, detail="Indicator already exists") from exc
        db.record_audit(
            user["username"],
            user["role"],
            "IOC_ADDED",
            ioc_id,
            {"type": body.indicator_type, "value": body.value},
        )
        return {"id": ioc_id, "indicator_type": body.indicator_type, "value": body.value.lower()}

    @app.get("/api/v1/soc/audit")
    def list_audit(
        limit: int = Query(default=50, ge=1, le=200),
        _user: Dict[str, Any] = Depends(get_current_user),
    ) -> List[Dict[str, Any]]:
        rows = app.state.db.fetch_all("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["details"] = json.loads(r.pop("details_json") or "{}")
        return rows

    @app.websocket("/ws/alerts")
    async def ws_alerts(websocket: WebSocket) -> None:
        hub: AlertStreamHub = app.state.ws_hub
        await hub.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            await hub.disconnect(websocket)

    return app


app = create_app()
