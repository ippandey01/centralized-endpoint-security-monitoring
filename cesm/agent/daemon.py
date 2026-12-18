"""Endpoint security agent daemon: collects Linux CLI + tshark telemetry and ships HMAC-signed batches."""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import psutil

from ..models import AuthEvent, PacketCaptureObservation, TelemetryBatch
from ..security import compute_agent_signature
from ..wireshark.tshark_runner import analyze_pcap_file, capture_live_tshark, find_tshark_binary
from .fim import FileIntegrityMonitor
from .linux_tools import (
    build_iptables_block_command,
    collect_active_users_live,
    collect_auth_events_live,
    collect_firewall_status_live,
    collect_processes_live,
    collect_sockets_live,
    detect_available_linux_tools,
)


def _detect_primary_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class EndpointAgent:
    """Enrolls with Central Server, runs Linux CLI & Wireshark collectors, signs & ships telemetry."""

    def __init__(
        self,
        server_url: str,
        enrollment_token: str,
        hostname: Optional[str] = None,
        watch_paths: Optional[List[Path]] = None,
        state_dir: Optional[Path] = None,
        capture_interface: Optional[str] = None,
        capture_seconds: int = 3,
        dry_run_response: bool = True,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.enrollment_token = enrollment_token
        self.hostname = hostname or socket.gethostname()
        self.state_dir = Path(state_dir or Path("data") / "agent_state")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.creds_file = self.state_dir / f"{self.hostname}_creds.json"
        self.capture_interface = capture_interface
        self.capture_seconds = capture_seconds
        self.dry_run_response = dry_run_response
        self.agent_id: Optional[str] = None
        self.agent_secret: Optional[str] = None

        default_watch = watch_paths or [self.state_dir / "fim_watched"]
        for p in default_watch:
            if not p.exists() and "." not in p.name:
                p.mkdir(parents=True, exist_ok=True)
        self.fim = FileIntegrityMonitor(
            watch_paths=default_watch,
            baseline_file=self.state_dir / f"{self.hostname}_fim_baseline.json",
        )
        self._load_creds()

    def _load_creds(self) -> None:
        if self.creds_file.is_file():
            try:
                data = json.loads(self.creds_file.read_text(encoding="utf-8"))
                self.agent_id = data.get("agent_id")
                self.agent_secret = data.get("agent_secret")
            except (json.JSONDecodeError, OSError):
                pass

    def enroll(self, client: httpx.Client | None = None) -> Dict[str, Any]:
        payload = {
            "enrollment_token": self.enrollment_token,
            "hostname": self.hostname,
            "os_name": platform.system(),
            "os_version": platform.release(),
            "ip_address": _detect_primary_ip(),
            "agent_version": "1.0.0",
            "tools_available": detect_available_linux_tools(),
            "tags": ["linux-cli", "tshark-capable" if find_tshark_binary() else "builtin-pcap"],
        }
        own_client = client is None
        http = client or httpx.Client(timeout=10.0)
        try:
            resp = http.post(f"{self.server_url}/api/v1/agents/enroll", json=payload)
            resp.raise_for_status()
            data = resp.json()
            self.agent_id = data["agent_id"]
            self.agent_secret = data["agent_secret"]
            self.creds_file.write_text(
                json.dumps({"agent_id": self.agent_id, "agent_secret": self.agent_secret}, indent=2),
                encoding="utf-8",
            )
            return data
        finally:
            if own_client:
                http.close()

    def _signed_headers(self, method: str, path: str, body_bytes: bytes) -> Dict[str, str]:
        if not self.agent_id or not self.agent_secret:
            raise RuntimeError("Agent must enroll before sending signed requests")
        ts = str(int(time.time()))
        sig = compute_agent_signature(self.agent_secret, method, path, ts, body_bytes)
        return {
            "X-Agent-Id": self.agent_id,
            "X-Timestamp": ts,
            "X-Signature": sig,
            "Content-Type": "application/json",
        }

    def collect_telemetry(self) -> TelemetryBatch:
        cpu = round(float(psutil.cpu_percent(interval=0.1)), 2)
        mem = round(float(psutil.virtual_memory().percent), 2)
        try:
            disk = round(float(psutil.disk_usage("/" if os.name != "nt" else os.getcwd()).percent), 2)
        except OSError:
            disk = 0.0
        uptime = max(0, int(time.time() - psutil.boot_time()))

        packets: List[PacketCaptureObservation] = []
        if self.capture_interface and find_tshark_binary():
            with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
                tmp_pcap = Path(tmp.name)
            try:
                ok, _ = capture_live_tshark(self.capture_interface, self.capture_seconds, tmp_pcap)
                if ok and tmp_pcap.is_file() and tmp_pcap.stat().st_size > 24:
                    _, packets = analyze_pcap_file(tmp_pcap, prefer_tshark=True)
            finally:
                tmp_pcap.unlink(missing_ok=True)

        return TelemetryBatch(
            hostname=self.hostname,
            os_name=platform.system(),
            os_version=platform.release(),
            ip_address=_detect_primary_ip(),
            cpu_percent=cpu,
            memory_percent=mem,
            disk_percent=disk,
            uptime_seconds=uptime,
            firewall_status=collect_firewall_status_live(),
            tools_available=detect_available_linux_tools(),
            active_users=collect_active_users_live(),
            processes=collect_processes_live(limit=35),
            sockets=collect_sockets_live(limit=45),
            auth_events=collect_auth_events_live(),
            file_events=self.fim.scan_changes(update_baseline=True),
            packets=packets[:200],
        )

    def run_once(self, client: httpx.Client | None = None) -> Dict[str, Any]:
        own_client = client is None
        http = client or httpx.Client(timeout=15.0)
        try:
            if not self.agent_id or not self.agent_secret:
                self.enroll(client=http)

            batch = self.collect_telemetry()
            body_bytes = batch.model_dump_json().encode("utf-8")
            path = "/api/v1/agents/telemetry"
            headers = self._signed_headers("POST", path, body_bytes)
            resp = http.post(f"{self.server_url}{path}", content=body_bytes, headers=headers)
            resp.raise_for_status()
            ingest_result = resp.json()

            self._poll_and_execute_commands(http)
            return ingest_result
        finally:
            if own_client:
                http.close()

    def _poll_and_execute_commands(self, http: httpx.Client) -> None:
        poll_path = "/api/v1/agents/commands"
        headers = self._signed_headers("GET", poll_path, b"")
        resp = http.get(f"{self.server_url}{poll_path}", headers=headers)
        if resp.status_code != 200:
            return
        for cmd in resp.json().get("commands", []):
            status_val, output = self._execute_command(cmd["action"], cmd.get("parameters") or {})
            ack_path = f"/api/v1/agents/commands/{cmd['id']}/ack"
            ack_bytes = json.dumps({"status": status_val, "output": output}).encode("utf-8")
            ack_headers = self._signed_headers("POST", ack_path, ack_bytes)
            http.post(f"{self.server_url}{ack_path}", content=ack_bytes, headers=ack_headers)

    def _execute_command(self, action: str, params: Dict[str, Any]) -> tuple[str, str]:
        if action == "SYNC_FIM_BASELINE":
            events = self.fim.initialize_baseline()
            return "EXECUTED", f"Re-indexed {len(events)} FIM baseline entries"

        if action == "BLOCK_IP_IPTABLES":
            target_ip = str(params.get("ip", "")).strip()
            try:
                cmd = build_iptables_block_command(target_ip)
            except ValueError as exc:
                return "FAILED", f"Invalid IP parameter: {exc}"
            if self.dry_run_response or platform.system() != "Linux":
                return "EXECUTED", f"[DRY-RUN] Would execute: {' '.join(cmd)}"
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0:
                return "EXECUTED", f"Applied firewall block: {' '.join(cmd)}"
            return "FAILED", (proc.stderr or "iptables failed").strip()

        if action in {"ISOLATE_HOST", "UNISOLATE_HOST"}:
            mode = "isolation" if action == "ISOLATE_HOST" else "unisolation"
            if self.dry_run_response:
                return "EXECUTED", f"[DRY-RUN] Host {mode} policy recorded"
            return "EXECUTED", f"Host {mode} acknowledged"

        if action == "TERMINATE_PROCESS":
            pid = params.get("pid")
            if not isinstance(pid, int) or pid <= 1:
                return "FAILED", "Valid non-init integer PID required"
            if self.dry_run_response:
                return "EXECUTED", f"[DRY-RUN] Would send SIGTERM to PID {pid}"
            try:
                psutil.Process(pid).terminate()
                return "EXECUTED", f"Sent SIGTERM to PID {pid}"
            except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                return "FAILED", str(exc)

        if action == "RUN_TSHARK_CAPTURE":
            iface = str(params.get("interface") or self.capture_interface or "any")
            dur = int(params.get("duration", 5))
            out = self.state_dir / f"forensic_{int(time.time())}.pcap"
            ok, msg = capture_live_tshark(iface, dur, out)
            return ("EXECUTED" if ok else "FAILED"), msg

        return "FAILED", f"Unsupported action: {action}"
