"""End-to-end integration tests for FastAPI central server, RBAC, triage, response queue, and CLI."""

from __future__ import annotations

import json
import time
from pathlib import Path

from cesm.cli import main as cli_main
from cesm.security import compute_agent_signature
from cesm.simulator.lab import build_simulated_linux_batches


def _login(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_end_to_end_ingestion_rbac_triage_and_containment(client, test_settings, tmp_path: Path) -> None:
    admin_hdrs = _login(client, "soc_admin", "AdminTestPassword!")
    analyst_hdrs = _login(client, "soc_analyst", "AnalystTestPassword!")
    viewer_hdrs = _login(client, "soc_viewer", "ViewerTestPassword!")

    # Ship simulated Linux CLI + PCAP telemetry batches via signed HMAC requests
    batches = build_simulated_linux_batches(tmp_path / "samples")
    enrolled_ids: dict[str, tuple[str, str]] = {}

    for hostname, ip_addr, batch in batches:
        er = client.post(
            "/api/v1/agents/enroll",
            json={
                "enrollment_token": test_settings.enrollment_token,
                "hostname": hostname,
                "os_name": batch.os_name,
                "os_version": batch.os_version,
                "ip_address": ip_addr,
                "tools_available": batch.tools_available,
            },
        )
        assert er.status_code == 200
        agent_id = er.json()["agent_id"]
        agent_secret = er.json()["agent_secret"]
        enrolled_ids[hostname] = (agent_id, agent_secret)

        body = batch.model_dump_json().encode("utf-8")
        ts = str(int(time.time()))
        sig = compute_agent_signature(agent_secret, "POST", "/api/v1/agents/telemetry", ts, body)
        tr = client.post(
            "/api/v1/agents/telemetry",
            content=body,
            headers={"X-Agent-Id": agent_id, "X-Timestamp": ts, "X-Signature": sig, "Content-Type": "application/json"},
        )
        assert tr.status_code == 200

    overview = client.get("/api/v1/soc/overview", headers=viewer_hdrs).json()
    assert overview["total_endpoints"] == 4
    assert overview["open_alerts"] >= 7

    # Viewer cannot triage alerts or isolate hosts
    first_alert_id = overview["recent_alerts"][0]["id"]
    web_agent_id, web_secret = enrolled_ids["ubuntu-web-01"]
    assert client.patch(
        f"/api/v1/soc/alerts/{first_alert_id}",
        json={"status": "RESOLVED"},
        headers=viewer_hdrs,
    ).status_code == 403
    assert client.post(
        f"/api/v1/soc/endpoints/{web_agent_id}/respond",
        json={"action": "ISOLATE_HOST"},
        headers=viewer_hdrs,
    ).status_code == 403

    # Analyst can isolate host and block attacker IP via iptables
    iso_resp = client.post(
        f"/api/v1/soc/endpoints/{web_agent_id}/respond",
        json={"action": "BLOCK_IP_IPTABLES", "parameters": {"ip": "198.51.100.44"}, "reason": "C2 drop"},
        headers=analyst_hdrs,
    )
    assert iso_resp.status_code == 200
    cmd_id = iso_resp.json()["command_id"]

    # Agent polls signed command endpoint & acknowledges execution
    ts_poll = str(int(time.time()))
    sig_poll = compute_agent_signature(web_secret, "GET", "/api/v1/agents/commands", ts_poll, b"")
    poll = client.get(
        "/api/v1/agents/commands",
        headers={"X-Agent-Id": web_agent_id, "X-Timestamp": ts_poll, "X-Signature": sig_poll},
    )
    assert poll.status_code == 200
    assert len(poll.json()["commands"]) == 1
    assert poll.json()["commands"][0]["id"] == cmd_id

    ack_body = json.dumps({"status": "EXECUTED", "output": "Applied iptables DROP"}).encode("utf-8")
    ts_ack = str(int(time.time()))
    sig_ack = compute_agent_signature(web_secret, "POST", f"/api/v1/agents/commands/{cmd_id}/ack", ts_ack, ack_body)
    ack = client.post(
        f"/api/v1/agents/commands/{cmd_id}/ack",
        content=ack_body,
        headers={"X-Agent-Id": web_agent_id, "X-Timestamp": ts_ack, "X-Signature": sig_ack, "Content-Type": "application/json"},
    )
    assert ack.status_code == 200

    # Admin can toggle rules and inspect audit trail
    assert client.patch("/api/v1/soc/rules/RULE-005", json={"enabled": False}, headers=analyst_hdrs).status_code == 403
    assert client.patch("/api/v1/soc/rules/RULE-005", json={"enabled": False}, headers=admin_hdrs).status_code == 200

    audit_rows = client.get("/api/v1/soc/audit", headers=admin_hdrs).json()
    actions = {r["action"] for r in audit_rows}
    assert "ISSUED_BLOCK_IP_IPTABLES" in actions
    assert "COMMAND_EXECUTED" in actions
    assert "RULE_TOGGLED" in actions


def test_cli_pcap_and_linux_probe_commands(tmp_path: Path, capsys) -> None:
    out_dir = tmp_path / "pcaps"
    assert cli_main(["lab", "generate-pcaps", "--out-dir", str(out_dir)]) == 0
    capsys.readouterr()

    assert cli_main(["pcap", "analyze", str(out_dir / "c2_dns_beacon.pcap"), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["summary"]["total_packets"] == 2
    assert len(parsed["findings"]) >= 2

    assert cli_main(["linux-probe", "--json"]) == 0
    probe = json.loads(capsys.readouterr().out)
    assert "top_processes" in probe
    assert "active_sockets" in probe
