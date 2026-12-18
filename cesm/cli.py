"""Unified CLI entrypoint (`cesm`) for Server, Linux Agent, Wireshark PCAP, and SOC Operations."""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import uvicorn

from .agent.daemon import EndpointAgent
from .agent.linux_tools import (
    collect_active_users_live,
    collect_auth_events_live,
    collect_firewall_status_live,
    collect_processes_live,
    collect_sockets_live,
    detect_available_linux_tools,
)
from .config import BASE_DIR, load_settings
from .models import TelemetryBatch
from .server.terminal_soc import (
    print_table,
    render_alerts_table,
    render_endpoints_table,
    render_overview,
    render_pcap_report,
    watch_live_stream,
)
from .simulator.lab import generate_sample_pcaps, run_fleet_simulation
from .wireshark.packet_detector import detect_packet_anomalies, summarize_packets
from .wireshark.tshark_runner import analyze_pcap_file, capture_live_tshark, find_tshark_binary


def _soc_token(server: str, username: Optional[str], password: Optional[str]) -> str:
    settings = load_settings()
    user = username or next(iter(settings.bootstrap_users.keys()))
    pwd = password or settings.bootstrap_users.get(user, {}).get("password")
    if not pwd:
        raise SystemExit("Provide --username and --password or configure .env")
    resp = httpx.post(
        f"{server.rstrip('/')}/api/v1/auth/login",
        json={"username": user, "password": pwd},
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def _soc_headers(server: str, args: argparse.Namespace) -> Dict[str, str]:
    token = _soc_token(server, getattr(args, "username", None), getattr(args, "password", None))
    return {"Authorization": f"Bearer {token}"}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cesm",
        description="NetWatch-CESM: Centralized Endpoint Security Monitoring (Linux CLI + Wireshark)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. Server
    p_srv = sub.add_parser("server", help="Start the centralized collector & detection server")
    p_srv.add_argument("--host", default=None)
    p_srv.add_argument("--port", type=int, default=None)

    # 2. Agent
    p_agt = sub.add_parser("agent", help="Run the endpoint monitoring agent")
    p_agt.add_argument("--server", default="http://127.0.0.1:8000")
    p_agt.add_argument("--token", default=None, help="Enrollment token (defaults to local runtime key)")
    p_agt.add_argument("--hostname", default=None)
    p_agt.add_argument("--iface", default=None, help="Optional interface for live tshark packet capture")
    p_agt.add_argument("--interval", type=int, default=10)
    p_agt.add_argument("--once", action="store_true", help="Collect & ship one telemetry batch then exit")
    p_agt.add_argument("--live-response", action="store_true", help="Execute real iptables/SIGTERM commands (default dry-run)")

    # 3. Linux Probe
    p_probe = sub.add_parser("linux-probe", help="Inspect host telemetry using Linux CLI tools / psutil")
    p_probe.add_argument("--json", action="store_true")

    # 4. Wireshark / PCAP
    p_pcap = sub.add_parser("pcap", help="Wireshark/tshark packet capture and .pcap security analysis")
    pcap_sub = p_pcap.add_subparsers(dest="pcap_cmd", required=True)

    p_pcap_an = pcap_sub.add_parser("analyze", help="Analyze a .pcap file for SYN scans, DNS tunneling, C2 & cleartext creds")
    p_pcap_an.add_argument("file", type=Path)
    p_pcap_an.add_argument("--filter", default="", help="Wireshark display filter (e.g. 'tcp.port == 4444 || dns')")
    p_pcap_an.add_argument("--builtin-only", action="store_true", help="Force pure-Python PCAP dissector")
    p_pcap_an.add_argument("--json", action="store_true")

    p_pcap_cap = pcap_sub.add_parser("capture", help="Capture live packets with Wireshark `tshark`")
    p_pcap_cap.add_argument("--iface", default="eth0")
    p_pcap_cap.add_argument("--duration", type=int, default=10)
    p_pcap_cap.add_argument("--bpf", default="", help="Capture filter (e.g. 'tcp or udp port 53')")
    p_pcap_cap.add_argument("--out", type=Path, default=Path("data/capture.pcap"))
    p_pcap_cap.add_argument("--analyze", action="store_true")

    # 5. Lab / Simulator
    p_lab = sub.add_parser("lab", help="Generate sample .pcap captures and simulate multi-host attacks")
    lab_sub = p_lab.add_subparsers(dest="lab_cmd", required=True)

    p_lab_gen = lab_sub.add_parser("generate-pcaps", help="Generate Wireshark-ready sample .pcap attack captures")
    p_lab_gen.add_argument("--out-dir", type=Path, default=BASE_DIR / "samples")

    p_lab_sim = lab_sub.add_parser("simulate", help="Simulate 4 Linux endpoints + PCAP attack telemetry to Central Server")
    p_lab_sim.add_argument("--server", default="http://127.0.0.1:8000")
    p_lab_sim.add_argument("--token", default=None)

    # 6. SOC Command Center CLI
    p_soc = sub.add_parser("soc", help="Query alerts, endpoints, and issue containment actions")
    p_soc.add_argument("--server", default="http://127.0.0.1:8000")
    p_soc.add_argument("--username", default=None)
    p_soc.add_argument("--password", default=None)
    soc_sub = p_soc.add_subparsers(dest="soc_cmd", required=True)

    soc_sub.add_parser("status", help="Show centralized SOC overview")
    soc_sub.add_parser("endpoints", help="List monitored endpoints")
    p_soc_al = soc_sub.add_parser("alerts", help="List security alerts")
    p_soc_al.add_argument("--severity", default=None)
    p_soc_al.add_argument("--status", default=None)
    p_soc_insp = soc_sub.add_parser("inspect", help="Inspect endpoint processes, sockets, FIM & alerts")
    p_soc_insp.add_argument("agent_id")
    p_soc_tri = soc_sub.add_parser("triage", help="Update alert status")
    p_soc_tri.add_argument("alert_id")
    p_soc_tri.add_argument("status", choices=["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"])
    p_soc_tri.add_argument("--notes", default="")
    p_soc_iso = soc_sub.add_parser("isolate", help="Issue host isolation command")
    p_soc_iso.add_argument("agent_id")
    p_soc_iso.add_argument("--reason", default="SOC containment")
    p_soc_uniso = soc_sub.add_parser("unisolate", help="Release host isolation")
    p_soc_uniso.add_argument("agent_id")
    p_soc_blk = soc_sub.add_parser("block-ip", help="Dispatch iptables DROP block to endpoint")
    p_soc_blk.add_argument("agent_id")
    p_soc_blk.add_argument("ip")
    soc_sub.add_parser("rules", help="List MITRE ATT&CK detection rules")
    soc_sub.add_parser("intel", help="List Threat Intelligence IoCs")
    soc_sub.add_parser("audit", help="Show security audit trail")
    soc_sub.add_parser("watch", help="Stream live WebSocket alerts in terminal")

    args = parser.parse_args(argv)
    settings = load_settings()

    if args.command == "server":
        host = args.host or settings.host
        port = args.port or settings.port
        admin_user = next(iter(settings.bootstrap_users.keys()))
        admin_pwd = settings.bootstrap_users[admin_user]["password"]
        print("=== NetWatch-CESM Central Server ===")
        print(f"  Listening       : http://{host}:{port}")
        print(f"  Enrollment Token: {settings.enrollment_token}")
        print(f"  SOC Admin Login : {admin_user} / {admin_pwd}")
        print(f"  tshark Binary   : {find_tshark_binary() or 'Not found (using builtin PCAP dissector)'}")
        uvicorn.run("cesm.server.app:app", host=host, port=port, log_level="info")
        return 0

    if args.command == "agent":
        token = args.token or settings.enrollment_token
        agent = EndpointAgent(
            server_url=args.server,
            enrollment_token=token,
            hostname=args.hostname,
            capture_interface=args.iface,
            dry_run_response=not args.live_response,
        )
        if args.once:
            res = agent.run_once()
            print(json.dumps(res, indent=2))
            return 0
        print(f"Starting NetWatch-CESM Endpoint Agent for '{agent.hostname}' -> {args.server}")
        while True:
            res = agent.run_once()
            print(
                f"[{time.strftime('%H:%M:%S')}] Shipped telemetry | status={res['status']} "
                f"risk={res['risk_score']} alerts={len(res['alerts_generated'])}"
            )
            time.sleep(args.interval)

    if args.command == "linux-probe":
        procs = collect_processes_live(limit=20)
        socks = collect_sockets_live(limit=25)
        auth = collect_auth_events_live()
        tools = detect_available_linux_tools()
        fw = collect_firewall_status_live()
        users = collect_active_users_live()
        payload = {
            "os": f"{platform.system()} {platform.release()}",
            "tools_available": tools,
            "firewall": fw,
            "active_users": users,
            "top_processes": [p.model_dump() for p in procs],
            "active_sockets": [s.model_dump() for s in socks],
            "auth_events": [a.model_dump() for a in auth],
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"\nHost OS: {payload['os']} | Firewall: {fw} | Users: {', '.join(users) or 'none'}")
            print(f"CLI Tools Detected: {', '.join(tools) or 'none (psutil fallback)'}\n")
            print_table(
                ["PID", "PPID", "User", "Name", "CPU%", "Command"],
                [[str(p.pid), str(p.ppid or "-"), p.user[:14], p.name[:18], f"{p.cpu_percent:.1f}", p.cmdline[:48]] for p in procs[:12]],
            )
            print_table(
                ["Proto", "State", "Local", "Remote", "Process"],
                [[s.protocol, s.state, f"{s.local_addr}:{s.local_port}", f"{s.remote_addr}:{s.remote_port}", str(s.process_name or "-")] for s in socks[:12]],
            )
        return 0

    if args.command == "pcap":
        if args.pcap_cmd == "analyze":
            engine_used, packets = analyze_pcap_file(
                args.file,
                display_filter=args.filter,
                prefer_tshark=not args.builtin_only,
            )
            summary = summarize_packets(packets)
            findings = detect_packet_anomalies(packets)
            if args.json:
                print(json.dumps({"engine": engine_used, "summary": summary, "findings": findings}, indent=2))
            else:
                render_pcap_report(str(args.file), engine_used, summary, packets, findings)
            return 0
        if args.pcap_cmd == "capture":
            ok, msg = capture_live_tshark(args.iface, args.duration, args.out, bpf_filter=args.bpf)
            print(msg)
            if not ok:
                return 1
            if args.analyze:
                engine_used, packets = analyze_pcap_file(args.out)
                render_pcap_report(str(args.out), engine_used, summarize_packets(packets), packets, detect_packet_anomalies(packets))
            return 0

    if args.command == "lab":
        if args.lab_cmd == "generate-pcaps":
            files = generate_sample_pcaps(args.out_dir)
            for f in files:
                print(f"Generated Wireshark PCAP: {f}")
            return 0
        if args.lab_cmd == "simulate":
            token = args.token or settings.enrollment_token
            res = run_fleet_simulation(args.server, token, BASE_DIR / "samples")
            print(json.dumps(res, indent=2))
            return 0

    if args.command == "soc":
        base = args.server.rstrip("/")
        if args.soc_cmd == "watch":
            asyncio.run(watch_live_stream(base))
            return 0

        headers = _soc_headers(base, args)
        with httpx.Client(timeout=15.0, headers=headers) as client:
            if args.soc_cmd == "status":
                render_overview(client.get(f"{base}/api/v1/soc/overview").json())
            elif args.soc_cmd == "endpoints":
                render_endpoints_table(client.get(f"{base}/api/v1/soc/endpoints").json())
            elif args.soc_cmd == "alerts":
                params = {}
                if args.severity:
                    params["severity"] = args.severity
                if args.status:
                    params["status"] = args.status
                render_alerts_table(client.get(f"{base}/api/v1/soc/alerts", params=params).json())
            elif args.soc_cmd == "inspect":
                detail = client.get(f"{base}/api/v1/soc/endpoints/{args.agent_id}")
                detail.raise_for_status()
                print(json.dumps(detail.json(), indent=2))
            elif args.soc_cmd == "triage":
                resp = client.patch(
                    f"{base}/api/v1/soc/alerts/{args.alert_id}",
                    json={"status": args.status, "notes": args.notes},
                )
                resp.raise_for_status()
                print(json.dumps(resp.json(), indent=2))
            elif args.soc_cmd == "isolate":
                resp = client.post(
                    f"{base}/api/v1/soc/endpoints/{args.agent_id}/respond",
                    json={"action": "ISOLATE_HOST", "reason": args.reason},
                )
                resp.raise_for_status()
                print(json.dumps(resp.json(), indent=2))
            elif args.soc_cmd == "unisolate":
                resp = client.post(
                    f"{base}/api/v1/soc/endpoints/{args.agent_id}/respond",
                    json={"action": "UNISOLATE_HOST", "reason": "SOC cleared isolation"},
                )
                resp.raise_for_status()
                print(json.dumps(resp.json(), indent=2))
            elif args.soc_cmd == "block-ip":
                resp = client.post(
                    f"{base}/api/v1/soc/endpoints/{args.agent_id}/respond",
                    json={"action": "BLOCK_IP_IPTABLES", "parameters": {"ip": args.ip}, "reason": f"Block {args.ip}"},
                )
                resp.raise_for_status()
                print(json.dumps(resp.json(), indent=2))
            elif args.soc_cmd == "rules":
                rules = client.get(f"{base}/api/v1/soc/rules").json()
                print_table(
                    ["Rule ID", "Severity", "MITRE", "Enabled", "Name"],
                    [[r["rule_id"], r["severity"], r["mitre_technique"], str(r["enabled"]), r["name"]] for r in rules],
                )
            elif args.soc_cmd == "intel":
                iocs = client.get(f"{base}/api/v1/soc/intel").json()
                print_table(
                    ["ID", "Type", "Severity", "Value", "Label"],
                    [[i["id"], i["indicator_type"], i["severity"], i["value"][:34], i["threat_label"]] for i in iocs],
                )
            elif args.soc_cmd == "audit":
                logs = client.get(f"{base}/api/v1/soc/audit").json()
                print_table(
                    ["Time", "Actor", "Role", "Action", "Target"],
                    [[l["created_at"][:19], l["actor"], l["actor_role"], l["action"], l["target"]] for l in logs],
                )
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
