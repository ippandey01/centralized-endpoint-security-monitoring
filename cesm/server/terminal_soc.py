"""Terminal SOC renderer: colored ASCII tables, MITRE breakdowns, PCAP triage, and live watch."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any, Dict, List

import websockets

from ..models import PacketCaptureObservation


_USE_COLOR = sys.stdout.isatty() and not os.getenv("NO_COLOR")

RESET = "\033[0m" if _USE_COLOR else ""
BOLD = "\033[1m" if _USE_COLOR else ""
DIM = "\033[2m" if _USE_COLOR else ""
RED = "\033[91m" if _USE_COLOR else ""
YELLOW = "\033[93m" if _USE_COLOR else ""
GREEN = "\033[92m" if _USE_COLOR else ""
CYAN = "\033[96m" if _USE_COLOR else ""
MAGENTA = "\033[95m" if _USE_COLOR else ""


def _sev_badge(sev: str) -> str:
    color = {"CRITICAL": RED, "HIGH": YELLOW, "MEDIUM": CYAN, "LOW": GREEN}.get(sev, DIM)
    return f"{color}{BOLD}{sev:<8}{RESET}"


def _status_badge(status: str) -> str:
    color = {"ONLINE": GREEN, "AT_RISK": YELLOW, "ISOLATED": RED}.get(status, DIM)
    return f"{color}{status:<9}{RESET}"


def print_table(headers: List[str], rows: List[List[str]]) -> None:
    if not rows:
        print(f"{DIM}(no records){RESET}")
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    header_line = "| " + " | ".join(f"{headers[i]:<{widths[i]}}" for i in range(len(headers))) + " |"
    print(sep)
    print(f"{BOLD}{header_line}{RESET}")
    print(sep)
    for row in rows:
        print("| " + " | ".join(f"{row[i]:<{widths[i]}}" for i in range(len(headers))) + " |")
    print(sep)


def render_overview(data: Dict[str, Any]) -> None:
    print(f"\n{CYAN}{BOLD}=== NetWatch-CESM :: Centralized SOC Overview ==={RESET}")
    print(
        f"  Endpoints: {BOLD}{data['total_endpoints']}{RESET}  |  "
        f"At Risk: {YELLOW}{data['at_risk_endpoints']}{RESET}  |  "
        f"Isolated: {RED}{data['isolated_endpoints']}{RESET}  |  "
        f"Open Alerts: {RED}{data['open_alerts']}{RESET}  |  "
        f"Mean Risk: {BOLD}{data['mean_risk_score']}/100{RESET}"
    )
    sev = data.get("severity_breakdown", {})
    print(
        f"  Severity -> CRITICAL: {RED}{sev.get('CRITICAL', 0)}{RESET}  "
        f"HIGH: {YELLOW}{sev.get('HIGH', 0)}{RESET}  "
        f"MEDIUM: {CYAN}{sev.get('MEDIUM', 0)}{RESET}  "
        f"LOW: {GREEN}{sev.get('LOW', 0)}{RESET}"
    )
    if data.get("mitre_tactics"):
        tactics_str = ", ".join(f"{k}({v})" for k, v in data["mitre_tactics"].items())
        print(f"  MITRE ATT&CK Tactics: {MAGENTA}{tactics_str}{RESET}")
    print()
    render_endpoints_table(data.get("endpoints", []))
    if data.get("recent_alerts"):
        print(f"\n{BOLD}Recent Open Alerts:{RESET}")
        render_alerts_table(data["recent_alerts"])


def render_endpoints_table(endpoints: List[Dict[str, Any]]) -> None:
    rows = []
    for ep in endpoints:
        rows.append(
            [
                ep["agent_id"],
                ep["hostname"],
                ep["ip_address"],
                f"{ep['os_name']}",
                ep["status"],
                f"{ep['risk_score']:.1f}",
                f"{ep['cpu_percent']:.0f}%/{ep['memory_percent']:.0f}%",
                ep.get("fim_status", "VERIFIED"),
            ]
        )
    print_table(
        ["Agent ID", "Hostname", "IP Address", "OS", "Status", "Risk", "CPU/Mem", "FIM"],
        rows,
    )


def render_alerts_table(alerts: List[Dict[str, Any]]) -> None:
    rows = []
    for al in alerts:
        rows.append(
            [
                al["id"],
                al["severity"],
                al["hostname"],
                al["mitre_technique"],
                al["source_layer"],
                al["status"],
                al["title"][:58],
            ]
        )
    print_table(
        ["Alert ID", "Severity", "Host", "MITRE", "Layer", "Status", "Title"],
        rows,
    )


def render_pcap_report(
    pcap_path: str,
    engine_used: str,
    summary: Dict[str, Any],
    packets: List[PacketCaptureObservation],
    findings: List[Dict[str, Any]],
) -> None:
    print(f"\n{CYAN}{BOLD}=== Wireshark / PCAP Security Analysis ({engine_used}) ==={RESET}")
    print(f"  File: {pcap_path}")
    print(
        f"  Packets: {BOLD}{summary['total_packets']}{RESET}  |  "
        f"Bytes: {BOLD}{summary['total_bytes']}{RESET}  |  "
        f"Protocols: {summary['protocols']}"
    )
    if summary.get("dns_queries"):
        print(f"  DNS Queries: {', '.join(d['domain'] for d in summary['dns_queries'][:5])}")

    print(f"\n{BOLD}Packet Sample (first 15 frames):{RESET}")
    pkt_rows = [
        [
            f"{p.timestamp:.3f}",
            p.protocol,
            f"{p.src_ip}:{p.src_port}" if p.src_port else p.src_ip,
            f"{p.dst_ip}:{p.dst_port}" if p.dst_port else p.dst_ip,
            p.tcp_flags or "-",
            p.dns_query or p.http_uri or "-",
        ]
        for p in packets[:15]
    ]
    print_table(["Time", "Proto", "Source", "Destination", "Flags", "Info"], pkt_rows)

    print(f"\n{BOLD}Detected Network Threats ({len(findings)}):{RESET}")
    if not findings:
        print(f"  {GREEN}No network intrusion anomalies detected.{RESET}")
        return
    for item in findings:
        print(
            f"  {_sev_badge(item['severity'])} [{item['mitre_technique']}] {BOLD}{item['title']}{RESET}\n"
            f"           {item['description']}\n"
            f"           {DIM}Remediation: {item['remediation']}{RESET}"
        )


async def watch_live_stream(server_url: str) -> None:
    ws_url = server_url.rstrip("/").replace("http://", "ws://").replace("https://", "wss://") + "/ws/alerts"
    print(f"{CYAN}Connecting to live SOC alert stream: {ws_url} (Ctrl+C to exit){RESET}")
    async with websockets.connect(ws_url) as ws:
        while True:
            raw = await ws.recv()
            event = json.loads(raw)
            if event.get("type") == "alerts_created":
                print(
                    f"\n{YELLOW}[LIVE TELEMETRY]{RESET} Host={BOLD}{event['hostname']}{RESET} "
                    f"Risk={RED}{event['risk_score']}{RESET}"
                )
                for al in event.get("alerts", []):
                    print(f"  {_sev_badge(al['severity'])} {al['mitre_technique']} :: {al['title']}")
