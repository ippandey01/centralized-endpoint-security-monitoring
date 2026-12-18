"""Correlated Linux CLI + Wireshark PCAP detection engine with sliding windows and risk scoring."""

from __future__ import annotations

import json
import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, List

import yaml

from ..database import Database
from ..models import TelemetryBatch
from ..wireshark.packet_detector import detect_packet_anomalies


DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules.yaml"


class DetectionEngine:
    """Evaluates endpoint host CLI telemetry and Wireshark PCAP observations against MITRE rules."""

    def __init__(self, db: Database, rules_path: Path = DEFAULT_RULES_PATH) -> None:
        self.db = db
        self.rules_path = Path(rules_path)
        self._lock = threading.Lock()
        self._auth_fail_windows: Dict[tuple[str, str], Deque[float]] = defaultdict(deque)
        self._socket_port_windows: Dict[str, Deque[tuple[float, str]]] = defaultdict(deque)
        self._fim_burst_windows: Dict[str, Deque[float]] = defaultdict(deque)
        self._sync_rules_to_db()

    def _load_yaml_rules(self) -> List[Dict[str, Any]]:
        data = yaml.safe_load(self.rules_path.read_text(encoding="utf-8")) or {}
        return list(data.get("rules", []))

    def _sync_rules_to_db(self) -> None:
        rules = self._load_yaml_rules()
        for rule in rules:
            config_keys = {
                k: v
                for k, v in rule.items()
                if k
                not in {
                    "id",
                    "name",
                    "description",
                    "severity",
                    "risk_points",
                    "mitre_tactic",
                    "mitre_technique",
                    "category",
                    "enabled",
                    "remediation",
                }
            }
            existing = self.db.fetch_one(
                "SELECT enabled FROM detection_rules WHERE rule_id = ?",
                (rule["id"],),
            )
            enabled = existing["enabled"] if existing is not None else (1 if rule.get("enabled", True) else 0)
            self.db.execute(
                """
                INSERT INTO detection_rules
                (rule_id, name, description, severity, risk_points, mitre_tactic, mitre_technique, category, enabled, remediation, config_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_id) DO UPDATE SET
                    name=excluded.name,
                    description=excluded.description,
                    severity=excluded.severity,
                    risk_points=excluded.risk_points,
                    mitre_tactic=excluded.mitre_tactic,
                    mitre_technique=excluded.mitre_technique,
                    category=excluded.category,
                    remediation=excluded.remediation,
                    config_json=excluded.config_json
                """,
                (
                    rule["id"],
                    rule["name"],
                    rule["description"],
                    rule["severity"],
                    float(rule["risk_points"]),
                    rule["mitre_tactic"],
                    rule["mitre_technique"],
                    rule["category"],
                    enabled,
                    rule.get("remediation", ""),
                    json.dumps(config_keys),
                ),
            )

    def _active_rules(self) -> Dict[str, Dict[str, Any]]:
        rows = self.db.fetch_all("SELECT * FROM detection_rules WHERE enabled = 1")
        result: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            cfg = json.loads(row.get("config_json") or "{}")
            result[row["rule_id"]] = {**row, **cfg}
        return result

    def _threat_intel_map(self) -> Dict[str, Dict[str, Dict[str, str]]]:
        rows = self.db.fetch_all("SELECT * FROM threat_intel")
        mapping: Dict[str, Dict[str, Dict[str, str]]] = {"ip": {}, "domain": {}, "sha256": {}}
        for row in rows:
            mapping.setdefault(row["indicator_type"], {})[row["value"].lower()] = row
        return mapping

    def evaluate_batch(self, agent_id: str, batch: TelemetryBatch) -> List[Dict[str, Any]]:
        rules = self._active_rules()
        iocs = self._threat_intel_map()
        alerts: List[Dict[str, Any]] = []
        now = time.time()

        # 1. Process rules (`ps` & `lsof +L1`)
        for proc in batch.processes:
            for rule_id in ("RULE-001", "RULE-008"):
                rule = rules.get(rule_id)
                if not rule:
                    continue
                for pat in rule.get("patterns", []):
                    if re.search(pat, proc.cmdline or proc.name):
                        alerts.append(
                            self._make_alert(
                                rule=rule,
                                source_layer="linux_ps",
                                title=f"{rule['name']}: {proc.name} (PID {proc.pid})",
                                description=f"Command matched on {batch.hostname}: `{proc.cmdline[:160]}`",
                                evidence={
                                    "pid": proc.pid,
                                    "ppid": proc.ppid,
                                    "user": proc.user,
                                    "process": proc.name,
                                    "cmdline": proc.cmdline,
                                },
                            )
                        )
                        break

            lsof_rule = rules.get("RULE-002")
            if lsof_rule and proc.deleted_binary:
                alerts.append(
                    self._make_alert(
                        rule=lsof_rule,
                        source_layer="linux_lsof",
                        title=f"Deleted binary executing in memory: {proc.name} (PID {proc.pid})",
                        description=f"`lsof +L1` flagged unlinked executable still active on {batch.hostname}.",
                        evidence={"pid": proc.pid, "user": proc.user, "process": proc.name, "cmdline": proc.cmdline},
                    )
                )

            lineage_rule = rules.get("RULE-003")
            if lineage_rule and proc.parent_name:
                parents = {p.lower() for p in lineage_rule.get("suspicious_parents", [])}
                children = {c.lower() for c in lineage_rule.get("suspicious_children", [])}
                if proc.parent_name.lower() in parents and proc.name.lower() in children:
                    alerts.append(
                        self._make_alert(
                            rule=lineage_rule,
                            source_layer="linux_ps",
                            title=f"Suspicious process lineage: {proc.parent_name} -> {proc.name}",
                            description=f"Service/client `{proc.parent_name}` spawned shell `{proc.name}` (PID {proc.pid}).",
                            evidence={
                                "pid": proc.pid,
                                "ppid": proc.ppid,
                                "parent_name": proc.parent_name,
                                "child_name": proc.name,
                                "cmdline": proc.cmdline,
                            },
                        )
                    )

        # 2. Linux Auth Brute Force (`auth.log` / `journalctl`)
        auth_rule = rules.get("RULE-004")
        if auth_rule:
            threshold = int(auth_rule.get("threshold", 5))
            window_s = int(auth_rule.get("window_seconds", 60))
            triggered_ips: set[str] = set()
            with self._lock:
                for ev in batch.auth_events:
                    if ev.outcome != "FAILURE":
                        continue
                    key = (agent_id, ev.source_ip)
                    q = self._auth_fail_windows[key]
                    q.append(now)
                    while q and now - q[0] > window_s:
                        q.popleft()
                    if len(q) >= threshold and ev.source_ip not in triggered_ips:
                        triggered_ips.add(ev.source_ip)
                        alerts.append(
                            self._make_alert(
                                rule=auth_rule,
                                source_layer="linux_auth",
                                title=f"SSH/PAM brute-force spike from {ev.source_ip} ({len(q)} failures)",
                                description=f"{len(q)} failed auth attempts in {window_s}s targeting user `{ev.username}`.",
                                evidence={
                                    "source_ip": ev.source_ip,
                                    "target_user": ev.username,
                                    "failure_count": len(q),
                                    "log_source": ev.source,
                                },
                            )
                        )

        # 3. Socket & Threat Intel Inspection (`ss -tunap`)
        port_rule = rules.get("RULE-010")
        scan_rule = rules.get("RULE-005")
        ioc_rule = rules.get("RULE-009")
        suspicious_ports = set(int(p) for p in (port_rule or {}).get("suspicious_ports", []))

        with self._lock:
            sock_q = self._socket_port_windows[agent_id]
            for sock in batch.sockets:
                is_syn_probe = "SYN" in sock.state.upper()
                if sock.remote_port > 0 and sock.remote_addr:
                    if is_syn_probe or sock.remote_port not in {80, 443, 53}:
                        sock_q.append((now, f"{sock.remote_addr}:{sock.remote_port}:{1 if is_syn_probe else 0}"))
                if port_rule and sock.remote_port in suspicious_ports:
                    alerts.append(
                        self._make_alert(
                            rule=port_rule,
                            source_layer="linux_ss",
                            title=f"Outbound socket to C2 port {sock.remote_port} ({sock.remote_addr})",
                            description=f"`ss` detected {sock.process_name or 'unknown'} (PID {sock.pid}) connecting to port {sock.remote_port}.",
                            evidence=sock.model_dump(),
                        )
                    )
                if ioc_rule and sock.remote_addr.lower() in iocs["ip"]:
                    hit = iocs["ip"][sock.remote_addr.lower()]
                    alerts.append(
                        self._make_alert(
                            rule=ioc_rule,
                            source_layer="linux_ss",
                            title=f"Threat Intel IP match: {sock.remote_addr} ({hit['threat_label']})",
                            description=f"Endpoint socket connected to known malicious IP `{sock.remote_addr}`.",
                            evidence={"socket": sock.model_dump(), "ioc": hit},
                        )
                    )

            if scan_rule:
                window_s = int(scan_rule.get("window_seconds", 30))
                threshold = int(scan_rule.get("threshold", 8))
                while sock_q and now - sock_q[0][0] > window_s:
                    sock_q.popleft()
                ports_by_target: Dict[str, set[int]] = defaultdict(set)
                syn_targets: set[str] = set()
                for _, token in sock_q:
                    target_ip, port_s, syn_flag = token.rsplit(":", 2)
                    ports_by_target[target_ip].add(int(port_s))
                    if syn_flag == "1":
                        syn_targets.add(f"{target_ip}:{port_s}")
                vertical_hits = {ip: ports for ip, ports in ports_by_target.items() if len(ports) >= threshold}
                if vertical_hits:
                    top_ip, top_ports = max(vertical_hits.items(), key=lambda item: len(item[1]))
                    alerts.append(
                        self._make_alert(
                            rule=scan_rule,
                            source_layer="linux_ss",
                            title=f"Vertical port scan toward {top_ip} ({len(top_ports)} distinct ports)",
                            description=f"`ss` observed {len(top_ports)} distinct destination ports on {top_ip} in {window_s}s.",
                            evidence={"target_ip": top_ip, "distinct_ports": sorted(top_ports)[:25]},
                        )
                    )
                elif len(syn_targets) >= threshold:
                    alerts.append(
                        self._make_alert(
                            rule=scan_rule,
                            source_layer="linux_ss",
                            title=f"SYN-SENT reconnaissance burst ({len(syn_targets)} targets)",
                            description=f"`ss` observed {len(syn_targets)} half-open SYN-SENT sockets in {window_s}s.",
                            evidence={"syn_targets": sorted(syn_targets)[:25]},
                        )
                    )

        # 4. File Integrity Monitoring (`sha256sum`)
        ransom_rule = rules.get("RULE-006")
        persist_rule = rules.get("RULE-007")
        non_baseline_files = [fe for fe in batch.file_events if fe.event_type != "BASELINE"]

        with self._lock:
            fim_q = self._fim_burst_windows[agent_id]
            for fe in non_baseline_files:
                fim_q.append(now)
                lower_path = fe.path.lower()

                if ioc_rule and fe.sha256 and fe.sha256.lower() in iocs["sha256"]:
                    hit = iocs["sha256"][fe.sha256.lower()]
                    alerts.append(
                        self._make_alert(
                            rule=ioc_rule,
                            source_layer="linux_fim",
                            title=f"Malicious file SHA-256 matched: {fe.path}",
                            description=f"FIM matched hash `{fe.sha256[:16]}...` to `{hit['threat_label']}`.",
                            evidence={"file": fe.model_dump(), "ioc": hit},
                        )
                    )

                if persist_rule:
                    sensitive = [s.lower() for s in persist_rule.get("sensitive_paths", [])]
                    if any(marker in lower_path for marker in sensitive):
                        alerts.append(
                            self._make_alert(
                                rule=persist_rule,
                                source_layer="linux_fim",
                                title=f"Persistence/Identity file {fe.event_type.lower()}: {fe.path}",
                                description=f"SHA-256 integrity event on critical Linux file `{fe.path}`.",
                                evidence=fe.model_dump(),
                            )
                        )

                if ransom_rule:
                    bad_exts = [e.lower() for e in ransom_rule.get("suspicious_extensions", [])]
                    ent_thresh = float(ransom_rule.get("entropy_threshold", 7.4))
                    if any(lower_path.endswith(ext) for ext in bad_exts) or (
                        fe.entropy is not None and fe.entropy >= ent_thresh and fe.event_type in {"CREATED", "MODIFIED"}
                    ):
                        alerts.append(
                            self._make_alert(
                                rule=ransom_rule,
                                source_layer="linux_fim",
                                title=f"Suspicious file encryption activity: {fe.path}",
                                description=f"High entropy ({fe.entropy}) or ransomware extension detected on `{fe.path}`.",
                                evidence=fe.model_dump(),
                            )
                        )

            if ransom_rule and non_baseline_files:
                window_s = int(ransom_rule.get("window_seconds", 30))
                burst_thresh = int(ransom_rule.get("burst_threshold", 5))
                while fim_q and now - fim_q[0] > window_s:
                    fim_q.popleft()
                if len(fim_q) >= burst_thresh and not any(a["rule_id"] == "RULE-006" for a in alerts):
                    alerts.append(
                        self._make_alert(
                            rule=ransom_rule,
                            source_layer="linux_fim",
                            title=f"Mass file modification burst ({len(fim_q)} events in {window_s}s)",
                            description=f"FIM recorded rapid file changes consistent with ransomware encryption.",
                            evidence={"event_count": len(fim_q), "sample_paths": [f.path for f in non_baseline_files[:6]]},
                        )
                    )

        # 5. Wireshark / tshark / PCAP Packet Inspection
        if batch.packets:
            pkt_findings = detect_packet_anomalies(batch.packets)
            for pf in pkt_findings:
                rule_cfg = rules.get(pf["rule_id"])
                if rule_cfg is None:
                    continue
                alerts.append(pf)

            if ioc_rule:
                seen_pkt_iocs: set[str] = set()
                for pkt in batch.packets:
                    for ip_val in (pkt.src_ip.lower(), pkt.dst_ip.lower()):
                        if ip_val in iocs["ip"] and ip_val not in seen_pkt_iocs:
                            seen_pkt_iocs.add(ip_val)
                            hit = iocs["ip"][ip_val]
                            alerts.append(
                                self._make_alert(
                                    rule=ioc_rule,
                                    source_layer="wireshark_pcap",
                                    title=f"Packet capture matched malicious IP {ip_val} ({hit['threat_label']})",
                                    description=f"Wireshark/tshark observed {pkt.protocol} flow involving IoC `{ip_val}`.",
                                    evidence={"packet": pkt.model_dump(), "ioc": hit},
                                )
                            )
                    if pkt.dns_query and pkt.dns_query.lower() in iocs["domain"]:
                        dom = pkt.dns_query.lower()
                        if dom not in seen_pkt_iocs:
                            seen_pkt_iocs.add(dom)
                            hit = iocs["domain"][dom]
                            alerts.append(
                                self._make_alert(
                                    rule=ioc_rule,
                                    source_layer="wireshark_pcap",
                                    title=f"DNS IoC match: {dom} ({hit['threat_label']})",
                                    description=f"Wireshark/tshark captured DNS query for known threat domain `{dom}`.",
                                    evidence={"packet": pkt.model_dump(), "ioc": hit},
                                )
                            )

        return self._deduplicate(alerts)

    @staticmethod
    def _make_alert(
        rule: Dict[str, Any],
        source_layer: str,
        title: str,
        description: str,
        evidence: Dict[str, Any],
    ) -> Dict[str, Any]:
        return {
            "rule_id": rule["rule_id"],
            "rule_name": rule["name"],
            "source_layer": source_layer,
            "severity": rule["severity"],
            "risk_points": float(rule["risk_points"]),
            "mitre_tactic": rule["mitre_tactic"],
            "mitre_technique": rule["mitre_technique"],
            "title": title,
            "description": description,
            "remediation": rule.get("remediation", ""),
            "evidence": evidence,
        }

    @staticmethod
    def _deduplicate(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen: set[tuple[str, str]] = set()
        unique: List[Dict[str, Any]] = []
        for alert in alerts:
            key = (alert["rule_id"], alert["title"])
            if key not in seen:
                seen.add(key)
                unique.append(alert)
        return unique
