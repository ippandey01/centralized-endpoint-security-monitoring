"""Packet-level network intrusion and anomaly detection over tshark/PCAP observations."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List

from ..models import PacketCaptureObservation


SUSPICIOUS_C2_PORTS = {4444, 1337, 5555, 6667, 9001, 31337}
CLEARTEXT_CRED_RE = re.compile(
    r"(?i)(authorization:\s*basic\s+[a-z0-9+/=]+|\b(password|passwd|pass|pwd)\s*=|\bPASS\s+\S+)"
)


def _string_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def summarize_packets(packets: List[PacketCaptureObservation]) -> Dict[str, Any]:
    proto_counts: Counter[str] = Counter()
    talker_counts: Counter[str] = Counter()
    dst_port_counts: Counter[int] = Counter()
    dns_queries: Counter[str] = Counter()
    total_bytes = 0

    for pkt in packets:
        proto_counts[pkt.protocol] += 1
        talker_counts[f"{pkt.src_ip} -> {pkt.dst_ip}"] += 1
        if pkt.dst_port:
            dst_port_counts[pkt.dst_port] += 1
        if pkt.dns_query:
            dns_queries[pkt.dns_query] += 1
        total_bytes += pkt.length

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocols": dict(proto_counts.most_common()),
        "top_flows": [{"flow": k, "packets": v} for k, v in talker_counts.most_common(5)],
        "top_dst_ports": [{"port": p, "packets": c} for p, c in dst_port_counts.most_common(5)],
        "dns_queries": [{"domain": d, "count": c} for d, c in dns_queries.most_common(8)],
    }


def detect_packet_anomalies(
    packets: List[PacketCaptureObservation],
    syn_scan_threshold: int = 8,
    dns_length_threshold: int = 42,
) -> List[Dict[str, Any]]:
    """Detect Wireshark/PCAP-visible threats: SYN scans, DNS tunneling, C2 ports, cleartext creds."""
    findings: List[Dict[str, Any]] = []

    syn_ports_by_src: Dict[str, set[int]] = defaultdict(set)
    syn_targets_by_src: Dict[str, set[str]] = defaultdict(set)
    c2_hits: Dict[tuple[str, str, int], int] = Counter()
    dns_tunnel_domains: set[str] = set()
    cleartext_hits: List[Dict[str, Any]] = []

    for pkt in packets:
        flags = set(pkt.tcp_flags.split(",")) if pkt.tcp_flags else set()
        if "SYN" in flags and "ACK" not in flags and pkt.dst_port > 0:
            syn_ports_by_src[pkt.src_ip].add(pkt.dst_port)
            syn_targets_by_src[pkt.src_ip].add(pkt.dst_ip)

        if pkt.dst_port in SUSPICIOUS_C2_PORTS:
            c2_hits[(pkt.src_ip, pkt.dst_ip, pkt.dst_port)] += 1

        if pkt.dns_query:
            subdomain = pkt.dns_query.split(".")[0]
            ent = _string_entropy(subdomain)
            if (len(pkt.dns_query) >= dns_length_threshold or (len(subdomain) >= 24 and ent >= 3.6)):
                if pkt.dns_query not in dns_tunnel_domains:
                    dns_tunnel_domains.add(pkt.dns_query)
                    findings.append(
                        {
                            "rule_id": "RULE-PCAP-002",
                            "rule_name": "DNS Tunneling / High-Entropy Domain Query",
                            "severity": "HIGH",
                            "risk_points": 28.0,
                            "mitre_tactic": "Command and Control",
                            "mitre_technique": "T1071.004",
                            "source_layer": "wireshark_pcap",
                            "title": f"Suspected DNS tunneling query: {pkt.dns_query[:60]}",
                            "description": (
                                f"Observed overlong/high-entropy DNS query from {pkt.src_ip} "
                                f"(length={len(pkt.dns_query)}, subdomain_entropy={ent})."
                            ),
                            "remediation": "Inspect originating PID via `ss`/`lsof`, sinkhole domain, and block DNS exfiltration.",
                            "evidence": {
                                "src_ip": pkt.src_ip,
                                "dst_ip": pkt.dst_ip,
                                "dns_query": pkt.dns_query,
                                "subdomain_entropy": ent,
                            },
                        }
                    )

        if pkt.payload_preview and CLEARTEXT_CRED_RE.search(pkt.payload_preview):
            cleartext_hits.append(
                {
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "dst_port": pkt.dst_port,
                    "protocol": pkt.protocol,
                    "uri": pkt.http_uri,
                }
            )

    for src_ip, ports in syn_ports_by_src.items():
        if len(ports) >= syn_scan_threshold:
            findings.append(
                {
                    "rule_id": "RULE-005",
                    "rule_name": "Wireshark TCP SYN Port Scan Detected",
                    "severity": "MEDIUM",
                    "risk_points": 22.0,
                    "mitre_tactic": "Discovery",
                    "mitre_technique": "T1046",
                    "source_layer": "wireshark_pcap",
                    "title": f"TCP SYN scan from {src_ip} across {len(ports)} ports",
                    "description": (
                        f"Packet capture recorded {len(ports)} distinct destination ports probed by "
                        f"{src_ip} across {len(syn_targets_by_src[src_ip])} target host(s)."
                    ),
                    "remediation": "Drop source IP with `iptables -I INPUT 1 -s <ip> -j DROP` if unauthorized.",
                    "evidence": {
                        "src_ip": src_ip,
                        "distinct_ports": sorted(ports)[:25],
                        "target_ips": sorted(syn_targets_by_src[src_ip]),
                    },
                }
            )

    for (src_ip, dst_ip, port), count in c2_hits.items():
        findings.append(
            {
                "rule_id": "RULE-010",
                "rule_name": "Suspicious Non-Standard C2 Port Traffic",
                "severity": "HIGH",
                "risk_points": 30.0,
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1571",
                "source_layer": "wireshark_pcap",
                "title": f"C2 port {port} traffic: {src_ip} -> {dst_ip}",
                "description": (
                    f"Captured {count} packet(s) targeting high-risk reverse-shell/C2 port {port}."
                ),
                "remediation": "Block destination IP/port via iptables and terminate owning process from `ss -tunap`.",
                "evidence": {"src_ip": src_ip, "dst_ip": dst_ip, "dst_port": port, "packets": count},
            }
        )

    if cleartext_hits:
        sample = cleartext_hits[0]
        findings.append(
            {
                "rule_id": "RULE-PCAP-003",
                "rule_name": "Cleartext Credential Exposure in Packet Capture",
                "severity": "HIGH",
                "risk_points": 26.0,
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1040",
                "source_layer": "wireshark_pcap",
                "title": f"Cleartext credentials observed in {sample['protocol']} flow",
                "description": (
                    f"Detected {len(cleartext_hits)} unencrypted packet(s) exposing Basic auth or password fields "
                    f"from {sample['src_ip']} to {sample['dst_ip']}:{sample['dst_port']}."
                ),
                "remediation": "Enforce TLS/SSH, rotate exposed credentials, and inspect service configuration.",
                "evidence": {"hits": cleartext_hits[:5]},
            }
        )

    return findings
