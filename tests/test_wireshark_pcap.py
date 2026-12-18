"""Tests for Wireshark tshark TSV parsing, native libpcap reader/writer, display filters, and PCAP threat detectors."""

from __future__ import annotations

from pathlib import Path

from cesm.simulator.lab import generate_sample_pcaps
from cesm.wireshark.packet_detector import detect_packet_anomalies, summarize_packets
from cesm.wireshark.pcap_engine import filter_packets, read_pcap
from cesm.wireshark.tshark_runner import parse_tshark_fields_output


def test_pcap_generation_parsing_filtering_and_detection(tmp_path: Path) -> None:
    pcaps = {p.name: p for p in generate_sample_pcaps(tmp_path)}
    assert set(pcaps.keys()) == {"syn_port_scan.pcap", "c2_dns_beacon.pcap", "cleartext_creds.pcap"}

    # 1. SYN scan PCAP
    syn_pkts = read_pcap(pcaps["syn_port_scan.pcap"])
    assert len(syn_pkts) == 15
    syn_only = filter_packets(syn_pkts, "tcp.flags.syn == 1 && ip.src == 203.0.113.99")
    assert len(syn_only) == 14
    syn_findings = detect_packet_anomalies(syn_pkts)
    assert any(f["mitre_technique"] == "T1046" for f in syn_findings)

    # 2. C2 + DNS tunneling PCAP
    c2_pkts = read_pcap(pcaps["c2_dns_beacon.pcap"])
    assert len(c2_pkts) == 2
    assert len(filter_packets(c2_pkts, "dns")) == 1
    assert len(filter_packets(c2_pkts, "tcp.port == 4444")) == 1
    c2_findings = detect_packet_anomalies(c2_pkts)
    techniques = {f["mitre_technique"] for f in c2_findings}
    assert "T1071.004" in techniques
    assert "T1571" in techniques

    # 3. Cleartext creds PCAP
    cred_pkts = read_pcap(pcaps["cleartext_creds.pcap"])
    assert len(filter_packets(cred_pkts, "http")) == 1
    cred_findings = detect_packet_anomalies(cred_pkts)
    assert any(f["mitre_technique"] == "T1040" for f in cred_findings)
    summary = summarize_packets(cred_pkts)
    assert summary["total_packets"] == 1
    assert summary["protocols"]["HTTP"] == 1


def test_parse_tshark_fields_output() -> None:
    tsv = (
        "1734500000.123\tTCP\t10.20.1.22\t198.51.100.44\t50444\t4444\t\t\t0x0018\t84\t\t\n"
        "1734500001.456\tDNS\t10.20.1.22\t8.8.8.8\t\t\t53531\t53\t\t92\taaaaaaaaaaaaaabbbbbbbbbbbbbbcccccccccccccc.exfil.invalid\t\n"
    )
    pkts = parse_tshark_fields_output(tsv)
    assert len(pkts) == 2
    assert pkts[0].dst_port == 4444
    assert pkts[0].tcp_flags == "PSH,ACK"
    assert pkts[1].dns_query is not None
    anomalies = detect_packet_anomalies(pkts)
    assert {a["mitre_technique"] for a in anomalies} >= {"T1571", "T1071.004"}
