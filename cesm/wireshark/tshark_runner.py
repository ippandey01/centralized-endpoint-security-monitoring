"""Wireshark `tshark` CLI integration with graceful pure-Python PCAP fallback."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from ..models import PacketCaptureObservation
from .pcap_engine import filter_packets, read_pcap


_TSHARK_FLAG_BITS = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
}


def find_tshark_binary() -> Optional[str]:
    """Locate Wireshark's `tshark` executable if installed on the system."""
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


def _decode_tshark_flags(raw_flags: str) -> str:
    val = raw_flags.strip()
    if not val:
        return ""
    try:
        num = int(val, 16) if val.startswith("0x") else int(val)
        return ",".join(name for bit, name in _TSHARK_FLAG_BITS.items() if num & bit)
    except ValueError:
        return val.upper()


def parse_tshark_fields_output(raw_tsv: str) -> List[PacketCaptureObservation]:
    """Parse tab-separated `tshark -T fields` output into PacketCaptureObservation records."""
    packets: List[PacketCaptureObservation] = []
    for line in raw_tsv.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        while len(cols) < 12:
            cols.append("")
        (
            epoch_s,
            proto,
            src_ip,
            dst_ip,
            tcp_sport,
            tcp_dport,
            udp_sport,
            udp_dport,
            tcp_flags,
            frame_len,
            dns_qry,
            http_uri,
        ) = [c.strip() for c in cols[:12]]

        if not src_ip or not dst_ip:
            continue
        try:
            timestamp = float(epoch_s or 0.0)
        except ValueError:
            timestamp = 0.0
        sport = int(tcp_sport or udp_sport or 0)
        dport = int(tcp_dport or udp_dport or 0)
        length = int(frame_len or 0)

        packets.append(
            PacketCaptureObservation(
                timestamp=timestamp,
                protocol=proto or "IP",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                tcp_flags=_decode_tshark_flags(tcp_flags),
                length=length,
                dns_query=dns_qry or None,
                http_uri=http_uri or None,
            )
        )
    return packets


def analyze_pcap_file(
    pcap_path: Path,
    display_filter: str = "",
    prefer_tshark: bool = True,
) -> Tuple[str, List[PacketCaptureObservation]]:
    """Dissect a `.pcap` capture using `tshark` when available, otherwise native PCAP dissector."""
    pcap_path = Path(pcap_path)
    tshark_bin = find_tshark_binary() if prefer_tshark else None

    if tshark_bin:
        cmd = [
            tshark_bin,
            "-r",
            str(pcap_path),
            "-n",
            "-T",
            "fields",
            "-e",
            "frame.time_epoch",
            "-e",
            "_ws.col.Protocol",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "tcp.srcport",
            "-e",
            "tcp.dstport",
            "-e",
            "udp.srcport",
            "-e",
            "udp.dstport",
            "-e",
            "tcp.flags",
            "-e",
            "frame.len",
            "-e",
            "dns.qry.name",
            "-e",
            "http.request.uri",
        ]
        if display_filter.strip():
            cmd.extend(["-Y", display_filter.strip()])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
            if proc.returncode == 0:
                return "tshark", parse_tshark_fields_output(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass

    packets = read_pcap(pcap_path)
    if display_filter.strip():
        packets = filter_packets(packets, display_filter)
    return "builtin-pcap", packets


def capture_live_tshark(
    interface: str,
    duration_seconds: int,
    output_pcap: Path,
    bpf_filter: str = "",
) -> Tuple[bool, str]:
    """Capture live packets to a `.pcap` file using Wireshark's `tshark` CLI."""
    tshark_bin = find_tshark_binary()
    if not tshark_bin:
        return False, "Wireshark `tshark` binary not found in PATH. Install Wireshark/tshark or run inside Docker."

    output_pcap = Path(output_pcap)
    output_pcap.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        tshark_bin,
        "-i",
        interface,
        "-a",
        f"duration:{max(1, min(duration_seconds, 120))}",
        "-w",
        str(output_pcap),
    ]
    if bpf_filter.strip():
        cmd.extend(["-f", bpf_filter.strip()])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=duration_seconds + 15, check=False)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or f"tshark exited with {proc.returncode}").strip()
        return True, f"Captured packets to {output_pcap}"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
