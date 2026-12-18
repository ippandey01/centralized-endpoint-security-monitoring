"""Pure-Python libpcap (.pcap) dissector, Wireshark display-filter evaluator, and PCAP builder."""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from ..models import PacketCaptureObservation


PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
DLT_EN10MB = 1
DLT_LINUX_SLL = 113


def _format_tcp_flags(flags_byte: int) -> str:
    names = [
        (0x01, "FIN"),
        (0x02, "SYN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
    ]
    active = [label for mask, label in names if flags_byte & mask]
    return ",".join(active)


def _decode_dns_qname(payload: bytes) -> Optional[str]:
    """Extract QNAME from a DNS UDP/53 packet payload (header is 12 bytes)."""
    if len(payload) < 15:
        return None
    offset = 12
    labels: List[str] = []
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            break
        if length > 63 or offset + 1 + length > len(payload):
            return None
        label_bytes = payload[offset + 1 : offset + 1 + length]
        try:
            labels.append(label_bytes.decode("ascii"))
        except UnicodeDecodeError:
            return None
        offset += 1 + length
    return ".".join(labels) if labels else None


def _extract_http_info(payload: bytes) -> Tuple[Optional[str], Optional[str]]:
    if not payload:
        return None, None
    try:
        text = payload.decode("utf-8", errors="ignore")
    except Exception:
        return None, None
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if not any(first_line.startswith(m) for m in ("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "HTTP/1.")):
        return None, None
    uri = None
    parts = first_line.split()
    if len(parts) >= 2 and not first_line.startswith("HTTP/"):
        uri = parts[1][:160]
    host = None
    for line in text.splitlines()[1:15]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()[:128]
            break
    return host, uri


def read_pcap(path: Path, limit: int = 5000) -> List[PacketCaptureObservation]:
    """Parse standard libpcap (.pcap) file into PacketCaptureObservation records."""
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        raise ValueError("File is smaller than 24-byte PCAP global header")

    magic_le = struct.unpack("<I", raw[:4])[0]
    if magic_le == PCAP_MAGIC_LE:
        endian = "<"
    elif magic_le == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise ValueError(f"Unsupported PCAP magic bytes: {raw[:4].hex()}")

    _, _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
        f"{endian}IHHIIII", raw[:24]
    )

    offset = 24
    observations: List[PacketCaptureObservation] = []

    while offset + 16 <= len(raw) and len(observations) < limit:
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        if len(frame) < incl_len:
            break

        obs = _parse_frame(
            frame=frame,
            link_type=network,
            timestamp=ts_sec + (ts_usec / 1_000_000.0),
            orig_len=orig_len,
        )
        if obs is not None:
            observations.append(obs)

    return observations


def _parse_frame(
    frame: bytes,
    link_type: int,
    timestamp: float,
    orig_len: int,
) -> Optional[PacketCaptureObservation]:
    if link_type == DLT_EN10MB:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        l3_offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack("!H", frame[16:18])[0]
            l3_offset = 18
        if ethertype != 0x0800:
            return None
    elif link_type == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        if ethertype != 0x0800:
            return None
        l3_offset = 16
    else:
        return None

    ip_bytes = frame[l3_offset:]
    if len(ip_bytes) < 20:
        return None
    ver_ihl = ip_bytes[0]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(ip_bytes) < ihl:
        return None

    proto_num = ip_bytes[9]
    src_ip = socket.inet_ntoa(ip_bytes[12:16])
    dst_ip = socket.inet_ntoa(ip_bytes[16:20])
    l4_bytes = ip_bytes[ihl:]

    protocol = f"IP({proto_num})"
    src_port = 0
    dst_port = 0
    tcp_flags = ""
    dns_query = None
    http_host = None
    http_uri = None
    payload_preview = ""

    if proto_num == 6 and len(l4_bytes) >= 20:
        protocol = "TCP"
        src_port, dst_port = struct.unpack("!HH", l4_bytes[:4])
        data_offset = ((l4_bytes[12] >> 4) & 0x0F) * 4
        flags_byte = l4_bytes[13]
        tcp_flags = _format_tcp_flags(flags_byte)
        payload = l4_bytes[data_offset:] if len(l4_bytes) >= data_offset else b""
        if payload:
            http_host, http_uri = _extract_http_info(payload)
            if http_host or http_uri:
                protocol = "HTTP"
            payload_preview = payload[:160].decode("latin-1", errors="ignore")
    elif proto_num == 17 and len(l4_bytes) >= 8:
        protocol = "UDP"
        src_port, dst_port, _udp_len, _chk = struct.unpack("!HHHH", l4_bytes[:8])
        payload = l4_bytes[8:]
        if src_port == 53 or dst_port == 53:
            dns_query = _decode_dns_qname(payload)
            if dns_query:
                protocol = "DNS"
        if payload and not dns_query:
            payload_preview = payload[:120].decode("latin-1", errors="ignore")
    elif proto_num == 1:
        protocol = "ICMP"

    return PacketCaptureObservation(
        timestamp=round(timestamp, 6),
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        length=orig_len,
        dns_query=dns_query,
        http_host=http_host,
        http_uri=http_uri,
        payload_preview=payload_preview,
    )


def filter_packets(
    packets: Iterable[PacketCaptureObservation],
    display_filter: str,
) -> List[PacketCaptureObservation]:
    """Evaluate common Wireshark-style display filter expressions against parsed packets."""
    expr = display_filter.strip()
    if not expr:
        return list(packets)

    or_groups = [g.strip() for g in expr.split("||") if g.strip()]
    results: List[PacketCaptureObservation] = []
    for pkt in packets:
        if any(all(_match_atom(pkt, atom.strip()) for atom in grp.split("&&") if atom.strip()) for grp in or_groups):
            results.append(pkt)
    return results


def _match_atom(pkt: PacketCaptureObservation, atom: str) -> bool:
    lowered = atom.lower()
    if lowered in {"tcp", "udp", "dns", "http", "icmp"}:
        if lowered == "tcp":
            return pkt.protocol in {"TCP", "HTTP"}
        if lowered == "udp":
            return pkt.protocol in {"UDP", "DNS"}
        return pkt.protocol.lower() == lowered
    if "==" in atom:
        field, value = [p.strip() for p in atom.split("==", 1)]
        value = value.strip('"').strip("'")
        field_l = field.lower()
        if field_l == "ip.src":
            return pkt.src_ip == value
        if field_l == "ip.dst":
            return pkt.dst_ip == value
        if field_l == "ip.addr":
            return pkt.src_ip == value or pkt.dst_ip == value
        if field_l == "tcp.port":
            return pkt.protocol in {"TCP", "HTTP"} and str(value) in {str(pkt.src_port), str(pkt.dst_port)}
        if field_l == "tcp.dstport":
            return pkt.protocol in {"TCP", "HTTP"} and str(pkt.dst_port) == str(value)
        if field_l == "tcp.srcport":
            return pkt.protocol in {"TCP", "HTTP"} and str(pkt.src_port) == str(value)
        if field_l == "udp.port":
            return pkt.protocol in {"UDP", "DNS"} and str(value) in {str(pkt.src_port), str(pkt.dst_port)}
        if field_l == "tcp.flags.syn":
            has_syn = "SYN" in pkt.tcp_flags
            return has_syn if value in {"1", "true"} else not has_syn
        if field_l == "dns.qry.name":
            return (pkt.dns_query or "").lower() == value.lower()
    if " contains " in lowered:
        idx = lowered.index(" contains ")
        field_l = lowered[:idx].strip()
        needle = atom[idx + 10 :].strip().strip('"').strip("'").lower()
        if field_l == "dns.qry.name":
            return needle in (pkt.dns_query or "").lower()
        if field_l in {"http.request.uri", "http"}:
            return needle in (pkt.http_uri or "").lower() or needle in pkt.payload_preview.lower()
    return False


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def encode_dns_query_payload(domain: str, tx_id: int = 0x1337) -> bytes:
    """Encode a valid DNS standard query payload for .pcap lab generation."""
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(lbl)]) + lbl.encode("ascii")
        for lbl in domain.strip(".").split(".")
        if lbl
    ) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def build_ipv4_packet_frame(
    src_ip: str,
    dst_ip: str,
    protocol: str,
    src_port: int = 0,
    dst_port: int = 0,
    tcp_flags: int = 0x02,
    payload: bytes = b"",
) -> bytes:
    """Build an Ethernet + IPv4 + TCP/UDP frame readable by Wireshark and tshark."""
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    proto_upper = protocol.upper()

    if proto_upper in {"TCP", "HTTP"}:
        l4 = struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            1000,
            0,
            5 << 4,
            tcp_flags,
            64240,
            0,
            0,
        ) + payload
        ip_proto = 6
    elif proto_upper in {"UDP", "DNS"}:
        udp_len = 8 + len(payload)
        l4 = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
        ip_proto = 17
    else:
        l4 = b"\x08\x00\xf7\xff\x00\x01\x00\x01" + payload
        ip_proto = 1

    total_len = 20 + len(l4)
    ip_no_chk = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1A2B,
        0x4000,
        64,
        ip_proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    chk = _ipv4_checksum(ip_no_chk)
    ip_hdr = ip_no_chk[:10] + struct.pack("!H", chk) + ip_no_chk[12:]
    return eth + ip_hdr + l4


def write_pcap(path: Path, frames: List[Tuple[float, bytes]]) -> Path:
    """Write timestamped Ethernet frames to a standard Wireshark-compatible .pcap file."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    global_hdr = struct.pack("<IHHIIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, DLT_EN10MB)
    chunks = [global_hdr]
    for ts, frame in frames:
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        rec_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        chunks.append(rec_hdr)
        chunks.append(frame)
    out.write_bytes(b"".join(chunks))
    return out
