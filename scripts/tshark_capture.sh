#!/usr/bin/env bash
# Standalone Wireshark (`tshark`) Live Capture & Triage Script
# Usage: ./scripts/tshark_capture.sh [interface] [duration_seconds] [output_pcap]

set -euo pipefail

IFACE="${1:-any}"
DURATION="${2:-15}"
OUT_PCAP="${3:-data/live_capture_$(date +%Y%m%d_%H%M%S).pcap}"

if ! command -v tshark >/dev/null 2>&1; then
    echo "Error: tshark (Wireshark CLI) is not installed."
    exit 1
fi

mkdir -p "$(dirname "$OUT_PCAP")"

echo "[*] Capturing ${DURATION}s of traffic on interface '${IFACE}' -> ${OUT_PCAP}"
tshark -i "$IFACE" -a "duration:${DURATION}" -w "$OUT_PCAP"

echo -e "\n[*] Protocol Hierarchy Summary (-z io,phs)"
tshark -r "$OUT_PCAP" -q -z io,phs

echo -e "\n[*] DNS Queries Observed"
tshark -r "$OUT_PCAP" -Y "dns.qry.name" -T fields -e ip.src -e dns.qry.name | sort -u | head -n 20 || true

echo -e "\n[*] Suspicious C2 Port Traffic (4444, 1337, 5555, 6667, 9001, 31337)"
tshark -r "$OUT_PCAP" -Y "tcp.port in {4444 1337 5555 6667 9001 31337}" \
    -T fields -e frame.time_relative -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport || true

echo -e "\n[*] Running NetWatch-CESM Python PCAP Anomaly Detector..."
python3 -m cesm.cli pcap analyze "$OUT_PCAP"
