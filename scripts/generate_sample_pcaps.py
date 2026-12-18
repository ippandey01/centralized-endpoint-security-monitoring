"""Generate Wireshark-compatible sample .pcap captures into samples/."""

from pathlib import Path
from cesm.simulator.lab import generate_sample_pcaps

if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "samples"
    for path in generate_sample_pcaps(out):
        print(f"Created {path}")
