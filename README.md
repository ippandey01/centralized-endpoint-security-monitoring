# NetWatch-CESM — Centralized Endpoint Security Monitoring System

**NetWatch-CESM** is a CLI-first **Centralized Endpoint Security Monitoring System** engineered around **Linux command-line security tools** (`ps`, `ss`, `lsof`, `journalctl` / `auth.log`, `who`, `sha256sum`, `iptables`/`ufw`) and **Wireshark (`tshark`) packet capture & `.pcap` deep inspection**, backed by an authenticated **FastAPI + SQLite (WAL)** central correlation server and a **MITRE ATT&CK®** detection engine.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Endpoint["Linux Endpoint Host"]
        CLI["Linux CLI Collectors\n(ps, ss, lsof +L1, auth.log, sha256sum)"]
        TSHARK["Wireshark tshark / PCAP Engine\n(Live capture & .pcap dissection)"]
        AGENT["CESM Agent Daemon\n(HMAC-SHA256 Request Signing)"]
        FW["Active Response\n(iptables DROP / Host Isolation)"]
        CLI --> AGENT
        TSHARK --> AGENT
        AGENT --> FW
    end

    subgraph Central["Central Security Collector & SOC Server"]
        API["FastAPI Ingestion & RBAC API\n(Replay Protection & Bearer Auth)"]
        ENGINE["MITRE ATT&CK Detection Engine\n(Signature, Lineage, Sliding Window, IoC)"]
        DB[("SQLite WAL\nEndpoints, Alerts, Incidents,\nFIM Baselines, Audit Logs")]
        WS["Live WebSocket Alert Stream"]
        API --> ENGINE
        ENGINE --> DB
        ENGINE --> WS
    end

    AGENT -- "Signed JSON Telemetry\n(X-Agent-Id, X-Timestamp, X-Signature)" --> API
    API -- "Pending Containment Commands" --> AGENT
    SOC["Terminal SOC CLI (`cesm soc ...`)"] -- "Bearer RBAC + WebSocket" --> API
```

---

## Key Cybersecurity Capabilities

### 1. Linux Command-Line Endpoint Collectors (`cesm/agent/` & `scripts/linux_probe.sh`)
- **Process & Lineage Inspection (`ps`)**: Collects PID, PPID, user, CPU/RAM, full command lines, and parent-child relationships to flag reverse shells (`bash -i >& /dev/tcp/...`, `nc -e`, `curl | bash`) and service-spawned shells (`nginx -> bash`).
- **Fileless / Deleted Binary Detection (`lsof +L1`)**: Identifies processes whose executables have been unlinked from disk while still executing in memory.
- **Socket & Port Monitoring (`ss -tunap` / `netstat`)**: Maps active TCP/UDP sockets and listening ports directly to owning PIDs and programs.
- **Authentication Log Monitoring (`journalctl` / `/var/log/auth.log`)**: Parses SSH and PAM login successes/failures to detect credential brute-force spikes.
- **File Integrity Monitoring (`sha256sum` + Shannon Entropy)**: Maintains cryptographic SHA-256 baselines and flags unauthorized modifications to persistence/identity files (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/crontab`) as well as high-entropy ransomware bursts (`entropy > 7.4` or `.locked`/`.enc` extensions).
- **Host Firewall Containment (`iptables` / `ufw`)**: Strictly validates IP indicators before constructing `iptables -I INPUT 1 -s <ip> -j DROP` response rules (dry-run enabled by default for safety).

### 2. Wireshark (`tshark`) & Native `.pcap` Packet Analysis (`cesm/wireshark/` & `scripts/tshark_capture.sh`)
- **Live `tshark` Capture & Dissection**: Orchestrates `tshark -i <iface> -a duration:<sec> -w <file.pcap>` and dissects captures via `tshark -r ... -T fields` with display filters (`-Y`).
- **Pure-Python Libpcap Dissector Fallback**: Parses standard `.pcap` Ethernet/IPv4/TCP/UDP/ICMP/DNS/HTTP frames and evaluates Wireshark-style display filters (`ip.src == ...`, `tcp.port == 4444`, `tcp.flags.syn == 1`, `dns`, `http`) even on hosts where `tshark` is not installed.
- **Network Threat Detectors**:
  - **TCP SYN Port Scans (`T1046`)** across rapid port fanout
  - **DNS Tunneling / DGA (`T1071.004`)** via subdomain length and Shannon entropy
  - **Cleartext Credential Exposure (`T1040`)** on unencrypted HTTP/plaintext streams
  - **Non-Standard C2 Ports (`T1571`)** (`4444`, `1337`, `5555`, `6667`, `9001`, `31337`) & Threat Intel IoC matches

### 3. Central Security Controls
- **Zero-Trust Agent Authentication**: Each enrolled endpoint receives a unique `agent_id` and 256-bit `agent_secret`. Every telemetry push and command poll requires `X-Agent-Id`, `X-Timestamp`, and `X-Signature` (`HMAC-SHA256` over method, path, timestamp, and SHA-256 body digest), enforced with timestamp-skew checks and a sliding-window replay guard (`409 Conflict` on replay).
- **Analyst RBAC**: `PBKDF2-HMAC-SHA256` (200,000 iterations) password hashing + signed Bearer tokens enforcing `admin`, `analyst`, and `viewer` permissions.
- **Immutable Audit Trail**: Records logins, enrollments, alert triage, rule toggles, Threat Intel additions, and remote response command executions.

---

## MITRE ATT&CK® Detection Matrix

| Rule ID | Detection Rule | MITRE Technique | Telemetry Source | Severity |
|---|---|---|---|---|
| `RULE-001` | Reverse Shell / Obfuscated Shell Execution | `T1059.004` | `ps` | HIGH |
| `RULE-002` | Fileless Execution from Deleted Binary | `T1070.004` | `lsof +L1` | CRITICAL |
| `RULE-003` | Web/Service Spawning Interactive Shell | `T1190` | `ps` lineage | CRITICAL |
| `RULE-004` | SSH / PAM Brute-Force Spike | `T1110.001` | `auth.log` / `journalctl` | HIGH |
| `RULE-005` | TCP SYN Port Scan & Lateral Recon | `T1046` | `tshark` / `ss` | MEDIUM |
| `RULE-006` | Ransomware File Tamper / High Entropy Burst | `T1486` | `sha256sum` FIM | CRITICAL |
| `RULE-007` | Persistence / Identity File Tampering | `T1547.001` | `sha256sum` FIM | HIGH |
| `RULE-008` | Credential / `/etc/shadow` Harvesting | `T1003.008` | `ps` | CRITICAL |
| `RULE-009` | Threat Intelligence IoC Match (IP/Domain/SHA256) | `T1071.001` | `ss`, `tshark`, FIM | CRITICAL |
| `RULE-010` | Non-Standard C2 Port Connection | `T1571` | `ss` / `tshark` | HIGH |
| `RULE-PCAP-002` | DNS Tunneling / High-Entropy Subdomain | `T1071.004` | `tshark` / PCAP | HIGH |
| `RULE-PCAP-003` | Cleartext Credential Exposure on Wire | `T1040` | `tshark` / PCAP | HIGH |

---

## Quickstart (CLI-First)

### 1. Local Setup
```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
pip install -e .
```

### 2. Inspect Local Endpoint & Analyze Sample Wireshark `.pcap` Files
```bash
# Generate Wireshark-compatible sample attack captures in samples/
cesm lab generate-pcaps

# Analyze a .pcap capture (uses tshark automatically if installed, else built-in dissector)
cesm pcap analyze samples/syn_port_scan.pcap
cesm pcap analyze samples/c2_dns_beacon.pcap --filter "dns || tcp.port == 4444"
cesm pcap analyze samples/cleartext_creds.pcap

# Capture live traffic using Wireshark tshark (on Linux/host with tshark installed)
cesm pcap capture --iface eth0 --duration 15 --out data/live.pcap --analyze

# Probe local host processes, sockets, firewall, and active users
cesm linux-probe
```

### 3. Run Centralized Server + Multi-Host Simulation + Terminal SOC
Terminal 1 — Start the Central Security Collector Server:
```bash
cesm server
```

Terminal 2 — Simulate a 4-node Linux fleet (`ubuntu-web-01`, `rhel-auth-01`, `debian-db-02`, `kali-sec-sensor`) or run a real local agent:
```bash
# Option A: Simulate 4 Linux hosts + PCAP attack captures
cesm lab simulate

# Option B: Enroll and ship live telemetry from this machine
cesm agent --server http://127.0.0.1:8000 --once
```

Terminal 3 — Operate the Terminal SOC Command Center:
```bash
cesm soc status
cesm soc endpoints
cesm soc alerts --severity CRITICAL
cesm soc rules
cesm soc intel
cesm soc block-ip <agent_id> 198.51.100.44
cesm soc isolate <agent_id> --reason "C2 beacon containment"
cesm soc audit
cesm soc watch   # Live WebSocket alert stream
```

### 4. Standalone Linux Bash Scripts
On any Linux host with `ps`, `ss`, `lsof`, `sha256sum`, `iptables`, and `tshark`:
```bash
chmod +x scripts/linux_probe.sh scripts/tshark_capture.sh
./scripts/linux_probe.sh
sudo ./scripts/tshark_capture.sh eth0 15
```

### 5. Real Multi-Container Linux + `tshark` Lab (Docker Compose)
```bash
cp .env.example .env
docker compose up --build
```
The Ubuntu 24.04 image bundles `tshark`, `tcpdump`, `iproute2` (`ss`), `procps` (`ps`), `lsof`, `net-tools`, and `iptables` for live multi-node Linux + Wireshark monitoring.

---

## Automated Tests

```bash
pytest -v
```
Covers PBKDF2/Bearer/HMAC-SHA256 replay protection, Linux CLI parsers (`ps`, `ss`, `lsof`, `auth.log`, `iptables`), SHA-256 FIM + Shannon entropy, binary `.pcap` parsing & Wireshark `tshark` TSV dissection, MITRE ATT&CK rules, and RBAC/API integration.
