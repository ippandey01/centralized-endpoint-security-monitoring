"""Linux CLI tool wrappers and parsers (ps, ss, netstat, lsof, auth.log/journalctl, who, iptables)."""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
from typing import Dict, List, Optional, Tuple

import psutil

from ..models import AuthEvent, ProcessEntry, SocketEntry


_SS_PROC_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')
_HOST_PORT_RE = re.compile(r"^\[?([^\]]+)\]?:(\d+|\*)$")
_AUTH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)"
)
_AUTH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\S+)"
)
_AUTH_PAM_FAIL_RE = re.compile(
    r"pam_unix\([^)]+\): authentication failure;.*?(?:rhost=(\S+))?.*?\buser=(\S+)"
)


def detect_available_linux_tools() -> List[str]:
    """Return security-relevant CLI utilities present in PATH."""
    candidates = [
        "ps",
        "ss",
        "netstat",
        "lsof",
        "journalctl",
        "who",
        "last",
        "sha256sum",
        "iptables",
        "ufw",
        "tshark",
        "tcpdump",
        "auditctl",
    ]
    found = [tool for tool in candidates if shutil.which(tool) is not None]
    if shutil.which(r"C:\Program Files\Wireshark\tshark.exe") and "tshark" not in found:
        found.append("tshark")
    return found


def _run_cmd(cmd: List[str], timeout: int = 5) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _split_addr_port(endpoint: str) -> Tuple[str, int]:
    endpoint = endpoint.strip()
    if endpoint in {"*", "*:*", "0.0.0.0:*", "[::]:*"}:
        return "0.0.0.0", 0
    match = _HOST_PORT_RE.match(endpoint)
    if not match:
        return endpoint, 0
    host, port_str = match.group(1), match.group(2)
    port = 0 if port_str == "*" else int(port_str)
    return host, port


def parse_ps_output(raw_ps: str, deleted_pids: Optional[set[int]] = None) -> List[ProcessEntry]:
    """Parse `ps -eo pid,ppid,user,pcpu,pmem,comm,args --no-headers` output."""
    deleted_pids = deleted_pids or set()
    entries: List[ProcessEntry] = []
    pid_to_name: Dict[int, str] = {}

    for line in raw_ps.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("pid "):
            continue
        parts = stripped.split(None, 6)
        if len(parts) < 6:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            cpu = float(parts[3])
            mem = float(parts[4])
        except ValueError:
            continue
        user = parts[2]
        name = parts[5]
        cmdline = parts[6] if len(parts) > 6 else name
        pid_to_name[pid] = name
        entries.append(
            ProcessEntry(
                pid=pid,
                ppid=ppid,
                user=user,
                name=name,
                cmdline=cmdline,
                cpu_percent=cpu,
                memory_percent=mem,
                deleted_binary=(pid in deleted_pids),
            )
        )

    for entry in entries:
        if entry.ppid is not None and entry.ppid in pid_to_name:
            entry.parent_name = pid_to_name[entry.ppid]
    return entries


def parse_lsof_deleted_pids(raw_lsof: str) -> set[int]:
    """Parse `lsof +L1` or `lsof` lines containing `(deleted)` to identify fileless/deleted binaries."""
    pids: set[int] = set()
    for line in raw_lsof.splitlines():
        if "(deleted)" not in line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            pids.add(int(parts[1]))
    return pids


def parse_ss_output(raw_ss: str) -> List[SocketEntry]:
    """Parse `ss -tunap` (with `-H` or header) output into SocketEntry records."""
    sockets: List[SocketEntry] = []
    for line in raw_ss.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("netid") or stripped.lower().startswith("proto"):
            continue
        parts = stripped.split()
        if len(parts) < 5:
            continue
        proto = parts[0].upper()
        if not any(proto.startswith(p) for p in ("TCP", "UDP")):
            continue
        state = parts[1].upper()
        local_raw = parts[4]
        remote_raw = parts[5] if len(parts) > 5 else "*:*"
        local_addr, local_port = _split_addr_port(local_raw)
        remote_addr, remote_port = _split_addr_port(remote_raw)

        proc_match = _SS_PROC_RE.search(stripped)
        proc_name = proc_match.group(1) if proc_match else None
        pid = int(proc_match.group(2)) if proc_match else None

        sockets.append(
            SocketEntry(
                protocol=proto,
                state=state,
                local_addr=local_addr,
                local_port=local_port,
                remote_addr=remote_addr,
                remote_port=remote_port,
                pid=pid,
                process_name=proc_name,
            )
        )
    return sockets


def parse_auth_log(raw_log: str, source: str = "auth.log") -> List[AuthEvent]:
    """Parse Linux `/var/log/auth.log` or `journalctl -u ssh` authentication events."""
    events: List[AuthEvent] = []
    for line in raw_log.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        failed = _AUTH_FAILED_RE.search(stripped)
        if failed:
            events.append(
                AuthEvent(
                    source=source,
                    username=failed.group(1),
                    source_ip=failed.group(2),
                    service="sshd",
                    outcome="FAILURE",
                    raw_line=stripped[:240],
                )
            )
            continue

        accepted = _AUTH_ACCEPTED_RE.search(stripped)
        if accepted:
            events.append(
                AuthEvent(
                    source=source,
                    username=accepted.group(1),
                    source_ip=accepted.group(2),
                    service="sshd",
                    outcome="SUCCESS",
                    raw_line=stripped[:240],
                )
            )
            continue

        pam_fail = _AUTH_PAM_FAIL_RE.search(stripped)
        if pam_fail:
            events.append(
                AuthEvent(
                    source=source,
                    username=pam_fail.group(2),
                    source_ip=pam_fail.group(1) or "127.0.0.1",
                    service="pam",
                    outcome="FAILURE",
                    raw_line=stripped[:240],
                )
            )
    return events


def parse_iptables_status(raw_iptables: str) -> str:
    """Summarize `iptables -L -n` output."""
    if not raw_iptables.strip():
        return "unverified"
    if "DROP" in raw_iptables or "REJECT" in raw_iptables or "Chain CESM_ISOLATION" in raw_iptables:
        return "enforcing (rules active)"
    if "Chain INPUT" in raw_iptables:
        return "permissive (default policy)"
    return "active"


def collect_processes_live(limit: int = 40) -> List[ProcessEntry]:
    """Collect running processes using Linux `ps` + `lsof +L1` on Linux, or psutil fallback."""
    if platform.system() == "Linux" and shutil.which("ps"):
        deleted_pids: set[int] = set()
        if shutil.which("lsof"):
            deleted_pids = parse_lsof_deleted_pids(_run_cmd(["lsof", "+L1"]))
        raw_ps = _run_cmd(["ps", "-eo", "pid,ppid,user:20,pcpu,pmem,comm,args", "--no-headers", "--sort=-pcpu"])
        parsed = parse_ps_output(raw_ps, deleted_pids=deleted_pids)
        if parsed:
            return parsed[:limit]

    entries: List[ProcessEntry] = []
    pid_names: Dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "ppid", "name", "username", "cmdline", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            name = str(info.get("name") or "unknown")
            pid_names[pid] = name
            cmd = " ".join(info.get("cmdline") or []) or name
            entries.append(
                ProcessEntry(
                    pid=pid,
                    ppid=info.get("ppid"),
                    user=str(info.get("username") or ""),
                    name=name,
                    cmdline=cmd[:300],
                    cpu_percent=round(float(info.get("cpu_percent") or 0.0), 2),
                    memory_percent=round(float(info.get("memory_percent") or 0.0), 2),
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    for entry in entries:
        if entry.ppid is not None and entry.ppid in pid_names:
            entry.parent_name = pid_names[entry.ppid]

    entries.sort(key=lambda item: (item.cpu_percent, item.memory_percent), reverse=True)
    return entries[:limit]


def collect_sockets_live(limit: int = 50) -> List[SocketEntry]:
    """Collect active network sockets via Linux `ss -tunap` or psutil fallback."""
    if platform.system() == "Linux" and shutil.which("ss"):
        raw_ss = _run_cmd(["ss", "-tunapH"])
        if not raw_ss:
            raw_ss = _run_cmd(["ss", "-tuna"])
        parsed = parse_ss_output(raw_ss)
        if parsed:
            return parsed[:limit]

    sockets: List[SocketEntry] = []
    pid_names: Dict[int, str] = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            laddr = conn.laddr.ip if conn.laddr else "0.0.0.0"
            lport = conn.laddr.port if conn.laddr else 0
            raddr = conn.raddr.ip if conn.raddr else ""
            rport = conn.raddr.port if conn.raddr else 0
            proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
            proc_name = None
            if conn.pid:
                if conn.pid not in pid_names:
                    try:
                        pid_names[conn.pid] = psutil.Process(conn.pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pid_names[conn.pid] = "unknown"
                proc_name = pid_names[conn.pid]
            sockets.append(
                SocketEntry(
                    protocol=proto,
                    state=str(conn.status or "NONE"),
                    local_addr=laddr,
                    local_port=lport,
                    remote_addr=raddr,
                    remote_port=rport,
                    pid=conn.pid,
                    process_name=proc_name,
                )
            )
    except (psutil.AccessDenied, OSError):
        pass
    return sockets[:limit]


def collect_auth_events_live() -> List[AuthEvent]:
    """Collect recent SSH/PAM auth events from Linux journalctl or /var/log/auth.log."""
    if platform.system() != "Linux":
        return []
    if shutil.which("journalctl"):
        raw = _run_cmd(["journalctl", "-u", "ssh", "-u", "sshd", "-n", "40", "--no-pager"])
        if raw:
            return parse_auth_log(raw, source="journalctl")
    for log_path in ("/var/log/auth.log", "/var/log/secure"):
        if os.path.isfile(log_path) and os.access(log_path, os.R_OK):
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as handle:
                    lines = handle.readlines()[-60:]
                return parse_auth_log("".join(lines), source=log_path)
            except OSError:
                continue
    return []


def collect_firewall_status_live() -> str:
    if platform.system() == "Linux":
        if shutil.which("ufw"):
            out = _run_cmd(["ufw", "status"])
            if out:
                return "active (ufw)" if "Status: active" in out else "inactive (ufw)"
        if shutil.which("iptables"):
            return parse_iptables_status(_run_cmd(["iptables", "-L", "-n"]))
    return "host-native"


def collect_active_users_live() -> List[str]:
    if platform.system() == "Linux" and shutil.which("who"):
        raw = _run_cmd(["who"])
        users = sorted({line.split()[0] for line in raw.splitlines() if line.strip()})
        if users:
            return users
    return sorted({u.name for u in psutil.users()})


def build_iptables_block_command(ip_str: str) -> List[str]:
    """Validate IP address strictly before generating an iptables containment rule."""
    validated = str(ipaddress.ip_address(ip_str.strip()))
    return ["iptables", "-I", "INPUT", "1", "-s", validated, "-j", "DROP"]
