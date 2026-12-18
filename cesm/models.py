"""Pydantic models for Linux CLI telemetry, Wireshark/tshark captures, and SOC responses."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
AlertStatus = Literal["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class EnrollRequest(BaseModel):
    enrollment_token: str = Field(..., min_length=8)
    hostname: str = Field(..., min_length=1, max_length=128)
    os_name: str = Field(..., min_length=1, max_length=64)
    os_version: str = Field(default="", max_length=128)
    ip_address: str = Field(..., min_length=3, max_length=64)
    agent_version: str = Field(default="1.0.0", max_length=32)
    tools_available: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)


class ProcessEntry(BaseModel):
    pid: int
    ppid: Optional[int] = None
    user: str = ""
    name: str
    parent_name: Optional[str] = None
    cmdline: str = ""
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    deleted_binary: bool = False


class SocketEntry(BaseModel):
    protocol: str = "TCP"
    state: str = "ESTABLISHED"
    local_addr: str = "0.0.0.0"
    local_port: int = 0
    remote_addr: str = ""
    remote_port: int = 0
    pid: Optional[int] = None
    process_name: Optional[str] = None


class AuthEvent(BaseModel):
    timestamp: Optional[str] = None
    source: str = "auth.log"
    username: str
    source_ip: str = "127.0.0.1"
    service: str = "sshd"
    outcome: Literal["SUCCESS", "FAILURE"]
    raw_line: str = ""


class FileIntegrityEvent(BaseModel):
    path: str
    event_type: Literal["CREATED", "MODIFIED", "DELETED", "RENAMED", "BASELINE"]
    sha256: Optional[str] = None
    previous_sha256: Optional[str] = None
    size_bytes: int = 0
    entropy: Optional[float] = None
    old_path: Optional[str] = None


class PacketCaptureObservation(BaseModel):
    """Structured telemetry distilled from Wireshark/tshark or PCAP dissector."""

    timestamp: float
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: str = ""
    length: int = 0
    dns_query: Optional[str] = None
    http_host: Optional[str] = None
    http_uri: Optional[str] = None
    payload_preview: str = ""


class TelemetryBatch(BaseModel):
    hostname: str
    os_name: str
    os_version: str = ""
    ip_address: str
    agent_version: str = "1.0.0"
    timestamp: Optional[str] = None
    cpu_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    memory_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    disk_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    uptime_seconds: int = Field(default=0, ge=0)
    firewall_status: str = "active"
    tools_available: List[str] = Field(default_factory=list)
    active_users: List[str] = Field(default_factory=list)
    processes: List[ProcessEntry] = Field(default_factory=list)
    sockets: List[SocketEntry] = Field(default_factory=list)
    auth_events: List[AuthEvent] = Field(default_factory=list)
    file_events: List[FileIntegrityEvent] = Field(default_factory=list)
    packets: List[PacketCaptureObservation] = Field(default_factory=list)
    pcap_summary: Dict[str, Any] = Field(default_factory=dict)


class AlertTriageRequest(BaseModel):
    status: AlertStatus
    notes: str = Field(default="", max_length=1000)


class ResponseCommandRequest(BaseModel):
    action: Literal[
        "ISOLATE_HOST",
        "UNISOLATE_HOST",
        "BLOCK_IP_IPTABLES",
        "UNBLOCK_IP_IPTABLES",
        "TERMINATE_PROCESS",
        "RUN_TSHARK_CAPTURE",
        "SYNC_FIM_BASELINE",
    ]
    parameters: Dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="SOC CLI containment action", max_length=500)


class CommandAckRequest(BaseModel):
    status: Literal["EXECUTED", "FAILED"]
    output: str = Field(default="", max_length=4000)


class ThreatIntelCreateRequest(BaseModel):
    indicator_type: Literal["ip", "domain", "sha256"]
    value: str = Field(..., min_length=3, max_length=256)
    threat_label: str = Field(..., min_length=2, max_length=128)
    severity: Severity = "HIGH"
    source: str = Field(default="SOC CLI Feed", max_length=128)


class RuleToggleRequest(BaseModel):
    enabled: bool
