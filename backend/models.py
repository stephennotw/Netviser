"""Data models for NetViser."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Connection:
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    protocol: str = ""
    packet_count: int = 0
    byte_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    duration: float = 0.0


@dataclass
class NetworkNode:
    ip: str = ""
    hostname: str = ""
    is_private: bool = False
    connections_out: int = 0
    connections_in: int = 0
    total_bytes: int = 0
    protocols: list = field(default_factory=list)
    country: str = ""
    city: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    is_tor: bool = False
    threat_score: float = 0.0
    ioc_match: bool = False


@dataclass
class DNSQuery:
    query_name: str = ""
    query_type: str = ""
    response_ips: list = field(default_factory=list)
    timestamp: float = 0.0
    is_suspicious: bool = False
    dga_score: float = 0.0
    reason: str = ""


@dataclass
class TLSInfo:
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    ja3_hash: str = ""
    ja3_full: str = ""
    server_name: str = ""
    is_known_bad: bool = False
    ja3_label: str = ""


@dataclass
class BeaconResult:
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    interval_mean: float = 0.0
    interval_std: float = 0.0
    jitter: float = 0.0
    regularity_score: float = 0.0
    connection_count: int = 0
    is_beacon: bool = False


@dataclass
class AnalysisSummary:
    id: str = ""
    filename: str = ""
    total_packets: int = 0
    total_connections: int = 0
    unique_ips: int = 0
    protocols: dict = field(default_factory=dict)
    time_range: str = ""
    duration_seconds: float = 0.0
    tor_connections: int = 0
    ioc_matches: int = 0
    suspicious_dns: int = 0
    beacons_detected: int = 0
    threat_score: float = 0.0
