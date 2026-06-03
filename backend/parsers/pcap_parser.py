"""Scapy-based PCAP parser — extract connections, protocols, IPs."""

import re
from collections import defaultdict
from ..models import Connection, NetworkNode

PRIVATE_RE = [
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^169\.254\."),
]

WELL_KNOWN_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "SMTP", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


class PcapParser:
    """Parse PCAP files into structured connection and node data."""

    def parse(self, pcap_path: str) -> dict:
        from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNS

        packets = rdpcap(pcap_path)
        connections = defaultdict(lambda: {
            "packet_count": 0, "byte_count": 0,
            "first_seen": float("inf"), "last_seen": 0.0,
        })
        nodes = {}
        protocol_counts = defaultdict(int)
        dns_packets = []
        tls_packets = []
        timestamps = []

        for pkt in packets:
            if not pkt.haslayer(IP):
                continue

            ip_layer = pkt[IP]
            src = ip_layer.src
            dst = ip_layer.dst
            ts = float(pkt.time)
            pkt_len = len(pkt)
            timestamps.append(ts)

            proto = "OTHER"
            src_port = 0
            dst_port = 0

            if pkt.haslayer(TCP):
                proto = "TCP"
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
                port_name = WELL_KNOWN_PORTS.get(dst_port, WELL_KNOWN_PORTS.get(src_port, ""))
                if port_name:
                    proto = port_name
                # Detect TLS Client Hello
                raw = bytes(pkt[TCP].payload)
                if len(raw) > 5 and raw[0] == 0x16 and raw[5] == 0x01:
                    tls_packets.append(pkt)
            elif pkt.haslayer(UDP):
                proto = "UDP"
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
                port_name = WELL_KNOWN_PORTS.get(dst_port, WELL_KNOWN_PORTS.get(src_port, ""))
                if port_name:
                    proto = port_name
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            if pkt.haslayer(DNS):
                dns_packets.append(pkt)
                proto = "DNS"

            protocol_counts[proto] += 1

            conn_key = (src, dst, dst_port, proto)
            conn = connections[conn_key]
            conn["packet_count"] += 1
            conn["byte_count"] += pkt_len
            conn["first_seen"] = min(conn["first_seen"], ts)
            conn["last_seen"] = max(conn["last_seen"], ts)
            conn["src_port"] = src_port

            for ip_addr in (src, dst):
                if ip_addr not in nodes:
                    nodes[ip_addr] = {
                        "connections_out": 0, "connections_in": 0,
                        "total_bytes": 0, "protocols": set(), "is_private": self._is_private(ip_addr),
                    }
                nodes[ip_addr]["protocols"].add(proto)

            nodes[src]["connections_out"] += 1
            nodes[src]["total_bytes"] += pkt_len
            nodes[dst]["connections_in"] += 1

        conn_list = []
        for (src, dst, dport, proto), data in connections.items():
            conn_list.append(Connection(
                src_ip=src, dst_ip=dst, dst_port=dport,
                src_port=data.get("src_port", 0),
                protocol=proto, packet_count=data["packet_count"],
                byte_count=data["byte_count"],
                first_seen=data["first_seen"], last_seen=data["last_seen"],
                duration=data["last_seen"] - data["first_seen"],
            ))

        node_list = []
        for ip_addr, data in nodes.items():
            node_list.append(NetworkNode(
                ip=ip_addr, is_private=data["is_private"],
                connections_out=data["connections_out"],
                connections_in=data["connections_in"],
                total_bytes=data["total_bytes"],
                protocols=sorted(data["protocols"]),
            ))

        time_range = ""
        duration = 0.0
        if timestamps:
            from datetime import datetime
            t_min, t_max = min(timestamps), max(timestamps)
            duration = t_max - t_min
            time_range = f"{datetime.fromtimestamp(t_min).isoformat()} — {datetime.fromtimestamp(t_max).isoformat()}"

        return {
            "connections": conn_list,
            "nodes": node_list,
            "protocols": dict(protocol_counts),
            "total_packets": len(packets),
            "time_range": time_range,
            "duration": duration,
            "dns_packets": dns_packets,
            "tls_packets": tls_packets,
        }

    @staticmethod
    def _is_private(ip: str) -> bool:
        for pat in PRIVATE_RE:
            if pat.match(ip):
                return True
        return False
