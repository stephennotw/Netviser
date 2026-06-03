"""Heuristic threat scoring for network nodes and connections."""

from ..models import NetworkNode, Connection, BeaconResult, TLSInfo, DNSQuery


class AnomalyScorer:
    """Calculate threat scores for nodes based on all detection signals."""

    def score_nodes(
        self,
        nodes: list[NetworkNode],
        beacons: list[BeaconResult],
        tls_results: list[TLSInfo],
        dns_queries: list[DNSQuery],
    ) -> list[NetworkNode]:
        beacon_ips = {}
        for b in beacons:
            if b.is_beacon:
                beacon_ips[b.dst_ip] = max(
                    beacon_ips.get(b.dst_ip, 0), b.regularity_score * 40
                )

        bad_ja3_ips = set()
        for t in tls_results:
            if t.is_known_bad:
                bad_ja3_ips.add(t.dst_ip)

        suspicious_dns_ips = set()
        for q in dns_queries:
            if q.is_suspicious:
                for ip in q.response_ips:
                    suspicious_dns_ips.add(ip)

        for node in nodes:
            score = 0.0

            if node.is_tor:
                score += 25
            if node.ioc_match:
                score += 35
            if node.ip in beacon_ips:
                score += beacon_ips[node.ip]
            if node.ip in bad_ja3_ips:
                score += 30
            if node.ip in suspicious_dns_ips:
                score += 15

            # Private IPs talking to many external IPs (potential exfil)
            if node.is_private and node.connections_out > 50:
                score += 5

            node.threat_score = min(score, 100.0)

        return nodes

    def overall_score(self, nodes: list[NetworkNode]) -> float:
        if not nodes:
            return 0.0
        max_score = max(n.threat_score for n in nodes)
        avg_score = sum(n.threat_score for n in nodes) / len(nodes)
        return round((max_score * 0.7 + avg_score * 0.3), 1)
