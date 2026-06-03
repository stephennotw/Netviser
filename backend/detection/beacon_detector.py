"""C2 beaconing detection — statistical analysis of connection intervals."""

import math
from collections import defaultdict
from ..models import Connection, BeaconResult


class BeaconDetector:
    """Detect C2 beaconing patterns using interval regularity analysis."""

    def __init__(self, min_connections: int = 5, regularity_threshold: float = 0.7):
        self.min_connections = min_connections
        self.regularity_threshold = regularity_threshold

    def detect(self, connections: list[Connection]) -> list[BeaconResult]:
        # Group connections by (src, dst, dst_port)
        groups = defaultdict(list)
        for conn in connections:
            key = (conn.src_ip, conn.dst_ip, conn.dst_port)
            groups[key].append(conn)

        results = []
        for (src, dst, dport), conns in groups.items():
            if len(conns) < self.min_connections:
                continue

            timestamps = sorted(set(
                ts for c in conns for ts in [c.first_seen] if ts > 0
            ))

            if len(timestamps) < self.min_connections:
                continue

            intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps) - 1)]
            if not intervals:
                continue

            mean = sum(intervals) / len(intervals)
            if mean < 1.0:
                continue

            variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
            std = math.sqrt(variance)

            # Jitter: coefficient of variation (lower = more regular)
            jitter = std / mean if mean > 0 else float("inf")

            # Regularity score: 1.0 = perfectly regular, 0.0 = random
            regularity = max(0.0, 1.0 - jitter)

            is_beacon = regularity >= self.regularity_threshold

            results.append(BeaconResult(
                src_ip=src,
                dst_ip=dst,
                dst_port=dport,
                interval_mean=round(mean, 2),
                interval_std=round(std, 2),
                jitter=round(jitter, 4),
                regularity_score=round(regularity, 4),
                connection_count=len(timestamps),
                is_beacon=is_beacon,
            ))

        results.sort(key=lambda r: r.regularity_score, reverse=True)
        return results
