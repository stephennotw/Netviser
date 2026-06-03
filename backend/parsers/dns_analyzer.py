"""DNS analytics — DGA detection, tunneling detection, suspicious resolver analysis."""

import math
import re
from collections import Counter, defaultdict
from ..models import DNSQuery


class DnsAnalyzer:
    """Analyze DNS traffic for DGA, tunneling, and suspicious patterns."""

    # English letter frequency for DGA detection
    ENGLISH_FREQ = {
        'a': 0.0817, 'b': 0.0150, 'c': 0.0278, 'd': 0.0425, 'e': 0.1270,
        'f': 0.0223, 'g': 0.0202, 'h': 0.0609, 'i': 0.0697, 'j': 0.0015,
        'k': 0.0077, 'l': 0.0403, 'm': 0.0241, 'n': 0.0675, 'o': 0.0751,
        'p': 0.0193, 'q': 0.0010, 'r': 0.0599, 's': 0.0633, 't': 0.0906,
        'u': 0.0276, 'v': 0.0098, 'w': 0.0236, 'x': 0.0015, 'y': 0.0197,
        'z': 0.0007,
    }

    COMMON_TLDS = {
        "com", "net", "org", "edu", "gov", "io", "co", "us", "uk", "de",
        "fr", "jp", "cn", "ru", "br", "in", "au", "ca",
    }

    WHITELIST_DOMAINS = {
        "google.com", "googleapis.com", "gstatic.com", "microsoft.com",
        "windows.net", "azure.com", "cloudflare.com", "akamai.net",
        "amazonaws.com", "apple.com", "icloud.com", "facebook.com",
        "twitter.com", "linkedin.com", "github.com",
    }

    def analyze(self, dns_packets: list) -> list[DNSQuery]:
        from scapy.all import DNS, DNSQR, DNSRR
        queries = []

        for pkt in dns_packets:
            if not pkt.haslayer(DNS):
                continue
            dns = pkt[DNS]

            if dns.qr == 0 and dns.qdcount > 0:
                qname = dns[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                qtype = self._qtype_name(dns[DNSQR].qtype)

                query = DNSQuery(
                    query_name=qname,
                    query_type=qtype,
                    timestamp=float(pkt.time),
                )

                reasons = []

                # DGA scoring
                dga_score = self._dga_score(qname)
                query.dga_score = dga_score
                if dga_score > 0.7:
                    reasons.append(f"High DGA score: {dga_score:.2f}")

                # Tunneling indicators
                if len(qname) > 60:
                    reasons.append(f"Unusually long query ({len(qname)} chars)")
                if self._entropy(qname) > 3.5:
                    reasons.append(f"High entropy: {self._entropy(qname):.2f}")

                # Suspicious TXT queries
                if qtype == "TXT" and len(qname) > 30:
                    reasons.append("Long TXT query (possible DNS tunneling)")

                if reasons and not self._is_whitelisted(qname):
                    query.is_suspicious = True
                    query.reason = "; ".join(reasons)

                queries.append(query)

            # Extract response IPs
            if dns.qr == 1 and dns.ancount > 0:
                for i in range(dns.ancount):
                    try:
                        rr = dns.an[i]
                        if hasattr(rr, "rdata"):
                            for q in queries:
                                qn = dns[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                                if q.query_name == qn:
                                    q.response_ips.append(str(rr.rdata))
                    except Exception:
                        continue

        return queries

    def detect_tunneling(self, queries: list[DNSQuery]) -> list[dict]:
        domain_counts = defaultdict(int)
        domain_lengths = defaultdict(list)

        for q in queries:
            parts = q.query_name.split(".")
            if len(parts) >= 2:
                base = ".".join(parts[-2:])
                domain_counts[base] += 1
                domain_lengths[base].append(len(q.query_name))

        tunneling_suspects = []
        for domain, count in domain_counts.items():
            if domain in self.WHITELIST_DOMAINS:
                continue
            avg_len = sum(domain_lengths[domain]) / len(domain_lengths[domain])
            if count > 20 and avg_len > 40:
                tunneling_suspects.append({
                    "domain": domain,
                    "query_count": count,
                    "avg_query_length": round(avg_len, 1),
                    "reason": "High query volume + long subdomain labels",
                })

        return tunneling_suspects

    def _dga_score(self, domain: str) -> float:
        parts = domain.split(".")
        if len(parts) < 2:
            return 0.0

        sld = parts[-2].lower()
        if len(sld) < 4:
            return 0.0

        score = 0.0

        # Character entropy
        ent = self._entropy(sld)
        if ent > 3.5:
            score += 0.3
        elif ent > 3.0:
            score += 0.15

        # Consonant ratio
        vowels = set("aeiou")
        consonants = sum(1 for c in sld if c.isalpha() and c not in vowels)
        if len(sld) > 0:
            ratio = consonants / len(sld)
            if ratio > 0.8:
                score += 0.3
            elif ratio > 0.7:
                score += 0.15

        # Digit ratio
        digits = sum(1 for c in sld if c.isdigit())
        if len(sld) > 0 and digits / len(sld) > 0.3:
            score += 0.2

        # Length penalty
        if len(sld) > 15:
            score += 0.2
        elif len(sld) > 10:
            score += 0.1

        return min(score, 1.0)

    @staticmethod
    def _entropy(text: str) -> float:
        if not text:
            return 0.0
        text = text.lower()
        counts = Counter(text)
        length = len(text)
        return -sum((c / length) * math.log2(c / length) for c in counts.values() if c > 0)

    def _is_whitelisted(self, domain: str) -> bool:
        for wd in self.WHITELIST_DOMAINS:
            if domain.endswith(wd):
                return True
        return False

    @staticmethod
    def _qtype_name(qtype: int) -> str:
        types = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
                 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
        return types.get(qtype, str(qtype))
