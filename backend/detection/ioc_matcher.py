"""IOC feed matching — check IPs and domains against local CSV feeds."""

import os
import csv


class IocMatcher:
    """Match network observables against local IOC feeds."""

    def __init__(self, feeds_dir: str = None):
        self.bad_ips = set()
        self.bad_domains = set()
        if feeds_dir and os.path.isdir(feeds_dir):
            self._load_feeds(feeds_dir)

    def _load_feeds(self, feeds_dir: str):
        for fname in os.listdir(feeds_dir):
            fpath = os.path.join(feeds_dir, fname)
            if not fname.endswith(".csv"):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                    reader = csv.reader(f)
                    for row in reader:
                        if not row:
                            continue
                        val = row[0].strip()
                        if not val or val.startswith("#"):
                            continue
                        if self._is_ip(val):
                            self.bad_ips.add(val)
                        else:
                            self.bad_domains.add(val.lower())
            except Exception:
                continue

    def match_ip(self, ip: str) -> bool:
        return ip in self.bad_ips

    def match_domain(self, domain: str) -> bool:
        domain_lower = domain.lower()
        if domain_lower in self.bad_domains:
            return True
        parts = domain_lower.split(".")
        for i in range(len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self.bad_domains:
                return True
        return False

    def match_nodes(self, nodes: list) -> list:
        for node in nodes:
            if self.match_ip(node.ip):
                node.ioc_match = True
            if node.hostname and self.match_domain(node.hostname):
                node.ioc_match = True
        return nodes

    @property
    def loaded_count(self) -> dict:
        return {"ips": len(self.bad_ips), "domains": len(self.bad_domains)}

    @staticmethod
    def _is_ip(val: str) -> bool:
        parts = val.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False
