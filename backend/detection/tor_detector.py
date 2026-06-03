"""Tor exit node detection — match IPs against Tor consensus data."""

import os


class TorDetector:
    """Detect Tor traffic by matching IPs against Tor exit node list."""

    def __init__(self, tor_list_path: str = None):
        self.exit_nodes = set()
        if tor_list_path and os.path.exists(tor_list_path):
            self._load_list(tor_list_path)

    def _load_list(self, path: str):
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.exit_nodes.add(line)
        except Exception:
            pass

    def is_tor(self, ip: str) -> bool:
        return ip in self.exit_nodes

    def check_nodes(self, nodes: list) -> list:
        for node in nodes:
            if self.is_tor(node.ip):
                node.is_tor = True
        return nodes

    @property
    def loaded_count(self) -> int:
        return len(self.exit_nodes)
