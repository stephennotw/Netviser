"""GeoIP enrichment for network nodes."""

import os
from ..models import NetworkNode


class GeoIpLookup:
    """Enrich IPs with geographic data using MaxMind GeoLite2."""

    def __init__(self, db_path: str = None):
        self.reader = None
        if db_path is None:
            db_path = os.path.join(
                os.path.dirname(__file__), "..", "..", "data", "GeoLite2-City.mmdb"
            )
        if os.path.exists(db_path):
            try:
                import geoip2.database
                self.reader = geoip2.database.Reader(db_path)
            except Exception:
                pass

    def enrich_nodes(self, nodes: list[NetworkNode]) -> list[NetworkNode]:
        if not self.reader:
            return nodes

        for node in nodes:
            if node.is_private:
                continue
            try:
                resp = self.reader.city(node.ip)
                node.country = resp.country.name or ""
                node.city = resp.city.name or ""
                node.latitude = resp.location.latitude or 0.0
                node.longitude = resp.location.longitude or 0.0
            except Exception:
                continue

        return nodes

    def lookup(self, ip: str) -> dict:
        if not self.reader:
            return {"ip": ip, "error": "GeoIP database not loaded"}
        try:
            resp = self.reader.city(ip)
            return {
                "ip": ip,
                "country": resp.country.name,
                "country_code": resp.country.iso_code,
                "city": resp.city.name,
                "latitude": resp.location.latitude,
                "longitude": resp.location.longitude,
            }
        except Exception as e:
            return {"ip": ip, "error": str(e)}

    def __del__(self):
        if self.reader:
            try:
                self.reader.close()
            except Exception:
                pass
