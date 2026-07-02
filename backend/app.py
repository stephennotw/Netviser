"""NetViser — FastAPI application."""

import os
import uuid
import tempfile
import dataclasses
from datetime import datetime, timezone

from fastapi import FastAPI, UploadFile, File, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .parsers import PcapParser, DnsAnalyzer, TlsAnalyzer
from .detection import IocMatcher, BeaconDetector, TorDetector, AnomalyScorer
from .enrichment import GeoIpLookup

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = FastAPI(title="NetViser", version="1.0.0")
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "frontend", "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "frontend", "templates"))

# Services
pcap_parser = PcapParser()
dns_analyzer = DnsAnalyzer()
tls_analyzer = TlsAnalyzer()
beacon_detector = BeaconDetector()
anomaly_scorer = AnomalyScorer()

feeds_dir = os.path.join(BASE_DIR, "data", "ioc_feeds")
ioc_matcher = IocMatcher(feeds_dir=feeds_dir if os.path.isdir(feeds_dir) else None)

tor_list = os.path.join(BASE_DIR, "data", "tor_exit_nodes.csv")
tor_detector = TorDetector(tor_list_path=tor_list if os.path.exists(tor_list) else None)

geo_ip = GeoIpLookup()

# In-memory analysis cache
analysis_cache: dict = {}


def _to_dict(obj):
    """Recursively convert dataclass instances to dicts."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_dict(v) for k, v in dataclasses.asdict(obj).items()}
    elif isinstance(obj, list):
        return [_to_dict(i) for i in obj]
    elif isinstance(obj, dict):
        return {k: _to_dict(v) for k, v in obj.items()}
    return obj


def _resolve_hostnames(nodes: list, dns_queries: list, tls_results: list) -> list:
    """Map IPs to hostnames using DNS answers and TLS SNI, so IOC domain
    feeds and the graph UI have something to match/display against node.ip."""
    hostname_by_ip = {}
    for q in dns_queries:
        for ip in q.response_ips:
            hostname_by_ip.setdefault(ip, q.query_name)
    for t in tls_results:
        if t.server_name:
            hostname_by_ip.setdefault(t.dst_ip, t.server_name)

    for node in nodes:
        if node.ip in hostname_by_ip:
            node.hostname = hostname_by_ip[node.ip]
    return nodes


# ── Page routes ────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


# ── API routes ─────────────────────────────────────────────────

@app.post("/api/analyze")
async def analyze_pcap(file: UploadFile = File(...)):
    fname = file.filename or ""
    if not any(fname.lower().endswith(ext) for ext in (".pcap", ".pcapng", ".cap")):
        raise HTTPException(400, "Only .pcap / .pcapng / .cap files are supported")

    raw_bytes = await file.read()
    if len(raw_bytes) == 0:
        raise HTTPException(400, "Empty file")

    # Write to temp file for scapy
    suffix = os.path.splitext(fname)[1] or ".pcap"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(raw_bytes)
        tmp_path = tmp.name

    try:
        parsed = pcap_parser.parse(tmp_path)
    except Exception as e:
        os.unlink(tmp_path)
        raise HTTPException(400, f"Failed to parse PCAP: {e}")
    finally:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass

    connections = parsed["connections"]
    nodes = parsed["nodes"]

    # DNS analysis
    dns_queries = []
    tunneling_suspects = []
    if parsed.get("dns_packets"):
        dns_queries = dns_analyzer.analyze(parsed["dns_packets"])
        tunneling_suspects = dns_analyzer.detect_tunneling(dns_queries)

    # TLS / JA3 analysis
    tls_results = []
    if parsed.get("tls_packets"):
        tls_results = tls_analyzer.analyze(parsed["tls_packets"])

    # Resolve hostnames from DNS answers / TLS SNI (needed for IOC domain matching)
    nodes = _resolve_hostnames(nodes, dns_queries, tls_results)

    # IOC matching
    nodes = ioc_matcher.match_nodes(nodes)

    # Tor detection
    nodes = tor_detector.check_nodes(nodes)

    # Beaconing detection
    beacons = beacon_detector.detect(connections)

    # GeoIP enrichment
    nodes = geo_ip.enrich_nodes(nodes)

    # Anomaly scoring
    nodes = anomaly_scorer.score_nodes(nodes, beacons, tls_results, dns_queries)
    overall_threat = anomaly_scorer.overall_score(nodes)

    analysis_id = str(uuid.uuid4())[:8]

    result = {
        "id": analysis_id,
        "filename": fname,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_packets": parsed["total_packets"],
            "total_connections": len(connections),
            "unique_ips": len(nodes),
            "protocols": parsed["protocols"],
            "time_range": parsed["time_range"],
            "duration_seconds": round(parsed["duration"], 2),
            "tor_connections": sum(1 for n in nodes if n.is_tor),
            "ioc_matches": sum(1 for n in nodes if n.ioc_match),
            "suspicious_dns": sum(1 for q in dns_queries if q.is_suspicious),
            "beacons_detected": sum(1 for b in beacons if b.is_beacon),
            "bad_ja3": sum(1 for t in tls_results if t.is_known_bad),
            "threat_score": overall_threat,
        },
        "nodes": _to_dict(nodes),
        "connections": _to_dict(connections[:500]),  # Limit for UI performance
        "dns_queries": _to_dict(dns_queries[:200]),
        "tunneling_suspects": tunneling_suspects,
        "tls_results": _to_dict(tls_results[:200]),
        "beacons": _to_dict([b for b in beacons if b.is_beacon][:50]),
        "ioc_feed_stats": ioc_matcher.loaded_count,
        "tor_nodes_loaded": tor_detector.loaded_count,
    }

    analysis_cache[analysis_id] = result

    return JSONResponse(result)


@app.get("/api/analysis/{analysis_id}")
async def get_analysis(analysis_id: str):
    if analysis_id not in analysis_cache:
        raise HTTPException(404, "Analysis not found")
    return JSONResponse(analysis_cache[analysis_id])


@app.get("/api/analysis/{analysis_id}/graph")
async def get_graph_data(analysis_id: str):
    """Return graph-ready data: nodes + edges for Cytoscape.js."""
    if analysis_id not in analysis_cache:
        raise HTTPException(404, "Analysis not found")

    result = analysis_cache[analysis_id]
    cy_nodes = []
    cy_edges = []

    for node in result["nodes"]:
        threat = node.get("threat_score", 0)
        cy_nodes.append({
            "data": {
                "id": node["ip"],
                "label": node.get("hostname") or node["ip"],
                "is_private": node.get("is_private", False),
                "is_tor": node.get("is_tor", False),
                "ioc_match": node.get("ioc_match", False),
                "threat_score": threat,
                "country": node.get("country", ""),
                "protocols": node.get("protocols", []),
                "connections_out": node.get("connections_out", 0),
                "connections_in": node.get("connections_in", 0),
                "total_bytes": node.get("total_bytes", 0),
            }
        })

    seen_edges = set()
    for conn in result["connections"]:
        edge_id = f"{conn['src_ip']}-{conn['dst_ip']}-{conn['dst_port']}"
        if edge_id in seen_edges:
            continue
        seen_edges.add(edge_id)
        cy_edges.append({
            "data": {
                "id": edge_id,
                "source": conn["src_ip"],
                "target": conn["dst_ip"],
                "protocol": conn.get("protocol", ""),
                "byte_count": conn.get("byte_count", 0),
                "packet_count": conn.get("packet_count", 0),
                "dst_port": conn.get("dst_port", 0),
            }
        })

    return JSONResponse({"nodes": cy_nodes, "edges": cy_edges})


@app.get("/api/analysis/{analysis_id}/timeline")
async def get_timeline_data(analysis_id: str):
    """Return timeline-ready data: connections over time."""
    if analysis_id not in analysis_cache:
        raise HTTPException(404, "Analysis not found")

    result = analysis_cache[analysis_id]
    events = []

    for conn in result["connections"]:
        if conn.get("first_seen", 0) > 0:
            events.append({
                "timestamp": conn["first_seen"],
                "src": conn["src_ip"],
                "dst": conn["dst_ip"],
                "protocol": conn.get("protocol", ""),
                "bytes": conn.get("byte_count", 0),
                "port": conn.get("dst_port", 0),
            })

    events.sort(key=lambda e: e["timestamp"])
    return JSONResponse(events[:1000])


@app.get("/api/analysis/{analysis_id}/map")
async def get_map_data(analysis_id: str):
    """Return geo-located nodes for Leaflet map."""
    if analysis_id not in analysis_cache:
        raise HTTPException(404, "Analysis not found")

    result = analysis_cache[analysis_id]
    points = []
    for node in result["nodes"]:
        lat = node.get("latitude", 0)
        lng = node.get("longitude", 0)
        if lat != 0 and lng != 0:
            points.append({
                "ip": node["ip"],
                "lat": lat,
                "lng": lng,
                "country": node.get("country", ""),
                "city": node.get("city", ""),
                "threat_score": node.get("threat_score", 0),
                "is_tor": node.get("is_tor", False),
                "ioc_match": node.get("ioc_match", False),
            })

    return JSONResponse(points)
