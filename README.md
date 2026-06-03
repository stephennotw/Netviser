# NetViser

**Network Forensics Visualizer — From PCAPs to Actionable Intelligence**

NetViser analyzes PCAP files and visualizes network traffic as interactive graphs, timelines, and geographic maps. Detect C2 beaconing, Tor traffic, DGA domains, DNS tunneling, and malicious TLS fingerprints — all without AI.

## Features

- **PCAP Upload & Parse** — Drag-drop upload for .pcap/.pcapng/.cap files, parsed with Scapy
- **Interactive Network Graph** — Cytoscape.js force-directed graph with nodes colored by threat level, sized by traffic volume
- **Protocol Classification** — Auto-classify HTTP, HTTPS, DNS, SSH, FTP, SMB, SMTP, RDP, and 20+ protocols
- **C2 Beaconing Detection** — Statistical interval analysis (mean, std, jitter, regularity score) to detect command & control callbacks
- **JA3 TLS Fingerprinting** — Extract Client Hello fingerprints and match against known-bad hashes (Cobalt Strike, Metasploit, Emotet, etc.)
- **DNS Analytics** — DGA scoring (entropy + consonant ratio + digit frequency), DNS tunneling detection (query length + volume), suspicious resolver detection
- **Tor Traffic Detection** — Match IPs against Tor exit node consensus list
- **IOC Feed Matching** — Load CSV feeds of malicious IPs/domains, highlight matches on graph
- **GeoIP Enrichment** — Plot external IPs on a Leaflet.js map with country/city data (MaxMind GeoLite2)
- **Timeline View** — Connection activity histogram over time
- **Threat Score Dashboard** — Aggregate score per node: beaconing + IOC + Tor + JA3 + DGA signals
- **All Nodes Table** — Sortable table of every IP with threat flags

## Quick Start

```bash
# Clone
git clone https://github.com/stephennotw/netviser.git
cd netviser

# Install dependencies
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/macOS
pip install -r requirements.txt

# Run
python run.py
# Open http://127.0.0.1:9000
```

### Optional Setup

- **GeoIP Database** — Download [MaxMind GeoLite2-City.mmdb](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) and place in `data/GeoLite2-City.mmdb`
- **Tor Exit Nodes** — Download from https://check.torproject.org/torbulkexitlist and save as `data/tor_exit_nodes.csv`
- **IOC Feeds** — Place CSV files (one IP or domain per line) in `data/ioc_feeds/`

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/analyze` | Analyze a PCAP file |
| GET | `/api/analysis/{id}` | Get full analysis result |
| GET | `/api/analysis/{id}/graph` | Get Cytoscape.js graph data |
| GET | `/api/analysis/{id}/timeline` | Get timeline event data |
| GET | `/api/analysis/{id}/map` | Get geo-located node data |

### Analyze API Example

```bash
curl -X POST http://127.0.0.1:9000/api/analyze \
  -F "file=@capture.pcap"
```

## Detection Capabilities

| Detection | Method | No AI Required |
|-----------|--------|:-:|
| C2 Beaconing | Connection interval regularity (jitter, std dev) | Yes |
| DGA Domains | Character entropy + consonant ratio + digit frequency | Yes |
| DNS Tunneling | Query length + volume + entropy analysis | Yes |
| Malicious TLS | JA3 hash matching against known-bad database | Yes |
| Tor Traffic | IP matching against exit node consensus | Yes |
| IOC Matching | CSV feed lookup (IPs + domains) | Yes |

## Project Structure

```
netviser/
├── backend/
│   ├── app.py              # FastAPI server
│   ├── models.py           # Data models
│   ├── parsers/            # PCAP parser, DNS analyzer, TLS analyzer
│   ├── detection/          # IOC matcher, beacon detector, Tor detector, anomaly scorer
│   └── enrichment/         # GeoIP lookup
├── frontend/
│   ├── templates/          # HTML page
│   └── static/             # CSS + JS (Cytoscape.js, Leaflet.js)
├── data/
│   ├── ioc_feeds/          # Place IOC CSV files here
│   └── tor_exit_nodes.csv  # Tor exit node list
├── requirements.txt
└── run.py                  # Entry point
```

## Tech Stack

- **Backend:** Python 3.10+, FastAPI, Uvicorn, Scapy
- **Frontend:** Vanilla JS, Cytoscape.js (graph), Leaflet.js (map), custom dark-theme CSS
- **Analysis:** Scapy (PCAP parsing), statistical algorithms (beaconing), JA3 extraction
- **No AI/ML dependencies**

## License

MIT License — see [LICENSE](LICENSE) for details.
