/* NetViser — Main application logic */

let currentResult = null;
let cy = null;
let leafletMap = null;

document.addEventListener("DOMContentLoaded", () => {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("fileInput");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag-over"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
        if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
    });
    fileInput.addEventListener("change", () => { if (fileInput.files.length) handleFile(fileInput.files[0]); });

    // Tab switching
    document.querySelectorAll(".tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
            tab.classList.add("active");
            document.getElementById(`panel-${tab.dataset.tab}`).classList.add("active");

            if (tab.dataset.tab === "map" && currentResult && !leafletMap) {
                initMap();
            }
        });
    });
});

async function handleFile(file) {
    const fname = file.name.toLowerCase();
    if (!fname.endsWith(".pcap") && !fname.endsWith(".pcapng") && !fname.endsWith(".cap")) {
        alert("Only .pcap / .pcapng / .cap files are supported.");
        return;
    }

    document.getElementById("dropzone").style.display = "none";
    document.getElementById("results").style.display = "none";
    document.getElementById("loading").style.display = "block";

    const formData = new FormData();
    formData.append("file", file);

    try {
        const resp = await fetch("/api/analyze", { method: "POST", body: formData });
        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.detail || "Analysis failed");
        }
        currentResult = await resp.json();
        renderResults(currentResult);
    } catch (err) {
        alert(`Error: ${err.message}`);
        document.getElementById("dropzone").style.display = "block";
    } finally {
        document.getElementById("loading").style.display = "none";
    }
}

function renderResults(r) {
    document.getElementById("results").style.display = "block";
    const s = r.summary;

    // Summary stats
    document.getElementById("statGrid").innerHTML = `
        <div class="stat-card"><div class="stat-value stat-accent">${s.total_packets.toLocaleString()}</div><div class="stat-label">Packets</div></div>
        <div class="stat-card"><div class="stat-value stat-accent">${s.total_connections.toLocaleString()}</div><div class="stat-label">Connections</div></div>
        <div class="stat-card"><div class="stat-value stat-purple">${s.unique_ips}</div><div class="stat-label">Unique IPs</div></div>
        <div class="stat-card"><div class="stat-value ${s.threat_score > 30 ? 'stat-red' : s.threat_score > 10 ? 'stat-yellow' : 'stat-green'}">${s.threat_score}</div><div class="stat-label">Threat Score</div></div>
        <div class="stat-card"><div class="stat-value ${s.tor_connections > 0 ? 'stat-yellow' : ''}">${s.tor_connections}</div><div class="stat-label">Tor Connections</div></div>
        <div class="stat-card"><div class="stat-value ${s.ioc_matches > 0 ? 'stat-red' : ''}">${s.ioc_matches}</div><div class="stat-label">IOC Matches</div></div>
        <div class="stat-card"><div class="stat-value ${s.suspicious_dns > 0 ? 'stat-yellow' : ''}">${s.suspicious_dns}</div><div class="stat-label">Suspicious DNS</div></div>
        <div class="stat-card"><div class="stat-value ${s.beacons_detected > 0 ? 'stat-red' : ''}">${s.beacons_detected}</div><div class="stat-label">Beacons</div></div>
        <div class="stat-card"><div class="stat-value ${(s.bad_ja3 || 0) > 0 ? 'stat-red' : ''}">${s.bad_ja3 || 0}</div><div class="stat-label">Bad JA3</div></div>
        <div class="stat-card"><div class="stat-value">${formatDuration(s.duration_seconds)}</div><div class="stat-label">Duration</div></div>
    `;

    initGraph(r);
    renderDNS(r);
    renderTLS(r);
    renderBeacons(r);
    renderNodes(r);
    renderTimeline(r);
}

// ── Network Graph (Cytoscape.js) ──────────────────────────────

async function initGraph(r) {
    const resp = await fetch(`/api/analysis/${r.id}/graph`);
    const graphData = await resp.json();

    cy = cytoscape({
        container: document.getElementById("cyGraph"),
        elements: {
            nodes: graphData.nodes,
            edges: graphData.edges,
        },
        style: [
            {
                selector: "node",
                style: {
                    "label": "data(label)",
                    "font-size": "9px",
                    "font-family": "'JetBrains Mono', monospace",
                    "color": "#9498b3",
                    "text-valign": "bottom",
                    "text-margin-y": 6,
                    "background-color": (ele) => nodeColor(ele.data()),
                    "width": (ele) => Math.max(15, Math.min(40, Math.sqrt(ele.data("total_bytes") / 1000) + 10)),
                    "height": (ele) => Math.max(15, Math.min(40, Math.sqrt(ele.data("total_bytes") / 1000) + 10)),
                    "border-width": (ele) => ele.data("threat_score") > 30 ? 3 : 1,
                    "border-color": (ele) => ele.data("threat_score") > 30 ? "#f87171" : "#2a2d3e",
                },
            },
            {
                selector: "edge",
                style: {
                    "width": (ele) => Math.max(1, Math.min(5, Math.sqrt(ele.data("byte_count") / 10000))),
                    "line-color": "#2a2d3e",
                    "target-arrow-color": "#2a2d3e",
                    "target-arrow-shape": "triangle",
                    "curve-style": "bezier",
                    "opacity": 0.5,
                },
            },
            {
                selector: "edge:hover",
                style: { "opacity": 1, "line-color": "#06b6d4" },
            },
        ],
        layout: { name: "cose", animate: false, nodeRepulsion: 8000, idealEdgeLength: 120 },
    });

    cy.on("tap", "node", (evt) => {
        const data = evt.target.data();
        alert(
            `IP: ${data.id}\n` +
            `Country: ${data.country || "Unknown"}\n` +
            `Protocols: ${(data.protocols || []).join(", ")}\n` +
            `Out: ${data.connections_out}  In: ${data.connections_in}\n` +
            `Bytes: ${data.total_bytes.toLocaleString()}\n` +
            `Threat: ${data.threat_score}\n` +
            `Tor: ${data.is_tor}  IOC: ${data.ioc_match}`
        );
    });
}

function nodeColor(data) {
    if (data.ioc_match) return "#ef4444";
    if (data.is_tor) return "#fbbf24";
    if (data.threat_score > 30) return "#f87171";
    if (data.threat_score > 10) return "#fb923c";
    if (data.is_private) return "#06b6d4";
    return "#a78bfa";
}

// ── Timeline ──────────────────────────────────────────────────

async function renderTimeline(r) {
    const resp = await fetch(`/api/analysis/${r.id}/timeline`);
    const events = await resp.json();
    const container = document.getElementById("timelineChart");

    if (!events.length) {
        container.innerHTML = '<p style="padding:20px;color:var(--text-muted)">No timeline data.</p>';
        return;
    }

    const tMin = events[0].timestamp;
    const tMax = events[events.length - 1].timestamp;
    const range = tMax - tMin || 1;

    // Bucket events into time slices
    const buckets = 100;
    const counts = new Array(buckets).fill(0);
    events.forEach(e => {
        const idx = Math.min(Math.floor(((e.timestamp - tMin) / range) * buckets), buckets - 1);
        counts[idx]++;
    });

    const maxCount = Math.max(...counts, 1);
    const barWidth = 100 / buckets;
    const height = 376; // container height minus axis

    let barsHtml = counts.map((c, i) => {
        const h = (c / maxCount) * height;
        const left = i * barWidth;
        return `<div class="timeline-bar" style="left:${left}%;width:${barWidth}%;height:${h}px;" title="${c} connections"></div>`;
    }).join("");

    const startTime = new Date(tMin * 1000).toLocaleTimeString();
    const endTime = new Date(tMax * 1000).toLocaleTimeString();

    container.innerHTML = barsHtml + `
        <div class="timeline-axis">
            <span>${startTime}</span>
            <span>${events.length} events over ${formatDuration(range)}</span>
            <span>${endTime}</span>
        </div>
    `;
}

// ── Geo Map (Leaflet) ─────────────────────────────────────────

async function initMap() {
    const resp = await fetch(`/api/analysis/${currentResult.id}/map`);
    const points = await resp.json();

    leafletMap = L.map("leafletMap").setView([20, 0], 2);
    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
        attribution: '&copy; <a href="https://carto.com/">CARTO</a>',
        maxZoom: 18,
    }).addTo(leafletMap);

    points.forEach(p => {
        const color = p.ioc_match ? "#ef4444" : p.is_tor ? "#fbbf24" : p.threat_score > 20 ? "#fb923c" : "#06b6d4";
        L.circleMarker([p.lat, p.lng], {
            radius: Math.max(5, Math.min(15, p.threat_score / 5)),
            fillColor: color,
            color: color,
            fillOpacity: 0.7,
            weight: 1,
        })
        .bindPopup(`<strong>${p.ip}</strong><br>${p.city || ""}, ${p.country || ""}<br>Threat: ${p.threat_score}${p.is_tor ? "<br>TOR EXIT NODE" : ""}${p.ioc_match ? "<br>IOC MATCH" : ""}`)
        .addTo(leafletMap);
    });

    setTimeout(() => leafletMap.invalidateSize(), 100);
}

// ── DNS Table ─────────────────────────────────────────────────

function renderDNS(r) {
    const queries = r.dns_queries || [];
    const tunneling = r.tunneling_suspects || [];
    let html = "";

    if (tunneling.length) {
        html += `<h3 style="color:var(--red);font-size:0.85rem;margin-bottom:8px">DNS Tunneling Suspects</h3>
        <table class="data-table"><tr><th>Domain</th><th>Queries</th><th>Avg Length</th><th>Reason</th></tr>`;
        tunneling.forEach(t => {
            html += `<tr class="highlight"><td><code>${esc(t.domain)}</code></td><td>${t.query_count}</td><td>${t.avg_query_length}</td><td>${esc(t.reason)}</td></tr>`;
        });
        html += `</table><br>`;
    }

    html += `<table class="data-table"><tr><th>Query</th><th>Type</th><th>DGA Score</th><th>Suspicious</th><th>Reason</th></tr>`;
    const sorted = [...queries].sort((a, b) => (b.dga_score || 0) - (a.dga_score || 0));
    sorted.slice(0, 100).forEach(q => {
        const cls = q.is_suspicious ? "highlight" : "";
        html += `<tr class="${cls}">
            <td><code>${esc(q.query_name)}</code></td>
            <td>${q.query_type}</td>
            <td>${q.dga_score ? q.dga_score.toFixed(2) : "0"}</td>
            <td>${q.is_suspicious ? '<span class="badge badge-red">Yes</span>' : 'No'}</td>
            <td>${esc(q.reason || "")}</td>
        </tr>`;
    });
    html += `</table>`;

    document.getElementById("dnsResults").innerHTML = html;
}

// ── TLS / JA3 Table ───────────────────────────────────────────

function renderTLS(r) {
    const results = r.tls_results || [];
    if (!results.length) {
        document.getElementById("tlsResults").innerHTML = '<p style="padding:20px;color:var(--text-muted)">No TLS Client Hello packets detected.</p>';
        return;
    }

    let html = `<table class="data-table"><tr><th>Source</th><th>Destination</th><th>Port</th><th>JA3 Hash</th><th>SNI</th><th>Status</th></tr>`;
    results.forEach(t => {
        const cls = t.is_known_bad ? "highlight" : "";
        html += `<tr class="${cls}">
            <td><code>${esc(t.src_ip)}</code></td>
            <td><code>${esc(t.dst_ip)}</code></td>
            <td>${t.dst_port}</td>
            <td><code>${esc(t.ja3_hash)}</code></td>
            <td>${esc(t.server_name || "")}</td>
            <td>${t.is_known_bad ? `<span class="badge badge-red">${esc(t.ja3_label)}</span>` : '<span class="badge badge-green">OK</span>'}</td>
        </tr>`;
    });
    html += `</table>`;
    document.getElementById("tlsResults").innerHTML = html;
}

// ── Beacons Table ─────────────────────────────────────────────

function renderBeacons(r) {
    const beacons = r.beacons || [];
    if (!beacons.length) {
        document.getElementById("beaconResults").innerHTML = '<p style="padding:20px;color:var(--text-muted)">No beaconing patterns detected.</p>';
        return;
    }

    let html = `<table class="data-table"><tr><th>Source</th><th>Destination</th><th>Port</th><th>Interval (s)</th><th>Jitter</th><th>Regularity</th><th>Count</th></tr>`;
    beacons.forEach(b => {
        const regPct = (b.regularity_score * 100).toFixed(1);
        html += `<tr class="highlight">
            <td><code>${esc(b.src_ip)}</code></td>
            <td><code>${esc(b.dst_ip)}</code></td>
            <td>${b.dst_port}</td>
            <td>${b.interval_mean}s (&plusmn;${b.interval_std}s)</td>
            <td>${b.jitter.toFixed(3)}</td>
            <td><span class="badge badge-red">${regPct}%</span></td>
            <td>${b.connection_count}</td>
        </tr>`;
    });
    html += `</table>`;
    document.getElementById("beaconResults").innerHTML = html;
}

// ── All Nodes Table ───────────────────────────────────────────

function renderNodes(r) {
    const nodes = (r.nodes || []).sort((a, b) => (b.threat_score || 0) - (a.threat_score || 0));
    let html = `<table class="data-table"><tr><th>IP</th><th>Type</th><th>Country</th><th>Protocols</th><th>Out</th><th>In</th><th>Bytes</th><th>Threat</th><th>Flags</th></tr>`;
    nodes.forEach(n => {
        const cls = n.threat_score > 30 ? "highlight" : "";
        const flags = [];
        if (n.is_tor) flags.push('<span class="badge badge-yellow">TOR</span>');
        if (n.ioc_match) flags.push('<span class="badge badge-red">IOC</span>');
        html += `<tr class="${cls}">
            <td><code>${esc(n.ip)}</code></td>
            <td>${n.is_private ? '<span class="badge badge-accent">Private</span>' : '<span class="badge badge-purple">External</span>'}</td>
            <td>${esc(n.country || "")}</td>
            <td>${(n.protocols || []).join(", ")}</td>
            <td>${n.connections_out}</td>
            <td>${n.connections_in}</td>
            <td>${formatBytes(n.total_bytes)}</td>
            <td><strong>${(n.threat_score || 0).toFixed(0)}</strong></td>
            <td>${flags.join(" ") || "-"}</td>
        </tr>`;
    });
    html += `</table>`;
    document.getElementById("nodesTable").innerHTML = html;
}

// ── Helpers ───────────────────────────────────────────────────

function formatDuration(seconds) {
    if (seconds < 60) return `${seconds.toFixed(0)}s`;
    if (seconds < 3600) return `${(seconds / 60).toFixed(1)}m`;
    return `${(seconds / 3600).toFixed(1)}h`;
}

function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

function esc(text) {
    const div = document.createElement("div");
    div.textContent = text || "";
    return div.innerHTML;
}
