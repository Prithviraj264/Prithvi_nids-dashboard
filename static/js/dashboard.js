// ============================================================
// NIDS Dashboard — full multi-tab live frontend logic
// ============================================================

const socket = io();

// ---------------- Tab navigation ----------------
document.querySelectorAll(".nav-item[data-tab]").forEach(item => {
    item.addEventListener("click", () => {
        document.querySelectorAll(".nav-item[data-tab]").forEach(i => i.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
        item.classList.add("active");
        const panel = document.getElementById("tab-" + item.dataset.tab);
        if (panel) panel.classList.add("active");
        if (item.dataset.tab === "system-health") fetchSystemHealth();
        if (item.dataset.tab === "settings") loadBlacklist();
        if (item.dataset.tab === "geomap") setTimeout(resizeGeoSvg, 50);
    });
});

// ---------------- Clock ----------------
function updateClock() {
    const el = document.getElementById("clock");
    if (el) el.textContent = new Date().toLocaleTimeString();
}
setInterval(updateClock, 1000);
updateClock();

// ---------------- State ----------------
let totalPackets = 0;
let totalAlerts = 0;
let normalCount = 0;
const attackCounts = { DDoS: 0, PortScan: 0, BruteForce: 0, Bot: 0, Suspicious: 0 };
const protocolCounts = {};
const sourceIpCounts = {};
const portHeat = {};
let totalBytesApprox = 0;
let allConfidences = [];
let allAlertRows = [];
let allPacketRows = [];
let recentTimestamps = [];

function updateStatCards() {
    document.getElementById("stat-total-packets").textContent = totalPackets;
    document.getElementById("stat-total-alerts").textContent = totalAlerts;
    document.getElementById("stat-normal").textContent = normalCount;
    const rate = totalPackets ? Math.round((totalAlerts / totalPackets) * 100) : 0;
    document.getElementById("stat-anomaly-rate").textContent = rate + "%";
}

function updateLiveTrafficStats() {
    document.getElementById("lt-active-ips").textContent = Object.keys(sourceIpCounts).length;
    document.getElementById("lt-active-protocols").textContent = Object.keys(protocolCounts).length;
    document.getElementById("lt-bandwidth").textContent = formatBytes(totalBytesApprox);

    const now = Date.now();
    recentTimestamps = recentTimestamps.filter(t => now - t < 5000);
    document.getElementById("lt-pps").textContent = (recentTimestamps.length / 5).toFixed(1);

    renderTopTalkers();
}

function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
}

function renderTopTalkers() {
    const tbody = document.getElementById("top-talkers-body");
    if (!tbody) return;
    const sorted = Object.entries(sourceIpCounts).sort((a, b) => b[1].count - a[1].count).slice(0, 15);
    tbody.innerHTML = sorted.map(([ip, info]) => `
        <tr><td>${ip}</td><td>${info.count}</td><td>${new Date(info.lastSeen).toLocaleTimeString()}</td></tr>
    `).join("");
}

function updateMlStats() {
    if (allConfidences.length === 0) return;
    const avg = allConfidences.reduce((a, b) => a + b, 0) / allConfidences.length;
    document.getElementById("ml-avg-confidence").textContent = (avg * 100).toFixed(1) + "%";
    document.getElementById("ml-high-conf").textContent = allConfidences.filter(c => c > 0.95).length;
    document.getElementById("ml-low-conf").textContent = allConfidences.filter(c => c < 0.70).length;
}

function renderHeatmap() {
    const container = document.getElementById("heatmap-container");
    if (!container) return;
    const entries = Object.entries(portHeat).sort((a, b) => b[1] - a[1]).slice(0, 60);
    const maxCount = entries.length ? entries[0][1] : 1;
    container.innerHTML = entries.map(([port, count]) => {
        const intensity = Math.min(1, count / maxCount);
        const color = `rgba(255, 56, 96, ${0.15 + intensity * 0.7})`;
        return `<div class="heat-cell" style="background:${color}" title="Port ${port}: ${count} hits">${port}</div>`;
    }).join("");
}

// ---------------- Charts ----------------
function lineChartConfig() {
    return {
        type: "line",
        data: {
            labels: [],
            datasets: [
                { label: "Normal", data: [], borderColor: "#00ff9d", backgroundColor: "rgba(0,255,157,0.08)", tension: 0.35, fill: true, pointRadius: 0 },
                { label: "Anomaly", data: [], borderColor: "#ff3860", backgroundColor: "rgba(255,56,96,0.08)", tension: 0.35, fill: true, pointRadius: 0 },
            ],
        },
        options: {
            responsive: true,
            animation: { duration: 250 },
            scales: {
                x: { ticks: { color: "#8aa1c1", maxTicksLimit: 8 }, grid: { color: "rgba(255,255,255,0.04)" } },
                y: { beginAtZero: true, ticks: { color: "#8aa1c1" }, grid: { color: "rgba(255,255,255,0.04)" } },
            },
            plugins: { legend: { labels: { color: "#e6f1ff" } } },
        },
    };
}

const trafficChart = new Chart(document.getElementById("trafficChart").getContext("2d"), lineChartConfig());
const trafficChart2 = new Chart(document.getElementById("trafficChart2").getContext("2d"), lineChartConfig());

function donutConfig() {
    return {
        type: "doughnut",
        data: {
            labels: ["DDoS", "PortScan", "BruteForce", "Bot", "Suspicious"],
            datasets: [{ data: [0, 0, 0, 0, 0], backgroundColor: ["#ff3860", "#ff8a3d", "#ffd23d", "#a85cff", "#00e5ff"], borderWidth: 0 }],
        },
        options: { responsive: true, plugins: { legend: { position: "bottom", labels: { color: "#e6f1ff", boxWidth: 10, font: { size: 11 } } } } },
    };
}
const distributionChart = new Chart(document.getElementById("distributionChart").getContext("2d"), donutConfig());
const distributionChart2 = new Chart(document.getElementById("distributionChart2").getContext("2d"), donutConfig());

const protocolChart = new Chart(document.getElementById("protocolChart").getContext("2d"), {
    type: "bar",
    data: { labels: [], datasets: [{ label: "Packets", data: [], backgroundColor: "#00e5ff" }] },
    options: {
        responsive: true,
        scales: {
            x: { ticks: { color: "#8aa1c1" }, grid: { display: false } },
            y: { beginAtZero: true, ticks: { color: "#8aa1c1" }, grid: { color: "rgba(255,255,255,0.04)" } },
        },
        plugins: { legend: { display: false } },
    },
});

let trafficWindow = [];
function pushTrafficPoint(isAnomaly) {
    const now = new Date();
    const label = now.toLocaleTimeString().split(" ")[0];
    let last = trafficWindow[trafficWindow.length - 1];
    if (!last || last.label !== label) {
        last = { label, normal: 0, anomaly: 0 };
        trafficWindow.push(last);
        if (trafficWindow.length > 30) trafficWindow.shift();
    }
    if (isAnomaly) last.anomaly++; else last.normal++;

    [trafficChart, trafficChart2].forEach(chart => {
        chart.data.labels = trafficWindow.map(p => p.label);
        chart.data.datasets[0].data = trafficWindow.map(p => p.normal);
        chart.data.datasets[1].data = trafficWindow.map(p => p.anomaly);
        chart.update();
    });
}

function updateDistributionCharts() {
    const data = [attackCounts.DDoS, attackCounts.PortScan, attackCounts.BruteForce, attackCounts.Bot, attackCounts.Suspicious];
    [distributionChart, distributionChart2].forEach(chart => {
        chart.data.datasets[0].data = data;
        chart.update();
    });
}

function updateProtocolChart() {
    const entries = Object.entries(protocolCounts);
    protocolChart.data.labels = entries.map(e => e[0]);
    protocolChart.data.datasets[0].data = entries.map(e => e[1]);
    protocolChart.update();
}

let blockedIpsCount = 0;
const suspiciousIps = new Set();
const activeConnectionPairs = new Set();

function updateLiveIntelligence() {
    const now = Date.now();
    const recent = recentTimestamps.filter(t => now - t < 5000);

    const topVector = Object.entries(attackCounts).sort((a, b) => b[1] - a[1])[0];
    const topVectorLabel = topVector && topVector[1] > 0 ? topVector[0] : "--";

    document.getElementById("stat-active-connections").textContent = activeConnectionPairs.size;
    document.getElementById("stat-suspicious-ips").textContent = suspiciousIps.size;
    document.getElementById("stat-blocked-ips").textContent = blockedIpsCount;
    document.getElementById("stat-top-vector").textContent = topVectorLabel;
}

function addTickerItem(payload) {
    const track = document.getElementById("ticker-track");
    if (!track) return;
    const isAnomaly = payload.attack_type !== "Normal";
    const item = document.createElement("span");
    item.className = "ticker-item" + (isAnomaly ? " anomaly" : "");
    item.innerHTML = `<span class="proto-badge">${payload.protocol}</span> ${payload.src_ip} &rarr; ${payload.dst_ip}:${payload.dst_port} <strong>${payload.attack_type}</strong>`;
    track.appendChild(item);
    while (track.children.length > 60) track.removeChild(track.firstChild);
}

function addTimelineEvent(payload) {
    const panel = document.getElementById("attack-timeline");
    if (!panel) return;
    const empty = document.getElementById("timeline-empty");
    if (empty) empty.remove();
    const sev = payload.severity || "info";
    const time = new Date().toLocaleTimeString();
    const item = document.createElement("div");
    item.className = "timeline-item" + (sev === "critical" ? " critical" : "");
    item.innerHTML = `<div class="timeline-time">${time}</div><div class="timeline-text">${payload.attack_type} detected from ${payload.src_ip} &rarr; ${payload.dst_ip}</div>`;
    panel.prepend(item);
    while (panel.children.length > 50) panel.removeChild(panel.lastChild);
}

let soundEnabled = false;
// ---------------- Geo-IP Attack Map (simulated geolocation) ----------------
// Note: demo source IPs use reserved TEST-NET ranges with no real geolocation.
// We deterministically map each IP to a plausible country for visualization,
// consistent per-IP across the session (same IP always shows the same origin).
const SERVER_LOCATION = { name: "NIDS Server", lat: 28.6139, lon: 77.2090 }; // New Delhi (demo default)
const DEMO_COUNTRIES = [
    { name: "Russia", lat: 61.5, lon: 105.3 },
    { name: "China", lat: 35.9, lon: 104.2 },
    { name: "United States", lat: 37.1, lon: -95.7 },
    { name: "Brazil", lat: -14.2, lon: -51.9 },
    { name: "Germany", lat: 51.2, lon: 10.4 },
    { name: "Nigeria", lat: 9.1, lon: 8.7 },
    { name: "Vietnam", lat: 14.1, lon: 108.3 },
    { name: "Iran", lat: 32.4, lon: 53.7 },
    { name: "North Korea", lat: 40.3, lon: 127.5 },
    { name: "Ukraine", lat: 48.4, lon: 31.2 },
    { name: "Indonesia", lat: -0.8, lon: 113.9 },
    { name: "Romania", lat: 45.9, lon: 24.9 },
];
const ipCountryCache = {};
const geoOriginStats = {};

// Explicit mapping for our known demo attacker IPs guarantees they always
// land on distinct countries (relying purely on a hash risks collisions,
// e.g. two different IPs landing on the same simulated country by chance).
// Any other/unrecognized IP (e.g. from live capture) falls back to the hash.
const KNOWN_DEMO_IP_COUNTRIES = {
    "203.0.113.77":  DEMO_COUNTRIES[0],  // Russia
    "45.33.12.5":    DEMO_COUNTRIES[2],  // United States
    "91.198.174.2":  DEMO_COUNTRIES[4],  // Germany
    "198.51.100.23": DEMO_COUNTRIES[1],  // China
    "185.220.101.7": DEMO_COUNTRIES[6],  // Vietnam
};

function hashStringToInt(str) {
    let h = 0;
    for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0;
    return h;
}

function getCountryForIp(ip) {
    if (KNOWN_DEMO_IP_COUNTRIES[ip]) return KNOWN_DEMO_IP_COUNTRIES[ip];
    if (!ipCountryCache[ip]) {
        const idx = hashStringToInt(ip) % DEMO_COUNTRIES.length;
        ipCountryCache[ip] = DEMO_COUNTRIES[idx];
    }
    return ipCountryCache[ip];
}

function latLonToXY(lat, lon) {
    // Maps directly into the SVG's fixed 1000x500 viewBox space — the same
    // coordinate system the D3 world map projection uses, so dots/lines and
    // country borders always line up regardless of the rendered pixel size.
    return { x: ((lon + 180) / 360) * 1000, y: ((90 - lat) / 180) * 500 };
}

function latLonToPercent(lat, lon) {
    return { left: ((lon + 180) / 360) * 100, top: ((90 - lat) / 180) * 100 };
}

function positionServerDot() {
    const dot = document.getElementById("geo-server-dot");
    if (!dot) return;
    const pos = latLonToPercent(SERVER_LOCATION.lat, SERVER_LOCATION.lon);
    dot.style.left = pos.left + "%";
    dot.style.top = pos.top + "%";
}
positionServerDot();

function renderGeoOriginsTable() {
    const tbody = document.getElementById("geo-origins-body");
    if (!tbody) return;
    const rows = Object.entries(geoOriginStats).sort((a, b) => b[1].count - a[1].count).slice(0, 20);
    tbody.innerHTML = rows.map(([ip, info]) => `
        <tr><td>${info.country.name}</td><td>${ip}</td><td>${info.count}</td><td>${new Date(info.lastSeen).toLocaleTimeString()}</td></tr>
    `).join("") || `<tr><td colspan="4" style="text-align:center; color:var(--text-secondary);">No attack origins yet.</td></tr>`;
}

const activeGeoDots = {};

function plotGeoAttack(payload) {
    const wrap = document.getElementById("geo-map-wrap");
    if (!wrap) return;
    const country = getCountryForIp(payload.src_ip);

    geoOriginStats[payload.src_ip] = {
        country, count: (geoOriginStats[payload.src_ip]?.count || 0) + 1, lastSeen: Date.now(),
    };
    renderGeoOriginsTable();

    if (!activeGeoDots[country.name]) {
        const pos = latLonToPercent(country.lat, country.lon);
        const dotsContainer = document.getElementById("geo-dots-container");
        const dot = document.createElement("div");
        dot.className = "geo-dot";
        dot.style.left = pos.left + "%";
        dot.style.top = pos.top + "%";
        dot.innerHTML = `<span class="geo-dot-pulse"></span><span class="geo-dot-label">${country.name}</span>`;
        dotsContainer.appendChild(dot);
        activeGeoDots[country.name] = dot;

        drawGeoLine(country);
    }
}

function drawGeoLine(country) {
    const svg = document.getElementById("geo-lines-svg");
    if (!svg) return;
    const from = latLonToXY(country.lat, country.lon);
    const to = latLonToXY(SERVER_LOCATION.lat, SERVER_LOCATION.lon);
    const midX = (from.x + to.x) / 2;
    const midY = Math.min(from.y, to.y) - 40;

    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", `M ${from.x} ${from.y} Q ${midX} ${midY} ${to.x} ${to.y}`);
    path.setAttribute("class", "geo-attack-line");
    svg.appendChild(path);

    while (svg.children.length > 25) svg.removeChild(svg.firstChild);
}

function resizeGeoSvg() {
    // No-op: both SVGs use a fixed 1000x500 viewBox that scales automatically
    // via preserveAspectRatio="none" + CSS sizing, so no recalculation is
    // needed on resize. Kept as a function so existing calls don't error.
}
window.addEventListener("resize", resizeGeoSvg);
setTimeout(resizeGeoSvg, 300);

// ---------------- Real world map (D3 + world-atlas topojson) ----------------
// Custom equirectangular projection deliberately matches the linear lat/lon ->
// percent formula used by latLonToPercent(), so country borders and our
// attack dots/lines always align on the same 1000x500 coordinate grid.
function renderWorldMap() {
    if (typeof d3 === "undefined" || typeof topojson === "undefined") {
        console.warn("D3/topojson not loaded; world map will render without borders.");
        return;
    }
    const projection = d3.geoEquirectangular()
        .scale(1000 / (2 * Math.PI))
        .translate([500, 250])
        .precision(0.1);
    const pathGen = d3.geoPath(projection);

    d3.json("https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json")
        .then(world => {
            const countries = topojson.feature(world, world.objects.countries);
            d3.select("#geo-world-svg")
                .selectAll("path")
                .data(countries.features)
                .enter()
                .append("path")
                .attr("d", pathGen)
                .attr("class", "geo-continent");
        })
        .catch(err => console.warn("World map data failed to load (offline?):", err));
}
renderWorldMap();

function playAlertBeep() {
    if (!soundEnabled) return;
    try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.frequency.value = 880;
        osc.type = "sine";
        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
        osc.connect(gain); gain.connect(ctx.destination);
        osc.start(); osc.stop(ctx.currentTime + 0.25);
    } catch (e) { /* ignore */ }
}


const SEVERITY_MAP = { DDoS: "critical", Bot: "critical", PortScan: "high", BruteForce: "high", Suspicious: "medium", Normal: "info" };
const SEVERITY_COLOR = { critical: "#ff3860", high: "#ff8a3d", medium: "#ffd23d", info: "#2979ff" };

function getSeverity(attackType) {
    return SEVERITY_MAP[attackType] || "info";
}

function confidenceBarHTML(confidence, severity) {
    const pct = (confidence * 100).toFixed(1);
    const color = severity === "critical" || severity === "high" ? SEVERITY_COLOR[severity] : "#00e5ff";
    return `
        <div class="confidence-bar-wrap">
            <div class="confidence-bar-track"><div class="confidence-bar-fill" style="width:${pct}%; background:${color};"></div></div>
            <span class="confidence-bar-label">${pct}%</span>
        </div>`;
}

function explainDetection(payload) {
    const t = payload.attack_type;
    const flag = payload.flag;
    if (t === "Normal") return "Traffic matches expected protocol behavior with a completed handshake (flag=SF) and no anomalous flags.";
    if (t === "DDoS") return `Classified as DDoS: high connection frequency with flag=${flag} (no reply to repeated SYNs) suggests a flood-style pattern consistent with denial-of-service traffic.`;
    if (t === "PortScan") return `Classified as PortScan: sequential probing across multiple destination ports with flag=${flag} indicates reconnaissance behavior.`;
    if (t === "BruteForce") return `Classified as BruteForce: repeated connection attempts on an authentication-related service (${payload.service}) suggest credential guessing.`;
    if (t === "Bot") return "Classified as Bot: traffic pattern resembles automated command-and-control or scripted behavior rather than normal user activity.";
    return "Traffic pattern deviates from learned normal behavior; classified as Suspicious pending further analysis.";
}


function renderAlertRowHTML(payload) {
    return `
        <div class="alert-row severity-${payload.severity}">
            <div class="info">
                <span class="attack-type"><i class="fa-solid fa-triangle-exclamation"></i> ${payload.attack_type}</span>
                <span class="meta">${payload.src_ip} &rarr; ${payload.dst_ip}:${payload.dst_port} (${payload.protocol}/${payload.service})</span>
                <span class="ai-explanation"><i class="fa-solid fa-robot"></i> ${explainDetection(payload)}</span>
            </div>
            ${confidenceBarHTML(payload.confidence, payload.severity)}
        </div>`;
}

function addAlertRow(payload) {
    allAlertRows.unshift(payload);
    if (allAlertRows.length > 300) allAlertRows.pop();

    const panel = document.getElementById("alerts-panel");
    const empty = document.getElementById("alerts-empty");
    if (empty) empty.remove();
    panel.insertAdjacentHTML("afterbegin", renderAlertRowHTML(payload));
    while (panel.children.length > 40) panel.removeChild(panel.lastChild);

    renderFullAlertsPanel();
}

function renderFullAlertsPanel() {
    const panel = document.getElementById("alerts-panel-full");
    if (!panel) return;
    const filterEl = document.getElementById("alerts-search");
    const filter = filterEl ? filterEl.value.toLowerCase() : "";
    const filtered = allAlertRows.filter(r => !filter || (r.src_ip + r.dst_ip + r.attack_type).toLowerCase().includes(filter));
    panel.innerHTML = filtered.length
        ? filtered.map(renderAlertRowHTML).join("")
        : `<div style="color: var(--text-secondary); font-size: 13px; text-align:center; padding: 20px 0;">No matching alerts.</div>`;
}

document.getElementById("alerts-search")?.addEventListener("input", renderFullAlertsPanel);

function exportAlertsCSV() {
    exportCSV(allAlertRows, ["attack_type", "src_ip", "dst_ip", "dst_port", "protocol", "service", "severity", "confidence"], "alerts.csv");
}

// ---------------- Toasts ----------------
function showToast(messageOrPayload, type = "info") {
    const container = document.getElementById("toast-container");
    const toast = document.createElement("div");
    toast.className = "toast";
    
    if (typeof messageOrPayload === "string") {
        const icon = type === "error" ? "fa-circle-xmark" : (type === "success" ? "fa-circle-check" : "fa-circle-info");
        const color = type === "error" ? "#ff3860" : (type === "success" ? "#00e5ff" : "#2979ff");
        toast.innerHTML = `
            <div class="title" style="color: ${color}"><i class="fa-solid ${icon}"></i> System Message</div>
            <div class="body">${messageOrPayload}</div>
        `;
    } else {
        toast.innerHTML = `
            <div class="title"><i class="fa-solid fa-bell"></i> ${messageOrPayload.attack_type} detected</div>
            <div class="body">${messageOrPayload.src_ip} &rarr; ${messageOrPayload.dst_ip} &middot; ${(messageOrPayload.confidence * 100).toFixed(1)}% confidence</div>
        `;
    }
    
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4700);
}

// ---------------- Packet tables (dashboard + full logs) ----------------
const MAX_TABLE_ROWS = 200;

function packetRowHTML(r) {
    const statusClass = r.attack_type === "Normal" ? "normal" : "anomaly";
    const severity = getSeverity(r.attack_type);
    const time = r._time || new Date().toLocaleTimeString();
    return `
        <tr>
            <td class="time-cell">${time}</td>
            <td>${r.src_ip}:${r.src_port ?? "-"}</td>
            <td>${r.dst_ip}:${r.dst_port ?? "-"}</td>
            <td>${r.protocol}</td>
            <td>${r.service ?? "-"}</td>
            <td>${r.flag ?? "-"}</td>
            <td><span class="badge ${statusClass}">${r.attack_type}</span> <span class="sev-badge ${severity}">${severity}</span></td>
            <td>${confidenceBarHTML(r.confidence, severity)}</td>
        </tr>`;
}

function addPacketRow(payload) {
    allPacketRows.unshift(payload);
    if (allPacketRows.length > 500) allPacketRows.pop();
    renderTable("table-search", "packet-table-body", allPacketRows);
    renderTable("logs-search", "logs-table-body", allPacketRows);
    renderMlPredictionRow(payload);
}

function renderTable(searchId, bodyId, rows) {
    const searchEl = document.getElementById(searchId);
    const filter = searchEl ? searchEl.value.toLowerCase() : "";
    const tbody = document.getElementById(bodyId);
    if (!tbody) return;
    const filtered = rows.filter(r => !filter || (r.src_ip + r.dst_ip + r.attack_type + r.protocol).toLowerCase().includes(filter));
    tbody.innerHTML = filtered.slice(0, MAX_TABLE_ROWS).map(packetRowHTML).join("");
}

document.getElementById("table-search")?.addEventListener("input", () => renderTable("table-search", "packet-table-body", allPacketRows));
document.getElementById("logs-search")?.addEventListener("input", () => renderTable("logs-search", "logs-table-body", allPacketRows));

function exportPacketsCSV() {
    exportCSV(allPacketRows, ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "service", "flag", "attack_type", "confidence"], "packet_logs.csv");
}

function exportCSV(rows, columns, filename) {
    if (!rows.length) { alert("No data to export yet."); return; }
    const header = columns.join(",");
    const lines = rows.map(r => columns.map(c => r[c] ?? "").join(","));
    const csv = [header, ...lines].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

async function generatePDFReport() {
    if (typeof html2canvas === 'undefined' || typeof window.jspdf === 'undefined') {
        showToast("PDF libraries are still loading. Try again in a second.", "error");
        return;
    }
    
    showToast("Generating Executive Report... Please wait.", "info");
    
    // Temporarily adjust UI to capture cleanly
    const target = document.getElementById("tab-analytics");
    const originalBg = target.style.background;
    // html2canvas needs a solid background
    target.style.background = getComputedStyle(document.body).backgroundColor; 
    
    try {
        const canvas = await html2canvas(target, { scale: 2, useCORS: true, logging: false });
        target.style.background = originalBg;
        
        const imgData = canvas.toDataURL('image/png');
        const { jsPDF } = window.jspdf;
        const pdf = new jsPDF('p', 'mm', 'a4');
        
        const pdfWidth = pdf.internal.pageSize.getWidth();
        const pdfHeight = (canvas.height * pdfWidth) / canvas.width;
        
        pdf.setFontSize(16);
        pdf.text("NIDS Executive Analytics Report", 14, 15);
        pdf.setFontSize(10);
        pdf.setTextColor(150);
        pdf.text(`Generated: ${new Date().toLocaleString()}`, 14, 22);
        
        pdf.addImage(imgData, 'PNG', 0, 30, pdfWidth, pdfHeight);
        
        pdf.save(`NIDS_Executive_Report_${Date.now()}.pdf`);
        showToast("Report generated successfully!", "success");
    } catch (error) {
        console.error("PDF Gen error", error);
        showToast("Failed to generate PDF.", "error");
        target.style.background = originalBg;
    }
}

// ---------------- ML Predictions tab ----------------
function renderMlPredictionRow(payload) {
    const tbody = document.getElementById("ml-predictions-body");
    if (!tbody) return;
    const row = document.createElement("tr");
    row.innerHTML = `
        <td>${payload.src_ip} &rarr; ${payload.dst_ip}</td>
        <td>${payload.attack_type}</td>
        <td>${(payload.confidence * 100).toFixed(1)}%</td>
        <td>${payload.severity ?? "info"}</td>
    `;
    tbody.prepend(row);
    while (tbody.children.length > 100) tbody.removeChild(tbody.lastChild);
    updateMlStats();
}

// ---------------- System Health tab ----------------
function fetchSystemHealth() {
    fetch("/api/system_health").then(r => r.json()).then(data => {
        document.getElementById("sh-cpu").textContent = data.cpu_percent + "%";
        document.getElementById("sh-ram").textContent = data.ram_percent + "%";
        document.getElementById("sh-ram-detail").textContent = `${data.ram_used_gb} / ${data.ram_total_gb} GB used`;
        document.getElementById("sh-disk").textContent = data.disk_percent + "%";
        document.getElementById("sh-mode").textContent = data.sniffer_mode;
        document.getElementById("sh-net-sent").textContent = data.net_sent_mb + " MB";
        document.getElementById("sh-net-recv").textContent = data.net_recv_mb + " MB";
    }).catch(() => {});
}
setInterval(() => {
    const panel = document.getElementById("tab-system-health");
    if (panel && panel.classList.contains("active")) fetchSystemHealth();
}, 3000);

// ---------------- Settings tab ----------------
function toggleLightMode() {
    document.body.classList.toggle("light-mode");
}

function uploadPcap() {
    const fileInput = document.getElementById("pcap-upload");
    if (!fileInput.files.length) {
        showToast("Please select a .pcap file first.", "error");
        return;
    }
    
    const formData = new FormData();
    formData.append("pcap_file", fileInput.files[0]);
    // As requested, loop is explicitly false for uploads
    formData.append("loop", "false"); 
    
    fetch("/api/upload_pcap", {
        method: "POST",
        body: formData
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showToast(data.message, "success");
            document.getElementById("current-capture-mode").textContent = "PCAP File";
            fileInput.value = ""; // Clear input
        } else {
            showToast(data.error || "Upload failed", "error");
        }
    })
    .catch(e => showToast("Error connecting to server", "error"));
}

function setLiveMode() {
    fetch("/api/set_live_mode", { method: "POST" })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showToast(data.message, "success");
            document.getElementById("current-capture-mode").textContent = "Live Mode";
        } else {
            showToast(data.error || "Failed to switch mode", "error");
        }
    })
    .catch(e => showToast("Error connecting to server", "error"));
}

function changePassword() {
    const current_password = document.getElementById("current-password").value;
    const new_password = document.getElementById("new-password").value;
    const msgEl = document.getElementById("password-message");

    fetch("/api/change_password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password, new_password }),
    }).then(r => r.json()).then(data => {
        msgEl.style.color = data.success ? "var(--neon-green)" : "var(--neon-red)";
        msgEl.textContent = data.message;
        if (data.success) {
            document.getElementById("current-password").value = "";
            document.getElementById("new-password").value = "";
        }
    });
}

function loadBlacklist() {
    fetch("/api/blacklist").then(r => r.json()).then(rows => {
        blockedIpsCount = rows.length;
        updateLiveIntelligence();
        const tbody = document.getElementById("blacklist-body");
        tbody.innerHTML = rows.map(r => `
            <tr>
                <td>${r.ip_address}</td>
                <td>${r.reason ?? "-"}</td>
                <td>${r.added_at}</td>
                <td><button class="btn-logout-sm" onclick="removeBlacklist(${r.id})">Remove</button></td>
            </tr>
        `).join("") || `<tr><td colspan="4" style="color:var(--text-secondary); text-align:center;">No blocked IPs yet.</td></tr>`;
    });
}

document.getElementById("sound-toggle")?.addEventListener("change", (e) => {
    soundEnabled = e.target.checked;
});

// Load blacklist count on page load too, so the dashboard stat is accurate
// even before the user visits the Settings tab.
loadBlacklist();

function addToBlacklist() {
    const ip = document.getElementById("blacklist-ip").value.trim();
    if (!ip) return;
    fetch("/api/blacklist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip_address: ip, reason: "Manually blocked from dashboard" }),
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showToast("IP added to blacklist", "success");
            document.getElementById("blacklist-ip").value = "";
            loadBlacklist();
        } else {
            showToast(data.message || "Failed to block IP", "error");
        }
    })
    .catch(e => showToast("Error connecting to server", "error"));
}

function removeBlacklist(id) {
    fetch(`/api/blacklist/${id}`, { method: "DELETE" }).then(() => loadBlacklist());
}

// ---------------- Socket.IO event handlers ----------------
socket.on("connect", () => console.log("Connected to NIDS live feed"));

socket.on("packet_event", (payload) => {
    payload._time = new Date().toLocaleTimeString();
    totalPackets++;
    if (payload.attack_type === "Normal") normalCount++;
    pushTrafficPoint(payload.attack_type !== "Normal");
    addPacketRow(payload);
    addTickerItem(payload);
    updateStatCards();

    allConfidences.push(payload.confidence);
    if (allConfidences.length > 1000) allConfidences.shift();

    protocolCounts[payload.protocol] = (protocolCounts[payload.protocol] || 0) + 1;
    updateProtocolChart();

    if (!sourceIpCounts[payload.src_ip]) sourceIpCounts[payload.src_ip] = { count: 0, lastSeen: Date.now() };
    sourceIpCounts[payload.src_ip].count++;
    sourceIpCounts[payload.src_ip].lastSeen = Date.now();
    activeConnectionPairs.add(payload.src_ip + "->" + payload.dst_ip);
    if (payload.attack_type !== "Normal") suspiciousIps.add(payload.src_ip);

    if (payload.dst_port) portHeat[payload.dst_port] = (portHeat[payload.dst_port] || 0) + 1;
    renderHeatmap();

    totalBytesApprox += 60;
    recentTimestamps.push(Date.now());
    updateLiveTrafficStats();
    updateLiveIntelligence();
});

socket.on("alert_event", (payload) => {
    totalAlerts++;
    if (attackCounts.hasOwnProperty(payload.attack_type)) attackCounts[payload.attack_type]++;
    updateDistributionCharts();
    addAlertRow(payload);
    addTimelineEvent(payload);
    plotGeoAttack(payload);
    showToast(payload);
    playAlertBeep();
    updateStatCards();
    updateLiveIntelligence();
});

socket.on("system_status", (payload) => {
    if (payload.code === "pcap_finished") {
        showToast("PCAP Analysis Complete", "success");
        const modeEl = document.getElementById("current-capture-mode");
        if (modeEl) modeEl.textContent = "Analysis Complete (Stopped)";
    }
});
