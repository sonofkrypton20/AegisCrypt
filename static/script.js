// ─────────────────────────────────────────────────────────
//  AI IDS Dashboard — script.js
//  Data source: polls /get-logs every 2 seconds (no Socket.IO dependency)
// ─────────────────────────────────────────────────────────

// ── DOM refs ──────────────────────────────────────────────
const logBody        = document.getElementById('log-body');
const alertBanner    = document.getElementById('intrusion-alert');
const threatsList    = document.getElementById('recent-threats-list');
const statusEl       = document.getElementById('last-update');
const blockedList    = document.getElementById('blocked-list');
const blockedCount   = document.getElementById('blocked-count');
const alertHistory   = document.getElementById('alert-history');

// ── Chart.js global style ─────────────────────────────────
Chart.defaults.color       = '#778da9';
Chart.defaults.font.family = "'Inter', sans-serif";

// ── State ─────────────────────────────────────────────────
let freqChart, timelineChart, map;
let knownIPs        = new Set();   // track IPs already on map
let highRiskBannerShown = false;

// ── Map ───────────────────────────────────────────────────
function initMap() {
    try {
        map = L.map('map', { center: [20, 0], zoom: 2,
                             zoomControl: false, attributionControl: false });
        L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
                    { maxZoom: 19 }).addTo(map);
        console.log("[Map] Initialized.");
    } catch(e) { console.error("[Map] Failed:", e); }
}

function addMapMarker(log) {
    if (!map) return;
    const lat = parseFloat(log.lat), lon = parseFloat(log.lon);
    if (!lat && !lon) return;
    const color  = log.threat_level === 'Critical' ? '#e63946' : 
                   log.threat_level === 'Suspicious' ? '#ff9f1c' : '#64ffda';
    const marker = L.circleMarker([lat, lon], {
        radius: 7, fillColor: color, color: '#fff',
        weight: 1, opacity: 1, fillOpacity: 0.85,
    }).addTo(map);
    marker.bindPopup(
        `<b>${log.ip}</b><br>${log.city}, ${log.country}<br>Risk: <b>${log.threat_level}</b>`
    );
    setTimeout(() => { try { map.removeLayer(marker); } catch(_){} }, 60000);
}

// ── Charts ────────────────────────────────────────────────
function initCharts() {
    try {
        const freqCtx = document.getElementById('attackFreqChart');
        if (freqCtx) {
            freqChart = new Chart(freqCtx, {
                type: 'bar',
                data: {
                    labels: ['SAFE', 'SUSPICIOUS', 'CRITICAL', 'BLOCKED'],
                    datasets: [{
                        label: 'Threat Count',
                        data: [0, 0, 0, 0],
                        backgroundColor: [
                            'rgba(0,180,216,0.7)', 'rgba(255,159,28,0.7)',
                            'rgba(230,57,70,0.7)',  'rgba(157,78,221,0.7)',
                        ],
                        borderColor: ['#00b4d8','#ff9f1c','#e63946','#9d4edd'],
                        borderWidth: 2,
                        borderRadius: 4,
                    }]
                },
                options: {
                    responsive: true, maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        y: { beginAtZero: true, grid: { color: 'rgba(0,255,65,0.1)' } },
                        x: { grid: { display: false } }
                    }
                }
            });
        }
        const timeCtx = document.getElementById('eventTimelineChart');
        if (timeCtx) {
            const ctx = timeCtx.getContext('2d');
            const gradient = ctx.createLinearGradient(0, 0, 0, 300);
            gradient.addColorStop(0, 'rgba(100, 255, 218, 0.4)');
            gradient.addColorStop(1, 'rgba(100, 255, 218, 0.0)');
            
            timelineChart = new Chart(timeCtx, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Activity',
                        data: [],
                        borderColor: '#64ffda',
                        backgroundColor: gradient,
                        fill: true, 
                        tension: 0.4, 
                        pointRadius: 0,
                        borderWidth: 2,
                        borderJoinStyle: 'round'
                    }]
                },
                options: {
                    responsive: true, maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        y: { beginAtZero: true, grid: { color: 'rgba(0,255,65,0.1)' } },
                        x: { grid: { display: false } }
                    },
                    animation: { duration: 300 }
                }
            });
        }
        console.log("[Charts] Initialized.");
    } catch(e) { console.error("[Charts] Failed:", e); }
}

// ── Risk Badge & Row Styling ──────────────────────────────
function riskBadge(risk) {
    const styles = {
        'Critical':   'background:rgba(230,57,70,0.2);color:#e63946;border:1px solid #e63946',
        'Suspicious': 'background:rgba(255,159,28,0.2);color:#ff9f1c;border:1px solid #ff9f1c',
        'Blocked':    'background:rgba(157,78,221,0.2);color:#bd93f9;border:1px solid #9d4edd',
        'Safe':       'background:rgba(0,180,216,0.2);color:#00b4d8;border:1px solid #00b4d8',
    };
    const style = styles[risk] || styles['Safe'];
    const label = risk === 'Blocked' ? '🚫 BLOCKED' : risk.toUpperCase();
    return `<span style="padding:2px 8px;border-radius:4px;font-size:0.7rem;font-weight:700;${style}">${label}</span>`;
}

function renderLogs(logs) {
    if (!logBody) return;
    logBody.innerHTML = '';
    logs.forEach(log => {
        const tr = document.createElement('tr');
        const risk = log.threat_level || 'Safe';
        if (risk === 'Critical') {
            tr.style.cssText = 'background:rgba(230,57,70,0.08);border-left:3px solid #e63946';
        } else if (risk === 'Blocked') {
            tr.style.cssText = 'background:rgba(157,78,221,0.08);border-left:3px solid #9d4edd';
        }
        // Columns: Time | IP | Score | Risk | Location
        tr.innerHTML = `
            <td style="color:#778da9">${log.timestamp ? log.timestamp.split(' ')[1] : '--'}</td>
            <td style="font-weight:600; color:#e0e1dd">${log.ip || '--'}</td>
            <td style="text-align:center; font-family:var(--font-mono); font-weight:700; color:var(--accent)">${log.threat_score ?? 0}</td>
            <td>${riskBadge(risk)}</td>
            <td style="font-size:0.75rem; color:#778da9">${log.city || '?'}, ${log.country || '?'}</td>
        `;
        logBody.appendChild(tr);
    });
}

// ── Recent Threats Panel ──────────────────────────────────
function renderThreats(threats) {
    if (!threatsList) return;
    if (!threats.length) {
        threatsList.innerHTML = '<div style="color:#444;padding:10px;font-size:0.8rem">No threats yet...</div>';
        return;
    }
    threatsList.innerHTML = threats.map(t => `
        <div class="threat-item">
            <span class="ip">${t.ip}</span>
            <span style="color:#e63946;font-size:0.75rem">${(t.risk||'').toUpperCase()}</span>
            <span class="time">${(t.timestamp||'').split(' ')[1] || ''}</span>
        </div>
    `).join('');
}

// ── Blocked IPs Panel ────────────────────────────────────
function renderBlockedIPs(ips) {
    if (!blockedList) return;
    if (!ips.length) {
        blockedList.innerHTML = '<div style="color:#444;font-size:0.8rem;padding:6px;">No blocked IPs yet...</div>';
        if (blockedCount) blockedCount.textContent = '0 IPs';
        return;
    }
    if (blockedCount) blockedCount.textContent = `${ips.length} IP${ips.length > 1 ? 's' : ''}`;
    blockedList.innerHTML = ips.map(ip => `
        <div style="display:flex;justify-content:space-between;align-items:center;
                    padding:5px 8px;border-bottom:1px solid #1a1a1a;font-size:0.8rem;">
            <span style="color:#FF4444;font-weight:bold;">🚫 ${ip}</span>
        </div>
    `).join('');
}

// ── Alert History Panel ───────────────────────────────────
function renderAlertHistory(alerts) {
    if (!alertHistory) return;
    if (!alerts.length) {
        alertHistory.innerHTML = '<div style="color:#444;font-size:0.8rem;padding:6px;">No alerts yet...</div>';
        return;
    }
    alertHistory.innerHTML = alerts.map(a => `
        <div style="display:flex;justify-content:space-between;align-items:center;
                    padding:8px 10px;border-bottom:1px solid #1b263b;font-size:0.78rem;">
            <span style="color:#e63946;font-weight:600;">${a.ip}</span>
            <span style="color:#ff9f1c;">${(a.risk||'').toUpperCase()}</span>
            <span style="color:#778da9;">${(a.time||'').split(' ')[1] || a.time || ''}</span>
        </div>
    `).join('');
}

// ── Main Poll Loop ────────────────────────────────────────
let lastCount = 0;
let timelinePoints = [];

async function poll() {
    try {
        // Fetch latest logs
        const res  = await fetch('/get-logs');
        const logs = await res.json();

        if (logs.length) {
            renderLogs(logs);

            // Update map with NEW IPs only
            logs.forEach(log => {
                if (!knownIPs.has(log.ip + log.timestamp)) {
                    knownIPs.add(log.ip + log.timestamp);
                    addMapMarker(log);
                }
            });

            // Check for critical risk → show banner
            const hasCritical = logs.some(l => l.threat_level === 'Critical');
            if (hasCritical && alertBanner) {
                alertBanner.classList.remove('hidden');
                highRiskBannerShown = true;
            }
        }

        // Fetch stats → update bar chart
        const statsRes = await fetch('/api/stats');
        const stats    = await statsRes.json();
        if (freqChart) {
            freqChart.data.datasets[0].data = [
                stats.normal, stats.medium_risk, stats.high_risk, stats.blocked || 0
            ];
            freqChart.update('none');
        }

        // Update timeline chart (events per poll tick)
        if (timelineChart) {
            const now   = new Date().toLocaleTimeString();
            const count = stats.total || 0;
            const delta = count - lastCount;
            lastCount   = count;
            timelineChart.data.labels.push(now);
            timelineChart.data.datasets[0].data.push(delta);
            if (timelineChart.data.labels.length > 30) {
                timelineChart.data.labels.shift();
                timelineChart.data.datasets[0].data.shift();
            }
            timelineChart.update('none');
        }

        // Fetch recent threats panel
        const threatRes = await fetch('/api/recent-threats');
        const threats   = await threatRes.json();
        renderThreats(threats);

        // Fetch blocked IPs panel
        const blockedRes = await fetch('/blocked-ips');
        const blockedIPs = await blockedRes.json();
        renderBlockedIPs(blockedIPs);

        // Fetch alert history panel
        const alertsRes  = await fetch('/alerts');
        const alertsData = await alertsRes.json();
        renderAlertHistory(alertsData);

        // Update status
        if (statusEl) {
            statusEl.textContent  = `SYSTEM ACTIVE ✓  ${new Date().toLocaleTimeString()}`;
            statusEl.style.color  = '#64ffda';
        }

        // Fetch monitor session status
        const sessionRes = await fetch('/api/status');
        const sessionData = await sessionRes.json();
        const statLabel = document.getElementById('session-status');
        if (statLabel) {
            if (sessionData.monitor_active) {
                statLabel.textContent = "MONITORING";
                statLabel.style.color = "#64ffda";
            } else {
                statLabel.textContent = "IDLE";
                statLabel.style.color = "#ff9f1c";
            }
        }

    } catch (err) {
        console.error("[Poll] Error:", err);
        if (statusEl) {
            statusEl.textContent = 'CONNECTION ERROR';
            statusEl.style.color = '#FF0000';
        }
    }
}

// ── Boot ──────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
    initMap();
    initCharts();

    // Wire up session control buttons
    const btnStart = document.getElementById('btn-start');
    const btnStop  = document.getElementById('btn-stop');

    if (btnStart) {
        btnStart.addEventListener('click', async () => {
            try {
                await fetch('/api/control', { 
                    method: 'POST', 
                    headers:{'Content-Type':'application/json'}, 
                    body: JSON.stringify({action: 'start'}) 
                });
                poll();
            } catch(e) { console.error('Start failed', e); }
        });
    }

    if (btnStop) {
        btnStop.addEventListener('click', async () => {
            try {
                await fetch('/api/control', { 
                    method: 'POST', 
                    headers:{'Content-Type':'application/json'}, 
                    body: JSON.stringify({action: 'stop'}) 
                });
                poll();
            } catch(e) { console.error('Stop failed', e); }
        });
    }

    // First poll immediately, then every 2 seconds
    poll();
    setInterval(poll, 2000);

    console.log("[IDS Dashboard] Polling started at 2s intervals.");
});
