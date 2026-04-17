from gevent import monkey
monkey.patch_all()

import sys
import io
import csv
import time
import datetime
import threading

import requests
from functools import wraps

from flask import Flask, jsonify, render_template, request, redirect, url_for, session, Response
from flask_socketio import SocketIO

from log_generator import generate_logs, get_recent_logs
from ml_model import detect_anomalies, get_risk_level
from aws_services import send_alert, store_log_s3
from chatbot import send_message_to_groq

# ─── Safe Logging ─────────────────────────────────────────
def safe_log(text):
    """Print to stdout without crashing on non-ASCII characters (Windows cp1252)."""
    try:
        print(text)
        sys.stdout.flush()
    except (UnicodeEncodeError, UnicodeDecodeError):
        try:
            clean = str(text).encode("ascii", errors="replace").decode("ascii")
            print(clean)
            sys.stdout.flush()
        except Exception:
            pass  # absolute last resort – never crash


# ─── App Setup ────────────────────────────────────────────
LAMBDA_URL = "https://366myynpsi.execute-api.eu-north-1.amazonaws.com/prod/detect"

app = Flask(__name__)
app.secret_key = "ids-secret-key-2024"

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"


def login_required(f):
    """Redirect to /login if user is not authenticated."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


socketio = SocketIO(app, cors_allowed_origins="*", async_mode="gevent")

# ─── Global State ─────────────────────────────────────────
monitor_active     = False # Used to manually pause/start log generation
logs               = []   # {ip, attempts, time, risk}       – capped 200
logs_store         = []   # full enriched logs               – capped 200
alerts             = []   # {ip, time, risk} high-risk only  – capped 100
alerts_store       = []   # full alert metadata              – capped 50
blocked_ips        = []   # flat list of blocked IP strings
blocked_ips_detail = []   # {ip, time}                       – capped 100
recent_threats     = []   # last 50 high-risk events
ip_cache           = {}   # geo cache


# ─── Helpers ──────────────────────────────────────────────
def ascii_safe(text):
    """Strip non-ASCII so geo strings never cause encoding errors."""
    if not isinstance(text, str):
        text = str(text)
    return text.encode("ascii", errors="replace").decode("ascii")


# ─── Geolocation ──────────────────────────────────────────
def get_ip_info(ip):
    """Fetch geo for an IP. Always returns ASCII-safe strings."""
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("127."):
        return {"country": "Internal", "city": "Local Network",
                "isp": "Private IP", "lat": 0, "lon": 0}
    if ip in ip_cache:
        return ip_cache[ip]
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=4)
        data = resp.json()
        if data.get("status") == "success":
            info = {
                "country": ascii_safe(data.get("country", "Unknown")),
                "city":    ascii_safe(data.get("city",    "Unknown")),
                "isp":     ascii_safe(data.get("isp",     "Unknown")),
                "lat":     data.get("lat", 0),
                "lon":     data.get("lon", 0),
            }
            ip_cache[ip] = info
            return info
    except Exception as e:
        safe_log(f"[GEO ERROR] {ip}: {e}")
    return {"country": "Unknown", "city": "Unknown",
            "isp": "Unknown", "lat": 0, "lon": 0}


# ─── Lambda Alert (non-blocking) ──────────────────────────
def trigger_lambda_alert(log):
    payload = {
        "ip":              log.get("ip", "unknown"),
        "failed_attempts": log.get("failed_attempts", 0),
        "login_time_hour": log.get("hour", 0),
        "timestamp":       log.get("timestamp", ""),
        "threat_level":    log.get("threat_level", "Unknown"),
        "anomaly_score":   log.get("anomaly_score", 0),
        "city":            ascii_safe(log.get("city",    "Unknown")),
        "country":         ascii_safe(log.get("country", "Unknown")),
    }
    try:
        safe_log(f"[LAMBDA] Sending alert for {payload['ip']} ({payload['threat_level']})...")
        resp = requests.post(LAMBDA_URL, json=payload, timeout=5)
        safe_log(f"[LAMBDA] Response [{resp.status_code}]")
        return resp.json()
    except requests.exceptions.Timeout:
        safe_log(f"[LAMBDA] Timeout for {payload['ip']}")
    except requests.exceptions.ConnectionError:
        safe_log(f"[LAMBDA] Cannot reach endpoint for {payload['ip']}")
    except Exception as e:
        safe_log(f"[LAMBDA] Error for {payload['ip']}: {e}")
    return None


# ─── Background Monitor ───────────────────────────────────
def background_monitor():
    """Runs forever. Each iteration is fully wrapped so a crash never kills the loop."""
    safe_log("[Monitor] Background monitor thread started.")
    while True:
        try:
            if monitor_active:
                _monitor_tick()
        except Exception as e:
            safe_log(f"[Monitor] Unhandled error in tick (continuing): {e}")
        time.sleep(5)


def _monitor_tick():
    """Single monitoring cycle — generate, classify, enrich, store."""
    global logs, logs_store, alerts, alerts_store
    global blocked_ips, blocked_ips_detail, recent_threats

    new_logs   = generate_logs(count=3)
    to_detect  = []
    processed  = []

    # ── Step 1: separate blocked vs. normal ──────────────
    for log in new_logs:
        if log["ip"] in blocked_ips:
            log["threat_level"]  = "Blocked"
            log["threat_score"]  = 100 
            processed.append(log)
        else:
            to_detect.append(log)

    if to_detect:
        results = detect_anomalies(to_detect)
        for log, score, label in results:
            log["threat_score"]  = score
            log["threat_level"]  = label
            processed.append(log)

            if label == "Critical":
                if log["ip"] not in blocked_ips:
                    blocked_ips.append(log["ip"])
                    blocked_ips_detail.append({
                        "ip":   log["ip"],
                        "time": log["timestamp"],
                    })
                    if len(blocked_ips_detail) > 100:
                        blocked_ips_detail.pop(0)

                recent_threats.insert(0, {
                    "ip":        log["ip"],
                    "timestamp": log["timestamp"],
                    "risk":      label,
                })
                if len(recent_threats) > 50:
                    recent_threats.pop()

                alerts.append({
                    "ip":   log["ip"],
                    "time": log["timestamp"],
                    "risk": label,
                })
                if len(alerts) > 100:
                    alerts.pop(0)

    # ── Step 3: Enrich with geo & store ──────────────────
    for log in processed:
        try:
            geo = get_ip_info(log["ip"])
            log.update(geo)
        except Exception as e:
            safe_log(f"[GEO] Failed for {log.get('ip', '?')}: {e}")
            log.update({"country": "Unknown", "city": "Unknown",
                        "isp": "Unknown", "lat": 0, "lon": 0})

        logs_store.append(log)
        logs.append({
            "ip":       log["ip"],
            "attempts": log["failed_attempts"],
            "time":     log["timestamp"],
            "risk":     log["threat_level"],
            "score":    log.get("threat_score", 0),
        })
        if len(logs)       > 200: logs.pop(0)
        if len(logs_store) > 200: logs_store.pop(0)

        label = log["threat_level"]
        score = log.get("threat_score", 0)

        # Lambda for Critical / Blocked
        if label in ("Critical", "Blocked"):
            try:
                trigger_lambda_alert(log)
            except Exception as e:
                safe_log(f"[LAMBDA] Skipped due to error: {e}")

        # SNS + S3 for Suspicious / Critical
        if label in ("Suspicious", "Critical"):
            alert_obj = {
                "timestamp":       log["timestamp"],
                "ip":              log["ip"],
                "threat_level":    label,
                "score":           score,
                "location":        f"{log.get('city','?')}, {log.get('country','?')}",
                "failed_attempts": log["failed_attempts"],
            }
            alerts_store.append(alert_obj)
            if len(alerts_store) > 50:
                alerts_store.pop(0)
            try:
                send_alert(alert_obj)
            except Exception as e:
                safe_log(f"[SNS] Error: {e}")
            try:
                store_log_s3(log)
            except Exception as e:
                safe_log(f"[S3] Error: {e}")


# ─── Auth Routes ──────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session["logged_in"] = True
            session["username"]  = username
            return redirect(url_for("monitor"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ─── Pages ────────────────────────────────────────────────
@app.route("/")
def index():
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard_redirect():
    return redirect(url_for("monitor"))

@app.route("/monitor")
@login_required
def monitor():
    return render_template("dashboard.html")

@app.route("/history")
def history_redirect():
    return redirect(url_for("threat_history"))

@app.route("/threat-history")
@login_required
def threat_history():
    return render_template("history.html")

@app.route("/threats")
@login_required
def threats():
    return render_template("threats.html")

@app.route("/blocked")
@login_required
def blocked():
    return render_template("blocked.html")


# ─── API: Logs & Stats ────────────────────────────────────
@app.route("/get-logs")
def get_logs_poll():
    """Primary endpoint — frontend polls every 2 s."""
    return jsonify(logs_store[-50:][::-1])


@app.route("/api/logs")
def get_logs():
    return jsonify(logs_store[-50:][::-1])


@app.route("/api/alerts")
def get_alerts_api():
    return jsonify(alerts_store[-20:][::-1])


@app.route("/api/stats")
def get_stats():
    total      = len(logs_store)
    critical   = sum(1 for l in logs_store if l.get("threat_level") == "Critical")
    suspicious = sum(1 for l in logs_store if l.get("threat_level") == "Suspicious")
    blocked    = sum(1 for l in logs_store if l.get("threat_level") == "Blocked")
    safe       = sum(1 for l in logs_store if l.get("threat_level") == "Safe")
    return jsonify({
        "total": total, "normal": safe,
        "medium_risk": suspicious, "high_risk": critical, "blocked": blocked,
    })


@app.route("/api/recent-threats")
def get_recent_threats():
    return jsonify(recent_threats)


# ─── API: Control ─────────────────────────────────────────
@app.route("/api/control", methods=["POST"])
@login_required
def control_monitor():
    global monitor_active
    action = request.json.get("action")
    if action == "start":
        monitor_active = True
        safe_log("[API] Monitor STARTED by user.")
    elif action == "stop":
        monitor_active = False
        safe_log("[API] Monitor STOPPED by user.")
    return jsonify({"status": "success", "monitor_active": monitor_active})

@app.route("/api/status")
def get_monitor_status():
    return jsonify({"monitor_active": monitor_active})


# ─── API: Blocking & Alerts (public — JS polls these) ─────
@app.route("/blocked-ips")
def get_blocked_ips():
    return jsonify(blocked_ips)


@app.route("/alerts")
def get_alerts_simple():
    """Last 10 High Risk alerts."""
    return jsonify(alerts[-10:][::-1])


@app.route("/api/blocked-ips")
def get_blocked_ips_detail():
    """Full blocked IP history with timestamps."""
    return jsonify(blocked_ips_detail[-50:][::-1])


# ─── Lambda Manual Trigger ────────────────────────────────
def send_log_to_lambda(log_data):
    try:
        r = requests.post(LAMBDA_URL, json=log_data, timeout=5)
        return r.json()
    except Exception as e:
        return {"error": str(e)}


@app.route("/send-log")
def trigger_lambda_route():
    sample = generate_logs(count=1)[0]
    payload = {
        "ip":              sample["ip"],
        "failed_attempts": sample["failed_attempts"],
        "login_time_hour": sample["hour"],
        "timestamp":       sample["timestamp"],
    }
    return jsonify({
        "status":          "Log sent to Lambda",
        "payload_sent":    payload,
        "lambda_response": send_log_to_lambda(payload),
    })


# ─── Chatbot Route ────────────────────────────────────────
@app.route("/chat", methods=["POST"])
@login_required
def chat():
    """Receive user message and return AI response."""
    data = request.json
    user_message = data.get("message", "")
    if not user_message:
        return jsonify({"reply": "No message provided."}), 400
    
    ai_reply = send_message_to_groq(user_message)
    return jsonify({"reply": ai_reply})


# ─── Export Routes ────────────────────────────────────────
@app.route("/export-csv")
@login_required
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["TIMESTAMP", "IP", "ATTEMPTS", "SCORE", "RISK"])
    for entry in logs:
        writer.writerow([
            entry.get("time", ""),
            entry.get("ip", ""),
            entry.get("attempts", ""),
            entry.get("score", 0),
            entry.get("risk", ""),
        ])
    output.seek(0)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=aegiscrypt_logs_{ts}.csv"}
    )


@app.route("/export-pdf")
@login_required
def export_pdf():
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError:
        return "reportlab not installed. Run: pip install reportlab", 500

    buf  = io.BytesIO()
    doc  = SimpleDocTemplate(buf, pagesize=letter,
                             leftMargin=40, rightMargin=40,
                             topMargin=40, bottomMargin=40)
    styles   = getSampleStyleSheet()
    elements = []

    title = Paragraph("<b>Cyber Threat Monitoring & Analysis System — Log Report</b>", styles["Title"])
    generated = Paragraph(
        f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  "
        f"Total entries: {len(logs)}",
        styles["Normal"]
    )
    elements += [title, Spacer(1, 10), generated, Spacer(1, 20)]

    table_data = [["TIMESTAMP", "IP ADDRESS", "SCORE", "RISK LEVEL"]]
    for entry in logs[-200:]:
        table_data.append([
            entry.get("time", ""),
            entry.get("ip", ""),
            str(entry.get("score", 0)),
            entry.get("risk", ""),
        ])

    table = Table(table_data, colWidths=[140, 70, 160, 90])
    style_cmds = [
        ("BACKGROUND",    (0, 0), (-1, 0),  colors.HexColor("#1a1a1a")),
        ("TEXTCOLOR",     (0, 0), (-1, 0),  colors.HexColor("#00FF41")),
        ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0),  10),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.HexColor("#f9f9f9"), colors.white]),
        ("FONTSIZE",      (0, 1), (-1, -1), 8),
        ("GRID",          (0, 0), (-1, -1), 0.4, colors.grey),
        ("ALIGN",         (1, 0), (1, -1),  "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for i, row in enumerate(table_data[1:], start=1):
        risk = row[3]
        if risk == "Critical":
            style_cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#ffe5e5")))
            style_cmds.append(("TEXTCOLOR",  (3, i), (3, i),  colors.red))
        elif risk == "Blocked":
            style_cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#3a0000")))
            style_cmds.append(("TEXTCOLOR",  (0, i), (-1, i), colors.HexColor("#FF4444")))
        elif risk == "Suspicious":
            style_cmds.append(("TEXTCOLOR",  (3, i), (3, i),  colors.HexColor("#ff9f1c")))

    table.setStyle(TableStyle(style_cmds))
    elements.append(table)
    doc.build(elements)
    buf.seek(0)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        buf.getvalue(),
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=aegiscrypt_report_{ts}.pdf"}
    )


# ─── Entry Point ──────────────────────────────────────────
if __name__ == "__main__":
    # Seed one log so the dashboard isn't empty on first load
    try:
        seed = generate_logs(count=1)[0]
        for log, score, label in detect_anomalies([seed]):
            log["threat_score"]  = score
            log["threat_level"]  = label
            log.update({"country": "Seed", "city": "Startup",
                        "isp": "System", "lat": 0, "lon": 0})
            logs_store.append(log)
    except Exception as e:
        safe_log(f"[Seed] Warning: {e}")

    socketio.start_background_task(background_monitor)

    safe_log("\n" + "="*52)
    safe_log("  Cyber Threat Monitoring & Analysis System -- STARTED")
    safe_log("  Login     : http://localhost:5000/login")
    safe_log("  Monitor   : http://localhost:5000/monitor")
    safe_log("  Blocked   : http://localhost:5000/blocked-ips")
    safe_log("  Alerts    : http://localhost:5000/alerts")
    safe_log("="*52 + "\n")

    socketio.run(app, host="0.0.0.0", debug=False, port=5000)
