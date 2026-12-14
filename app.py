"""
NIDS Dashboard - main Flask application.

Phase 1 scope:
    - App factory + SocketIO init
    - Login / logout / session management (Flask-Login)
    - Basic rate limiting on the login endpoint
    - Protected dashboard route (placeholder template, wired up in Phase 5)

Run with:
    python app.py
"""

import time
import os
import threading
from collections import defaultdict, deque

from flask import Flask, render_template, redirect, url_for, request, flash, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.utils import secure_filename
from flask_socketio import SocketIO, disconnect
import ipaddress

from config import Config
from utils.auth import User
from utils.logger import log_packet, log_alert
from utils.notifier import dispatch_alert
from packet_capture.sniffer import PacketSniffer
from ml.predictor import predict



# ---------------------------------------------------------------------------
# App + extensions
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.config.from_object(Config)

socketio = SocketIO(app, async_mode=Config.SOCKETIO_ASYNC_MODE, cors_allowed_origins="*")

@socketio.on('connect')
def handle_connect():
    if not current_user.is_authenticated:
        disconnect()
        return False

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access the dashboard."

# ---------------------------------------------------------------------------
# Capture Mode Controls
# ---------------------------------------------------------------------------
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

@app.route("/api/upload_pcap", methods=["POST"])
@login_required
def upload_pcap():
    if "pcap_file" not in request.files:
        return jsonify({"error": "No file part"}), 400
        
    file = request.files["pcap_file"]
    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400
        
    loop_pcap = request.form.get("loop", "false").lower() == "true"
        
    if file and file.filename.endswith(".pcap"):
        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        file.save(filepath)
        
        global _sniffer_instance
        if _sniffer_instance:
            _sniffer_instance.stop()
            
        Config.CAPTURE_MODE = "pcap"
        Config.PCAP_REPLAY_FILE = filepath
        
        # We need to pass the loop_pcap preference to the sniffer.
        # Let's temporarily store it on Config to pass it to start_sniffer_background.
        Config._TEMP_LOOP_PCAP = loop_pcap
        
        start_sniffer_background()
        return jsonify({"success": True, "message": f"Switched to PCAP: {filename}", "looping": loop_pcap})
        
    return jsonify({"error": "Invalid file type. Must be .pcap"}), 400

@app.route("/api/set_live_mode", methods=["POST"])
@login_required
def set_live_mode():
    global _sniffer_instance
    if _sniffer_instance:
        _sniffer_instance.stop()
        
    Config.CAPTURE_MODE = "live"
    # Reset loop flag
    if hasattr(Config, "_TEMP_LOOP_PCAP"):
        delattr(Config, "_TEMP_LOOP_PCAP")
        
    start_sniffer_background()
    return jsonify({"success": True, "message": "Switched to Live Capture (Loopback)"})


@login_manager.user_loader
def load_user(user_id):
    return User.get_by_id(user_id)


# ---------------------------------------------------------------------------
# Generalized In-Memory Rate Limiter
# Production systems would use Flask-Limiter + redis; this is dependency-light
# and sufficient for a single-instance demo deployment.
# ---------------------------------------------------------------------------
RATE_LIMITS = defaultdict(lambda: defaultdict(deque))


def is_rate_limited(ip, action="login", max_attempts=5, window_seconds=60):
    now = time.time()
    attempts = RATE_LIMITS[action][ip]
    while attempts and now - attempts[0] > window_seconds:
        attempts.popleft()
    return len(attempts) >= max_attempts


def record_attempt(ip, action="login"):
    RATE_LIMITS[action][ip].append(time.time())


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        client_ip = request.remote_addr
        if is_rate_limited(client_ip, action="login", max_attempts=5):
            flash("Too many login attempts. Try again in a minute.", "danger")
            return render_template("login.html")

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        user = User.get_by_username(username)
        record_attempt(client_ip, action="login")

        if user and user.verify_password(password):
            login_user(user, remember=remember)
            return redirect(url_for("dashboard"))

        attempts_left = max(0, 5 - len(RATE_LIMITS["login"][client_ip]))
        flash(f"Invalid username or password. {attempts_left} attempt(s) remaining before temporary lockout.", "danger")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Main dashboard route (placeholder until Phase 5 frontend is wired in)
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)


@app.route("/api/health")
def health_check():
    return jsonify({"status": "ok", "service": "nids-dashboard"})


@app.route("/api/recent_alerts")
@login_required
def recent_alerts():
    from utils.db import query
    rows = query(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT 50"
    )
    return jsonify([dict(r) for r in rows])


@app.route("/api/recent_packets")
@login_required
def recent_packets():
    from utils.db import query
    rows = query(
        "SELECT * FROM packets ORDER BY id DESC LIMIT 100"
    )
    return jsonify([dict(r) for r in rows])


@app.route("/api/system_health")
@login_required
def system_health():
    import psutil
    return jsonify({
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "ram_percent": psutil.virtual_memory().percent,
        "ram_used_gb": round(psutil.virtual_memory().used / (1024 ** 3), 2),
        "ram_total_gb": round(psutil.virtual_memory().total / (1024 ** 3), 2),
        "disk_percent": psutil.disk_usage("/").percent if os.name != "nt" else psutil.disk_usage("C:\\").percent,
        "net_sent_mb": round(psutil.net_io_counters().bytes_sent / (1024 ** 2), 2),
        "net_recv_mb": round(psutil.net_io_counters().bytes_recv / (1024 ** 2), 2),
        "sniffer_mode": Config.CAPTURE_MODE,
    })


@app.route("/api/change_password", methods=["POST"])
@login_required
def change_password():
    from werkzeug.security import generate_password_hash, check_password_hash
    from utils.db import execute, query
    
    client_ip = request.remote_addr
    if is_rate_limited(client_ip, action="change_pwd", max_attempts=3, window_seconds=300):
        return jsonify({"success": False, "message": "Too many attempts. Please try again later."}), 429
    
    record_attempt(client_ip, action="change_pwd")

    data = request.get_json(force=True)
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")

    row = query("SELECT * FROM users WHERE id = ?", (current_user.id,), fetch="one")
    if not row or not check_password_hash(row["password_hash"], current_password):
        return jsonify({"success": False, "message": "Current password is incorrect."}), 400

    if len(new_password) < 6:
        return jsonify({"success": False, "message": "New password must be at least 6 characters."}), 400

    execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), current_user.id),
    )
    return jsonify({"success": True, "message": "Password updated successfully."})


@app.route("/api/blacklist", methods=["GET", "POST"])
@login_required
def blacklist():
    from utils.db import query, execute
    
    client_ip = request.remote_addr
    if is_rate_limited(client_ip, action="blacklist", max_attempts=20, window_seconds=60):
        return jsonify({"success": False, "message": "Too many requests. Please slow down."}), 429

    if request.method == "POST":
        record_attempt(client_ip, action="blacklist")
        data = request.get_json(force=True)
        ip = data.get("ip_address", "").strip()
        reason = data.get("reason", "Manually blacklisted")
        
        if not ip:
            return jsonify({"success": False, "message": "IP address required."}), 400
            
        try:
            # Validate IP format
            ipaddress.ip_address(ip)
        except ValueError:
            return jsonify({"success": False, "message": "Invalid IP address format."}), 400
            
        try:
            execute(
                "INSERT INTO blacklist (ip_address, reason) VALUES (?, ?)",
                (ip, reason),
            )
            return jsonify({"success": True})
        except Exception as e:
            return jsonify({"success": False, "message": str(e)}), 400

    rows = query("SELECT * FROM blacklist ORDER BY id DESC")
    return jsonify([dict(r) for r in rows])


@app.route("/api/blacklist/<int:entry_id>", methods=["DELETE"])
@login_required
def remove_blacklist(entry_id):
    from utils.db import execute
    execute("DELETE FROM blacklist WHERE id = ?", (entry_id,))
    return jsonify({"success": True})


# ---------------------------------------------------------------------------
# Live detection pipeline: sniffer -> ML predictor -> DB log -> SocketIO push
# ---------------------------------------------------------------------------
def on_flow_detected(feature_row):
    """Called by the sniffer for every completed flow. Runs inference,
    logs to the database, and pushes the result to all connected dashboards."""
    try:
        result = predict(feature_row)
    except Exception as e:
        print(f"[predict] Error scoring flow: {e}")
        return

    log_packet(feature_row, result)

    payload = {
        "src_ip": feature_row.get("_src_ip"),
        "dst_ip": feature_row.get("_dst_ip"),
        "src_port": feature_row.get("_src_port"),
        "dst_port": feature_row.get("_dst_port"),
        "protocol": feature_row.get("protocol_type"),
        "service": feature_row.get("service"),
        "flag": feature_row.get("flag"),
        "attack_type": result["attack_type"],
        "confidence": result["confidence"],
        "severity": result["severity"],
    }

    # Always push the live packet event (for the traffic table / graphs)
    socketio.emit("packet_event", payload)

    # If it's an actual attack (not Normal), log + push a dedicated alert event
    if result["attack_type"] != "Normal":
        log_alert(feature_row, result)
        socketio.emit("alert_event", payload)
        dispatch_alert(payload)


_sniffer_instance = None


def start_sniffer_background():
    """Starts the packet sniffer in a daemon thread so it doesn't block Flask."""
    global _sniffer_instance

    def run():
        global _sniffer_instance
        loop_pcap = getattr(Config, "_TEMP_LOOP_PCAP", True)
        
        _sniffer_instance = PacketSniffer(
            mode=Config.CAPTURE_MODE,
            interface=Config.NETWORK_INTERFACE,
            pcap_file=Config.PCAP_REPLAY_FILE,
            on_flow_ready=on_flow_detected,
            loop_pcap=loop_pcap
        )
        try:
            _sniffer_instance.start()
            if Config.CAPTURE_MODE == "pcap" and not loop_pcap:
                socketio.emit("system_status", {"status": "Analysis Complete", "code": "pcap_finished"})
                print("[app] PCAP analysis complete.")
        except Exception as e:
            print(f"[sniffer] Failed to start: {e}")

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    print(f"[app] Sniffer started in background thread (mode={Config.CAPTURE_MODE})")


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # In debug mode, Flask's reloader spawns a child process; only that
    # child actually serves requests (WERKZEUG_RUN_MAIN is set on it).
    # This guard prevents the sniffer from being started twice.
    if not Config.DEBUG or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        start_sniffer_background()
    socketio.run(app, host="0.0.0.0", port=5000, debug=Config.DEBUG, allow_unsafe_werkzeug=True)
