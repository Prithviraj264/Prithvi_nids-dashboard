"""
Central configuration for the NIDS Dashboard.
Keep all tunable constants here so app.py / modules stay clean.
"""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Config:
    # --- Flask ---
    SECRET_KEY = os.environ.get("NIDS_SECRET_KEY", "dev-secret-change-this-in-production")
    DEBUG = True

    # --- Database ---
    DATABASE_PATH = "C:\\nids_data\\nids.db"

    # --- ML Model ---
    MODEL_PATH = os.path.join(BASE_DIR, "model", "nids_model.joblib")
    SCALER_PATH = os.path.join(BASE_DIR, "model", "scaler.joblib")
    ENCODER_PATH = os.path.join(BASE_DIR, "model", "label_encoder.joblib")
    FEATURE_COLUMNS_PATH = os.path.join(BASE_DIR, "model", "feature_columns.joblib")

    # --- Dataset ---
    DATASET_DIR = os.path.join(BASE_DIR, "dataset")

    # --- Packet Capture ---
    CAPTURE_MODE = os.environ.get("NIDS_CAPTURE_MODE", "pcap")
    PCAP_REPLAY_FILE = os.path.join(BASE_DIR, "dataset", "sample_traffic.pcap")
    NETWORK_INTERFACE = os.environ.get("NIDS_INTERFACE", r"\Device\NPF_{A9BF2D42-028B-4647-AA48-6ECA2F6F9096}")

    # --- Logging ---
    LOG_DIR = os.path.join(BASE_DIR, "logs")
    REPORTS_DIR = os.path.join(BASE_DIR, "reports")

    # --- Severity mapping for attack classes ---
    SEVERITY_MAP = {
        "Normal": "info",
        "DDoS": "critical",
        "PortScan": "high",
        "BruteForce": "high",
        "Bot": "critical",
        "Suspicious": "medium",
    }

    # --- Socket.IO ---
    # "threading" mode is more reliable than eventlet when a background
    # thread does CPU-bound work (like ML inference) before emitting —
    # eventlet's cooperative scheduler can stall on that kind of blocking
    # work, causing dropped/reconnecting websocket connections.
    SOCKETIO_ASYNC_MODE = "threading"
    
    # --- Notifications / Alerting ---
    TELEGRAM_BOT_TOKEN = os.environ.get("NIDS_TELEGRAM_TOKEN", "")
    TELEGRAM_CHAT_ID = os.environ.get("NIDS_TELEGRAM_CHAT_ID", "")
    SLACK_WEBHOOK_URL = os.environ.get("NIDS_SLACK_WEBHOOK", "http://127.0.0.1:8080/webhook")
    
    # Cooldown (seconds) before sending another alert for the same (attack_type, src_ip)
    ALERT_COOLDOWN_SECONDS = 60
    # Minimum severity to trigger an external notification (e.g. 'high' means no 'medium'/'info' alerts)
    ALERT_MIN_SEVERITY = "high"

