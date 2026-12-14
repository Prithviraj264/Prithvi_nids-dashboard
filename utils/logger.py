"""
Logging helpers — write detected flows and alerts into SQLite.
"""

from utils.db import execute


def log_packet(feature_row, prediction):
    """Insert one detected flow into the 'packets' table."""
    status = "normal" if prediction["attack_type"] == "Normal" else "anomaly"
    return execute(
        """
        INSERT INTO packets
            (src_ip, dst_ip, src_port, dst_port, protocol, packet_size,
             flags, status, prediction, confidence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            feature_row.get("_src_ip"),
            feature_row.get("_dst_ip"),
            feature_row.get("_src_port"),
            feature_row.get("_dst_port"),
            feature_row.get("protocol_type"),
            feature_row.get("src_bytes", 0) + feature_row.get("dst_bytes", 0),
            feature_row.get("flag"),
            status,
            prediction["attack_type"],
            prediction["confidence"],
        ),
    )


def log_alert(feature_row, prediction):
    """Insert a record into the 'alerts' table for any non-Normal detection."""
    description = (
        f"{prediction['attack_type']} detected from "
        f"{feature_row.get('_src_ip')} targeting {feature_row.get('_dst_ip')} "
        f"(service: {feature_row.get('service')}, flag: {feature_row.get('flag')})"
    )
    return execute(
        """
        INSERT INTO alerts
            (attack_type, src_ip, dst_ip, severity, confidence, description)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            prediction["attack_type"],
            feature_row.get("_src_ip"),
            feature_row.get("_dst_ip"),
            prediction["severity"],
            prediction["confidence"],
            description,
        ),
    )
