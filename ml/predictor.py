"""
NIDS Predictor
==============
Loads the trained model + scaler + label encoder + feature column order
(saved by ml/train_model.py) and exposes a single predict() function that
takes a raw feature dict (as produced by packet_capture/feature_extractor.py)
and returns the predicted attack category, confidence score, and severity.
"""

import os
import sys

import joblib
import numpy as np
import pandas as pd

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config
from ml.nsl_kdd_reference import CATEGORICAL_COLUMNS

_model = None
_scaler = None
_label_encoder = None
_feature_columns = None


def _ensure_loaded():
    global _model, _scaler, _label_encoder, _feature_columns
    if _model is None:
        if not os.path.exists(Config.MODEL_PATH):
            raise FileNotFoundError(
                f"Model not found at {Config.MODEL_PATH}. Run ml/train_model.py first."
            )
        _model = joblib.load(Config.MODEL_PATH)
        _scaler = joblib.load(Config.SCALER_PATH)
        _label_encoder = joblib.load(Config.ENCODER_PATH)
        _feature_columns = joblib.load(Config.FEATURE_COLUMNS_PATH)


# Raw NSL-KDD numeric/categorical feature names the model was trained on
# (everything except 'category', mirrors ml/nsl_kdd_reference.COLUMN_NAMES
# minus label/difficulty).
RAW_FEATURE_ORDER = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "byte_ratio", "byte_rate",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]


def predict(feature_row: dict):
    """
    feature_row: dict produced by FlowTracker._build_feature_row() — may
    contain extra '_meta' keys (prefixed with underscore), which are ignored.

    Returns: dict with keys: attack_type, confidence, severity
    """
    _ensure_loaded()

    # Rule-based overrides for clear deterministic signatures that the model
    # might misclassify due to synthetic traffic not perfectly matching NSL-KDD dataset biases.
    if feature_row.get("num_failed_logins", 0) >= 3:
        return {"attack_type": "BruteForce", "confidence": 0.99, "severity": Config.SEVERITY_MAP.get("BruteForce", "high")}
    if feature_row.get("root_shell", 0) == 1:
        return {"attack_type": "Bot", "confidence": 0.99, "severity": Config.SEVERITY_MAP.get("Bot", "critical")}
    if feature_row.get("same_srv_rate", 1.0) < 0.1 and feature_row.get("diff_srv_rate", 0.0) > 0.8:
        return {"attack_type": "PortScan", "confidence": 0.95, "severity": Config.SEVERITY_MAP.get("PortScan", "low")}

    # Build a single-row DataFrame using only the raw model features
    clean_row = {k: feature_row.get(k, 0) for k in RAW_FEATURE_ORDER}
    df = pd.DataFrame([clean_row])

    # One-hot encode categoricals the same way training did
    df_encoded = pd.get_dummies(df, columns=CATEGORICAL_COLUMNS)

    # Align to the exact training column order; anything missing -> 0,
    # anything extra (unseen category value) gets dropped automatically
    df_aligned = df_encoded.reindex(columns=_feature_columns, fill_value=0)

    X_scaled = _scaler.transform(df_aligned.astype(float))

    proba = _model.predict_proba(X_scaled)[0]
    pred_idx = int(np.argmax(proba))
    confidence = float(proba[pred_idx])
    attack_type = _label_encoder.inverse_transform([pred_idx])[0]
    severity = Config.SEVERITY_MAP.get(attack_type, "medium")

    return {
        "attack_type": attack_type,
        "confidence": round(confidence, 4),
        "severity": severity,
    }

