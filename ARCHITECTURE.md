# System Architecture: ML-Powered NIDS Dashboard

The Network Intrusion Detection System (NIDS) Dashboard is a multi-threaded, real-time application designed to ingest raw network traffic, extract statistical flow features, and classify them using an ensemble Machine Learning model (XGBoost + Random Forest), all visualized on a beautiful Flask/SocketIO dashboard.

## High-Level Architecture Diagram

```mermaid
graph TD
    subgraph "Data Ingestion (Background Daemon)"
        S[Scapy Sniffer] -->|Live Interface / PCAP| F[Feature Extractor]
    end

    subgraph "Machine Learning Engine"
        F -->|Statistical Flow Data| M[Predictor (Voting Classifier)]
        M -->|Attack Classification| A[Alert Aggregator]
    end

    subgraph "Flask Backend (Main Thread)"
        A -->|Normal/Threat Events| W[Socket.IO Server]
        W -->|WebSocket Push| UI[Frontend Dashboard]
        A -->|Severity >= Warning| N[Notifier (Webhooks)]
    end

    subgraph "External Integrations"
        N -->|JSON| T[Telegram API]
        N -->|JSON| SL[Slack API]
    end

    %% Styles
    classDef daemon fill:#e3f2fd,stroke:#1565c0,stroke-width:2px;
    classDef ml fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px;
    classDef web fill:#fff3e0,stroke:#e65100,stroke-width:2px;
    
    class S,F daemon;
    class M,A ml;
    class W,UI web;
```

## Component Breakdown

### 1. Packet Sniffer & Flow Extraction
Located in `packet_capture/`, this subsystem runs in an isolated background daemon thread (`start_sniffer_background()`).
- **`PacketSniffer`:** Leverages `scapy` to intercept live traffic or replay PCAP files.
- **`FeatureExtractor`:** Aggregates packets into bidirectional flows (identified by the 5-tuple: `SrcIP, DstIP, SrcPort, DstPort, Protocol`). It computes 75+ statistical features matching the CICIDS2017 / NSL-KDD dataset schemas (e.g., Flow Duration, Fwd Packet Length Max, SYN Flag Count).

### 2. Machine Learning Engine
Located in `ml/`, this module handles the classification of the extracted flows.
- **`VotingClassifier`:** Combines the predictive power of **XGBoost** (tuned via Optuna for high precision) and **Random Forest** (robust against overfitting).
- **`predict()`:** Scales the features using `StandardScaler`, passes them through the model, and decodes the numerical prediction back to string labels (e.g., `DDoS`, `PortScan`, `Normal`).

### 3. Flask & SocketIO Backend
Located in `app.py`, this acts as the central hub.
- Serves the frontend assets (HTML, CSS, JS).
- Uses `Flask-SocketIO` to push asynchronous `packet_event` and `alert_event` payloads to the client without page reloads.
- Manages dynamic state changes (e.g., hot-swapping the active sniffer from Live Mode to PCAP Replay Mode).

### 4. Alerting & Notifications
Located in `utils/notifier.py`.
- Enforces an `ALERT_COOLDOWN_SECONDS` mechanism per IP address to prevent spamming webhooks during high-volume DDoS attacks.
- Dispatches formatted JSON alerts to Telegram and Slack asynchronously.

## Deployment Trade-offs (Docker vs Native)

> [!WARNING]
> **Windows Limitation:** Docker Desktop on Windows runs inside a Linux VM. This VM cannot bind to the host's `\Device\NPF_Loopback` interface via Npcap. 
> Therefore, if you deploy this via Docker on Windows, **Live Sniffing will not work**. You must either deploy natively using Python on Windows, or deploy the Docker container on a native Linux host using `--network host`.
