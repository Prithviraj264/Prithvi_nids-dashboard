# ML-Powered NIDS Dashboard

A real-time Network Intrusion Detection System (NIDS) powered by a Machine Learning Voting Classifier (XGBoost + Random Forest), packaged in a beautiful, responsive, real-time Flask dashboard.

![Dashboard Preview](docs/screenshots/dashboard_preview.png)

## 📸 Screenshots

| Live Traffic Overview | Threat Analytics | Geo-IP Map |
|:---:|:---:|:---:|
| ![Live Traffic](docs/screenshots/live_traffic.png) | ![Analytics](docs/screenshots/analytics.png) | ![Geo-IP Map](docs/screenshots/geomap.png) |
| *Real-time packet parsing & classification* | *D3.js Heatmaps and Protocol Distribution* | *Live attack origin visualization* |

## Core Features

- **Real-Time Live Sniffing:** Deep packet inspection and bidirectional flow extraction using `scapy`.
- **High-Precision ML Engine:** Utilizes an Optuna-tuned XGBoost & Random Forest ensemble model to classify flows into `Normal`, `DDoS`, `PortScan`, `BruteForce`, etc.
- **Beautiful UI:** Glassmorphism UI with dark/light modes, live real-world Geomap attack plotting, radar scanners, and D3.js heatmap analytics.
- **Webhook Alerting:** Instant Telegram & Slack notifications for critical threats, featuring built-in rate-limiting and cooldowns.
- **Executive Reporting:** Generate on-the-fly, high-resolution PDF Executive Analytics reports directly from the dashboard.
- **PCAP Support:** Upload historical `.pcap` files via the dashboard to replay and analyze past traffic instantly.

## 🚀 Quick Start (Windows Native - Recommended)

Because Docker on Windows runs inside a Linux virtual machine, it cannot natively bind to Windows loopback interfaces. For live sniffing on Windows, **native execution is highly recommended**.

### 1. Prerequisites
- **Python 3.10+**
- **Npcap:** Must be installed on Windows for Scapy to capture packets (ensure "Install Npcap in WinPcap API-compatible Mode" is selected).

### 2. Installation

Clone the repository and set up your virtual environment:

```powershell
# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Setup Configuration
Edit `config.py` to match your environment. 
- Ensure `NETWORK_INTERFACE` is set correctly. (e.g., `\\Device\\NPF_Loopback` for local testing on Windows).
- (Optional) Set your webhook tokens in your terminal:
```powershell
$env:NIDS_TELEGRAM_TOKEN="your_token"
$env:NIDS_TELEGRAM_CHAT_ID="your_chat_id"
```

### 4. Run the Dashboard
```powershell
python app.py
```
Visit `http://localhost:5000` in your browser. Default login is usually configured in your `utils/auth.py` or database.

---

## 🐳 Docker Deployment (Linux Servers Only)

If you are deploying this on a native **Linux server** (Ubuntu, Debian, etc.), you can use Docker. 

> **WARNING:** Do not use Docker for Live Sniffing on Windows/macOS, as the container will not have access to the host machine's network interfaces. 

```bash
docker-compose up --build -d
```

---

## 🧪 Testing the Engine

We have included scripts to simulate malicious traffic on your loopback interface. While `app.py` is running, open a **new terminal**, activate the virtual environment, and run:

```powershell
# Simulate a SYN flood / Port Scan
python tests/simulate_portscan.py 192.168.1.7

# Simulate a DDoS attack
python tests/simulate_ddos.py 192.168.1.7
```

Watch the dashboard light up in real-time as the ML engine detects and categorizes the threats!

---
## Architecture
Please refer to [ARCHITECTURE.md](ARCHITECTURE.md) for a deep dive into the threading model, Socket.IO architecture, and the machine learning pipeline.
