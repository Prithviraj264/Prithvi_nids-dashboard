import time
import requests
from config import Config

# Track cooldowns in memory: (attack_type, src_ip) -> timestamp
_COOLDOWN_CACHE = {}

SEVERITY_LEVELS = {
    "info": 0,
    "medium": 1,
    "high": 2,
    "critical": 3
}

def is_rate_limited(attack_type, src_ip):
    now = time.time()
    key = (attack_type, src_ip)
    last_sent = _COOLDOWN_CACHE.get(key, 0)
    
    if (now - last_sent) < Config.ALERT_COOLDOWN_SECONDS:
        return True
        
    _COOLDOWN_CACHE[key] = now
    return False

def meets_severity(severity):
    min_level = SEVERITY_LEVELS.get(Config.ALERT_MIN_SEVERITY.lower(), 2)
    current_level = SEVERITY_LEVELS.get(severity.lower(), 0)
    return current_level >= min_level

def format_message(payload):
    emoji = "🚨" if payload.get("severity") == "critical" else "⚠️"
    msg = f"{emoji} *NIDS ALERT: {payload.get('attack_type')}* {emoji}\n\n"
    msg += f"*Severity:* {payload.get('severity', '').upper()}\n"
    msg += f"*Source:* `{payload.get('src_ip')}:{payload.get('src_port')}`\n"
    msg += f"*Target:* `{payload.get('dst_ip')}:{payload.get('dst_port')}`\n"
    msg += f"*Service:* `{payload.get('service')}` (proto: `{payload.get('protocol')}`)\n"
    
    confidence = payload.get('confidence')
    if confidence:
        msg += f"*Confidence:* `{confidence * 100:.0f}%`"
    return msg

def send_telegram(msg):
    if not Config.TELEGRAM_BOT_TOKEN or not Config.TELEGRAM_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{Config.TELEGRAM_BOT_TOKEN}/sendMessage"
    data = {
        "chat_id": Config.TELEGRAM_CHAT_ID,
        "text": msg,
        "parse_mode": "Markdown"
    }
    try:
        requests.post(url, json=data, timeout=5)
    except Exception as e:
        print(f"[Notifier] Telegram error: {e}")

def send_slack(msg):
    if not Config.SLACK_WEBHOOK_URL:
        return
    data = {
        "text": msg
    }
    try:
        requests.post(Config.SLACK_WEBHOOK_URL, json=data, timeout=5)
    except Exception as e:
        print(f"[Notifier] Slack error: {e}")

def dispatch_alert(payload):
    """
    Main entrypoint called by app.py when an alert fires.
    """
    attack_type = payload.get("attack_type", "Unknown")
    src_ip = payload.get("src_ip", "0.0.0.0")
    severity = payload.get("severity", "info")
    
    if not meets_severity(severity):
        return
        
    if is_rate_limited(attack_type, src_ip):
        return
        
    msg = format_message(payload)
    
    if Config.TELEGRAM_BOT_TOKEN and Config.TELEGRAM_CHAT_ID:
        # Run in background to avoid blocking the caller (sniffer thread)
        import threading
        threading.Thread(target=send_telegram, args=(msg,), daemon=True).start()
        
    if Config.SLACK_WEBHOOK_URL:
        import threading
        threading.Thread(target=send_slack, args=(msg,), daemon=True).start()
