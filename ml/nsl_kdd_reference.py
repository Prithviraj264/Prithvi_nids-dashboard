"""
NSL-KDD dataset reference: column names and attack-label mapping.

The raw KDDTrain+.txt / KDDTest+.txt files have NO header row, so we define
the 41 feature columns + 1 label column here, in the official NSL-KDD order.

We also map the ~39 fine-grained attack labels found in NSL-KDD into the
6 categories this project's dashboard is built around:
    Normal, DDoS, PortScan, BruteForce, Bot, Suspicious

NSL-KDD's original 4 attack families are: DoS, Probe, R2L, U2R.
We re-bucket them as follows (this is a reasonable, documented mapping —
not the only valid one, but consistent and explainable):

    DoS attacks (flooding)              -> DDoS
    Probe attacks (scanning/recon)       -> PortScan
    R2L attacks (remote-to-local, login) -> BruteForce
    U2R attacks (privilege escalation)   -> Bot
    Anything unmapped / rare             -> Suspicious
    normal                                -> Normal
"""

COLUMN_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty"
]

# Categorical columns that need one-hot encoding
CATEGORICAL_COLUMNS = ["protocol_type", "service", "flag"]

# Fine-grained NSL-KDD label -> our 6 project categories
ATTACK_CATEGORY_MAP = {
    "normal": "Normal",

    # DoS family -> DDoS
    "back": "DDoS", "land": "DDoS", "neptune": "DDoS", "pod": "DDoS",
    "smurf": "DDoS", "teardrop": "DDoS", "apache2": "DDoS", "udpstorm": "DDoS",
    "processtable": "DDoS", "mailbomb": "DDoS", "worm": "DDoS",

    # Probe family -> PortScan
    "ipsweep": "PortScan", "nmap": "PortScan", "portsweep": "PortScan",
    "satan": "PortScan", "mscan": "PortScan", "saint": "PortScan",

    # R2L family -> BruteForce
    "ftp_write": "BruteForce", "guess_passwd": "BruteForce", "imap": "BruteForce",
    "multihop": "BruteForce", "phf": "BruteForce", "spy": "BruteForce",
    "warezclient": "BruteForce", "warezmaster": "BruteForce", "xlock": "BruteForce",
    "xsnoop": "BruteForce", "snmpguess": "BruteForce", "snmpgetattack": "BruteForce",
    "httptunnel": "BruteForce", "sendmail": "BruteForce", "named": "BruteForce",

    # U2R family -> Bot
    "buffer_overflow": "Bot", "loadmodule": "Bot", "perl": "Bot",
    "rootkit": "Bot", "ps": "Bot", "sqlattack": "Bot", "xterm": "Bot",
}


def map_label_to_category(raw_label: str) -> str:
    """Map a raw NSL-KDD label (e.g. 'neptune.') to one of our 6 categories."""
    cleaned = raw_label.strip().rstrip(".").lower()
    return ATTACK_CATEGORY_MAP.get(cleaned, "Suspicious")
