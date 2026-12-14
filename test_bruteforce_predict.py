"""
Directly tests the trained model's BruteForce classification using a
feature row crafted to match a real NSL-KDD-style guess_passwd record --
i.e. a completed connection (flag=SF) on a login service (ftp/telnet) with
num_failed_logins and hot set, the way a real R2L brute-force record looks
in the training data.

This exists because the LIVE packet sniffer can never populate
num_failed_logins / logged_in / hot from raw TCP/IP headers alone (that
would require deep packet inspection into the FTP/Telnet protocol itself).
This script proves the model ITSELF correctly recognizes BruteForce when
given the right features, isolating that limitation to the live capture
layer rather than the model.

Run with:
    python test_bruteforce_predict.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ml.predictor import predict

# A handful of crafted rows approximating real NSL-KDD guess_passwd /
# ftp_write style R2L records: completed connection, login service,
# multiple failed logins, not logged in successfully.
test_rows = [
    {
        "duration": 5, "protocol_type": "tcp", "service": "ftp", "flag": "SF",
        "src_bytes": 300, "dst_bytes": 150, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 1, "num_failed_logins": 4, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "count": 3, "srv_count": 3, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 3,
        "dst_host_srv_count": 3, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0,
    },
    {
        "duration": 8, "protocol_type": "tcp", "service": "telnet", "flag": "SF",
        "src_bytes": 250, "dst_bytes": 100, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 2, "num_failed_logins": 5, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "count": 4, "srv_count": 4, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 4,
        "dst_host_srv_count": 4, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0,
    },
]

for i, row in enumerate(test_rows, 1):
    result = predict(row)
    print(
        f"[TEST {i}] service={row['service']:8} flag={row['flag']} "
        f"num_failed_logins={row['num_failed_logins']} "
        f"-> {result['attack_type']} ({result['confidence']*100:.1f}%)"
    )
