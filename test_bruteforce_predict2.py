"""
Refined direct-prediction test for BruteForce classification.
Feature values are pushed closer to typical NSL-KDD guess_passwd /
R2L-style records (more failed logins, higher 'hot' count, slightly
longer duration, small byte counts) to get a clearer, higher-confidence
result than the first pass.

Run with:
    python test_bruteforce_predict2.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ml.predictor import predict

test_rows = [
    {
        "duration": 12, "protocol_type": "tcp", "service": "ftp", "flag": "SF",
        "src_bytes": 120, "dst_bytes": 60, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 3, "num_failed_logins": 6, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 1,
        "count": 6, "srv_count": 6, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 6,
        "dst_host_srv_count": 6, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0,
    },
    {
        "duration": 15, "protocol_type": "tcp", "service": "telnet", "flag": "SF",
        "src_bytes": 100, "dst_bytes": 50, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 4, "num_failed_logins": 8, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 1,
        "count": 8, "srv_count": 8, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 8,
        "dst_host_srv_count": 8, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0,
    },
    {
        "duration": 20, "protocol_type": "tcp", "service": "ftp", "flag": "SF",
        "src_bytes": 90, "dst_bytes": 40, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 5, "num_failed_logins": 10, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 1,
        "count": 10, "srv_count": 10, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 10,
        "dst_host_srv_count": 10, "dst_host_same_srv_rate": 1.0,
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
        f"num_failed_logins={row['num_failed_logins']:2} hot={row['hot']} "
        f"-> {result['attack_type']} ({result['confidence']*100:.1f}%)"
    )
