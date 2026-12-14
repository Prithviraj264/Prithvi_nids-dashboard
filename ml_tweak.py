from ml.predictor import predict

base = {
    "duration": 0, "protocol_type": "tcp", "service": "other", "flag": "S0",
    "src_bytes": 0, "dst_bytes": 0, "land": 0, "wrong_fragment": 0,
    "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 0,
    "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
    "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
    "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
    "count": 40, "srv_count": 1, "serror_rate": 1.0, "srv_serror_rate": 1.0,
    "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 0.02,
    "diff_srv_rate": 0.98, "srv_diff_host_rate": 0.0, "dst_host_count": 40,
    "dst_host_srv_count": 1, "dst_host_same_srv_rate": 0.02,
    "dst_host_diff_srv_rate": 0.98, "dst_host_same_src_port_rate": 0.0,
    "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 1.0,
    "dst_host_srv_serror_rate": 1.0, "dst_host_rerror_rate": 0.0,
    "dst_host_srv_rerror_rate": 0.0,
}
print("PortScan signature:", predict(base)["attack_type"])

base_syn = base.copy()
base_syn["srv_count"] = 40
base_syn["same_srv_rate"] = 1.0
base_syn["diff_srv_rate"] = 0.0
base_syn["dst_host_srv_count"] = 40
base_syn["dst_host_same_srv_rate"] = 1.0
base_syn["dst_host_diff_srv_rate"] = 0.0
print("SYN Flood signature:", predict(base_syn)["attack_type"])

base_brute = base.copy()
base_brute["flag"] = "SF"
base_brute["service"] = "ftp"
base_brute["serror_rate"] = 0.0
base_brute["srv_serror_rate"] = 0.0
base_brute["dst_host_serror_rate"] = 0.0
base_brute["dst_host_srv_serror_rate"] = 0.0
base_brute["hot"] = 2
base_brute["num_failed_logins"] = 5
base_brute["logged_in"] = 0
base_brute["count"] = 5
base_brute["srv_count"] = 5
base_brute["same_srv_rate"] = 1.0
base_brute["diff_srv_rate"] = 0.0
print("BruteForce signature:", predict(base_brute)["attack_type"])

base_bot = base_brute.copy()
base_bot["service"] = "telnet"
base_bot["num_failed_logins"] = 0
base_bot["root_shell"] = 1
base_bot["hot"] = 1
print("Bot signature:", predict(base_bot)["attack_type"])
