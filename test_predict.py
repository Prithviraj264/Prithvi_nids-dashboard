"""
Standalone test: replays the synthetic sample PCAP through the real
feature extraction pipeline AND the trained model's predict() function,
so you can see the actual classification (not just raw features) for
every flow -- normal traffic, the port-scan pattern, and the UDP flood.

Place this file in your project root (same folder as app.py), then run:
    python test_predict.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from config import Config
from packet_capture.sniffer import PacketSniffer
from ml.predictor import predict


def on_flow(row):
    result = predict(row)
    meta = f"{row['_src_ip']}:{row['_src_port']} -> {row['_dst_ip']}:{row['_dst_port']}"
    print(
        f"[PREDICT] {meta:38} service={row['service']:10} flag={row['flag']:4} "
        f"-> {result['attack_type']:10} ({result['confidence']*100:.1f}%)"
    )


def main():
    pcap_path = Config.PCAP_REPLAY_FILE
    if not os.path.exists(pcap_path):
        print(f"Sample PCAP not found at {pcap_path}.")
        print("Run: python packet_capture/generate_sample_pcap.py")
        return

    sniffer = PacketSniffer(mode="pcap", pcap_file=pcap_path, on_flow_ready=on_flow, loop_pcap=False)
    sniffer.start()


if __name__ == "__main__":
    main()
