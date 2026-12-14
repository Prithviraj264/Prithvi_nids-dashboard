"""
Quick standalone test of the packet capture + feature extraction pipeline.
Replays the synthetic sample PCAP and prints each completed flow's
extracted features, so you can visually confirm the pipeline works before
wiring it into the live dashboard (Phase 4).

Run with:
    python packet_capture/test_capture.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config
from packet_capture.sniffer import PacketSniffer


def on_flow(row):
    meta = f"{row['_src_ip']}:{row['_src_port']} -> {row['_dst_ip']}:{row['_dst_port']}"
    print(
        f"[FLOW] {meta:38} proto={row['protocol_type']:4} service={row['service']:10} "
        f"flag={row['flag']:4} bytes={row['src_bytes']+row['dst_bytes']:5} "
        f"count={row['count']:3} srv_count={row['srv_count']:3} "
        f"serror_rate={row['serror_rate']:.2f}"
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