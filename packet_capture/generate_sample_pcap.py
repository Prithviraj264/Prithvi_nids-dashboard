"""
Generates a small synthetic .pcap file for testing the sniffer/feature
pipeline without needing live network access or a downloaded capture file.

Includes:
    - Some "normal" HTTP-like TCP traffic (full handshake + data + close)
    - A simple port-scan pattern (many SYN packets, no replies, to many
      different ports on one destination — the classic S0-flag signature)

Run with:
    python packet_capture/generate_sample_pcap.py
"""

import os
import sys
import random

from scapy.all import IP, TCP, UDP, wrpcap

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config


def build_normal_traffic(n=40):
    packets = []
    client_ip = "192.168.1.50"
    server_ip = "192.168.1.10"
    for i in range(n):
        sport = random.randint(40000, 60000)
        dport = 80
        packets.append(IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="S", seq=1000))
        packets.append(IP(src=server_ip, dst=client_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001))
        packets.append(IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001))
        packets.append(IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=2001) / ("GET / HTTP/1.1\r\n" * 3))
        packets.append(IP(src=server_ip, dst=client_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=2001, ack=1100) / ("HTTP/1.1 200 OK\r\n" * 5))
        packets.append(IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=1100, ack=2100))
        packets.append(IP(src=server_ip, dst=client_ip) / TCP(sport=dport, dport=sport, flags="FA", seq=2100, ack=1101))
    return packets


def build_port_scan(n_ports=60, attacker_ip=None):
    packets = []
    attacker_ip = attacker_ip or "203.0.113.77"
    target_ip = "192.168.1.10"
    sport = random.randint(40000, 60000)
    for port in range(1, n_ports + 1):
        packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=port, flags="S", seq=random.randint(1000, 9000)))
    return packets


def build_udp_flood(n=30, attacker_ip=None):
    packets = []
    attacker_ip = attacker_ip or "198.51.100.23"
    target_ip = "192.168.1.10"
    for i in range(n):
        packets.append(IP(src=attacker_ip, dst=target_ip) / UDP(sport=random.randint(1024, 65000), dport=53) / b"x" * 50)
    return packets


def build_syn_flood(n=50, attacker_ip=None):
    packets = []
    attacker_ip = attacker_ip or "10.0.0.99"
    target_ip = "192.168.1.10"
    for _ in range(n):
        sport = random.randint(1024, 65000)
        packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=80, flags="S", seq=random.randint(1000, 9000)))
    return packets


def build_bruteforce(attacker_ip=None):
    packets = []
    attacker_ip = attacker_ip or "10.0.0.100"
    target_ip = "192.168.1.10"
    sport = random.randint(1024, 65000)
    dport = 21 # FTP
    
    # Handshake
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="S", seq=1000))
    packets.append(IP(src=target_ip, dst=attacker_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001))
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001))
    
    # 5 failed logins
    for i in range(5):
        packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=1001+i*20, ack=2001) / b"USER admin\r\nPASS wrong\r\n")
        packets.append(IP(src=target_ip, dst=attacker_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=2001, ack=1001+(i+1)*20) / b"530 Login incorrect\r\n")
    
    # Teardown
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=1101, ack=2001))
    return packets


def build_bot(attacker_ip=None):
    packets = []
    attacker_ip = attacker_ip or "10.0.0.101"
    target_ip = "192.168.1.10"
    sport = random.randint(1024, 65000)
    dport = 23 # Telnet
    
    # Handshake
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="S", seq=1000))
    packets.append(IP(src=target_ip, dst=attacker_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001))
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001))
    
    # payload
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=2001) / b"exploit")
    packets.append(IP(src=target_ip, dst=attacker_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=2001, ack=1001) / b"root@kali:~# ")
    
    # Teardown
    packets.append(IP(src=attacker_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=1010, ack=2020))
    return packets


def build_sample_packets():
    all_packets = []
    all_packets += build_normal_traffic(n=15)

    all_packets += build_port_scan(n_ports=40, attacker_ip="203.0.113.77")
    all_packets += build_port_scan(n_ports=30, attacker_ip="45.33.12.5")
    all_packets += build_port_scan(n_ports=20, attacker_ip="91.198.174.2")
    all_packets += build_udp_flood(n=20, attacker_ip="198.51.100.23")
    all_packets += build_udp_flood(n=20, attacker_ip="185.220.101.7")
    all_packets += build_udp_flood(n=20, attacker_ip="198.51.100.23")
    all_packets += build_syn_flood(n=60, attacker_ip="10.0.0.99")
    all_packets += build_bruteforce(attacker_ip="10.0.0.100")
    all_packets += build_bot(attacker_ip="10.0.0.101")

    random.shuffle(all_packets)
    return all_packets


def main():
    all_packets = build_sample_packets()

    out_path = Config.PCAP_REPLAY_FILE
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    wrpcap(out_path, all_packets)
    print(f"Wrote {len(all_packets)} synthetic packets to {out_path}")


if __name__ == "__main__":
    main()