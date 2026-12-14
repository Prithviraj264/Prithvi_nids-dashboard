import os
import sys
from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw
from packet_capture.feature_extractor import FlowTracker
from ml.predictor import predict

pcap = rdpcap("dataset/sample_traffic.pcap")
tracker = FlowTracker()

for pkt in pcap:
    if IP not in pkt: continue
    ip_layer = pkt[IP]
    src_ip, dst_ip = ip_layer.src, ip_layer.dst
    size = len(pkt)
    is_fragment_error = ip_layer.frag != 0 and ip_layer.flags == 0
    tcp_flags = None
    urgent = False
    src_port = dst_port = None
    protocol = ip_layer.proto

    if TCP in pkt:
        tcp_layer = pkt[TCP]
        src_port, dst_port = tcp_layer.sport, tcp_layer.dport
        tcp_flags = str(tcp_layer.flags)
        urgent = "U" in tcp_flags
    elif UDP in pkt:
        udp_layer = pkt[UDP]
        src_port, dst_port = udp_layer.sport, udp_layer.dport
    elif ICMP in pkt:
        src_port, dst_port = 0, 0

    payload = b""
    if Raw in pkt:
        payload = pkt[Raw].load

    tracker.handle_packet(
        src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
        protocol=protocol, size=size, tcp_flags=tcp_flags,
        is_fragment_error=is_fragment_error, urgent=urgent, payload=payload
    )

for row in tracker.flush_expired_force():
    res = predict(row)
    print(f"[{res['attack_type']:10}] conf={res['confidence']:.2f} {row['_src_ip']}:{row['_src_port']} -> {row['_dst_ip']}:{row['_dst_port']} (serv={row['service']}, flag={row['flag']}, failed={row['num_failed_logins']}, root={row['root_shell']}, same_srv_rate={row['same_srv_rate']})")
