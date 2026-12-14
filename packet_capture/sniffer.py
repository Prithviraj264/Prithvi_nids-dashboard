"""
PacketSniffer
=============
Wraps Scapy to capture packets either:
    - "live"  : sniff directly off a network interface (requires admin/root
                and a real interface; use only on networks/devices you own
                or have explicit permission to monitor)
    - "pcap"  : replay packets from a .pcap file (no special privileges
                needed, works anywhere, ideal for demos/testing)

Each parsed packet is fed into a FlowTracker. Periodically (and at the end
of a pcap replay), expired/completed connections are flushed and handed to
a callback as feature-row dicts (see feature_extractor.py for the shape).
"""

import time
import threading

from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP, Raw

from packet_capture.feature_extractor import FlowTracker


class PacketSniffer:
    def __init__(self, mode="pcap", interface=None, pcap_file=None, on_flow_ready=None,
                 flush_interval=1.0, loop_pcap=True):
        """
        mode: "live" or "pcap"
        interface: network interface name for live mode (None = scapy default)
        pcap_file: path to .pcap file for pcap mode
        on_flow_ready: callback(feature_row: dict) called whenever a flow closes
        flush_interval: how often (seconds) to check for expired idle flows in live mode
        loop_pcap: if True, replay the pcap file continuously instead of once,
                   so there's always live data regardless of when a browser connects
        """
        self.mode = mode
        self.interface = interface
        self.pcap_file = pcap_file
        self.on_flow_ready = on_flow_ready or (lambda row: None)
        self.flush_interval = flush_interval
        self.loop_pcap = loop_pcap

        self.tracker = FlowTracker()
        self._stop_event = threading.Event()
        self._flush_thread = None

    # ------------------------------------------------------------------
    # Packet -> flow tracker bridge
    # ------------------------------------------------------------------
    def _process_packet(self, pkt):
        try:
            if IP not in pkt:
                return

            ip_layer = pkt[IP]
            src_ip, dst_ip = ip_layer.src, ip_layer.dst
            size = len(pkt)
            is_fragment_error = ip_layer.frag != 0 and ip_layer.flags == 0

            tcp_flags = None
            urgent = False
            src_port = dst_port = None
            protocol = ip_layer.proto  # 6=TCP, 17=UDP, 1=ICMP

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

            self.tracker.handle_packet(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=protocol, size=size,
                tcp_flags=tcp_flags,
                is_fragment_error=is_fragment_error,
                urgent=urgent,
                payload=payload,
            )
        except Exception as e:
            # Never let one malformed packet kill the sniffer thread
            print(f"[sniffer] Skipped malformed packet: {e}")

    def _flush_loop(self):
        while not self._stop_event.is_set():
            for row in self.tracker.flush_expired():
                self.on_flow_ready(row)
            time.sleep(self.flush_interval)

    # ------------------------------------------------------------------
    # Public controls
    # ------------------------------------------------------------------
    def start(self):
        if self.mode == "live":
            self._flush_thread = threading.Thread(target=self._flush_loop, daemon=True)
            self._flush_thread.start()
            print(f"[sniffer] Starting LIVE capture on interface={self.interface or 'default'} ...")
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                stop_filter=lambda p: self._stop_event.is_set(),
                store=False,
            )
        elif self.mode == "pcap":
            if not self.pcap_file:
                raise ValueError("pcap_file must be set when mode='pcap'")
            packets = rdpcap(self.pcap_file)
            replay_count = 0
            while not self._stop_event.is_set():
                replay_count += 1
                print(f"[sniffer] Replaying PCAP file (pass {replay_count}): {self.pcap_file}")
                self.tracker = FlowTracker()  # fresh flow state each pass
                for pkt in packets:
                    if self._stop_event.is_set():
                        break
                    self._process_packet(pkt)
                    time.sleep(0.02)  # paced so the dashboard feels "live", not instant
                for row in self.tracker.flush_expired_force():
                    self.on_flow_ready(row)
                print(f"[sniffer] PCAP replay pass {replay_count} complete ({len(packets)} packets).")
                if not self.loop_pcap:
                    break
                time.sleep(2.0)  # brief pause between loops
        else:
            raise ValueError(f"Unknown sniffer mode: {self.mode}")

    def stop(self):
        self._stop_event.set()
