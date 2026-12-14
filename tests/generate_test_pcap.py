from scapy.all import IP, TCP, UDP, wrpcap

pkts = [
    IP(src="192.168.1.100", dst="192.168.1.7")/TCP(sport=12345, dport=80, flags="S"),
    IP(src="192.168.1.100", dst="192.168.1.7")/TCP(sport=12345, dport=80, flags="PA")/b"GET / HTTP/1.1\r\n",
    IP(src="192.168.1.100", dst="192.168.1.7")/TCP(sport=12345, dport=80, flags="FA"),
    IP(src="10.0.0.5", dst="192.168.1.7")/UDP(sport=53, dport=5353)/b"DNS query",
]

wrpcap("tests/sample_upload.pcap", pkts)
print("Created tests/sample_upload.pcap")
