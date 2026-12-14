import socket
import time

target_ip = "192.168.1.1"
target_port = 23
for i in range(100):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect((target_ip, target_port))
        s.close()
        print(f"Attempt {i+1} connected")
    except Exception as e:
        print(f"Attempt {i+1} failed: {e}")
    time.sleep(0.02)