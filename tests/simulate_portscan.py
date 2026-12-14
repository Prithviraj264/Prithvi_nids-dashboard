import socket
import threading
import time
import sys

def scan_port(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1) # short timeout to move fast
        s.connect((ip, port))
        s.close()
    except Exception:
        pass

def simulate_portscan(target_ip):
    print(f"[*] Starting aggressive port scan against {target_ip}...")
    threads = []
    # Scan first 1000 ports
    for port in range(1, 1001):
        t = threading.Thread(target=scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()
        
        # Batching to prevent Windows from running out of ephemeral ports instantly
        if port % 100 == 0:
            time.sleep(0.1)
            
    for t in threads:
        t.join()
    print("[+] Port scan complete!")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python simulate_portscan.py <YOUR_LOCAL_IP>")
        print("Example: python simulate_portscan.py 192.168.1.100")
        sys.exit(1)
    simulate_portscan(sys.argv[1])
