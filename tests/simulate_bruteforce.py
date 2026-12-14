import socket
import time
import sys

def simulate_bruteforce(target_ip, target_port=5000):
    print(f"[*] Starting BruteForce simulation against {target_ip}:{target_port}...")
    
    # Send 150 rapid connection attempts
    for i in range(1, 151):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect((target_ip, target_port))
            
            # Send a dummy payload. 
            # Our NIDS feature_extractor has a rule checking for 'Login incorrect' in the packet payload
            # Sending it in the request ensures Scapy captures it and sets num_failed_logins.
            payload = b"POST /login HTTP/1.1\r\nHost: " + target_ip.encode() + b"\r\n\r\nusername=admin&password=wrongpass Login incorrect"
            s.sendall(payload)
            s.close()
            
            if i % 25 == 0:
                print(f"  Sent {i} brute-force attempts...")
                
            time.sleep(0.02) # Rapid succession
        except Exception:
            pass
            
    print("[+] BruteForce simulation complete!")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python simulate_bruteforce.py <YOUR_LOCAL_IP>")
        print("Example: python simulate_bruteforce.py 192.168.1.100")
        sys.exit(1)
    simulate_bruteforce(sys.argv[1])
