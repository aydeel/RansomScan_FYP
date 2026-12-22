"""
blast_wifi.py — Wi-Fi exfiltration simulator for RansomScan demo
Sends 10 MB of high-entropy random data over the Host's Wi-Fi adapter
to a target device on the same Wi-Fi LAN (phone / VM bridged to Wi-Fi / second PC).
Run as Administrator. app9.py must be monitoring the Wi-Fi adapter.
"""

import socket
import os
import time
import random

# ───────────────────────── CONFIG ─────────────────────────
# Set this to the Wi-Fi IP of the receiver (phone app / bridged VM / second PC).
TARGET_IP   = "192.168.68.112"   # ← replace with actual target IP on same Wi-Fi
TARGET_PORT = 9999

TOTAL_MB       = 10                # payload size
MIN_CHUNK      = 200               # small randomized chunks to spike size entropy
MAX_CHUNK      = 4096
SLEEP_SEC      = 0.005             # 5 ms between chunks → keeps flow alive across 2s windows
CONNECT_TIMEOUT = 5

# ───────────────────────── SEND ─────────────────────────
def main():
    print(f"[*] Target: {TARGET_IP}:{TARGET_PORT}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(CONNECT_TIMEOUT)

    try:
        sock.connect((TARGET_IP, TARGET_PORT))
    except Exception as e:
        print(f"[!] Connect failed: {e}")
        print("    Make sure a TCP listener is running on the target device at the IP/port above.")
        return

    print("[+] Connected. Generating payload...")
    payload = os.urandom(TOTAL_MB * 1024 * 1024)
    total = len(payload)
    sent = 0
    t0 = time.time()

    try:
        while sent < total:
            n = random.randint(MIN_CHUNK, MAX_CHUNK)
            chunk = payload[sent:sent + n]
            sock.sendall(chunk)
            sent += len(chunk)
            time.sleep(SLEEP_SEC)
    except Exception as e:
        print(f"[!] Send interrupted: {e}")

    elapsed = time.time() - t0
    sock.close()
    print(f"[✓] Sent {sent/ (1024*1024):.2f} MB in {elapsed:.1f}s "
          f"({sent/ max(elapsed,0.001) / (1024*1024):.2f} MB/s)")

if __name__ == "__main__":
    main()