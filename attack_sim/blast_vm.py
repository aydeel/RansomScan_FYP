import socket
import os
import time
import random

# --- CONFIG ---
TARGET_IP = "192.168.121.132"  # Your Windows 10 VM IP
TARGET_PORT = 9999

print(f"Connecting to {TARGET_IP}:{TARGET_PORT}...")
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((TARGET_IP, TARGET_PORT))
print("Connected! Generating 10 MB payload...")

# Generate 10 MB of random, high-entropy data
payload = os.urandom(10 * 1024 * 1024) 

# Send in variable-sized chunks to maximize Shannon Entropy
total_sent = 0
target_size = len(payload)

while total_sent < target_size:
    # Pick a random chunk size between 500 and 4096 bytes
    chunk_size = random.randint(500, 4096)
    chunk = payload[total_sent : total_sent + chunk_size]
    
    sock.sendall(chunk)
    total_sent += len(chunk)
    
    # Slight delay so app6.py's 2-second window catches the flow while it's still active
    time.sleep(0.005) 

sock.close()
print("✅ Sent 10 MB with randomized chunk sizes.")