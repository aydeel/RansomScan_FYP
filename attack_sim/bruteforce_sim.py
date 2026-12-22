"""
bruteforce_sim.py - SSH brute-force simulator for RansomScan (attacker side)
Opens many short TCP connections to a target's SSH port in quick succession, each with a tiny
auth-like exchange. This is what gives the "connection rate" feature a strong signal: many flows
from one source to the same destination port within a few seconds.

Best option: run a real sshd on the target (e.g. `apk add openssh && rc-service sshd start` on the
GNS3 Alpine node) so the traffic is a genuine SSH handshake. No real login is required to succeed -
failed auth attempts still produce the network pattern this script relies on.
If you don't have sshd running, TARGET_PORT can point at any TCP port with a listener (for example
RansomScan's own receive_wifi.py-style script) - the detector only looks at metadata, not content.
"""
import socket, time, random

TARGET_IP   = "192.168.121.130"   # Alpine / target VM
TARGET_PORT = 22
ATTEMPTS    = 30                  # number of login attempts in the burst
DELAY       = 0.3                 # seconds between attempts (keeps the burst inside a ~10s window)
CONNECT_TIMEOUT = 2
USERNAMES = ["root", "admin", "test", "ubuntu", "pi"]

def one_attempt(i):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(CONNECT_TIMEOUT)
    try:
        s.connect((TARGET_IP, TARGET_PORT))
        try: s.recv(256)                       # read the SSH banner if any
        except Exception: pass
        user = random.choice(USERNAMES)
        s.sendall(f"SSH-2.0-RansomScanDemo\r\nuser={user}\r\n".encode())
        print(f"  [{i+1}/{ATTEMPTS}] attempt as '{user}' -> sent")
    except Exception as e:
        print(f"  [{i+1}/{ATTEMPTS}] connect/send failed: {e}")
    finally:
        try: s.close()
        except Exception: pass

def main():
    print(f"[*] Brute-force simulation against {TARGET_IP}:{TARGET_PORT} - {ATTEMPTS} attempts")
    t0 = time.time()
    for i in range(ATTEMPTS):
        one_attempt(i)
        time.sleep(DELAY)
    print(f"[✓] Done in {time.time()-t0:.1f}s. Check RansomScan's Flow Logs for BRUTEFORCE flows from this host.")

if __name__ == "__main__":
    main()
