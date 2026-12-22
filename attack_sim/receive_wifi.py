import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9999))
s.listen(5)
s.settimeout(120)  # waits 120 seconds, then stops
print("Listening on 9999 (timeout 120s)...")

try:
    conn, addr = s.accept()
    print("Connected:", addr)
    conn.settimeout(10)
    while True:
        data = conn.recv(65536)
        if not data:
            break
    conn.close()
except socket.timeout:
    print("Listener timed out.")
finally:
    s.close()
    print("Closed.")