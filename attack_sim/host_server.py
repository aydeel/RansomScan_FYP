import socket

HOST_IP = "192.168.121.1"
PORT = 9000

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST_IP, PORT))
server.listen(1)
print(f"Listening on {HOST_IP}:{PORT}...")

conn, addr = server.accept()
print(f"Connected by {addr}")
while True:
    data = conn.recv(65536)
    if not data:
        break
conn.close()
print("Transfer complete.")