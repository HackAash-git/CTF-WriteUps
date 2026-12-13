#!/usr/bin/env python3
import socket, sys, time

HOST = "3.129.162.36"
PORT = 31903

with open("payload.elf", "rb") as f:
    data = f.read()
assert len(data) == 112, len(data)

s = socket.create_connection((HOST, PORT), timeout=15)
s.settimeout(15)

# Read banner until the double newline that ends it.
banner = b""
while b"bytes.\n\n" not in banner and len(banner) < 8192:
    chunk = s.recv(4096)
    if not chunk:
        break
    banner += chunk
sys.stdout.buffer.write(b"--- banner ---\n" + banner + b"\n")
sys.stdout.flush()

s.sendall(b"SIZE 112\n")
time.sleep(0.1)
s.sendall(data)

# Collect reply.
s.settimeout(10)
reply = b""
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        reply += chunk
except socket.timeout:
    pass

sys.stdout.buffer.write(b"--- reply ---\n" + reply + b"\n")
s.close()
