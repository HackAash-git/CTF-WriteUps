# No Nonsense On This Server — Crypto Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Cryptography |
| Difficulty | Medium |
| Attachment | `no-nonsense-participant.zip` (client source, protocol docs, `general.pem`) |
| Flag format | `spooky{...}` |
| Author | HackAash |

## Summary

A proprietary remote-access service (`SP00KY`) authenticates users with ECDSA over NIST P-256. The readable `/var/log/auth.log` contains historical signatures, and two admin records reuse the same nonce `r`. Recovering the nonce recovers the admin private key, allowing authentication as `admin` and reading `/home/admin/flag.txt`.

## Solution

### Step 1: Read the authentication log as `general`

Using the supplied `general.pem`, log in and dump `/var/log/auth.log`. Each signed line contains the canonical record fields plus `r` and `s`:

```
timestamp_ms=... username=admin event_hex=... public_key=... r=ca7b852e...afce49 s=778a3b...9b774e
timestamp_ms=... username=admin event_hex=... public_key=... r=ca7b852e...afce49 s=7ee53f...cf0227
```

Two admin signatures share the same `r`, so they used the same ECDSA nonce `k`. With hashes `z1, z2` of the canonical records and signatures `(r, s1), (r, s2)`:

```
k = (z1 - z2) * (s1 - s2)^-1 mod n
d = (s1 * k - z1) * r^-1 mod n
```

The recovered `d` derives exactly the admin public key listed in the log.

### Step 2: Authenticate as admin and read the flag

The full solver below speaks the binary SP00KY protocol directly, recovers the key from the log, signs the `SP00KY-AUTH-v1` challenge as `admin`, and executes `cat /home/admin/flag.txt`.

```python
#!/usr/bin/env python3
"""Full solve for SpookyCTF 'No Nonsense On This Server'.

Run from the extracted participant directory (unzip no-nonsense-participant.zip;
cd no-nonsense-participant) so that data/general.pem is present.
Dependencies: pip install cryptography
"""
import hashlib
import re
import socket
import struct
from collections import defaultdict

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

HOST = "18.222.247.20"
PORT = 19160
GENERAL_KEY = "data/general.pem"
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
VERSION = 1
HELLO, AUTH_START, AUTH_CHALLENGE, AUTH_PROVE, AUTH_RESULT, EXEC, EXEC_RESULT, ERROR, LOGOUT = range(1, 10)

def send(sock, op, payload=b""):
    sock.sendall(bytes([VERSION, op]) + struct.pack(">H", len(payload)) + payload)

def recv(sock):
    hdr = b""
    while len(hdr) < 4:
        hdr += sock.recv(4 - len(hdr))
    op, ln = hdr[1], struct.unpack(">H", hdr[2:4])[0]
    payload = b""
    while len(payload) < ln:
        payload += sock.recv(ln - len(payload))
    return op, payload

def connect():
    sock = socket.create_connection((HOST, PORT), timeout=20)
    send(sock, HELLO)
    recv(sock)
    return sock

def auth(sock, user, priv):
    send(sock, AUTH_START, bytes([len(user)]) + user)
    op, challenge = recv(sock)
    assert op == AUTH_CHALLENGE and len(challenge) == 32
    msg = b"SP00KY-AUTH-v1" + bytes([len(user)]) + user + challenge
    r, s = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))
    send(sock, AUTH_PROVE, r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    op, res = recv(sock)
    return op == AUTH_RESULT and res[:1] == b"\x01"

def exec_cmd(sock, cmd):
    send(sock, EXEC, cmd)
    out = b""
    while True:
        op, payload = recv(sock)
        if op == ERROR:
            return None
        out += payload[1:]
        if payload[0] != 0x03:  # not "continuation"
            return out

def log_hash(rec):
    msg = b"SP00KY-LOG-v1"
    msg += int(rec["timestamp_ms"]).to_bytes(8, "big")
    user = rec["username"].encode()
    msg += bytes([len(user)]) + user
    event = bytes.fromhex(rec["event_hex"])
    msg += len(event).to_bytes(2, "big") + event
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")

def main():
    # The participant key lets us log in as `general`.
    with open(GENERAL_KEY, "rb") as fh:
        general = serialization.load_pem_private_key(fh.read(), password=None)
    sock = connect()
    assert auth(sock, b"general", general)
    log = exec_cmd(sock, b"cat /var/log/auth.log").decode()
    sock.close()

    records = [dict(re.findall(r"(\w+)=(\S+)", line))
               for line in log.splitlines() if "r=" in line and "s=" in line]

    # Group signatures by (user, r); a repeated r means a reused nonce k.
    groups = defaultdict(list)
    for rec in records:
        groups[(rec["username"], rec["r"])].append(rec)

    admin_key = None
    for (user, r_hex), recs in groups.items():
        if user != "admin" or len(recs) < 2:
            continue
        r = int(r_hex, 16)
        a, b = recs[0], recs[1]
        s1, s2 = int(a["s"], 16), int(b["s"], 16)
        z1, z2 = log_hash(a), log_hash(b)
        if s1 == s2:
            continue
        k = (z1 - z2) * pow(s1 - s2, -1, N) % N
        d = (s1 * k - z1) * pow(r, -1, N) % N
        admin_key = ec.derive_private_key(d, ec.SECP256R1())

    assert admin_key is not None, "no nonce reuse found"

    sock = connect()
    assert auth(sock, b"admin", admin_key), "admin auth failed"
    flag = exec_cmd(sock, b"cat /home/admin/flag.txt")
    send(sock, LOGOUT)
    sock.close()
    print(flag.decode())

if __name__ == "__main__":
    main()
```

Output:

```text
spooky{reused_k_no_nons3nse_89f3ae32316e}
```

## Flag

```text
spooky{reused_k_no_nons3nse_89f3ae32316e}
```
