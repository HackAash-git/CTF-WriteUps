# Cleithrophobia — Forensics Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Forensics (PCAP analysis) |
| Attachment | `Cleithrophobia.pcap` |
| Flag | `Spooky{Be0m_Me_Up_Sc0tty_2266}` |
| Author | HackAash |

## Challenge

A single file, `Cleithrophobia.pcap` (214 KB, 2000 packets, Ethernet, libpcap 2.4), with no other description. The traffic is Star Trek themed (USS Enterprise NCC-1701-D hostnames, crew usernames).

## TL;DR

Most of the capture is noise. The only successful `POST /bridge/ignition` (HTTP Basic auth as `captain.kirk`) returned a `200 OK` whose response headers contained the flag split into three base64 parts.

## Approach

### 1. Triage the capture

Tooling: Python with Scapy (`tshark` was not available).

| Traffic | Count | Notes |
|---|---|---|
| TCP/443 | 1027 pkts, 152 flows | Fake TLS records (`16 03 03` / `17 03 03`) filled with random bytes |
| TCP/21 (FTP) | 350 pkts | Every login gets `230 Access granted`; the username and password pairs are filler |
| TCP/80, 8080 | 172 pkts | HTTP requests to `*.ncc1701.starfleet.local`; the interesting traffic is here |
| UDP | NTP, DNS queries, odd ports (6000 to 45000) | `PING`, `stardate=`, `sensor_sweep=`, random binary |
| ICMP / ARP | Echo and ARP pairs | ICMP payload is `transporter_pattern_buffer_...` repeated |
| Random-port TCP | Single packets | `warp_core_telemetry=<base64>`, `lcars_refresh=`, `heartbeat=` |

Every packet has IP ID = 1, TTL = 64 and TCP window = 8192, and every IP address is random, so there is nothing to find in the headers or addressing.

### 2. Rabbit holes (decoys)

These went nowhere:

- **`deflector=<base64>` blobs.** There are 12 of them, each 8 bytes. I tried DES-ECB, RC4 and XOR keyed with the password and its MD5/SHA-1/SHA-256 variants. The output was always random-looking.
- **`warp_core_telemetry=` chunks.** There are 9 of them. I reassembled them in packet order and XORed with many candidate keys, with no printable result.
- **Binary UDP payloads** on ports 40000, 41000, 42000, 45000 and so on. Random bytes.
- **TLS flows.** Handshake-looking records with random contents and no readable strings.
- **FTP credentials** (`mccoy`, `scotty`, `spock`, and others). The passwords are digit patterns, and every login is "successful" regardless.

### 3. Focus on the HTTP ignition endpoint

Extracting every `Authorization: Basic ...` header and pairing each request with its response gave:

| Credential tried | Result |
|---|---|
| `ops.bridge:Enterprise-1701-A` | 401 (x5) |
| `sulu:Helm-Control-99` | 401 (x4) |
| `spock:Logic-1701-B` | 401 (x2) |
| `captain.kirk:Enterprise-1701` | 401 (x4) |
| `captain.kirk:kirk-1701-A` | 401 (x4) |
| **`captain.kirk:Enterprise-1701-A`** | **200 OK** (frame 404 / 405) |

The credentials are near-miss variants of one another, so only the exact pair works.

Frame numbers in this write-up use Wireshark/tshark numbering, which starts at 1 (Scapy's list index is one lower).

### 4. The winning response (frame 405)

Request (frame 404):

```http
POST /bridge/ignition HTTP/1.1
Host: bridge.ncc1701.starfleet.local
User-Agent: StarfleetOS/47.3 (LCARS; NCC-1701-D)
Authorization: Basic Y2FwdGFpbi5raXJrOkVudGVycHJpc2UtMTcwMS1B
Content-Length: 0
```

Response (frame 405):

```http
HTTP/1.1 200 OK
Content-Type: text/plain
X-Bridge-Telemetry: deflector_part1=U3Bvb2t5e0JlMA==
X-Deflector-Status: deflector_part2=bV9NZV9VcF9TYw==
X-Warp-Core-Reading: deflector_part3=MHR0eV8yMjY2fQ==

IGNITION AUTHORIZED - WARP CORE PREPARING
```

### 5. Decode

| Part | Base64 | Decoded |
|---|---|---|
| 1 | `U3Bvb2t5e0JlMA==` | `Spooky{Be0` |
| 2 | `bV9NZV9VcF9TYw==` | `m_Me_Up_Sc` |
| 3 | `MHR0eV8yMjY2fQ==` | `0tty_2266}` |

The same response can be dumped with tshark:

```bash
tshark -r Cleithrophobia.pcap -Y 'frame.number==405' -T fields -e tcp.payload | xxd -r -p
```

Concatenated in order:

```python
import base64
parts = ["U3Bvb2t5e0JlMA==", "bV9NZV9VcF9TYw==", "MHR0eV8yMjY2fQ=="]
print(b"".join(base64.b64decode(p) for p in parts).decode())
# Spooky{Be0m_Me_Up_Sc0tty_2266}
```

## Flag

```
Spooky{Be0m_Me_Up_Sc0tty_2266}
```

## Takeaways

- With heavy decoy traffic, find the one transaction that is different instead of decrypting everything. Here that was the only HTTP request that succeeded.
- Pair requests with responses. Looking at requests alone would have shown a pile of credentials and no way to tell which one mattered.
- Check HTTP response headers, not just bodies. Custom `X-` headers were the hiding spot.
- The `deflector=` and `warp_core_telemetry=` blobs were a bait that mimicked the real `deflector_part` naming.
