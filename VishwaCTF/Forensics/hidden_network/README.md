# Hidden Network — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics (network) |
| Attachment | `challenge.pcap` |
| Original link | [challenge.pcap](https://files.ctf7.com/media/challenge_attachments/challenge.pcap) (may no longer be available) |
| Flag | `VishwaCTF{H1DDN3TWRKK}` |
| Author | HackAash |

## Challenge description

> You have to find the flag in the given format using the file attached.

## Solution

As it was a PCAP file, I started analysing it in Wireshark. The capture is a single HTTP exchange:

```text
GET /report.txt
```

The response body contains invisible zero-width characters between visible `=` signs:

```text
\u200b (ZERO WIDTH SPACE)
\u200c (ZERO WIDTH NON-JOINER)
```

These encode binary data:

- `\u200b` → `0`
- `\u200c` → `1`

### Solve strategy

1. Extract the HTTP response body (Wireshark → Follow → TCP Stream).
2. Keep only the zero-width characters (there are 176, so 22 bytes).
3. Convert `\u200b` → `0` and `\u200c` → `1`.
4. Group the bits into bytes and convert them to ASCII.

```python
import subprocess

# Reassemble the TCP payloads of the capture
payloads = subprocess.run(
    ["tshark", "-r", "challenge.pcap", "-T", "fields", "-e", "tcp.payload"],
    capture_output=True, text=True, check=True,
).stdout.split()
text = b"".join(bytes.fromhex(p) for p in payloads).decode("utf-8")

bits = "".join("0" if c == "\u200b" else "1" for c in text if c in "\u200b\u200c")
print(bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)).decode())
```

Decoding the zero-width binary gives the flag.

## Flag

```text
VishwaCTF{H1DDN3TWRKK}
```
