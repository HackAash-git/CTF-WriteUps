# Xenoglossophobia (Serial Capture) — Misc Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Misc |
| Attachment | `serial-capture.log` |
| Author | HackAash |

## Challenge

> so many languages ... so many ways to interpret data ... please help me! looking at this challenge makes me feel like I am cutting onions right now 🤮

## Flag

```text
spooky{mu1tipl3_l@ngu@ges}
```

## Overview

The capture contains two files transferred over XMODEM: a JPEG and a Latin hint. The hint supplies a password for steghide. Extracting the JPEG's hidden payload produces text encoded using hexadecimal escapes and decimal byte values. Decoding those values reveals a Portuguese message containing the flag.

The layers are:

1. Serial hex dump → XMODEM packets.
2. XMODEM payloads → JPEG and Latin hint.
3. JPEG + `supermercado` → steghide payload.
4. Hexadecimal and decimal bytes → Portuguese plaintext and flag.

## 1. Identify the serial protocol

The first incoming byte is `15`, followed by outgoing packets of 132 bytes and incoming `06` acknowledgements. The first data packet starts with:

```text
01 01 fe ff d8 ff e0 00 10 4a 46 49 46 ...
```

These packets use XMODEM's 128-byte, checksum-based format:

| Field | Size | Meaning |
| --- | ---: | --- |
| `01` | 1 byte | SOH: start of a data packet |
| Block number | 1 byte | Sequence number, wrapping modulo 256 |
| Complement | 1 byte | Block number XOR `ff` |
| Payload | 128 bytes | Transferred file bytes |
| Checksum | 1 byte | Sum of payload bytes modulo 256 |

The relevant control bytes are `15` (NAK), `06` (ACK), and `04` (EOT, end of transfer).

Removing the three-byte packet header and final checksum reveals the first file's signature:

```text
ff d8 ff e0 00 10 4a 46 49 46
```

This is a JPEG with a JFIF header.

**Validation:** All 2,950 data packets had valid block complements, sequence numbers, and checksums. The two EOT markers separate the files:

| Transfer | Data blocks | Bytes including padding | Content |
| --- | ---: | ---: | --- |
| 1 | 2,948 | 377,344 | JPEG, 2560 × 1440 pixels |
| 2 | 2 | 256 | Latin text hint |

The JPEG ends at its `ff d9` marker and is 377,221 bytes before transfer padding. The remaining bytes are `1a`, the padding byte used in this capture. The text transfer is padded with `1a` as well.

## 2. Read the recovered hint

The second transfer contains:

```text
Ut clavem invenias ad plura de "loco" cognoscenda, intellegere debes quid imago tibi significet.

Est id quod "supermercado" vocant!
```

An approximate English translation is:

> To find the key to learn more about the “place,” you must understand what the image means to you. It is what they call “supermercado”!

The recovered image shows a supermarket game scene. The explicit word `supermercado` is therefore a strong password candidate. Identifying the exact game is unnecessary for extraction.

## 3. Extract the JPEG's hidden data

Use steghide with the password from the hint:

```bash
steghide extract -sf recovered.jpg -p 'supermercado' -xf hidden.txt -f
```

Extraction succeeds. The hidden file is 598 bytes of ASCII text containing literal hexadecimal escapes followed by decimal values. Its beginning is:

```text
\x4d\x65\x75\x20\x61\x6d\x69\x67\x6f\x21
```

Its ending is:

```text
\x73\x70\x6f\x6f\x6b\x79\x7b\x6d\x75\x31\x74\x69\x70\x6c\x33\x5f 108 64 110 103 117 64 103 101 115 125
```

## 4. Decode the mixed byte representations

Interpret each `\xNN` token as hexadecimal and each plain number as decimal, preserving their order.

For example:

| Encoded bytes | Decoded text |
| --- | --- |
| `\x4d\x65\x75` | `Meu` |
| `\x73\x70\x6f\x6f\x6b\x79\x7b` | `spooky{` |
| `108 64 110 103 117 64 103 101 115 125` | `l@ngu@ges}` |

Decode the resulting byte string as Latin-1, since the Portuguese accented characters appear as single bytes such as `e9`, `e7`, and `e3`.

The full plaintext is:

```text
Meu amigo! Parabéns por encontrar esta comunicação! Eu sei que pode ter levado um tempo para chegar até aqui.

O bandeira é spooky{mu1tipl3_l@ngu@ges}
```

The final sentence gives the flag directly.

## Reproducible solver

Requirements: Python 3 and `steghide` available on `PATH`. On Debian or Ubuntu, steghide can normally be installed with:

```bash
sudo apt-get install steghide
```

Save the following script as `solve.py` beside `serial-capture.log`. It parses this capture's fixed-width hex columns, validates the packet checksums and sequence numbers, reconstructs both files, extracts the hidden payload, and prints the flag.

```python
#!/usr/bin/env python3
import re
import subprocess
import sys
from pathlib import Path

source = Path(sys.argv[1] if len(sys.argv) > 1 else "serial-capture.log")
outdir = Path("recovered")
outdir.mkdir(exist_ok=True)

transfers = []
payload = bytearray()
last_block = 0
block_count = 0

for record in source.read_text(encoding="ascii").split("--\n"):
    lines = record.strip("\n").splitlines()
    if not lines:
        continue

    header = lines[0]
    # Each dump line has 16 hex-byte slots before its ASCII display.
    data = b"".join(
        bytes.fromhex(line[1:49].strip())
        for line in lines[1:]
        if line.startswith(" ")
    )
    length = re.search(r"length=(\d+)", header)
    assert length and len(data) == int(length.group(1))

    # Incoming ACK/NAK bytes do not belong to the transferred files.
    if not header.startswith(">"):
        continue

    if len(data) == 132:
        assert data[0] == 0x01, "Unexpected packet type"
        assert data[1] ^ data[2] == 0xFF, "Invalid block complement"
        assert data[1] == (last_block + 1) % 256, "Unexpected sequence"
        assert sum(data[3:131]) % 256 == data[131], "Bad checksum"
        payload.extend(data[3:131])
        last_block = data[1]
        block_count += 1
    elif data == b"\x04":
        transfers.append(bytes(payload))
        payload.clear()
        last_block = 0
    else:
        raise ValueError(f"Unexpected outgoing record: {data.hex()}")

assert not payload, "Unterminated transfer"
assert len(transfers) == 2, "Expected two files"
assert block_count == 2950

# Remove only the bytes after this JPEG's final EOI marker.
jpeg = transfers[0]
assert jpeg.startswith(b"\xff\xd8")
eoi = jpeg.rfind(b"\xff\xd9")
assert eoi >= 0
assert all(byte == 0x1A for byte in jpeg[eoi + 2:])
jpeg_path = outdir / "recovered.jpg"
jpeg_path.write_bytes(jpeg[:eoi + 2])

hint = transfers[1].rstrip(b"\x1a").decode("ascii")
(outdir / "hint.txt").write_text(hint, encoding="utf-8")
print("Hint:\n" + hint)

hidden_path = outdir / "hidden.txt"
subprocess.run(
    ["steghide", "extract", "-sf", str(jpeg_path),
     "-p", "supermercado", "-xf", str(hidden_path), "-f"],
    check=True,
)

encoded = hidden_path.read_text(encoding="ascii")
pattern = r"\\x([0-9a-fA-F]{2})|(\d+)"
assert not re.sub(pattern, "", encoded).strip(), "Unexpected encoded text"
tokens = re.findall(pattern, encoded)
decoded = bytes(
    int(hex_value, 16) if hex_value else int(decimal_value)
    for hex_value, decimal_value in tokens
).decode("latin-1")
(outdir / "decoded.txt").write_text(decoded, encoding="utf-8")
print("Decoded message:\n" + decoded)

flag = re.search(r"spooky\{[^}]+\}", decoded)
assert flag, "Flag not found"
print("\nFlag:", flag.group(0))
```

Run it with:

```bash
python3 solve.py serial-capture.log
```

Expected final output:

```text
Flag: spooky{mu1tipl3_l@ngu@ges}
```

## Evidence

- Input size: **2,288,879 bytes**.
- Input SHA-256: `c6f33b968aad3250063e11027bb010e7a17647bd540ca2ad5f07d9de928645ea`.
- All **2,950** XMODEM data packets validated.
- steghide extraction succeeded with **`supermercado`**.
- The flag was recovered from decoded artifact contents; challenge-platform submission was not performed.
