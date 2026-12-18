# Palette Trick — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics |
| Attachment | `wheel.png` |
| Original link | [wheel.png](https://files.ctf7.com/media/challenge_attachments/wheel.png) (may no longer be available) |
| Flag | `VishwaCTF{P4l3tt3_1nd3x_S3cr3t}` |
| Author | HackAash |

## Challenge description

> Sometimes the colors aren't the colors, but the indices that lead to them. Check the palette mapping, the flag is hidden in the order of colors in the index table.

## Solution

I tried `strings`, `exiftool`, and so on, but finally found something in the `PLTE` (palette) chunk by using `xxd`:

```bash
xxd wheel.png | head -10
```

![PLTE chunk hex dump](screenshots/plte_hexdump.png)

The image is a 31 × 1 paletted PNG (colour type 3). Its pixel indices are simply `0, 1, 2, …, 30`, so pixel *i* shows palette entry *i*, and the flag is spelled by the palette entries in index order.

The `PLTE` chunk contains two things:

1. Its first 31 bytes read as a flag-like string, `VishwaCTF{4l3tta3_1nd3x_S3cr3t}`. Read as RGB triplets, these bytes fill palette entries 0–10. This string is a **decoy**: it is not the flag.
2. From entry 11 onwards, each palette entry holds one ASCII character in its red component (with green and blue set to 0): `4`, `l`, `3`, `t`, `t`, `3`, `_`, `1`, `n`, `d`, `3`, `x`, `_`, `S`, `3`, `c`, `r`, `3`, `t`, `}`.

```python
import struct, zlib

data = open("wheel.png", "rb").read()
chunks, i = {}, 8
while i < len(data):
    length, kind = struct.unpack(">I4s", data[i:i + 8])
    chunks[kind] = data[i + 8:i + 8 + length]
    i += 12 + length

indices = zlib.decompress(chunks[b"IDAT"])[1:]      # skip the scanline filter byte
palette = chunks[b"PLTE"]
print(bytes(palette[3 * idx] for idx in indices))   # red component of each pixel's colour
```

```text
b'VhC{3a13Sr}4l3tt3_1nd3x_S3cr3t}'
```

The red components of entries 11–30 spell `4l3tt3_1nd3x_S3cr3t}`, which is exactly the last 20 characters of the 31-character flag. Entries 0–10 should hold `VishwaCTF{P`, but they are overwritten by the decoy bytes. `VishwaCTF{` is the event's flag prefix, and the remaining character `P` completes the word "Palette" (`P4l3tt3`). That `P` is not stored anywhere in the file; it is inferred from the theme.

## Flag

```text
VishwaCTF{P4l3tt3_1nd3x_S3cr3t}
```
