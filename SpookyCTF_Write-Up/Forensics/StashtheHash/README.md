# StashTheHash — Forensics / Stego Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Forensics / Steganography |
| Attachment | `StashTheHash.zip` |
| Flag | `spooky{dleeds_isa_devil}` |
| Author | HackAash |

## Challenge

A single archive, `StashTheHash.zip`, containing:

```
StashTheHash/
├── secretKnowledgeFolder.7z   (1.47 MB, password-protected)
└── UserAccountInfo.txt
```

No other description was given.

## Step 1: Read the account info

```
Username: dleeds
Password: ad7bcd7ab3cc113f496e1840bc582bbd
Full Name: Daniel Leeds
Display Name: DevilLeeds
Email: dleeds@galloway.com
Department: Horror Management
Employee ID: NJ-062805
Account Created: 2022-06-08
Last Login: 2026-10-31 18:06:06
Account Status: Active
```

The "Password" field is 32 hex characters — not a real password, but an **MD5 hash** of one. The theme clues are already stacking up: `NJ-` in the employee ID, `Devil` in the display name, "Horror Management" as the department.

## Step 2: Crack the MD5 hash

```python
import hashlib
target = "ad7bcd7ab3cc113f496e1840bc582bbd"

with open("rockyou.txt", encoding="latin-1") as f:
    for line in f:
        w = line.rstrip("\r\n")
        if hashlib.md5(w.encode("latin-1")).hexdigest() == target:
            print("FOUND:", w)
            break
```

Result:

```
FOUND: newjerseydevils
```

This fits every clue: `NJ` (New Jersey), `Devil` (Leeds), "Horror Management" — all pointing at the **New Jersey Devils** NHL team.

## Step 3: Extract the 7z archive

The cracked string is the password for `secretKnowledgeFolder.7z`:

```python
import py7zr
with py7zr.SevenZipFile("secretKnowledgeFolder.7z", mode="r", password="newjerseydevils") as z:
    z.extractall(path="extracted")
```

Equivalently, with the 7-Zip command-line tool:

```bash
7z x -pnewjerseydevils -oextracted secretKnowledgeFolder.7z
```

This yields a single file: `secretKnowledge.png` — a dense, noisy horror/death-metal-style album art image (700×700, RGBA).

## Step 4: Rule out the obvious hiding spots

- **Visible text in the image:** none — just monster faces and clutter, which is itself a hint (a deliberately high-entropy cover image can mask steganographic noise).
- **EXIF / PNG text chunks (`tEXt`/`zTXt`/`iTXt`):** none present; only `IHDR`, `IDAT`×many, `IEND`.
- **Trailing data after `IEND`:** none — the file ends exactly at the `IEND` chunk.
- **Alpha channel:** constant `255` everywhere — no payload there.
- **Decompressed `IDAT` size vs. expected:** decompressing all `IDAT` chunks gives exactly `700 × (1 + 700×4) = 1,960,700` bytes — matching the expected raw scanline size exactly, so nothing extra was appended inside the zlib stream either.

## Step 5: Check the bit planes

With nothing hidden in metadata or appended bytes, the next suspect is classic LSB steganography. Rather than guessing a bit-unpacking order blindly, I rendered each bit plane of each color channel as its own black-and-white image:

```python
from PIL import Image
import numpy as np

arr = np.array(Image.open("secretKnowledge.png").convert("RGB"))
for c, name in enumerate(["R", "G", "B"]):
    for bit in range(8):
        plane = ((arr[:, :, c] >> bit) & 1) * 255
        Image.fromarray(plane.astype(np.uint8)).save(f"plane_{name}_{bit}.png")
```

The **least-significant bit (bit 0) of the Red channel** renders as a clean black box with white monospace text:

```
spooky{dleeds_isa_devil}
```

The rest of that plane is visual noise (expected — the image's natural high-frequency detail also flips LSBs), but the embedded text block stands out immediately once rendered as an image.

## Flag

```
spooky{dleeds_isa_devil}
```

## Takeaways

- A hex string sitting in a "Password" field is a strong signal it's a hash to crack, not a password to use directly.
- Flavor text (department, display name, employee ID) often encodes the wordlist hit you're looking for — "NJ" + "Devil" + "Horror" → New Jersey Devils.
- When a PNG shows no metadata and no trailing/appended data, don't give up on steganography — render each bit plane of each channel as an image and look at it. LSB-plane text is often invisible in raw byte dumps but obvious the moment it's rendered.
- A visually "busy"/high-entropy cover image is a common way to hide the fact that LSB noise has been added — the clutter doubles as camouflage.
