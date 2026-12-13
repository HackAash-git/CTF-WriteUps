# Diagraphephobia — Crypto Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Cryptography |
| Attachment | `Diagraphephobia.pdf` |
| Flag | `spooky{qaStaH_nuq}` |
| Author | HackAash |

## Challenge

> The Federation has found a redacted file from spying on the Klingon. They want to know the contents of it. Can you find it?

## Flag

```text
spooky{qaStaH_nuq}
```

## Overview

The PDF contains text covered by black rectangles, a patterned image, and a Klingon-looking heading. The redactions do not remove the underlying text, so ordinary PDF text extraction recovers a Base64 ciphertext. The PDF's Subject metadata supplies a 16-byte key. Decrypting the decoded ciphertext with AES-128 in ECB mode reveals a Klingon message and the flag.

## 1. Recover the covered text

Extract the PDF's text with Poppler:

```bash
pdftotext -layout Diagraphephobia.pdf -
```

The heading is `Ja'`. Under it, extraction recovers:

```text
B7o731QSZYJtbxIHjz045jhZoAhjG/MHqir4PZANSCWd75Jp/KGdAevRj2JOBEN3eME
W9Sto9ek0bGum9jXYPHiQ/3xQM8ZTrrB6a2OZJNAYCgFizrrNO4enzaXB2ZAGdN+fB
KQPPe530ZxrXlWBTV2QCyqJH8BmHGXKMU3XASpqaWeTXZzvhx1FJOkhV2pw2bif
mMo0Pk4i3XznS1UYsQ==
```

The alphabet and trailing `==` suggest Base64. Joining the four lines and decoding them produces **160 bytes**, which is divisible by AES's 16-byte block size. This is compatible with an AES block-mode ciphertext, although length alone does not identify the algorithm or mode.

The PDF also retains an earlier revision, but restoring it is unnecessary: direct text extraction already bypasses the visual redactions.

## 2. Inspect the metadata

```bash
pdfinfo Diagraphephobia.pdf
```

The relevant field is:

```text
Subject:         lojmIt yIpoSmoH!
```

The exact string `lojmIt yIpoSmoH!` is **16 ASCII bytes**, making it a candidate AES-128 key. Capitalization, the single space, and the final exclamation mark must all be preserved. Use these bytes directly; no hashing or password derivation is needed.

## 3. Identify and test ECB mode

The embedded image retains conspicuous repeated patterns, suggesting ECB as a candidate. ECB encrypts each block independently, so equal plaintext blocks produce equal ciphertext blocks under the same key. The picture is a clue rather than proof of the mode.

Testing **AES-128-ECB** with the metadata key decrypts the ciphertext to readable text. The result ends in three `0x03` bytes, which form valid PKCS#7 padding. ECB requires no IV.

| Parameter | Value |
| --- | --- |
| Input encoding | Base64 |
| Decoded ciphertext length | 160 bytes |
| Cipher | AES-128 |
| Mode | ECB |
| Key | `lojmIt yIpoSmoH!` |
| Key encoding | ASCII |
| Padding | PKCS#7 |
| IV | None |

## 4. Reproducible solve script

Install the Python dependency:

```bash
python3 -m pip install cryptography
```

Save the following as `solve.py`. The ciphertext and key are included, so this script does not need PDF tools at runtime.

```python
import base64
import re

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ciphertext_b64 = """
B7o731QSZYJtbxIHjz045jhZoAhjG/MHqir4PZANSCWd75Jp/KGdAevRj2JOBEN3eME
W9Sto9ek0bGum9jXYPHiQ/3xQM8ZTrrB6a2OZJNAYCgFizrrNO4enzaXB2ZAGdN+fB
KQPPe530ZxrXlWBTV2QCyqJH8BmHGXKMU3XASpqaWeTXZzvhx1FJOkhV2pw2bif
mMo0Pk4i3XznS1UYsQ==
"""
key = b"lojmIt yIpoSmoH!"
ciphertext = base64.b64decode("".join(ciphertext_b64.split()), validate=True)

assert len(key) == 16
assert len(ciphertext) == 160

cipher = Cipher(algorithms.AES(key), modes.ECB())
decryptor = cipher.decryptor()
padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

unpadder = padding.PKCS7(128).unpadder()
plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
message = plaintext.decode("utf-8")
print(message)

# Verify that encryption reproduces the original ciphertext exactly.
padder = padding.PKCS7(128).padder()
re_padded = padder.update(plaintext) + padder.finalize()
encryptor = cipher.encryptor()
assert encryptor.update(re_padded) + encryptor.finalize() == ciphertext

flag = re.search(r"spooky\{[^}]+\}", message)
assert flag is not None
print("Flag:", flag.group(0))
```

Run it:

```bash
python3 solve.py
```

## Recovered message

```text
nuqneH
DaHjaj tlhIngan yotlh botlhDaq DIvI' Duj wItu'. Heghlaw' 'ej lonlu'law'. Duj wIHuD 'ej Hov leng peghmey wItu'laH 'e' wItlhoblI'. 

spooky{qaStaH_nuq}
```

The solve script validates the padding and reproduces the original ciphertext through re-encryption. The flag is recovered directly from the decrypted bytes; no translation or guessing is required.

## Takeaways

- Drawing black boxes over PDF text does not securely redact it.
- Document metadata can expose secrets even when the visible page conceals them.
- ECB preserves relationships between repeated blocks, making patterned images a useful clue.

**Final flag:** `spooky{qaStaH_nuq}`
