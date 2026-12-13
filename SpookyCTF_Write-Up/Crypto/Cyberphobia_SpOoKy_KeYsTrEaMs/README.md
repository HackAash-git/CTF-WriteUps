# Cyberphobia (Spooky Keystreams) — Crypto Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Cryptography |
| Attachments | `backup.py`, `data.txt` |
| Flag | `spooky{cs351JKS}` |
| Author | HackAash |

## Challenge description

> Nothing is secure nowadays, not even the own ciphers my machine generates. Take a look for yourself, I don't know how people on the internet were able to retrieve my encrypted flag with just these files...

## 1. Inspecting the encryption

The supplied `backup.py` contains:

```python
from Crypto.Cipher import AES

def encrypt(message, key):
    cipher = AES.new(key, AES.MODE_CTR, nonce=b"ghost123", initial_value=0)
    return cipher.encrypt(message.ljust(64, b" "))
```

Every call creates a new AES-CTR cipher with the fixed nonce `ghost123` and resets the counter to zero. Messages shorter than 64 bytes are padded with spaces.

CTR mode generates a keystream and XORs it with the plaintext. When the same key, nonce, and starting counter are reused, the same keystream is generated. This allows a known-plaintext attack.

The function accepts a key rather than showing how it is selected. The supplied plaintext/ciphertext pairs demonstrate the exploitable reuse: applying the known message's keystream to the encrypted flag produces a readable flag and the expected space padding.

## 2. Available data

`data.txt` provides a known plaintext and its ciphertext, plus the encrypted flag. All three hex strings decode to 64 bytes.

The known plaintext, excluding trailing spaces, is:

```text
The haunted vault closes at midnight. Stay outside.
```

This known plaintext spans the entire encrypted flag, so we can recover every byte without finding the AES key.

## 3. Recovering the keystream

Let:

- `P` be the known plaintext.
- `C` be its ciphertext.
- `S` be the reused keystream.
- `F` be the flag plaintext, including padding.
- `CF` be the flag ciphertext.

CTR encryption gives:

```text
C  = P XOR S
CF = F XOR S
```

Because XORing a value with itself cancels it out:

```text
S = P XOR C
F = CF XOR S
  = CF XOR P XOR C
```

Therefore, XORing the three supplied byte strings recovers the flag.

## 4. Solve script

Save the following as `solve.py` alongside `data.txt`. It uses only the Python standard library.

```python
from pathlib import Path

def main():
    labels = ("Known message", "Encrypted message", "Encrypted flag")
    values = {}

    data_path = Path(__file__).resolve().with_name("data.txt")
    for line in data_path.read_text().splitlines():
        label, separator, value = line.partition(": ")
        if separator and label in labels:
            values[label] = bytes.fromhex(value.strip())

    known = values["Known message"]
    ciphertext = values["Encrypted message"]
    encrypted_flag = values["Encrypted flag"]

    if not (len(known) == len(ciphertext) == len(encrypted_flag)):
        raise ValueError("Expected all three inputs to have equal lengths")

    keystream = bytes(p ^ c for p, c in zip(known, ciphertext))
    plaintext = bytes(c ^ s for c, s in zip(encrypted_flag, keystream))

    print(plaintext.rstrip(b" ").decode("utf-8"))

if __name__ == "__main__":
    main()
```

Run:

```bash
python3 solve.py
```

Output:

```text
spooky{cs351JKS}
```

## 5. Result and root cause

The recovered plaintext is the 16-byte flag followed by 48 spaces, matching the padding in `backup.py`.

The vulnerability is keystream reuse caused by reusing the AES key and nonce while restarting the CTR counter. AES itself does not need to be broken, and the secret key is never recovered. A secure implementation must ensure that counter blocks never repeat under the same key; using a unique nonce per message is the usual way to achieve this.
