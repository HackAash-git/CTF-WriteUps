# Frankenstein’s Password Generator — Bin/Rev Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Bin/Rev |
| Difficulty | Medium |
| Attachment | `Frankenstein_Password_Generator.zip` |
| Activation phrase | `BOLTATMIDNIGHT` |
| Flag | `spooky{its_alive_at_midnight}` |
| Author | HackAash |

## Challenge description

Dr. Frankenstein left behind a strange password generator in an abandoned NJIT laboratory. The machine refuses to start without an activation phrase. His last notebook entry reads, “A bolt at midnight gave it life.”

The supplied archive contains a stripped, dynamically linked Linux x86-64 ELF executable named `frankenstein` and a `README.txt`. The goal is to recover a flag in the format `spooky{...}`.

## 1. Initial inspection

Extract and inspect the executable:

```bash
unzip Frankenstein_Password_Generator.zip -d challenge
file challenge/frankenstein
strings -a challenge/frankenstein
objdump -d -M intel challenge/frankenstein
objdump -s -j .rodata challenge/frankenstein
```

The readable strings contain the prompt and success/failure messages, but neither the activation phrase nor the flag appears in plaintext.

The main routine at `0x4012a5` reads input using `fgets`, strips the first carriage return or newline with `strcspn`, and calls the validation routine at `0x401176`. On success, it calls the flag-decoding routine at `0x4011f9`.

## 2. Reverse the activation check

The validation routine requires exactly 14 characters (`0x0e`). For each zero-based index `i`, it performs the following transformation and compares the result with a stored byte:

```text
encoded[i] = ((input[i] XOR 0x5D) + 7*i + 11) & 0xFF
```

The 14 comparison bytes are stored at virtual address `0x402010`, corresponding to file offset `0x2010` in the supplied binary:

```text
2a 24 2a 29 43 37 45 50 5c 5d 65 72 74 6f
```

The operation is reversible. Subtract the index-dependent addition modulo 256, then XOR with `0x5D`:

```text
input[i] = ((encoded[i] - 7*i - 11) & 0xFF) XOR 0x5D
```

This produces:

```text
BOLTATMIDNIGHT
```

It matches the notebook clue, with uppercase letters and no spaces.

## 3. Decode the flag

The success routine processes 29 encrypted bytes starting at virtual address `0x402020` (file offset `0x2020`):

```text
08 79 70 5b 47 57 b1 b4 91 93 ad ee f1 df db d6
1a 23 16 3b 1d 6a 77 44 51 5e ab b8 9a
```

Each byte is XORed with the corresponding character of the repeating 14-byte activation phrase and a position-dependent mask:

```text
flag[i] = encrypted[i] XOR phrase[i % 14] XOR ((13*i + 0x39) & 0xFF)
```

The recovered flag is:

```text
spooky{its_alive_at_midnight}
```

## 4. Reproducible solver

Save this as `solve.py` beside the extracted `challenge` directory and run `python3 solve.py`. The offsets below apply to the exact supplied executable. This solver reads the binary without executing it.

```python
from pathlib import Path

binary = Path("challenge/frankenstein").read_bytes()
encoded_phrase = binary[0x2010:0x201e]
encrypted_flag = binary[0x2020:0x203d]

assert len(encoded_phrase) == 14
assert len(encrypted_flag) == 29

phrase = bytes(
    ((value - 7 * i - 11) & 0xff) ^ 0x5d
    for i, value in enumerate(encoded_phrase)
)

flag = bytes(
    value ^ phrase[i % len(phrase)] ^ ((13 * i + 0x39) & 0xff)
    for i, value in enumerate(encrypted_flag)
)

print("Activation phrase:", phrase.decode())
print("Flag:", flag.decode())
```

Expected output:

```text
Activation phrase: BOLTATMIDNIGHT
Flag: spooky{its_alive_at_midnight}
```

## 5. Runtime verification

The recovered phrase was also submitted to the original executable:

```bash
chmod +x challenge/frankenstein
printf '%s\n' 'BOLTATMIDNIGHT' | ./challenge/frankenstein
```

The program printed the success message and recovered flag:

```text
The laboratory lights flicker. IT'S ALIVE!
The creature whispers: spooky{its_alive_at_midnight}
```

It exited with status `0`, confirming that the phrase passes the original validation and decrypts the flag correctly.

