# BOOT — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics |
| Attachment | `challenge.iso` |
| Original link | [Google Drive](https://drive.google.com/file/d/1R7Dn-nvWoGZoBvgfkkBq-7QHMLXP9hbN/view?usp=sharing) (may no longer be available) |
| Flag | `VishwaCTF{iM4G35_4Re_n0t_th4T_c00L}` |
| Author | HackAash |

## Challenge description

> or not to BOOT idk 🤷‍♂️

## Solution

The attachment is a bootable ISO 9660 image. The first thing I usually do is run `strings`, and I did the same here:

```bash
strings challenge.iso | less
```

Near the boot loader's messages, the same unusual string appears three times in a row:

```text
9d5zYNcj9f1S46vC74aruPgE9b6T3ceX4Qsa2VQAbVnDFfTr
```

![strings output](screenshots/strings_base58.png)

The string contains no `0`, `O`, `I` or `l`, which suggests Base58. I decoded it as Base58 in CyberChef and got the flag.

![CyberChef Base58 decode](screenshots/cyberchef_base58.png)

The same decode in Python:

```python
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
encoded = "9d5zYNcj9f1S46vC74aruPgE9b6T3ceX4Qsa2VQAbVnDFfTr"

n = 0
for char in encoded:
    n = n * 58 + ALPHABET.index(char)
print(n.to_bytes((n.bit_length() + 7) // 8, "big").decode())
```

## Flag

```text
VishwaCTF{iM4G35_4Re_n0t_th4T_c00L}
```
