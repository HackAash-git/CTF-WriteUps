# Double Face — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics |
| Attachment | `challenge_ekVKIM8.png` |
| Original link | [challenge_ekVKIM8.png](https://files.ctf7.com/media/challenge_attachments/challenge_ekVKIM8.png) (may no longer be available) |
| Flag | `VishwaCTF{D0ubl3_F4c3_P0lygl0t_S3cr3t}` |
| Author | HackAash |

## Challenge description

> Two faces of a single soul. One shows the beauty, the other hides the truth behind a wall of secrets. The key lies in the past, or in a list of common memories. Password is in rockyou.txt.

## Solution

I got the flag just by running `strings`:

```bash
strings challenge_ekVKIM8.png
```

![strings output](screenshots/strings.png)

The file is a PNG/ZIP polyglot (the "two faces"): a 10 × 10 PNG followed by a ZIP archive containing `secret.txt`. The description says the archive is password-protected with a rockyou password, but `zipinfo` shows that `secret.txt` is actually stored **uncompressed and not encrypted**, so its contents are readable directly:

```bash
zipinfo -v challenge_ekVKIM8.png | grep -E "compression method|security status"
unzip -p challenge_ekVKIM8.png secret.txt
```

```text
The flag is: VishwaCTF{D0ubl3_F4c3_P0lygl0t_S3cr3t}
```

## Flag

```text
VishwaCTF{D0ubl3_F4c3_P0lygl0t_S3cr3t}
```
