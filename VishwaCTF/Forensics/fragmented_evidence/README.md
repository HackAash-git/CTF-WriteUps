# Fragmented Evidence — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics |
| Attachment | `server.log` |
| Original link | [server.log](https://files.ctf7.com/media/challenge_attachments/server.log) (may no longer be available) |
| Flag | `VishwaCTF{ObfuscatedTruth}` |
| Author | HackAash |

## Challenge description

> A system under investigation produced a large volume of logs before shutting down. Most entries appear normal, but some may not be what they seem.
>
> Careful analysis might reveal hidden patterns embedded within the data.
>
> Can you uncover what was left behind?

## Solution

I ran `strings` and saw a string split into parts across the log. The fragments are the `id=` values of the `packet anomaly detected` warnings, plus the `code=` value of the final `backup failed` error:

```bash
grep -oE "(id|code)=[A-Za-z0-9+/=]+" server.log
```

```text
id=Zmxh
id=Z3tP
id=YmZ1
id=c2Nh
id=dGVk
code=VHJ1dGh9
```

Joined together, they form a Base64 string, which I decoded with CyberChef:

![CyberChef Base64 decode](screenshots/cyberchef_base64.png)

```bash
echo "Zmxh""Z3tP""YmZ1""c2Nh""dGVk""VHJ1dGh9" | base64 -d
```

```text
flag{ObfuscatedTruth}
```

The decoded value uses a generic `flag{...}` wrapper. In the event's flag format, it is submitted as `VishwaCTF{ObfuscatedTruth}`.

## Flag

```text
VishwaCTF{ObfuscatedTruth}
```
