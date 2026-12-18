# Network Nuance — Forensics Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Forensics |
| Attachment | `network_log.txt` |
| Original link | [network_log.txt](https://files.ctf7.com/media/challenge_attachments/network_log.txt) (may no longer be available) |
| Flag | `VishwaCTF{N3tw0rk_P4ck3t_H1dd3n_VH}` |
| Author | HackAash |

## Challenge description

> A ghost in the wires. The sequence numbers in the ICMP echo requests don't match the replies.

## Solution

It was a text file, so first I printed it:

```bash
cat network_log.txt
```

```text
File: network_log.txt
Packet 0: SeqNum=186\nPacket 1: SeqNum=205\nPacket 2: SeqNum=215\nPacket 3: SeqNum=204\n ... Packet 34: SeqNum=225
```

The 35 sequence numbers all fall between 148 and 225, just above the printable ASCII range. I suspected text was hidden in them, and subtracting an offset of 100 decodes the flag (for example, `197 - 100 = 97 = 'a'`).

Several offsets give printable text, so the script below tries each offset and keeps the one that produces the event's `VishwaCTF{` prefix:

```python
import re
import string

seq = [int(n) for n in re.findall(r"SeqNum=(\d+)", open("network_log.txt").read())]

for offset in range(min(seq) + 1):
    text = "".join(chr(x - offset) for x in seq)
    if all(ch in string.printable for ch in text) and text.startswith("VishwaCTF{"):
        print(offset, text)
```

Offset `100` gives the flag.

## Flag

```text
VishwaCTF{N3tw0rk_P4ck3t_H1dd3n_VH}
```
