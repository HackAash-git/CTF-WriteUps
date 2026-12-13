# Gelotophobia — Misc Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Misc |
| Difficulty | Easy |
| Attachment | None (remote web service) |
| Flag format | `spooky{...}` |
| Author | HackAash |

## Summary

The joke site encodes each joke's URL path as a multi-layer value (Base64 → `E`/`e` bits → UTF-16BE word). The server decodes that word and uses it to select a joke page. Re-encoding an arbitrary word like `flag` made the server serve a page containing the flag.

## Solution

### Step 1: Decode the URL list

`testindex2.js` exposes the joke URLs. Each entry decodes as:

1. Base64 decode → a string containing only `E` and `e`
2. Map `E` → `0`, `e` → `1`
3. Group bits into bytes and decode as UTF-16BE

This produces the joke topic used by the server (e.g. `pirate`, `oven`, `tool`, ...).

### Step 2: Forge a topic

Because the server trusts the decoded word to choose the page, encode `flag` with the same scheme and request it.

```python
import base64
import re
import urllib.request

BASE = "http://18.217.64.238"

# --- Decode the provided joke-URL list (to understand the scheme) ---
js = urllib.request.urlopen(f"{BASE}/testindex2.js").read().decode()
entries = re.findall(r'"([^"]+)"', js)

def decode_entry(s: str) -> str:
    s += "=" * ((4 - len(s) % 4) % 4)
    inner = base64.b64decode(s).decode()
    bits = "".join("0" if c == "E" else "1" for c in inner)
    raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))
    return raw.decode("utf-16-be")

print("decoded topics:", [decode_entry(e) for e in entries[:5]], "...")

# --- Encode an arbitrary topic and fetch its page ---
def encode_topic(word: str) -> str:
    bits = "".join(f"{b:08b}" for b in word.encode("utf-16-be"))
    ee = "".join("e" if c == "1" else "E" for c in bits)
    return base64.b64encode(ee.encode()).decode()

url = f"{BASE}/{encode_topic('flag')}"
page = urllib.request.urlopen(url).read().decode()
print(re.search(r"<h3>(.*?)</h3>", page, re.S).group(1).strip())
```

Output:

```
spooky{th4t_w4snt_funn3h}
```

## Flag

```
spooky{th4t_w4snt_funn3h}
```
