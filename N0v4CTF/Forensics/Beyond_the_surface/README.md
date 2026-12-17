# Beyond the Surface — Forensics Write-up

| Information | Details |
|---|---|
| Event | N0v4CTF |
| Category | Forensics / Misc |
| Attachment | `chall.zip` (contains `chall.gif`) |
| Flag | `NVR{G1F_1S_N0T_HTML}` |
| Author | HackAash |

## Challenge

The attachment `chall.zip` contains a single file, `chall.gif` (500×281, 33 frames, 1.1 MB). It shows a door latch with a YouTube Originals watermark. Nothing in the animation itself looks relevant.

## Solution

### 1. Inspect the file

```bash
unzip chall.zip
file chall.gif
strings -n 6 chall.gif | head -40
```

`file` reports a normal GIF89a. `strings` shows something that does not belong in an image:

```html
<!--    --><script>eval(atob("CiAgICBkb2N1bWVudC5k..."))</script><!--
```

Pillow confirms it is stored in the GIF **comment extension** block:

```python
from PIL import Image
im = Image.open('chall.gif')
print(im.info['comment'])
```

The file is a **GIF/HTML polyglot**. Image viewers read it as a GIF and ignore the comment. A browser that opens it as HTML skips the binary header and runs the `<script>`. The `<!-- ... -->` wrappers and the long runs of whitespace hide the payload and keep the surrounding binary data from breaking the HTML.

### 2. Decode the payload

The payload is base64 passed to `eval`. Decoding it (the whitespace inside the string is ignored) gives JavaScript that:

- replaces the page with a dark background and a single `<canvas>` with a cyan border,
- defines `const m = [[17,25,21,19,17], [17,17,17,10,4], ...]` with 20 entries,
- draws each entry as a 5×5 bitmap glyph in 8px cyan squares.

It makes no network requests and does not touch cookies or storage. It only draws text on the canvas.

### 3. Read the glyphs

Each entry in `m` is one glyph. Each of its five numbers is one row, and the 5 low bits of the number are the pixels, most significant bit on the left:

```python
for row in glyph:
    print(''.join('#' if (row >> (4 - c)) & 1 else '.' for c in range(5)))
```

Rendered, the 20 glyphs read:

```
N V R { G 1 F _ 1 S _ N 0 T _ H T M L }
```

Glyph 12 has a diagonal slash through its centre, which is a slashed zero (`0`), not the letter `O`.

### 4. Flag

```
NVR{G1F_1S_N0T_HTML}
```

The flag text is the joke: the file is a GIF, but it is also valid HTML.

## Full solve script

```python
import base64, json, re

data = open('chall.gif', 'rb').read().decode('latin1')

# 1. pull the base64 out of the eval(atob("...")) call
b64 = re.search(r'atob\("([^"]+)"', data).group(1)
js = base64.b64decode(re.sub(r'\s', '', b64)).decode()

# 2. extract the glyph table
# json.loads parses the list without executing anything from the file
m = json.loads(re.search(r'const m = (\[\[.*?\]\]);', js).group(1))

# 3. print each glyph as ASCII art
for i, glyph in enumerate(m):
    print(i)
    for row in glyph:
        print(''.join('#' if (row >> (4 - c)) & 1 else '.' for c in range(5)))
```

## Alternative: just run it

Rename the file to `chall.html` and open it in a browser. The script runs and the flag appears on the canvas. This is fine for a throwaway CTF file, but it executes untrusted JavaScript, so decoding statically as above is the safer habit.

## Takeaways

- **Polyglot files** are common in forensics challenges. Check `strings` and the format's comment or metadata blocks, not just the visible content.
- `eval(atob(...))` is a standard obfuscation pattern. Decode it statically before running it.
- The image content (the door latch and watermark) was a decoy.
- The flag prefix `NVR{` read from the glyphs matches the event's flag format, `NVR{...}`.
