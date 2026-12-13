# The Haunted Portrait — Forensics Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Forensics |
| Attachment | `haunted_portrait.png` |
| Technique | Blue-channel least-significant-bit image, followed by ROT13 |
| Author | HackAash |

## Challenge description

> An old portrait was recently discovered in a storage room at NJIT just before Halloween. Students claim the painting changes when viewed at night, and some believe a secret message is hidden inside it. The university's security team examined the image but couldn't find anything unusual. Can you uncover what the portrait has been hiding all these years?

## Initial inspection

The supplied `haunted_portrait.png` is an **840 × 655 RGB PNG**, containing **780,693 bytes**. Inspecting its structure showed only the standard `IHDR`, `IDAT`, and `IEND` chunks, with no metadata message or bytes appended after `IEND`.

The next step was to inspect the image's color-channel bit planes. Each RGB channel uses eight bits per pixel. The least significant bit (LSB) changes a channel value by only one, so it can hide information with very little visible effect on the original image.

## Extracting the hidden image

For every pixel, take the blue-channel value and calculate:

```text
output_pixel = (blue_value & 1) × 255
```

The `& 1` operation isolates the lowest bit. Multiplying by 255 turns the result into either black or white, making the hidden image readable.

Install Pillow if needed:

```bash
python3 -m pip install Pillow
```

Run this script from the directory containing the original image:

```python
from PIL import Image

image = Image.open("haunted_portrait.png").convert("RGB")
blue = image.getchannel("B")
hidden = blue.point(lambda value: (value & 1) * 255)
hidden.save("hidden_message.png")
```

Opening `hidden_message.png` reveals:

![Blue-channel LSB plane](screenshots/hidden_message.png)

Transcribed:

```text
THE PORTRAIT WHISPERS:
THE DEAD SPEAK IN ROT13

fcbbxl{cbegenvgf_xrrc_frpergf}
```

The encoded prefix ends with a lowercase `l`, which can be mistaken for the digit `1` by OCR.

## Decoding the message

The extracted image explicitly identifies ROT13. This substitution rotates each alphabetic character by 13 positions while leaving punctuation unchanged.

```python
import codecs

encoded = "fcbbxl{cbegenvgf_xrrc_frpergf}"
print(codecs.decode(encoded, "rot_13"))
```

Output:

```text
spooky{portraits_keep_secrets}
```

## Flag

```text
spooky{portraits_keep_secrets}
```

The concealed payload was a visual message in the blue-channel LSB plane, rather than a plain text byte stream. Rendering the bit plane exposed both the ciphertext and its decoding instruction.

## Lessons learned

- When metadata and file structure reveal nothing, inspect individual color-channel bit planes.
- Hidden pixel data may form an image rather than a directly readable text stream.
- Use extraction results as evidence: the portrait supplied its ROT13 instruction.
