# Phasmophobia — Forensics Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Forensics / Steganography |
| Attachment | `Archive.zip` (`PhasmophobiaChallenge.wav`, `ebersecret.png`) |
| Techniques | Audio spectrogram, PNG least-significant-bit extraction, Caesar cipher |
| Author | HackAash |

## Challenge overview

The challenge provides two files:

- `PhasmophobiaChallenge.wav`
- `ebersecret.png`

The description tells a story about eerie music and whispers in Eberhardt Hall, a shifting portrait, and a ghost wearing a laurel. The additional hints clarify that the flag has **two parts**, with the audio part followed by the PNG part.

The music and whispers suggest inspecting the audio beyond normal playback. The portrait points toward image steganography, while “shift” and the laurel suggest a Caesar cipher. These are working interpretations of the story; the extracted data confirms the cipher.

## 1. Preserve and inspect the original files

Start with the original challenge downloads, which are distributed in `Archive.zip`:

```bash
unzip Archive.zip
file PhasmophobiaChallenge.wav ebersecret.png
```

The files used for the successful extraction have these properties:

| File | Properties |
|---|---|
| WAV | 16-bit PCM, stereo, 44,100 Hz, approximately 18.94 seconds |
| PNG | 2499 × 3044 pixels, 8-bit RGB, non-interlaced |

An important obstacle was that the PNG initially received through direct image upload was **1681 × 2048, RGBA**, rather than the original **2499 × 3044, RGB** image. The hidden message was not recoverable from that resized copy. Transferring the original files inside a ZIP preserved the bytes and made extraction possible.

For reproducibility, the original PNG's SHA-256 is:

```text
bca7f9fe1761e30c398da9d889fb5a97781bea3a719eb91cd1de6fd5723794d2
```

## 2. Recover the audio part from the spectrogram

A spectrogram displays frequency against time, with brightness representing signal strength. Text can be encoded into the frequency content of an audio file even when it is difficult to recognize by listening.

Inspect approximately **7.3–14.4 seconds**, concentrating on the **8–11 kHz** frequency range. The hidden letters appear in this region.

The following Python code generates a useful view. It requires NumPy, SciPy, and Matplotlib and should be run from the directory containing the WAV:

```python
import numpy as np
import matplotlib.pyplot as plt
from scipy.io import wavfile
from scipy.signal import spectrogram

rate, samples = wavfile.read("PhasmophobiaChallenge.wav")
samples = samples.astype(np.float64)

# Use the left channel.
signal = samples[:, 0] if samples.ndim == 2 else samples

frequencies, times, power = spectrogram(
    signal,
    fs=rate,
    nperseg=2048,
    noverlap=1984,
)

fig, ax = plt.subplots(figsize=(18, 4))
ax.pcolormesh(
    times,
    frequencies,
    10 * np.log10(power + 1e-10),
    shading="auto",
    cmap="magma",
    vmin=-15,
    vmax=18,
)
ax.set_xlim(7.2, 14.5)
ax.set_ylim(8000, 11000)
ax.set_xlabel("Time (seconds)")
ax.set_ylabel("Frequency (Hz)")
fig.tight_layout()
fig.savefig("spectrogram.png", dpi=160)
```

![Spectrogram of the hidden audio text](screenshots/spectrogram.png)

The recovered ciphertext is:

```text
WWWOIJWWOIJWWOIJWWaxwwxml
```

**Transcription matters:** there are three initial `W` characters and a narrow `I` between each `O` and `J` in the repeated sections. Missing those `I` characters removes three `A` characters from the decoded result. The final encrypted word is `axwwxml`.

Keep this ciphertext until the PNG provides the shift clue.

## 3. Extract the PNG's hidden message

Run `zsteg` against the original PNG:

```bash
zsteg ebersecret.png
```

The useful result is:

```text
b1,rgb,lsb,xy .. text: "\"JWWowbgwc (2) (18 salads. yummers)"
```

The extraction parameters mean:

- `b1`: take one bit from each channel value.
- `rgb`: process the red, green, and blue channels in that order.
- `lsb`: use the least-significant bit.
- `xy`: traverse pixels across each row, then proceed to the next row.

The readable message is:

```text
JWWowbgwc (2) (18 salads. yummers)
```

The apparent leading quotation mark in the scanner output is the byte `0x22`, part of a four-byte length header. It is not part of the ciphertext. That header gives a message length of **34 bytes**.

The extraction can also be reproduced directly with Pillow and NumPy:

```python
from PIL import Image
import numpy as np

pixels = np.asarray(Image.open("ebersecret.png").convert("RGB"))

# Flatten in row order: R, G, B for each pixel.
bits = pixels.reshape(-1) & 1
data = np.packbits(bits, bitorder="big").tobytes()

length = int.from_bytes(data[:4], "big")
message = data[4:4 + length].decode("ascii")

print("Message length:", length)
print(message)
```

Output:

```text
Message length: 34
JWWowbgwc (2) (18 salads. yummers)
```

The `(2)` identifies the second part. “18 salads” is a Caesar-salad clue: apply a **Caesar shift of +18**, equivalent to **−8** modulo 26.

## 4. Decode and combine both parts

Apply the same Caesar shift to the two ciphertexts, preserving capitalization:

```python
def caesar(text, shift=18):
    result = []

    for char in text:
        if "A" <= char <= "Z":
            base = ord("A")
        elif "a" <= char <= "z":
            base = ord("a")
        else:
            result.append(char)
            continue

        result.append(chr((ord(char) - base + shift) % 26 + base))

    return "".join(result)

audio_cipher = "WWWOIJWWOIJWWOIJWWaxwwxml"
image_cipher = "JWWowbgwc"

part1 = caesar(audio_cipher)
part2 = caesar(image_cipher)

print("Part 1:", part1)
print("Part 2:", part2)
print("Flag:", "spooky{" + part1 + part2 + "}")
```

Output:

```text
Part 1: OOOGABOOGABOOGABOOspooped
Part 2: BOOgotyou
Flag: spooky{OOOGABOOGABOOGABOOspoopedBOOgotyou}
```

Following the hint, concatenate the audio part first and the PNG part second, without adding spaces or separators.

## Recovered flag

```text
spooky{OOOGABOOGABOOGABOOspoopedBOOgotyou}
```

Preserve the three initial `O` characters, the uppercase `BOO`, and the lowercase spelling `spooped`.

**Verification status:** the PNG message was extracted directly from the original bytes, and the Caesar decoding was reproduced programmatically. Acceptance by the challenge submission server has not been independently confirmed.

## Takeaways

- Preserve original files before conducting steganographic analysis. Resizing an image can destroy data stored in its least-significant bits.
- Inspect audio spectrograms when a challenge hints at hidden sounds or whispers.
- Treat visually similar or narrow characters carefully when transcribing spectrogram text.
- Follow part-order hints and distinguish clue text from actual flag content.

