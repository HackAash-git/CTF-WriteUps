# Arachnophobia (Tangled) — Forensics Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Forensics |
| Attachment | `tangled.png` |
| Technique | ZIP archive appended after the PNG image |
| Author | HackAash |

## Challenge description

> Something about the SpookyCTF logo feels off… like something’s tangled in the webs

## Initial inspection

The supplied `tangled.png` is a **2000 × 2000 RGBA PNG**, containing **977,123 bytes**. Parsing its chunks revealed that the PNG ended before the end of the file.

| Finding | Value |
| --- | --- |
| `IEND` chunk starts at byte offset | `976897` |
| First byte after the complete `IEND` chunk | `976909` |
| Appended data length | `214` bytes |
| Appended data signature | `50 4B 03 04` (`PK\x03\x04`) |

The `PK\x03\x04` bytes identify a ZIP local file header. This suggested an archive had been appended to the image. Image viewers can display the PNG normally while ignoring the trailing archive.

## Reading the appended archive

Python's standard-library `zipfile` module can open this file directly, even with the PNG bytes preceding the ZIP archive. No renaming or manual carving is required.

Run this script from the directory containing `tangled.png`:

```python
import zipfile

with zipfile.ZipFile("tangled.png") as archive:
    print("Files:", archive.namelist())

    bad_file = archive.testzip()
    if bad_file is not None:
        raise ValueError(f"Archive integrity check failed: {bad_file}")

    flag = archive.read("flag.txt").decode("utf-8").strip()
    print("Flag:", flag)
```

Output:

```text
Files: ['flag.txt']
Flag: spooky{8_l3gs_4nd_4_z1p}
```

The archive contained one file, `flag.txt`, and its CRC integrity check passed. The file held the flag in plain text; no password or additional decoding was needed.

## Flag

```text
spooky{8_l3gs_4nd_4_z1p}
```

The flag reads as “8 legs and a zip,” matching the spider logo and the appended archive.

## Lessons learned

- Check PNG chunk boundaries and trailing bytes before attempting more complex steganography techniques.
- Use extraction results as evidence: the logo supplied a valid ZIP archive containing the flag.
