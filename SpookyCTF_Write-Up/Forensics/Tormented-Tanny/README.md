# Tormented-Tanny — Forensics Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Forensics (metadata) |
| Attachment | `TormentedTanny.png` |
| Flag | `spooky{tormented_tanner_hates_his_vetsulin}` |
| Author | HackAash |

## Solution

`exiftool` shows the parts of the flag stored in the image's metadata.

```bash
exiftool -a -G1 TormentedTanny.png
```

The relevant output is:

```text
[PNG]           Title                           : spooky{tormented_tanner_
[XMP-dc]        Description                     : hates_his_
[IFD0]          ImageDescription                : vetsulin}
```

The flag is split across three different metadata locations:

| Part | Metadata location | Value |
| --- | --- | --- |
| 1 | PNG text chunk `Title` | `spooky{tormented_tanner_` |
| 2 | XMP `dc:description` | `hates_his_` |
| 3 | EXIF `IFD0` `ImageDescription` | `vetsulin}` |

Part 1 holds the opening `spooky{` and part 3 holds the closing `}`, so the XMP value is the middle piece. It is easy to miss, because the XMP `Description` and EXIF `ImageDescription` tags have similar names.

## Flag

```text
spooky{tormented_tanner_hates_his_vetsulin}
```
