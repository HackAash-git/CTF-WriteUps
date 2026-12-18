# UnderWorld (Part 1) — Miscellaneous Write-up

| Information | Details |
|---|---|
| Event | VishwaCTF |
| Category | Miscellaneous |
| Attachment | `handout_Oczmx6J.zip` (a Minecraft Java Edition world save) |
| Note | Solved after the competition; the flag was not submitted during the event |
| Flag | `VishwaCTF{m1n3cr4f7_15_fun}` |
| Author | HackAash |

## Overview

The handout is a zipped Minecraft world folder, `UnderWorld/`, containing `level.dat`, the overworld `region/` files, and the Nether/End dimensions (`DIM-1`, `DIM1`). You could open the world in Minecraft and search for the flag by hand, but you can also read the save files directly.

```bash
unzip handout_Oczmx6J.zip
ls UnderWorld/region/
```

## Initial analysis

Minecraft stores the world in **Anvil region files** (`r.<x>.<z>.mca`):

- Each region holds 32 × 32 chunks.
- The 4 KiB header gives each chunk's sector offset.
- Each chunk is a zlib-compressed **NBT** compound.

Inside a chunk, `block_entities` lists blocks that carry extra data, such as chests, barrels, and signs, together with their inventories.

In current versions, an item renamed on an anvil keeps its name in the `minecraft:custom_name` item component. That is a natural place to hide text.

`strings` is no help here because every chunk is compressed. The chunks have to be decompressed and parsed.

## Solution

[`scripts/solve.py`](scripts/solve.py) is a small standalone Anvil/NBT reader with no dependencies. It:

1. walks every chunk in every region file;
2. prints the text of hanging signs;
3. prints the custom item names in each container, joined in slot order.

```bash
python3 scripts/solve.py UnderWorld
```

```text
minecraft:barrel at 86,13,-173: NoEmeraldshere
minecraft:chest at 87,41,-116: VishwaCTF{m1n3cr4f7_15_fun}
sign at 87,42,-116: Chall 2: / Emreald / Blocks are / Beautiful
```

Three things stand out:

- **Chest at (87, 41, -116)**, in region `r.0.-1.mca`: it holds diamonds, each renamed to one character of the flag. Read in slot order, they spell `VishwaCTF{m1n3cr4f7_15_fun}`.
- **Barrel at (86, 13, -173)**: it is a decoy. Its renamed items spell "No Emeralds here".
- **Hanging sign above the chest**: "Chall 2: Emreald Blocks are Beautiful" is a hint for part 2 of the challenge, which points to emerald blocks.

## Flag

```text
VishwaCTF{m1n3cr4f7_15_fun}
```

## Tools used

- Python 3 (`zlib`, `struct`): a custom Anvil region and NBT parser
