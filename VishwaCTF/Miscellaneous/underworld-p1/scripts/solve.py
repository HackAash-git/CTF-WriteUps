#!/usr/bin/env python3
"""UnderWorld (part 1): find renamed items inside containers in a Minecraft world.

Usage:
    unzip handout_Oczmx6J.zip
    python3 scripts/solve.py UnderWorld

Reads every region file (Anvil .mca format) without Minecraft, and prints the
custom item names of each chest/barrel, joined in slot order.
"""
import struct
import sys
import zlib
from pathlib import Path


def read_tag(data, i, tag_type):
    """Minimal NBT reader: returns (value, next_offset)."""
    fixed = {1: ">b", 2: ">h", 3: ">i", 4: ">q", 5: ">f", 6: ">d"}
    if tag_type in fixed:
        fmt = fixed[tag_type]
        size = struct.calcsize(fmt)
        return struct.unpack(fmt, data[i:i + size])[0], i + size
    if tag_type == 8:  # string
        n = struct.unpack(">H", data[i:i + 2])[0]
        return data[i + 2:i + 2 + n].decode("utf-8", "replace"), i + 2 + n
    if tag_type == 9:  # list
        elem_type, n = data[i], struct.unpack(">i", data[i + 1:i + 5])[0]
        i += 5
        items = []
        for _ in range(n):
            value, i = read_tag(data, i, elem_type)
            items.append(value)
        return items, i
    if tag_type == 10:  # compound
        out = {}
        while True:
            child_type = data[i]
            i += 1
            if child_type == 0:
                return out, i
            n = struct.unpack(">H", data[i:i + 2])[0]
            name = data[i + 2:i + 2 + n].decode("utf-8", "replace")
            out[name], i = read_tag(data, i + 2 + n, child_type)
    if tag_type in (7, 11, 12):  # byte/int/long arrays: skip the contents
        n = struct.unpack(">i", data[i:i + 4])[0]
        width = {7: 1, 11: 4, 12: 8}[tag_type]
        return None, i + 4 + n * width
    raise ValueError(f"unknown NBT tag type {tag_type}")


def chunks(region_file):
    raw = region_file.read_bytes()
    for slot in range(1024):
        sector = int.from_bytes(raw[slot * 4:slot * 4 + 3], "big")
        if not sector:
            continue
        offset = sector * 4096
        length = struct.unpack(">I", raw[offset:offset + 4])[0]
        if raw[offset + 4] != 2:  # 2 = zlib, used by all chunks in this world
            continue
        data = zlib.decompress(raw[offset + 5:offset + 4 + length])
        name_len = struct.unpack(">H", data[1:3])[0]
        yield read_tag(data, 3 + name_len, 10)[0]


def main(world):
    for region in sorted(Path(world, "region").glob("*.mca")):
        for chunk in chunks(region):
            for block in chunk.get("block_entities", []):
                if block.get("id") == "minecraft:hanging_sign":
                    print(f"sign at {block['x']},{block['y']},{block['z']}:",
                          " / ".join(block["front_text"]["messages"]))
                items = sorted(block.get("Items", []), key=lambda item: item["Slot"])
                names = [item.get("components", {}).get("minecraft:custom_name") for item in items]
                if any(names):
                    print(f"{block['id']} at {block['x']},{block['y']},{block['z']}:",
                          "".join(name or "" for name in names))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "UnderWorld")
