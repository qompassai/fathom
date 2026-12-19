#!/usr/bin/env python3
"""Unity fixtures.

unityfs-bundle: a structurally complete UnityFS bundle (format 8, uncompressed
blocks-info + data block) carrying a real SerializedFile v22 with 3 types /
5 objects, built by replicating byte-for-byte the construction used by
fathom-native's own unity.rs unit-test builders (build_sf22 + build_bundle).
This is NOT a header-only fake: it carries full blocks-info, node directory
and payload data and parses through the same code paths as the handler tests.

Also: format-5 variant, declared-size-discrepancy variant, asset-tree
classifier fixtures (plain/prefixed/size-lie/high-entropy/text) and the
Ren'Py / fake-Unity game trees.
Usage: gen_unity.py <files_root>"""
import hashlib, os, struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def be32(n): return struct.pack(">I", n & 0xFFFFFFFF)

def build_sf22():
    body = bytearray()
    body += b"2022.3.1f1\x00"
    body += struct.pack("<I", 0)
    body.append(1)  # enableTypeTree
    body += struct.pack("<I", 3)
    for class_id, script_index in ((1, -1), (4, -1), (114, 2)):
        body += struct.pack("<i", class_id)
        body.append(0)
        body += struct.pack("<h", script_index)
        if class_id == 114:
            body += bytes([0x33] * 16) + bytes([0x44] * 16)
        else:
            body += bytes([0x55] * 16)
        body += struct.pack("<I", 0)  # tree nodes
        body += struct.pack("<I", 0)  # tree blob
        body += struct.pack("<i", 0)  # type dependencies
    body += struct.pack("<I", 5)
    while len(body) % 4:
        body.append(0)
    for i in range(5):
        body += struct.pack("<q", 2000 + i)
        body += struct.pack("<Q", i * 32)
        body += struct.pack("<I", 32)
        body += struct.pack("<i", 0)
    total = 48 + len(body)
    out = bytearray()
    out += be32(0); out += be32(0); out += be32(22); out += be32(0)
    out.append(0); out += b"\x00" * 3
    out += be32(len(body))            # metadata size
    out += struct.pack(">q", total)   # file size
    out += struct.pack(">q", 48)      # data offset
    out += struct.pack(">q", 0)       # unknown
    out += body
    assert len(out) == total, (len(out), total)
    return bytes(out)

def build_bundle(sf, plain=b"hello from the plain node\n", fmt=8, size_override=None):
    plain_data = sf + plain
    info = bytearray()
    info += bytes([0xAB] * 16)
    info += be32(1)                       # block count
    info += be32(len(plain_data))
    info += be32(len(plain_data))
    info += struct.pack(">H", 0)          # block compression: none
    info += be32(2)                       # node count
    info += struct.pack(">q", 0)
    info += struct.pack(">q", len(sf))
    info += be32(4)                       # serialized flag
    info += b"level0\x00"
    info += struct.pack(">q", len(sf))
    info += struct.pack(">q", len(plain))
    info += be32(0)
    info += b"readme.txt\x00"
    header = bytearray()
    header += b"UnityFS\x00"
    header += be32(fmt)
    header += b"5.x.x\x00"
    header += b"2021.3.1f1\x00"
    header_len = len(header) + 8 + 4 + 4 + 4
    data_start = (header_len + 15) // 16 * 16 if fmt >= 7 else header_len
    total = data_start + len(info) + len(plain_data)
    header += struct.pack(">q", size_override if size_override is not None else total)
    header += be32(len(info))
    header += be32(len(info))
    header += be32(0x40)                  # blocks+directory combined, compression none
    header += b"\x00" * (data_start - len(header))
    return bytes(header) + bytes(info) + plain_data

sf = build_sf22()
bundle = build_bundle(sf)

d = root / "unityfs-bundle"; d.mkdir(parents=True, exist_ok=True)
(d / "game.bundle").write_bytes(bundle)
(d / "level0").write_bytes(sf)

d = root / "unityfs-bundle-format5"; d.mkdir(parents=True, exist_ok=True)
(d / "old.bundle").write_bytes(build_bundle(sf, fmt=5))

d = root / "unityfs-bundle-size-lie"; d.mkdir(parents=True, exist_ok=True)
(d / "lie.bundle").write_bytes(build_bundle(sf, size_override=len(bundle) + 4096))

d = root / "unity-nonbundle"; d.mkdir(parents=True, exist_ok=True)
(d / "notabundle.bin").write_bytes(b"plain bytes, no UnityFS signature here\n")

# --- asset-tree classifier fixture (GAMES 2.2/2.15) ---
tree = root / "asset-tree"
tree.mkdir(parents=True, exist_ok=True)
(tree / "plain.bundle").write_bytes(bundle)
prefix = b"JUNK" * 4  # 16 junk bytes
prefixed = prefix + bundle
(tree / "prefixed.bundle").write_bytes(prefixed)
# size-lie prefixed: declared size does not reconcile
lie = bytearray(build_bundle(sf, size_override=len(bundle) + 999))
(tree / "prefixed-lie.bundle").write_bytes(prefix + bytes(lie))
# high-entropy non-bundle (deterministic PRNG bytes)
seed = 12345
ent = bytearray()
x = seed
for _ in range(8192):
    x = (x * 1103515245 + 12345) & 0x7FFFFFFF
    ent.append((x >> 8) & 0xFF)
(tree / "random.bin").write_bytes(bytes(ent))
(tree / "notes.txt").write_text("a plain text file\n")

# --- game trees (GAMES 2.1) ---
renpy = root / "renpy-tree"
(renpy / "game").mkdir(parents=True, exist_ok=True)
(renpy / "game" / "script.rpy").write_text('label start:\n    "Fixture line."\n    return\n')
(renpy / "game" / "script.rpyc").write_bytes(b"RENPY RPC2 fixture stand-in bytes")
(renpy / "game" / "audio").mkdir(exist_ok=True)
(renpy / "game" / "images").mkdir(exist_ok=True)
(renpy / "README.txt").write_text("Fixture Ren'Py-shaped tree.\n")

unity_tree = root / "unity-tree"
data_dir = unity_tree / "FixtureGame_Data"
data_dir.mkdir(parents=True, exist_ok=True)
(data_dir / "app.info").write_text("Fixture\nFixtureGame\n")
(data_dir / "boot.config").write_text("gfx-enable-gfx-jobs=1\n")
(data_dir / "level0").write_bytes(sf)
(data_dir / "sharedassets0.assets").write_bytes(sf)
(unity_tree / "FixtureGame.exe").write_bytes(b"MZ fixture executable")
print("gen_unity done")
