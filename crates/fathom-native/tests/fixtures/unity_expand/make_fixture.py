#!/usr/bin/env python3
"""Synthetic Aura2-shaped fixture for the F6 determination.

Builds a Unity *_Data directory:
  <root>/Managed/UnityEngine.CoreModule.dll  (Object, ScriptableObject defs)
  <root>/Managed/Game.Core.dll               (config Data classes)
  <root>/globalgamemanagers.assets           (SerializedFile v22, typetrees
                                              stripped, MonoScripts for every
                                              class, MonoBehaviour instances
                                              for all but one Data class)

Game.Core classes:
  WidgetConfig : ScriptableObject  i4,i4,string,string[],r4,bool,PPtr fields
  EnemyConfig  : ScriptableObject  i4,i4,string fields (3 instances)
  RefTarget    : UnityEngine.Object (PPtr target type, no fields)
  GhostData    : ScriptableObject  Cost i4, MasteryPoints i4 -- MonoScript
                                   ships, NO instance (NOT RECOVERED case 1)
  OrphanData   : ScriptableObject  OrphanValue i4 -- no MonoScript either
                                   (NOT RECOVERED case 2)

All values are synthetic; no Aura2 content is used.
"""
import struct
import sys
from pathlib import Path

# ---------------------------------------------------------------- PE / ECMA-335

def compressed(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return struct.pack(">H", n | 0x8000)
    return struct.pack(">I", n | 0xC0000000)


class Strings:
    def __init__(self):
        self.buf = bytearray(b"\x00")
        self.index = {"": 0}

    def add(self, s: str) -> int:
        if s in self.index:
            return self.index[s]
        off = len(self.buf)
        self.buf += s.encode() + b"\x00"
        self.index[s] = off
        return off


class Blobs:
    def __init__(self):
        self.buf = bytearray(b"\x00")
        self.index = {b"": 0}

    def add(self, b: bytes) -> int:
        if b in self.index:
            return self.index[b]
        off = len(self.buf)
        self.buf += compressed(len(b)) + b
        self.index[b] = off
        return off


def sig_field(type_bytes: bytes) -> bytes:
    return b"\x06" + type_bytes


I4 = b"\x08"
R4 = b"\x0c"
BOOL = b"\x02"
STRING = b"\x0e"


def szarray(elem: bytes) -> bytes:
    return b"\x1d" + elem


def class_type(typedef_row: int) -> bytes:
    # CLASS + TypeDefOrRef coded (tag 0 = TypeDef)
    return b"\x12" + compressed((typedef_row << 2) | 0)


def build_dll(assembly_name, assembly_refs, type_refs, type_defs, fields):
    """type_refs: [(scope_assemblyref_row, name, namespace)]
    type_defs:   [(flags, name, namespace, extends, field_begin)]
                 extends = ('ref', row) | ('def', row) | None
    fields:      [(flags, name, sig_bytes)] in row order; type_defs'
                 field_begin is 1-based into this list; the last def's
                 range runs to len(fields)."""
    strings = Strings()
    blobs = Blobs()
    for _, name, ns in type_refs:
        strings.add(name); strings.add(ns)
    for _, name, ns, _, _ in type_defs:
        strings.add(name); strings.add(ns)
    for _, name, sig in fields:
        strings.add(name); blobs.add(sig)
    strings.add(assembly_name)
    for ref in assembly_refs:
        strings.add(ref)

    rows = {0: 1, 1: len(type_refs), 2: len(type_defs), 4: len(fields),
            32: 1, 35: len(assembly_refs)}
    valid = 0
    for t in rows:
        valid |= 1 << t

    tables = bytearray()
    tables += struct.pack("<I", 0)          # reserved
    tables += bytes([2, 0, 0, 1])           # major, minor, heap sizes=0, reserved
    tables += struct.pack("<Q", valid)
    tables += struct.pack("<Q", 0)          # sorted
    for t in sorted(rows):
        tables += struct.pack("<I", rows[t])
    # Module (0): generation, name, mvid, encid, encbaseid
    tables += struct.pack("<HHHHH", 0, strings.add(assembly_name + ".dll"), 0, 0, 0)
    # TypeRef (1): scope coded (AssemblyRef tag 2), name, namespace
    for scope_row, name, ns in type_refs:
        tables += struct.pack("<HHH", (scope_row << 2) | 2, strings.add(name), strings.add(ns))
    # TypeDef (2): flags, name, namespace, extends coded, fieldlist, methodlist
    for i, (flags, name, ns, extends, field_begin) in enumerate(type_defs):
        if extends is None:
            ext = 0
        elif extends[0] == "ref":
            ext = (extends[1] << 2) | 1
        else:
            ext = (extends[1] << 2) | 0
        tables += struct.pack("<IHHHHH", flags, strings.add(name),
                              strings.add(ns), ext, field_begin, 1)
    # Field (4): flags, name, signature blob
    for flags, name, sig in fields:
        tables += struct.pack("<HHH", flags, strings.add(name), blobs.add(sig))
    # Assembly (32)
    tables += struct.pack("<IHHHHIHHH", 0x8004, 1, 0, 0, 0, 0, 0,
                          strings.add(assembly_name), 0)
    # AssemblyRef (35)
    for ref in assembly_refs:
        tables += struct.pack("<HHHHIHHHH", 0, 0, 0, 0, 0, 0, strings.add(ref), 0, 0)

    # metadata root
    streams_data = {"#~": bytes(tables), "#Strings": bytes(strings.buf),
                    "#Blob": bytes(blobs.buf)}
    version = b"v4.0.30319\x00"
    version += b"\x00" * ((4 - len(version) % 4) % 4)
    header_len = 16 + len(version) + 4
    names = list(streams_data)
    for n in names:
        header_len += 8 + ((len(n) + 1 + 3) // 4) * 4
    root = bytearray()
    root += struct.pack("<IHHI", 0x424A5342, 1, 1, 0)
    root += struct.pack("<I", len(version)) + version
    root += struct.pack("<HH", 0, len(names))
    offset = header_len
    body = bytearray()
    for n in names:
        data = streams_data[n]
        root += struct.pack("<II", offset, len(data))
        nb = n.encode() + b"\x00"
        nb += b"\x00" * ((4 - len(nb) % 4) % 4)
        root += nb
        body += data
        offset += len(data)
        while offset % 4:
            body += b"\x00"
            offset += 1
    root += body
    metadata = bytes(root)

    # CLI header (0x48 bytes) + metadata, in one .text section
    section_rva = 0x2000
    cli = bytearray(0x48)
    struct.pack_into("<I", cli, 0, 0x48)
    struct.pack_into("<HH", cli, 4, 2, 5)
    struct.pack_into("<II", cli, 8, section_rva + 0x48, len(metadata))
    struct.pack_into("<I", cli, 16, 1)  # flags: IL only
    section = bytes(cli) + metadata
    section += b"\x00" * ((0x200 - len(section) % 0x200) % 0x200)

    # DOS header + stub to 0x80; e_lfanew at 0x3c
    pe = bytearray(0x80)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe += b"PE\x00\x00"
    pe += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x2022)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)          # PE32+
    struct.pack_into("<I", opt, 16, 0x2000)        # entry point rva (unused)
    struct.pack_into("<I", opt, 20, 0x2000)        # base of code
    struct.pack_into("<Q", opt, 24, 0x140000000)   # image base
    struct.pack_into("<I", opt, 32, 0x2000)        # section alignment
    struct.pack_into("<I", opt, 36, 0x200)         # file alignment
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", opt, 56, 0x4000)        # size of image
    struct.pack_into("<I", opt, 60, 0x200)         # size of headers
    struct.pack_into("<H", opt, 68, 3)             # subsystem CUI
    struct.pack_into("<I", opt, 108, 16)           # NumberOfRvaAndSizes
    # data directories start at offset 112 in a PE32+ optional header;
    # directory 14 (CLR) at 112 + 14*8 = 224
    struct.pack_into("<II", opt, 224, section_rva, 0x48)
    pe += opt
    sec = bytearray(40)
    sec[0:6] = b".text\x00"
    struct.pack_into("<I", sec, 8, len(section))   # virtual size
    struct.pack_into("<I", sec, 12, section_rva)
    struct.pack_into("<I", sec, 16, len(section))  # raw size
    struct.pack_into("<I", sec, 20, 0x200)         # raw ptr
    struct.pack_into("<I", sec, 36, 0x60000020)
    pe += sec
    pe += b"\x00" * (0x200 - len(pe))
    pe += section
    return bytes(pe)


PUB = 0x0006

core_dll = build_dll(
    "UnityEngine.CoreModule",
    [],
    [],
    [
        (0x00000001, "<Module>", "", None, 1),
        (0x00000101, "Object", "UnityEngine", None, 1),
        (0x00000101, "ScriptableObject", "UnityEngine", ("def", 2), 1),
    ],
    [],
)

game_dll = build_dll(
    "Game.Core",
    ["UnityEngine.CoreModule"],
    [
        (1, "ScriptableObject", "UnityEngine"),
        (1, "Object", "UnityEngine"),
    ],
    [
        (0x00000001, "<Module>", "", None, 1),
        (0x00000101, "WidgetConfig", "Game.Config", ("ref", 1), 1),
        (0x00000101, "EnemyConfig", "Game.Config", ("ref", 1), 8),
        (0x00000101, "RefTarget", "Game.Config", ("ref", 2), 11),
        (0x00000101, "GhostData", "Game.Config", ("ref", 1), 11),
        (0x00000101, "OrphanData", "Game.Config", ("ref", 1), 13),
    ],
    [
        (PUB, "MaxHandSize", sig_field(I4)),
        (PUB, "StartCount", sig_field(I4)),
        (PUB, "Title", sig_field(STRING)),
        (PUB, "Keys", sig_field(szarray(STRING))),
        (PUB, "Ratio", sig_field(R4)),
        (PUB, "Enabled", sig_field(BOOL)),
        (PUB, "Friend", sig_field(class_type(4))),  # RefTarget typedef row 4
        (PUB, "Level", sig_field(I4)),
        (PUB, "Health", sig_field(I4)),
        (PUB, "Background", sig_field(STRING)),
        (PUB, "Cost", sig_field(I4)),
        (PUB, "MasteryPoints", sig_field(I4)),
        (PUB, "OrphanValue", sig_field(I4)),
    ],
)

# ---------------------------------------------------------------- SerializedFile

def aligned_string(s: str) -> bytes:
    b = s.encode()
    out = struct.pack("<i", len(b)) + b
    while len(out) % 4:
        out += b"\x00"
    return out


def mono_script_payload(cls, ns, asm):
    out = aligned_string(cls)
    out += struct.pack("<i", 0)
    out += b"\x00" * 16
    out += aligned_string(cls)
    out += aligned_string(ns)
    out += aligned_string(asm)
    out += b"\x00"
    return out


def mb_payload(script_path, fields_bytes):
    out = struct.pack("<i", 0) + struct.pack("<q", 4242)
    out += b"\x01" + b"\x00" * 3
    out += struct.pack("<i", 0) + struct.pack("<q", script_path)
    out += aligned_string("")
    out += fields_bytes
    return out


def fld_string(s):
    return aligned_string(s)


def fld_string_array(items):
    out = struct.pack("<i", len(items))
    for it in items:
        out += aligned_string(it)
    return out


widget_fields = (
    struct.pack("<i", 10) + struct.pack("<i", 5)
    + fld_string("Starter")
    + fld_string_array(["A", "B"])
    + struct.pack("<f", 1.5)
    + struct.pack("<i", 1)
    + struct.pack("<i", 0) + struct.pack("<q", 777)
)
enemy_fields = [
    struct.pack("<i", lv) + struct.pack("<i", hp) + fld_string(bg)
    for lv, hp, bg in [(1, 150, "bg/aura1"), (8, 400, "bg/lioness"), (70, 600, "bg/luxanna")]
]

objects = []  # (path_id, class_id, payload)
scripts = [
    (1001, "WidgetConfig", "Game.Config", "Game.Core"),
    (1002, "EnemyConfig", "Game.Config", "Game.Core"),
    (1004, "GhostData", "Game.Config", "Game.Core"),
    # OrphanData: no MonoScript anywhere -- DLL-metadata-only case.
]
for pid, cls, ns, asm in scripts:
    objects.append((pid, 115, mono_script_payload(cls, ns, asm)))
objects.append((2001, 114, mb_payload(1001, widget_fields)))
for i, ef in enumerate(enemy_fields):
    objects.append((2002 + i, 114, mb_payload(1002, ef)))
# GhostData (1004): MonoScript ships, NO MonoBehaviour instance.

meta = bytearray()
meta += b"6000.3.12f1\x00"
meta += struct.pack("<I", 0)   # script compatibility
meta += b"\x00"                # type trees disabled
meta += struct.pack("<I", 2)   # type count
for idx, class_id in enumerate([114, 115]):
    meta += struct.pack("<i", class_id)
    meta += b"\x00"            # is_stripped
    meta += struct.pack("<h", idx)
    if class_id == 114:
        meta += b"\x51" * 16   # script id
    meta += b"\x52" * 16       # type hash
meta += struct.pack("<I", len(objects))
start = 0
for pid, class_id, payload in objects:
    while len(meta) % 4:
        meta += b"\x00"
    meta += struct.pack("<q", pid)
    meta += struct.pack("<I", start) + struct.pack("<I", 0)  # byte_start u64 LE
    start += len(payload)
    meta += struct.pack("<I", len(payload))
    meta += struct.pack("<i", 1 if class_id == 115 else 0)
meta += struct.pack("<i", 0)   # script types: none
meta += struct.pack("<i", 0)   # externals: none

data_offset = 48 + len(meta)
file_size = data_offset + start
sf = bytearray()
sf += struct.pack(">I", len(meta)) + struct.pack(">I", file_size)
sf += struct.pack(">I", 22) + struct.pack(">I", data_offset)
sf += b"\x00" + b"\x00" * 3
sf += struct.pack(">I", len(meta)) + struct.pack(">Q", file_size)
sf += struct.pack(">Q", data_offset) + struct.pack(">q", 0)
sf += meta
for _, _, payload in objects:
    sf += payload

root = Path(sys.argv[1])
(root / "Managed").mkdir(parents=True, exist_ok=True)
(root / "Managed" / "UnityEngine.CoreModule.dll").write_bytes(core_dll)
(root / "Managed" / "Game.Core.dll").write_bytes(game_dll)
(root / "globalgamemanagers.assets").write_bytes(bytes(sf))
print(f"fixture at {root}: core={len(core_dll)}B game={len(game_dll)}B sf={len(sf)}B")
