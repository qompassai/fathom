#!/usr/bin/env python3
"""Apple-pack fixtures for census_apple_target: XML plist, binary plist,
NSKeyedArchiver (XML form), a hand-crafted minimal Mach-O 64, a truncated
Mach-O, and a garbage .plist. Deterministic: fixed bytes only.
Usage: gen_apple.py <files_root>"""
import struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def w(fid, name, data):
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)

# --- XML plist: dict {Name: FixtureWidget, Count: 7, Enabled: true}
xml_plist = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<plist version="1.0">\n<dict>\n'
    '<key>Name</key>\n<string>FixtureWidget</string>\n'
    '<key>Count</key>\n<integer>7</integer>\n'
    '<key>Enabled</key>\n<true/>\n'
    '</dict>\n</plist>\n'
).encode()
w("apple-plist-xml", "Info.plist", xml_plist)

# --- Binary plist (bplist00): dict {"a": 1}. Same construction as the
# handler's own unit test (apple.rs bplist_round_trip_via_python_fixture_shape).
def bplist_a1():
    data = bytearray(b"bplist00")
    obj0 = len(data); data += bytes([0xD1, 0x01, 0x02])   # dict(1) keys=[1] vals=[2]
    obj1 = len(data); data += bytes([0x51, 0x61])          # "a"
    obj2 = len(data); data += bytes([0x10, 0x01])          # int 1
    oto = len(data)
    for o in (obj0, obj1, obj2):
        data.append(o)
    trailer = bytearray(32)
    trailer[6] = 1; trailer[7] = 1                          # offset/ref sizes
    trailer[8:16] = (3).to_bytes(8, "big")                  # num objects
    trailer[16:24] = (0).to_bytes(8, "big")                 # top object
    trailer[24:32] = oto.to_bytes(8, "big")                 # offset table offset
    data += trailer
    return bytes(data)
w("apple-bplist", "fixture.plist", bplist_a1())

# --- NSKeyedArchiver archive (XML form): $objects [$null, Planted{name->widget}, class-def, "widget"]
keyed = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<plist version="1.0">\n<dict>\n'
    '<key>$archiver</key>\n<string>NSKeyedArchiver</string>\n'
    '<key>$version</key>\n<integer>100000</integer>\n'
    '<key>$top</key>\n<dict><key>root</key><dict><key>CF$UID</key><integer>1</integer></dict></dict>\n'
    '<key>$objects</key>\n<array>\n<string>$null</string>\n'
    '<dict><key>$class</key><dict><key>CF$UID</key><integer>2</integer></dict>'
    '<key>name</key><dict><key>CF$UID</key><integer>3</integer></dict></dict>\n'
    '<dict><key>$classname</key><string>Planted</string></dict>\n'
    '<string>widget</string>\n</array>\n'
    '</dict>\n</plist>\n'
).encode()
w("apple-keyed-archive", "archive.plist", keyed)

# --- Minimal Mach-O 64 (little-endian, arm64, MH_EXECUTE): header +
# LC_UUID + LC_SEGMENT_64 (__TEXT, no sections, fileoff 0, filesize = total).
UUID_BYTES = bytes.fromhex("00112233445566778899aabbccddeeff")
def macho_min():
    header_size = 32
    uuid_cmd = struct.pack("<II", 0x1B, 24) + UUID_BYTES          # LC_UUID
    total = header_size + 24 + 72
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72,
                      b"__TEXT" + bytes(10),
                      0x100000000, total, 0, total, 7, 5, 0, 0)    # LC_SEGMENT_64
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                      2, len(uuid_cmd) + len(seg), 0, 0)
    blob = hdr + uuid_cmd + seg
    assert len(blob) == total == 128
    return blob
w("apple-macho-min", "fixture.macho", macho_min())

# --- Truncated Mach-O: valid 64-bit magic, header cut at 14 bytes.
w("apple-macho-truncated", "truncated.macho",
  bytes.fromhex("cffaedfe") + bytes(10))

# --- Garbage named .plist: the handler's own census_bytes_rejects_garbage input.
w("apple-garbage", "thing.plist", b"not an apple file at all")

print("gen_apple done")
