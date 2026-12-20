#!/usr/bin/env python3
"""ZIP fixtures (GAMES 2.5): known zip + adversarial variants.
Deterministic: pinned date_time (1980,1,1), fixed external attrs.
Usage: gen_zip.py <files_root>"""
import struct, sys, zipfile
from pathlib import Path

root = Path(sys.argv[1])
DT = (1980, 1, 1, 0, 0, 0)

def zi(name, method):
    i = zipfile.ZipInfo(name, date_time=DT)
    i.compress_type = method
    i.external_attr = 0o644 << 16
    return i

d = root / "zip-known"; d.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(d / "known.zip", "w") as z:
    z.writestr(zi("hello.txt", zipfile.ZIP_STORED), b"hello fixture\n")
    z.writestr(zi("data.bin", zipfile.ZIP_DEFLATED), bytes(range(256)) * 4)
    z.writestr(zi("sub/nested.txt", zipfile.ZIP_DEFLATED), b"nested content\n")

# zip-slip: one ../ entry + one benign
d = root / "zip-slip"; d.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(d / "slip.zip", "w") as z:
    z.writestr(zi("../evil.txt", zipfile.ZIP_STORED), b"evil\n")
    z.writestr(zi("good.txt", zipfile.ZIP_STORED), b"good\n")

# CRC-corrupt: build valid zip then flip a byte in the stored entry's data
d = root / "zip-crc-corrupt"; d.mkdir(parents=True, exist_ok=True)
p = d / "crc.zip"
with zipfile.ZipFile(p, "w") as z:
    z.writestr(zi("victim.txt", zipfile.ZIP_STORED), b"A" * 64)
raw = bytearray(p.read_bytes())
idx = raw.find(b"A" * 32)
raw[idx] = 0x42
p.write_bytes(bytes(raw))

# truncated central directory: cut the tail off a valid zip
d = root / "zip-truncated-cd"; d.mkdir(parents=True, exist_ok=True)
src = (root / "zip-known" / "known.zip").read_bytes()
(d / "truncated.zip").write_bytes(src[: len(src) // 2])

# unsupported compression method (99 = AES in some readers; raw method byte)
d = root / "zip-unsupported-method"; d.mkdir(parents=True, exist_ok=True)
p = d / "unsupported.zip"
with zipfile.ZipFile(p, "w") as z:
    z.writestr(zi("odd.bin", zipfile.ZIP_STORED), b"odd data\n")
    z.writestr(zi("fine.txt", zipfile.ZIP_STORED), b"fine\n")
raw = bytearray(p.read_bytes())
# local header of first entry: method at offset 8 (u16 LE)
struct.pack_into("<H", raw, 8, 99)
# central directory: find PK\x01\x02, method at +10
ci = raw.find(b"PK\x01\x02")
struct.pack_into("<H", raw, ci + 10, 99)
p.write_bytes(bytes(raw))
print("gen_zip done")
