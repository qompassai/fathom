#!/usr/bin/env python3
"""ART-pack image fixtures: tiny deterministic PNGs with known palettes/pixels.
Pure stdlib (zlib/struct), no timestamps, no randomness.
Usage: gen_art.py <files_root>  (writes <root>/<fixture-id>/<file>)"""
import struct, sys, zlib
from pathlib import Path

root = Path(sys.argv[1])

def png(width, height, rows):
    """rows: list of list of (r,g,b) tuples, RGB8, filter 0 per scanline."""
    raw = b""
    for row in rows:
        raw += b"\x00" + b"".join(bytes(px) for px in row)
    def chunk(typ, data):
        c = struct.pack(">I", len(data)) + typ + data
        return c + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def w(fid, name, data):
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)

R, G, B, W = (255,0,0), (0,255,0), (0,0,255), (255,255,255)
# 4x4, four colours, 4 px each
w("art-palette-4x4", "palette.png", png(4, 4, [
    [R,R,G,G],[R,R,G,G],[B,B,W,W],[B,B,W,W]]))
# 2x2 solid #804020
S = (128,64,32)
w("art-solid", "solid.png", png(2, 2, [[S,S],[S,S]]))
# 4x1 grayscale gradient 0/85/170/255
w("art-gradient", "gradient.png", png(4, 1, [[(0,0,0),(85,85,85),(170,170,170),(255,255,255)]]))
# non-image bytes in a .png-named file
w("art-nonimage", "fake.png", b"this is not an image file at all\n")
# genuine PNG bytes (2x2 solid red) in a .jpg-named file: format-vs-extension
w("art-misnamed", "photo.jpg", png(2, 2, [[R,R],[R,R]]))
print("gen_art done")
