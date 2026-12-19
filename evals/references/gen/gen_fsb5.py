#!/usr/bin/env python3
"""FSB5 fixtures (GAMES 2.11-2.13): hand-built per the published FSB5 layout
as parsed by fathom-native audio_re.rs. One PCM16 subsound, 22050 Hz mono.
Usage: gen_fsb5.py <files_root>"""
import math, struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def bank(num_samples=2205, rate_index=5, channels_bits=0, name=b"fixture_pcm"):
    # PCM16 samples: 440 Hz sine at 22050 Hz
    pcm = b"".join(struct.pack("<h", int(0.5 * 32767 * math.sin(2 * math.pi * 440 * i / 22050)))
                   for i in range(num_samples))
    # sample header u64: samples<<34 | data_offset(0)<<7 | ch<<5 | rate<<1 | extra=0
    mode = (num_samples << 34) | (channels_bits << 5) | (rate_index << 1)
    sample_headers = struct.pack("<Q", mode)
    name_table = name + b"\x00"
    # name table offset entry: u32 offset of name within table (single name at 0)
    name_table = struct.pack("<I", 0) + name_table
    header_size = 60  # FSB5 version 1 base header (0x3C)
    data_size = len(pcm)
    hdr = b"FSB5"
    hdr += struct.pack("<IIIIII", 1, 1, len(sample_headers), len(name_table), data_size, 2)  # version, subsounds, shsize, ntsize, dsize, codec=pcm16
    hdr += b"\x00" * 4          # reserved
    hdr += bytes(range(16))    # hash/guid (fixed)
    hdr += b"\x00" * 8         # salt
    hdr += b"\x00" * 4         # padding to 0x3C
    hdr += b"\x00" * (header_size - len(hdr))
    assert len(hdr) == header_size
    return hdr + sample_headers + name_table + pcm

d = root / "fsb5-pcm-bank"; d.mkdir(parents=True, exist_ok=True)
(d / "bank.fsb").write_bytes(bank())
d = root / "fsb5-two-banks"; d.mkdir(parents=True, exist_ok=True)
(d / "two.fsb").write_bytes(bank() + bank(num_samples=1103))
d = root / "fsb5-bad-magic"; d.mkdir(parents=True, exist_ok=True)
bad = bytearray(bank()); bad[0:4] = b"FSB4"
(d / "bad.fsb").write_bytes(bytes(bad))
print("gen_fsb5 done")
