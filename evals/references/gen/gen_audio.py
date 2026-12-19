#!/usr/bin/env python3
"""Audio fixtures (GAMES 2.3/2.4): WAV sine with independent ground truth,
truncated WAV, tiny header-valid Ogg/MP3, audio tree layout.
Usage: gen_audio.py <files_root>"""
import json, math, struct, sys
from pathlib import Path

root = Path(sys.argv[1])
RATE, FREQ, DUR = 22050, 440, 1.0
N = int(RATE * DUR)

def wav_bytes(samples, rate=RATE):
    data = b"".join(struct.pack("<h", s) for s in samples)
    hdr = (b"RIFF" + struct.pack("<I", 36 + len(data)) + b"WAVEfmt "
           + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
           + b"data" + struct.pack("<I", len(data)))
    return hdr + data

samples = [int(0.5 * 32767 * math.sin(2 * math.pi * FREQ * i / RATE)) for i in range(N)]
peak = max(abs(s) for s in samples) / 32768.0
rms = math.sqrt(sum((s / 32768.0) ** 2 for s in samples) / N)

d = root / "wav-sine-440"; d.mkdir(parents=True, exist_ok=True)
(d / "sine440.wav").write_bytes(wav_bytes(samples))
(d / "ground-truth.json").write_text(json.dumps(
    {"duration_s": DUR, "sample_rate": RATE, "channels": 1, "freq_hz": FREQ,
     "peak": peak, "rms": rms, "samples": N}, indent=2, sort_keys=True) + "\n")

d = root / "wav-truncated"; d.mkdir(parents=True, exist_ok=True)
(d / "truncated.wav").write_bytes(wav_bytes(samples)[:1000])  # header promises more

# tiny Ogg Vorbis header page: capture pattern + vorbis id header (30 bytes)
vorbis_id = b"\x01vorbis" + struct.pack("<IBIiiiB", 0, 2, 44100, 0, 0, 0, 0xB1)
page_body = b"\xff\xff\xff\xff"  # granule placeholder segment content
segs = bytes([len(vorbis_id)])
body = b"\x01\x05" + vorbis_id  # not used; build plainly below
ogg_page = (b"OggS\x00\x02" + struct.pack("<q", 0) + struct.pack("<I", 1)
            + struct.pack("<I", 0) + b"\x01" + segs + vorbis_id)
# CRC left zero: header-valid for sniffing, not a decodable stream (documented).
d = root / "ogg-tiny"; d.mkdir(parents=True, exist_ok=True)
(d / "tiny.ogg").write_bytes(ogg_page)

# header-valid MP3 frame: MPEG1 Layer III 128kbps 44100Hz header + zero payload
mp3 = b"\xff\xfb\x90\x00" + b"\x00" * 413
d = root / "mp3-tiny"; d.mkdir(parents=True, exist_ok=True)
(d / "tiny.mp3").write_bytes(mp3)

# audio tree: path vocabulary voice/ se/ bgm/
tree = root / "audio-tree"
for sub, src, name in (("voice", wav_bytes(samples), "line01.wav"),
                       ("se", wav_bytes(samples[:2205]), "click.wav"),
                       ("bgm", wav_bytes(samples), "theme.wav")):
    p = tree / sub; p.mkdir(parents=True, exist_ok=True)
    (p / name).write_bytes(src)
(tree / "voice" / "line02.ogg").write_bytes(ogg_page)
(tree / "bgm" / "theme.mp3").write_bytes(mp3)
(tree / "notes.txt").write_text("not audio\n")
print("gen_audio done")
