#!/usr/bin/env python3
"""Core-pack small file fixtures: pairs, subjects, GGUF-adjacent, safetensors, pickle.
Deterministic: fixed bytes only. Usage: gen_core_files.py <files_root>"""
import hashlib, json, struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def w(fid, name, data):
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)

# compare_artifacts fixtures
same = b"fathom-eval-pair-identical\n" * 4
w("pair-identical", "a.bin", same)
w("pair-identical", "b.bin", same)
w("pair-differing", "a.bin", b"A" * 100)
w("pair-differing", "b.bin", b"B" * 130)  # differs in content and size (+30)
w("empty-file", "empty.bin", b"")

# proof subject: 3-byte file + a small dummy binary
w("proof-subject", "subject.bin", b"\x7fEL")
w("proof-subject", "subject2.bin", bytes(range(64)))

# non-GGUF bytes in a .gguf-named file (scan_gguf_artifact adversarial)
w("non-gguf", "not-a-model.gguf", b"this is plain text, not a GGUF artifact\n")
# corrupt-magic GGUF: GGUF magic present but header truncated/garbage
w("gguf-bad-magic", "bad-magic.gguf", b"GGUF" + b"\xff" * 28)
w("gguf-wrong-magic", "wrong-magic.gguf", b"GGUX" + b"\x00" * 60)

# safetensors: exact header accounting. {"w": F32 [2]} + 8 bytes
hdr = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}},
                 separators=(",", ":"), sort_keys=True).encode()
w("safetensors-clean", "clean.safetensors", struct.pack("<Q", len(hdr)) + hdr + struct.pack("<ff", 1.0, 2.0))
# safetensors with lying header length (truncated)
w("safetensors-truncated", "truncated.safetensors", struct.pack("<Q", len(hdr)) + hdr[:10])

# pickle-risk: protocol 2 pickle with a global reference (posix system)
pickle_bytes = b"\x80\x02cposix\nsystem\nq\x00U\x04echoq\x01\x85q\x02."
w("pickle-risk", "risk.pkl", pickle_bytes)
print("gen_core_files done")
