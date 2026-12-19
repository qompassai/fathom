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

# proof subject for the Ghidra cold path: a hand-crafted minimal
# ELF64 (x86-64, ET_EXEC) whose entry function sits at 0x401000, so a
# real Ghidra import produces a functions record at key "00401000".
# Layout: 64-byte ELF header, one 56-byte PT_LOAD program header
# (image base 0x400000, file offset == vaddr - base), zero padding to
# offset 0x1000, then an 11-byte entry function
# (push rbp; mov rbp,rsp; mov eax,42; pop rbp; ret).
def elf64_subject():
    code = bytes([0x55, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00,
                  0x00, 0x5D, 0xC3])
    total = 0x1000 + len(code)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, 0x3E, 1, 0x401000, 64, 0, 0,
        64, 56, 1, 0, 0, 0)
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    blob = ehdr + phdr
    blob += bytes(0x1000 - len(blob))
    return blob + code

w("proof-subject-binary", "subject.elf", elf64_subject())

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
