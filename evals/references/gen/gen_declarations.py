#!/usr/bin/env python3
"""Intake corpus + declaration fixtures (CORE sec.7/9/10).
Declarations are hand-written in the exact corpus-declaration/1 line format
with RELATIVE item paths (resolved against the declaration's directory) and a
fixed created timestamp, so they are byte-deterministic.
Usage: gen_declarations.py <files_root>"""
import hashlib, sys
from pathlib import Path

root = Path(sys.argv[1])

def sha(b): return hashlib.sha256(b).hexdigest()

# corpus-small: the declared corpus itself
corpus = root / "corpus-small"
(corpus / "sub").mkdir(parents=True, exist_ok=True)
items_small = [
    ("notes.txt", b"fixture corpus notes\n"),
    ("sub/blob.bin", bytes(range(32))),
    ("model.gguf", b"GGUF" + b"\x00" * 60),
]
for rel, data in items_small:
    (corpus / rel).write_bytes(data)
(corpus / "empty-note.txt").write_bytes(b"")

(root / "corpus-empty").mkdir(parents=True, exist_ok=True)

def declaration(fid, items, origin="corpus", origin_name="fixture"):
    lines = ["corpus-declaration/1", "declared-by: fathom-evals-fixture",
             "created: unix:1766232000", "consumer: fathom-evals"]
    for rel, data in items:
        lines.append(f"item\tsha256={sha(data)}\tbytes={len(data)}\torigin={origin}"
                     f"\torigin-name={origin_name}\tpath={rel}")
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    (d / "declaration.txt").write_text("\n".join(lines) + "\n")
    return d

# declaration-ok: declaration + items that still match (items beside it)
d = declaration("declaration-ok",
                [("a.txt", b"alpha\n"), ("b.bin", bytes(range(16)))])
(d / "a.txt").write_bytes(b"alpha\n")
(d / "b.bin").write_bytes(bytes(range(16)))

# declaration-screen: items for intake_screen legs (plain text -> HELD,
# minimal GGUF-magic file -> gate leg, small zip added by gen_zip.py)
d = declaration("declaration-screen",
                [("plain.txt", b"unknown type content\n"),
                 ("tiny.gguf", b"GGUF" + b"\x00" * 60)])
(d / "plain.txt").write_bytes(b"unknown type content\n")
(d / "tiny.gguf").write_bytes(b"GGUF" + b"\x00" * 60)

# declaration-tampered: declaration says X, disk has modified + missing items
d = declaration("declaration-tampered",
                [("kept.txt", b"original\n"), ("gone.txt", b"ghost\n")])
(d / "kept.txt").write_bytes(b"MODIFIED\n")  # hash mismatch; gone.txt absent
print("gen_declarations done")
