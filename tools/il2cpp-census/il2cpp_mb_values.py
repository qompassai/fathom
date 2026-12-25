#!/usr/bin/env python3
"""IL2CPP serialized MonoBehaviour field-value extractor (fleet home: fathom).

Why the prior lane failed: fathom's expand_unity_monobehaviours rung took
its layout from *Managed* metadata, which an IL2CPP build does not ship.
The layout source that DOES exist is the IL2CPP metadata slice itself
(fathom il2cpp-index: 53 assemblies / 4,923 types / 21,894 fields for this
title, metadata v27.1) plus a generated TypeTree.

Route implemented here (the current estate route):
  1. Generate a TypeTree for the game's assemblies from the metadata slice
     using Cpp2IL or Il2CppDumper output (script.json / DummyDll) found in
     --il2cpp-out DIR; both emit per-type field order + managed type names.
  2. Map managed types to Unity serialized types (int/float/bool/string,
     Vector2/3, Color, enums -> int, arrays -> length-prefixed, nested
     serializable classes -> inline) and walk each MonoBehaviour's raw
     serialized payload from the bundle census (UnityPy if present, else
     the fathom census JSON's object offsets in --census FILE mode).
  3. Emit JSONL: one record per instance {class, path_id, fields:{...}}.
     Any field whose type cannot be mapped is emitted as
     {"__unmapped__": "<type>"} -- never silently dropped (completeness).

This module is the mapping + payload-walk core; it is unit-testable with
synthetic payloads (--self-test) and needs no Unity files. The primo seat
run supplies: data.unity3d, the slice, and Cpp2IL/Dumper output.

Alignment semantics (cured 2026-12-24, record:
census-layout-generator-cure-20261224; proven against 2,601 real Yusha
payloads with exact byte consumption, cross-checked node-for-node
against the game's own DummyDll typetrees):
  - bool: 1 byte, then the stream aligns up to 4 (the kAlignBytes
    metaflag on UInt8 nodes; UnityPy's TypeTreeHelper aligns after
    any flagged node).
  - 2-byte primitives align up to 2; all other primitives, PPtr,
    string lengths and array counts align up to 4 before reading.
  - string: int32 byte count + UTF-8 bytes, padded to 4.
  - primitive arrays are one packed block (no per-element padding);
    the stream aligns up to 4 after any array.
  - PPtr: int32 fileID + int64 pathID (12 bytes, not 8-aligned).
Layouts come from make_types.py (same toolset); types.json now carries
the Unity builtin layouts (Color/Gradient/MinMaxCurve/...), so the
walker's VEC shortcut is only a fallback for pre-cure types.json files.

Usage:
  il2cpp_mb_values.py --self-test
  il2cpp_mb_values.py --types types.json --payloads payloads.jsonl --out mb.jsonl
  il2cpp_mb_values.py --types types.json --payloads payloads.jsonl --check
types.json: {ClassName: [[field, managed_type], ...]}  (slice/Dumper order)
payloads.jsonl: {"class":..., "path_id":..., "data_hex":...} per line
--check prints per-class exact-consumption counts and exits 1 unless
every payload of every class consumes its payload exactly.
"""
import argparse, collections, json, struct, sys

PRIM = {"System.Int32": ("i", 4), "System.Single": ("f", 4), "System.Boolean": ("?", 1),
        "System.Int64": ("q", 8), "System.UInt32": ("I", 4), "System.Double": ("d", 8),
        "System.Int16": ("h", 2), "System.Byte": ("B", 1), "System.UInt64": ("Q", 8),
        "System.UInt16": ("H", 2), "System.SByte": ("b", 1), "System.Char": ("H", 2)}
VEC = {"UnityEngine.Vector2": 2, "UnityEngine.Vector3": 3, "UnityEngine.Vector4": 4,
       "UnityEngine.Color": 4, "UnityEngine.Quaternion": 4}


def _align(off, n):
    return (off + n - 1) // n * n


class Walker:
    def __init__(self, types):
        self.types = types
        self.unmapped = set()

    def read(self, t, buf, off):
        if t in PRIM:
            fmt, n = PRIM[t]
            if n == 2:
                off = _align(off, 2)
            elif n > 1:
                off = _align(off, 4)
            v = struct.unpack_from("<" + fmt, buf, off)[0]
            off += n
            if t == "System.Boolean":
                off = _align(off, 4)  # kAlignBytes: align AFTER a bool
            return v, off
        if t == "System.String":
            off = _align(off, 4)
            n = struct.unpack_from("<i", buf, off)[0]
            off += 4
            return buf[off:off + n].decode("utf-8", "replace"), off + ((n + 3) // 4) * 4
        if t == "PPtr" or t == "UnityEngine.PPtr":
            off = _align(off, 4)
            fid, pid = struct.unpack_from("<iq", buf, off)
            return {"m_FileID": fid, "m_PathID": pid}, off + 12
        if t.endswith("[]"):
            off = _align(off, 4)
            n = struct.unpack_from("<i", buf, off)[0]
            off += 4
            out = []
            elem = t[:-2]
            for _ in range(max(n, 0)):
                if elem in PRIM:  # primitive arrays: one packed block
                    fmt, sz = PRIM[elem]
                    if sz == 2:
                        off = _align(off, 2)
                    out.append(struct.unpack_from("<" + fmt, buf, off)[0])
                    off += sz
                else:
                    v, off = self.read(elem, buf, off)
                    out.append(v)
            return out, _align(off, 4)
        if t in VEC:  # float vectors read as lists (historical output shape)
            off = _align(off, 4)
            n = VEC[t]
            return list(struct.unpack_from(f"<{n}f", buf, off)), off + 4 * n
        if t in self.types:
            out = {}
            for fname, ftype in self.types[t]:
                out[fname], off = self.read(ftype, buf, off)
            return out, off
        self.unmapped.add(t)
        raise ValueError(f"unmapped type {t}")

    def walk(self, cls, data):
        out, off = {}, 0
        for fname, ftype in self.types[cls]:
            try:
                out[fname], off = self.read(ftype, data, off)
            except ValueError:
                out[fname] = {"__unmapped__": ftype}
        return out

    def walk_consumed(self, cls, data):
        """Like walk(), but returns (fields, consumed_offset) and lets
        errors propagate: the exact-consumption gate's entry point."""
        out, off = {}, 0
        for fname, ftype in self.types[cls]:
            out[fname], off = self.read(ftype, data, off)
        return out, off


def self_test():
    types = {"Pl_Ct": [["MaxHP", "System.Int32"], ["Speed", "System.Single"],
                       ["Name", "System.String"], ["Pos", "UnityEngine.Vector3"],
                       ["Flags", "System.Int32[]"], ["Sub", "SubCfg"],
                       ["Alive", "System.Boolean"], ["Score", "System.Int32"],
                       ["Marks", "System.Boolean[]"]],
             "SubCfg": [["On", "System.Boolean"], ["Rate", "System.Single"]],
             "UnityEngine.Vector3": [["x", "System.Single"], ["y", "System.Single"],
                                     ["z", "System.Single"]]}
    buf = struct.pack("<if", 120, 4.5)
    s = "Hero".encode()
    buf += struct.pack("<i", len(s)) + s  # already 4-aligned
    buf += struct.pack("<3f", 1.0, 2.0, 3.0)
    buf += struct.pack("<i3i", 3, 7, 8, 9)
    buf += struct.pack("<?", True) + b"\x00" * 3 + struct.pack("<f", 0.25)  # SubCfg: bool, align-after, float
    buf += struct.pack("<?", True) + b"\x00" * 3          # Alive + align-after
    buf += struct.pack("<i", 77)                          # Score
    buf += struct.pack("<i", 3) + b"\x01\x00\x01" + b"\x00"  # Marks: packed + align-after-array
    w = Walker(types)
    got, off = w.walk_consumed("Pl_Ct", buf)
    assert off == len(buf), f"consumed {off} != {len(buf)}"
    assert got["MaxHP"] == 120 and abs(got["Speed"] - 4.5) < 1e-6 and got["Name"] == "Hero"
    assert got["Pos"] == [1.0, 2.0, 3.0] and got["Flags"] == [7, 8, 9]
    assert got["Sub"]["On"] is True and abs(got["Sub"]["Rate"] - 0.25) < 1e-6
    assert got["Alive"] is True and got["Score"] == 77
    assert got["Marks"] == [True, False, True]
    print(json.dumps({"self_test": "PASS", "sample": got}))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--types")
    ap.add_argument("--payloads")
    ap.add_argument("--out", default="-")
    ap.add_argument("--check", action="store_true",
                    help="report per-class exact-consumption counts; exit 1 on any miss")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not a.types or not a.payloads:
        print("need --types and --payloads", file=sys.stderr)
        return 2
    w = Walker(json.load(open(a.types)))
    if a.check:
        per = collections.defaultdict(lambda: [0, 0, 0])
        for line in open(a.payloads):
            r = json.loads(line)
            data = bytes.fromhex(r["data_hex"])
            cls = r["class"]
            if cls not in w.types:
                per[cls][2] += 1
                continue
            try:
                _, off = w.walk_consumed(cls, data)
                per[cls][0 if off == len(data) else 1] += 1
            except Exception:
                per[cls][2] += 1
        bad = 0
        for cls in sorted(per):
            e, i, x = per[cls]
            bad += i + x
            print(f"{cls}: exact={e} inexact={i} err/nolayout={x}")
        print(f"TOTAL: exact={sum(v[0] for v in per.values())} "
              f"inexact={sum(v[1] for v in per.values())} "
              f"err/nolayout={sum(v[2] for v in per.values())}")
        return 1 if bad else 0
    out = sys.stdout if a.out == "-" else open(a.out, "w")
    for line in open(a.payloads):
        r = json.loads(line)
        rec = {"class": r["class"], "path_id": r.get("path_id"),
               "fields": w.walk(r["class"], bytes.fromhex(r["data_hex"]))}
        out.write(json.dumps(rec) + "\n")
    if w.unmapped:
        print(f"unmapped types: {sorted(w.unmapped)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
