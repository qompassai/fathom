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

Usage:
  il2cpp_mb_values.py --self-test
  il2cpp_mb_values.py --types types.json --payloads payloads.jsonl --out mb.jsonl
types.json: {ClassName: [[field, managed_type], ...]}  (slice/Dumper order)
payloads.jsonl: {"class":..., "path_id":..., "data_hex":...} per line
"""
import argparse, json, struct, sys

PRIM = {"System.Int32":("i",4),"System.Single":("f",4),"System.Boolean":("?",1),
        "System.Int64":("q",8),"System.UInt32":("I",4),"System.Double":("d",8),
        "System.Int16":("h",2),"System.Byte":("B",1)}
VEC = {"UnityEngine.Vector2":2,"UnityEngine.Vector3":3,"UnityEngine.Vector4":4,
       "UnityEngine.Color":4,"UnityEngine.Quaternion":4}

def align_of(t):
    # Unity serialized layout: a field is aligned to its natural size
    # capped at 4 (measured on the Yusha Prototype seat run, 2026-12-20:
    # alignment-aware walking took exact-consumption records from
    # 540/34 classes packed to 592/39 classes; bool/byte stay packed).
    if t in PRIM: return min(PRIM[t][1], 4)
    return 4

class Walker:
    def __init__(self, types): self.types = types; self.unmapped = set()
    def read(self, t, buf, off):
        a = align_of(t)
        if a > 1: off = (off + a - 1)//a*a
        if t in PRIM:
            fmt, n = PRIM[t]; return struct.unpack_from("<"+fmt, buf, off)[0], off+n
        if t == "System.String":
            n = struct.unpack_from("<i", buf, off)[0]; off += 4
            return buf[off:off+n].decode("utf-8","replace"), off + ((n+3)//4)*4
        if t in VEC:
            n = VEC[t]; return list(struct.unpack_from(f"<{n}f", buf, off)), off+4*n
        if t.endswith("[]"):
            n = struct.unpack_from("<i", buf, off)[0]; off += 4; out = []
            for _ in range(max(n,0)):
                v, off = self.read(t[:-2], buf, off); out.append(v)
            return out, off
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

def self_test():
    types = {"Pl_Ct":[["MaxHP","System.Int32"],["Speed","System.Single"],
                      ["Name","System.String"],["Pos","UnityEngine.Vector3"],
                      ["Flags","System.Int32[]"],["Sub","SubCfg"]],
             "SubCfg":[["On","System.Boolean"],["Rate","System.Single"]]}
    buf = struct.pack("<if", 120, 4.5)
    s = "Hero".encode(); buf += struct.pack("<i", len(s)) + s  # already 4-aligned
    buf += struct.pack("<3f", 1.0, 2.0, 3.0)
    buf += struct.pack("<i3i", 3, 7, 8, 9)
    buf += struct.pack("<?", True) + b"\x00"*3 + struct.pack("<f", 0.25)  # bool, then pad-to-4, then float (Unity aligned layout)
    w = Walker(types); got = w.walk("Pl_Ct", buf)
    assert got["MaxHP"]==120 and abs(got["Speed"]-4.5)<1e-6 and got["Name"]=="Hero"
    assert got["Pos"]==[1.0,2.0,3.0] and got["Flags"]==[7,8,9] and got["Sub"]["On"] is True
    print(json.dumps({"self_test":"PASS","sample":got})); return 0

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--types"); ap.add_argument("--payloads"); ap.add_argument("--out", default="-")
    a = ap.parse_args()
    if a.self_test: return self_test()
    if not a.types or not a.payloads: print("need --types and --payloads", file=sys.stderr); return 2
    w = Walker(json.load(open(a.types)))
    out = sys.stdout if a.out=="-" else open(a.out,"w")
    for line in open(a.payloads):
        r = json.loads(line)
        try:
            rec = {"class":r["class"],"path_id":r.get("path_id"),
                   "fields": w.walk(r["class"], bytes.fromhex(r["data_hex"]))}
        except Exception as e:  # one bad payload must not kill the run (seat-run cure, 2026-12-20)
            rec = {"class":r["class"],"path_id":r.get("path_id"),
                   "fields": {"__error__": f"{type(e).__name__}: {e}"}}
        out.write(json.dumps(rec)+"\n")
    if w.unmapped: print(f"unmapped types: {sorted(w.unmapped)}", file=sys.stderr)
    return 0

if __name__ == "__main__": sys.exit(main())
