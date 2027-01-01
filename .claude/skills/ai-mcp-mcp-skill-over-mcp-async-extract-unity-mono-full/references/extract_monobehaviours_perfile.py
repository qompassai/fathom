#!/usr/bin/env python3
"""Pass 5 (per-file): MonoBehaviours resolved against their OWN serialized
file's MonoScripts (flat pass collided path_ids across files). Dumps every
MonoBehaviour to monobehaviours-perfile/<file>__<class>_<pathid>.json and
reports ScrObj classes specifically."""
import json, os, struct, collections
import UnityPy
from UnityPy.helpers.TypeTreeGenerator import TypeTreeGenerator

SEAT = os.path.expanduser("~/.local/share/pax/pixelart-glory-survivors-20261220")
DATA = None; DLL = None
for root, dirs, files in os.walk(os.path.join(SEAT, "extract")):
    if "resources.assets" in files: DATA = root
    if "Assembly-CSharp.dll" in files: DLL = os.path.join(root, "Assembly-CSharp.dll")
OUT = os.path.join(SEAT, "extracted", "monobehaviours-perfile")
os.makedirs(OUT, exist_ok=True)
gen = TypeTreeGenerator("2020.3.37f1")
gen.load_local_dll_folder(os.path.dirname(DLL))
env = UnityPy.load(DATA)
total_ok = total_fail = 0; per_file = {}
node_cache = {}
scripts = {}
for obj in env.objects:
    if obj.type.name == "MonoScript":
        try:
            ms = obj.read(); scripts[obj.path_id] = (ms.m_ClassName, ms.m_Namespace, ms.m_AssemblyName)
        except Exception: pass
print("global scripts:", len(scripts))
for fname, fobj in env.files.items():
    if not hasattr(fobj, "objects"): continue
    base = os.path.basename(str(fname))
    objs = list(fobj.objects.values()) if isinstance(fobj.objects, dict) else list(fobj.objects)
    ok = fail = 0
    for obj in objs:
        if obj.type.name != "MonoBehaviour": continue
        try:
            raw = obj.get_raw_data()
            _fid, pid = struct.unpack_from("<iq", raw, 16)
            if pid not in scripts:
                # cross-file script: fall back to any loaded script with that pid is unsafe; record fail
                raise KeyError(f"script pid {pid} not in {base}")
            cls, ns, asm = scripts[pid]
            key = (asm, ns, cls)
            if key not in node_cache:
                node_cache[key] = gen.get_nodes_up(asm.replace(".dll", ""), f"{ns}.{cls}" if ns else cls)
            tt = obj.read_typetree(node_cache[key])
            name = "".join(c if c.isalnum() or c in "._-" else "_" for c in cls)[:60]
            fbase = "".join(c if c.isalnum() or c in "._-" else "_" for c in base)[:40]
            with open(os.path.join(OUT, f"{fbase}__{name}_{obj.path_id}.json"), "w") as fh:
                json.dump(tt, fh, default=str)
            ok += 1
            if "ScrObj" in cls or "Story" in cls: print("SCROBJ", base, cls, obj.path_id)
        except Exception as e:
            fail += 1
    per_file[base] = (ok, fail)
    total_ok += ok; total_fail += fail
print("per-file:", per_file)
print("total ok", total_ok, "fail", total_fail)
