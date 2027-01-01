#!/usr/bin/env python3
"""Glory-and-Miserable-Survivors-DX: full extraction of remaining classes.
Textures->PNG, Sprites->PNG, AnimationClips->JSON typetree, VideoClips->bytes,
MonoBehaviours->JSON typetree, TextAssets->raw. Counts reconciled to census:
Texture2D 668, AnimationClip 232, VideoClip 2, AudioClip 591 (already extracted
2026-12-06, re-counted here only). Originals never modified (read-only load).
"""
import json, os, sys, hashlib, collections
import UnityPy

SEAT = os.path.expanduser("~/.local/share/pax/pixelart-glory-survivors-20261220")
DATA = None
for root, dirs, files in os.walk(os.path.join(SEAT, "extract")):
    if "resources.assets" in files:
        DATA = root; break
assert DATA, "no _Data dir"
OUT = os.path.join(SEAT, "extracted")
for d in ["textures","sprites","animclips","video","monobehaviours","textassets"]:
    os.makedirs(os.path.join(OUT, d), exist_ok=True)

counts = collections.Counter(); errors = []
manifest = []

def safe(name):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in str(name))[:120]

env = UnityPy.load(DATA)
for obj in env.objects:
    counts[obj.type.name] += 1
    try:
        if obj.type.name == "Texture2D":
            d = obj.read(); name = safe(d.m_Name) or f"tex_{obj.path_id}"
            p = os.path.join(OUT, "textures", f"{name}_{obj.path_id}.png")
            d.image.save(p); manifest.append(("Texture2D", p))
        elif obj.type.name == "Sprite":
            d = obj.read(); name = safe(d.m_Name) or f"spr_{obj.path_id}"
            p = os.path.join(OUT, "sprites", f"{name}_{obj.path_id}.png")
            d.image.save(p); manifest.append(("Sprite", p))
        elif obj.type.name == "AnimationClip":
            tt = obj.read_typetree()
            name = safe(tt.get("m_Name")) or f"clip_{obj.path_id}"
            p = os.path.join(OUT, "animclips", f"{name}_{obj.path_id}.json")
            with open(p, "w") as f: json.dump(tt, f, default=str)
            manifest.append(("AnimationClip", p))
        elif obj.type.name == "VideoClip":
            d = obj.read(); name = safe(d.m_Name) or f"vid_{obj.path_id}"
            raw = None
            try:
                raw = d.m_VideoData  # UnityPy exposes bytes for embedded clips
            except Exception:
                pass
            if not raw:
                # external resource: resolve via typetree resource path
                tt = obj.read_typetree()
                rp = (tt.get("m_ExternalResources") or {}).get("m_Source") or tt.get("m_OriginalPath","")
                cand = os.path.join(DATA, os.path.basename(str(rp)))
                if rp and os.path.exists(cand): raw = open(cand,"rb").read()
            if raw:
                ext = ".mp4" if raw[4:8] == b"ftyp" else ".bin"
                p = os.path.join(OUT, "video", f"{name}_{obj.path_id}{ext}")
                with open(p, "wb") as f: f.write(raw)
                manifest.append(("VideoClip", p))
            else:
                errors.append(f"VideoClip {name}: no bytes resolved")
        elif obj.type.name == "MonoBehaviour":
            try:
                tt = obj.read_typetree()
            except Exception as e:
                errors.append(f"MonoBehaviour {obj.path_id}: typetree {e}"); continue
            name = safe(tt.get("m_Name")) or f"mb_{obj.path_id}"
            p = os.path.join(OUT, "monobehaviours", f"{name}_{obj.path_id}.json")
            with open(p, "w") as f: json.dump(tt, f, default=str)
            manifest.append(("MonoBehaviour", p))
        elif obj.type.name == "TextAsset":
            d = obj.read(); name = safe(d.m_Name) or f"ta_{obj.path_id}"
            p = os.path.join(OUT, "textassets", f"{name}_{obj.path_id}.txt")
            with open(p, "wb") as f: f.write(d.m_Script.encode("utf-8", "surrogateescape") if isinstance(d.m_Script, str) else d.m_Script)
            manifest.append(("TextAsset", p))
    except Exception as e:
        errors.append(f"{obj.type.name} {obj.path_id}: {e}")

with open(os.path.join(OUT, "MANIFEST.tsv"), "w") as f:
    for kind, p in manifest:
        h = hashlib.sha256(open(p,"rb").read()).hexdigest()
        f.write(f"{kind}\t{os.path.relpath(p, OUT)}\t{os.path.getsize(p)}\t{h}\n")
summary = {"census_counts": dict(counts), "extracted": dict(collections.Counter(k for k,_ in manifest)), "errors": errors}
with open(os.path.join(OUT, "SUMMARY.json"), "w") as f: json.dump(summary, f, indent=1)
print(json.dumps(summary, indent=1))
