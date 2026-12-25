#!/usr/bin/env python3
"""Unity IL2CPP census layout generator (fleet home: fathom).

Reads Il2CppDumper dump.cs and emits types.json: per-class serialized
field layouts [[field, managed_type], ...] consumed by
il2cpp_mb_values.py, plus types.manifest.json recording EVERY field
decision (included / excluded + reason). Nothing is silently dropped:
a field this generator cannot lay out is emitted as Unknown_<type>,
listed in the manifest, and printed in a loud UNRESOLVED section
(--strict turns that into exit 1).

Cured 2026-12-24 (record: census-layout-generator-cure-20261224).
Defect classes cured, each reproduced firsthand against the Yusha
bundle before the fix:
  A. Attribute proximity: Il2CppDumper stacks several attribute lines
     per field ([SerializeField] then [RangeAttribute] etc.); the old
     generator only inspected the single line above a field and
     dropped serialized fields (Light2D m_LightType / m_Color /
     m_ShadowIntensity). Now: the whole contiguous attribute block
     above the field (and attributes on the field line itself) is
     consulted, for fields and for class-level [Serializable].
  B. Nested types: dump.cs declares nested types with dotted names
     (public enum Dil_Displayer.Ctype). The old name regex could not
     capture a dot, so nested types registered under the parent's
     simple name and were clobbered; dotted field types then fell
     through to PPtr (cnType, Light2D.PointLightQuality). Now: dotted
     names parse, types register under full / parent-qualified /
     simple names, and field types resolve exact -> namespace ->
     dotted -> enclosing-class nested -> simple.
  C. Enum typing: an enum field maps to the enum's UNDERLYING type
     (parsed from the declaration when present, default System.Int32),
     never to PPtr.
  D. [Serializable] gating: a field whose type is a plain class
     without [Serializable] is NOT serialized by Unity and must not
     be inlined (Dialog inside Dil_Displayer cost 0 bytes, not a
     Dialog layout). Such fields are excluded and manifest-recorded.
     Interface-typed fields are references -> PPtr.
  E. Builtin value layouts: Unity builtin serialized types are
     emitted under their canonical names with layouts proven against
     the game's own typetrees (Color, Vector2/3/4, Quaternion,
     Color32, Vector2Int/3Int, Rect, RectInt, Bounds, BoundsInt,
     Matrix4x4, LayerMask, Keyframe, AnimationCurve, Gradient,
     ParticleSystem.MinMaxCurve, ParticleSystem.MinMaxGradient).
     The old generator emitted e.g. "UnityEngine.Color" as a type
     name but never defined a layout under that key.
  F. No vanishing classes: every parsed class is emitted, including
     classes whose serialized layout is empty (TxtWrt -> []), so
     "no layout" and "empty layout" are distinguishable. Classes
     Unity never serializes from metadata (native mirrors whose only
     field is an IntPtr m_Ptr, e.g. Gradient's managed mirror) are
     excluded from emission and manifest-recorded; the builtin table
     carries their true serialized layouts.

Usage:
  make_types.py --dump dump.cs --out types.json [--manifest types.manifest.json] [--strict]
Defaults keep the historical seat behaviour (dump.cs beside the
script's seat work dir) when run without arguments in a seat.
"""
import argparse, json, pathlib, re, sys

PRIM = {"int": "System.Int32", "uint": "System.UInt32", "float": "System.Single",
        "bool": "System.Boolean", "string": "System.String", "long": "System.Int64",
        "short": "System.Int16", "byte": "System.Byte", "double": "System.Double",
        "ulong": "System.UInt64", "ushort": "System.UInt16", "sbyte": "System.SByte",
        "char": "System.Char", "object": "System.Object"}

# Canonical builtin serialized layouts. Provenance: Unity 2020.3
# typetrees decoded from the Yusha bundle (Gradient / MinMaxCurve /
# MinMaxGradient / Keyframe field order and types are the game's own
# typetree order); the rest are Unity's documented serialized forms.
BUILTINS = {
    "PPtr": [["m_FileID", "System.Int32"], ["m_PathID", "System.Int64"]],
    "UnityEngine.Vector2": [["x", "System.Single"], ["y", "System.Single"]],
    "UnityEngine.Vector3": [["x", "System.Single"], ["y", "System.Single"], ["z", "System.Single"]],
    "UnityEngine.Vector4": [["x", "System.Single"], ["y", "System.Single"],
                            ["z", "System.Single"], ["w", "System.Single"]],
    "UnityEngine.Quaternion": [["x", "System.Single"], ["y", "System.Single"],
                               ["z", "System.Single"], ["w", "System.Single"]],
    "UnityEngine.Color": [["r", "System.Single"], ["g", "System.Single"],
                          ["b", "System.Single"], ["a", "System.Single"]],
    "UnityEngine.Color32": [["r", "System.Byte"], ["g", "System.Byte"],
                            ["b", "System.Byte"], ["a", "System.Byte"]],
    "UnityEngine.Vector2Int": [["x", "System.Int32"], ["y", "System.Int32"]],
    "UnityEngine.Vector3Int": [["x", "System.Int32"], ["y", "System.Int32"], ["z", "System.Int32"]],
    "UnityEngine.Rect": [["x", "System.Single"], ["y", "System.Single"],
                         ["width", "System.Single"], ["height", "System.Single"]],
    "UnityEngine.RectInt": [["x", "System.Int32"], ["y", "System.Int32"],
                            ["width", "System.Int32"], ["height", "System.Int32"]],
    "UnityEngine.Bounds": [["m_Center", "UnityEngine.Vector3"], ["m_Extents", "UnityEngine.Vector3"]],
    "UnityEngine.BoundsInt": [["m_Position", "UnityEngine.Vector3Int"],
                              ["m_Size", "UnityEngine.Vector3Int"]],
    "UnityEngine.Matrix4x4": [[f"m{i}{j}", "System.Single"] for i in range(4) for j in range(4)],
    "UnityEngine.LayerMask": [["m_Mask", "System.Int32"]],
    "UnityEngine.Keyframe": [["time", "System.Single"], ["value", "System.Single"],
                             ["inSlope", "System.Single"], ["outSlope", "System.Single"],
                             ["weightedMode", "System.Int32"], ["inWeight", "System.Single"],
                             ["outWeight", "System.Single"]],
    "UnityEngine.AnimationCurve": [["m_Curve", "UnityEngine.Keyframe[]"],
                                   ["m_PreInfinity", "System.Int32"],
                                   ["m_PostInfinity", "System.Int32"],
                                   ["m_RotationOrder", "System.Int32"]],
    "UnityEngine.Gradient": (
        [[f"key{i}", "UnityEngine.Color"] for i in range(8)]
        + [[f"ctime{i}", "System.UInt16"] for i in range(8)]
        + [[f"atime{i}", "System.UInt16"] for i in range(8)]
        + [["m_Mode", "System.Int32"], ["m_NumColorKeys", "System.Int32"],
           ["m_NumAlphaKeys", "System.Int32"]]),
    "UnityEngine.ParticleSystem.MinMaxCurve": [
        ["minMaxState", "System.Int32"], ["scalar", "System.Single"],
        ["minScalar", "System.Single"], ["maxCurve", "UnityEngine.AnimationCurve"],
        ["minCurve", "UnityEngine.AnimationCurve"]],
    "UnityEngine.ParticleSystem.MinMaxGradient": [
        ["minMaxState", "System.Int32"], ["minColor", "UnityEngine.Color"],
        ["maxColor", "UnityEngine.Color"], ["maxGradient", "UnityEngine.Gradient"],
        ["minGradient", "UnityEngine.Gradient"]],
}
BUILTIN_BY_SIMPLE = {}
for _k in BUILTINS:
    BUILTIN_BY_SIMPLE.setdefault(_k.split(".")[-1], _k)
BUILTIN_BY_SIMPLE["MinMaxCurve"] = "UnityEngine.ParticleSystem.MinMaxCurve"
BUILTIN_BY_SIMPLE["MinMaxGradient"] = "UnityEngine.ParticleSystem.MinMaxGradient"

UNITY_OBJECT_TYPES = {"GameObject", "Transform", "RectTransform", "Sprite", "Texture",
                      "Texture2D", "RenderTexture", "AudioClip", "AnimationClip",
                      "Material", "TextAsset", "Canvas", "Camera", "Mesh", "Shader",
                      "SpriteAtlas", "Font", "PhysicMaterial", "Avatar", "RuntimeAnimatorController",
                      "AnimatorOverrideController", "ScriptableObject", "Object"}
FRAMEWORK_BASES = {"MonoBehaviour", "Behaviour", "Component", "Object", "ScriptableObject"}

CLS_RE = re.compile(
    r'^\s*(?:public|private|internal|protected|sealed|static|abstract|partial|\s)*?'
    r'(class|struct|enum|interface)\s+([A-Za-z0-9_`]+(?:\.[A-Za-z0-9_`]+)*)'
    r'(?:\s*:\s*([^{]+?))?\s*(?:// TypeDefIndex: (\d+))?\s*$')
FLD_RE = re.compile(
    r'^\s+(?:public|private|protected|internal)(?:\s+static)?\s+(?:readonly\s+)?'
    r'(.+?)\s+([A-Za-z0-9_]+)(?:\s*=[^;]+)?;\s*// 0x[0-9A-F]+')
NS_RE = re.compile(r'^// Namespace: (.*)$')


def attr_block(lines, idx):
    """Contiguous attribute lines immediately above idx, plus any
    attributes written on the line itself (handled by caller)."""
    out = []
    j = idx - 1
    while j >= 0:
        s = lines[j].strip()
        if s.startswith("[") and "]" in s:
            out.append(s)
            j -= 1
        else:
            break
    return "\n".join(out)


def parse_dump(lines):
    classes = {}   # full name -> info
    namespace = ""
    cur = None
    for idx, l in enumerate(lines):
        m = NS_RE.match(l)
        if m:
            namespace = m.group(1).strip()
            continue
        m = CLS_RE.match(l)
        if m and "TypeDefIndex" in l:
            kind, name, base = m.group(1), m.group(2), (m.group(3) or "").strip()
            full = f"{namespace}.{name}" if namespace and "." not in name else name
            info = {"name": name, "full": full, "base": base, "kind": kind,
                    "fields": [], "serializable": "Serializable" in attr_block(lines, idx),
                    "attrs": attr_block(lines, idx), "line": idx}
            classes[full] = info
            classes.setdefault(name, info)
            if "." in name:  # nested type: also reachable by its simple suffix
                classes.setdefault(name.split(".")[-1], info)
            cur = info
            continue
        if cur is None:
            continue
        if l == "}":
            cur = None
            continue
        fm = FLD_RE.match(l)
        if not fm:
            continue
        ftype, fname = fm.group(1).strip(), fm.group(2)
        head = l.split(";")[0]
        if re.search(r'\bstatic\b', head) or re.search(r'\bconst\b', head):
            cur["fields"].append((fname, ftype, "excluded:static-or-const"))
            continue
        if re.search(r'\breadonly\b', head):
            cur["fields"].append((fname, ftype, "excluded:readonly-not-serialized"))
            continue
        attrs = attr_block(lines, idx)
        if "NonSerialized" in attrs or "NonSerialized" in l:
            cur["fields"].append((fname, ftype, "excluded:nonserialized-attribute"))
            continue
        if not l.lstrip().startswith("public") and "SerializeField" not in attrs \
                and "SerializeField" not in l:
            cur["fields"].append((fname, ftype, "excluded:not-public-no-serializefield"))
            continue
        cur["fields"].append((fname, ftype, "included"))
    return classes


def split_bases(base_str):
    out = []
    for b in re.split(r'[,\s]+', base_str or ""):
        b = b.strip().strip("[]")
        if b:
            out.append(b)
    return out


class Resolver:
    def __init__(self, classes):
        self.classes = classes
        self.unresolved = []   # (class, field, type)

    def lookup(self, t, enclosing=None):
        """Resolve a type name as written to a classes-dict info, or None."""
        cands = []
        if enclosing and "." not in t:
            cands.append(f"{enclosing}.{t}")
        cands += [t, t.split(".")[-1]]
        for c in cands:
            if c in self.classes:
                return self.classes[c]
        simple = t.split(".")[-1]
        for full, info in self.classes.items():
            if info["name"].split(".")[-1] == simple and "." in full:
                return info
        return None

    def is_ref(self, info):
        if info is None:
            return False
        if info["kind"] == "interface":
            return True
        if info["name"].split(".")[-1] in UNITY_OBJECT_TYPES:
            return True
        seen, stack = set(), [info]
        while stack:
            it = stack.pop()
            if it["full"] in seen:
                continue
            seen.add(it["full"])
            for b in split_bases(it["base"]):
                if b.split(".")[-1] in FRAMEWORK_BASES:
                    return True
                bi = self.lookup(b)
                if bi is not None:
                    stack.append(bi)
        return False

    def map_type(self, t, cls_full, fname):
        t = t.strip()
        if t.startswith("List<") and t.endswith(">"):
            return self.map_type(t[5:-1], cls_full, fname) + "[]"
        if t.endswith("[]"):
            return self.map_type(t[:-2], cls_full, fname) + "[]"
        if t.endswith("*"):
            self.unresolved.append((cls_full, fname, t))
            return "Unknown_" + t.replace(" ", "")
        if t in PRIM:
            return PRIM[t]
        simple = t.split("<")[0].split(".")[-1]
        if simple in BUILTIN_BY_SIMPLE and "<" not in t:
            return BUILTIN_BY_SIMPLE[simple]
        info = self.lookup(t, enclosing=cls_full)
        if info is not None:
            if info["kind"] == "enum":
                return enum_underlying(info)
            if info["kind"] == "interface" or self.is_ref(info):
                return "PPtr"
            return info["full"] if "." in info["full"] else info["name"]
        if "." in t:  # framework type we do not know: Object-derived are PPtr
            if simple in UNITY_OBJECT_TYPES or simple.endswith("Texture") \
                    or simple in ("TMP_Text", "Image", "Text", "Button", "Slider",
                                  "Toggle", "Dropdown", "Scrollbar", "ScrollRect",
                                  "RawImage", "Mask", "CanvasGroup", "LayoutGroup",
                                  "HorizontalLayoutGroup", "VerticalLayoutGroup",
                                  "GridLayoutGroup", "ContentSizeFitter", "AspectRatioFitter",
                                  "Outline", "Shadow", "Animator", "AudioSource",
                                  "Rigidbody2D", "Collider2D", "BoxCollider2D",
                                  "CircleCollider2D", "PolygonCollider2D", "Joint2D",
                                  "Light", "ParticleSystem", "Renderer", "MeshRenderer",
                                  "SpriteRenderer", "LineRenderer", "TrailRenderer",
                                  "SkinnedMeshRenderer", "MeshFilter", "MeshCollider",
                                  "CharacterController", "NavMeshAgent", "VideoPlayer"):
                return "PPtr"
            self.unresolved.append((cls_full, fname, t))
            return "Unknown_" + simple
        self.unresolved.append((cls_full, fname, t))
        return "Unknown_" + simple


def enum_underlying(info):
    for b in split_bases(info["base"]):
        if b in PRIM:
            return PRIM[b]
        if b.startswith("System."):
            return b
    return "System.Int32"


def full_fields(info, resolver, manifest, seen=None):
    """Serialized fields, base classes first (Unity order), with
    [Serializable] gating for inlined plain classes."""
    seen = seen or set()
    if info["full"] in seen:
        return []
    seen.add(info["full"])
    out = []
    for b in split_bases(info["base"]):
        bi = resolver.lookup(b)
        if bi is None:
            continue
        if bi["name"].split(".")[-1] in FRAMEWORK_BASES:
            continue
        # Base-class serialized fields are part of the derived class's
        # payload (Unity flattens the hierarchy), even when the base is
        # MonoBehaviour-derived: recurse regardless of is_ref.
        if bi["kind"] in ("class", "struct"):
            out += full_fields(bi, resolver, manifest, seen)
    for fname, ftype, why in info["fields"]:
        if why != "included":
            manifest.append({"class": info["full"], "field": fname,
                             "type": ftype, "decision": why})
            continue
        if ftype.startswith("Dictionary"):
            manifest.append({"class": info["full"], "field": fname, "type": ftype,
                             "decision": "excluded:dictionary-not-serialized-by-unity"})
            continue
        mapped = resolver.map_type(ftype, info["full"], fname)
        elem = ftype
        while elem.endswith("[]"):
            elem = elem[:-2]
        if elem.startswith("List<") and elem.endswith(">"):
            elem = elem[5:-1]
        tin = resolver.lookup(elem.split("<")[0], enclosing=info["full"])
        mapped_elem = mapped
        while mapped_elem.endswith("[]"):
            mapped_elem = mapped_elem[:-2]
        if tin is not None and tin["kind"] in ("class", "struct") \
                and not resolver.is_ref(tin) and not tin["serializable"] \
                and mapped_elem not in BUILTINS and not mapped.startswith("Unknown_"):
            manifest.append({"class": info["full"], "field": fname, "type": ftype,
                             "decision": "excluded:type-not-serializable"})
            continue
        out.append([fname, mapped])
        manifest.append({"class": info["full"], "field": fname, "type": ftype,
                         "decision": "included", "as": mapped})
    return out


def generate(dump_path):
    lines = pathlib.Path(dump_path).read_text(errors="replace").splitlines()
    classes = parse_dump(lines)
    resolver = Resolver(classes)
    types = dict(BUILTINS)
    manifest = []
    emitted, skipped = {}, {}
    for full, info in list(classes.items()):
        if info["name"] != full and full != info["full"]:
            continue  # alias key, handled via canonical entry
        canon = info["full"]
        if canon in emitted or canon in skipped:
            continue
        if info["kind"] in ("enum", "interface"):
            skipped[canon] = "enum-or-interface-no-layout"
            continue
        if canon in BUILTINS:
            skipped[canon] = "builtin-layout-of-record"
            continue
        raw_fields = [f for f in info["fields"] if f[2] == "included"]
        if len(info["fields"]) == 1 and info["fields"][0][0] == "m_Ptr" \
                and info["fields"][0][1] in ("IntPtr", "System.IntPtr"):
            skipped[canon] = "native-mirror-m-ptr-only"
            continue
        fl = full_fields(info, resolver, manifest)
        emitted[canon] = fl
        types[canon] = fl
    # Simple-name aliases (payloads name classes by MonoScript simple
    # name). Collisions across namespaces are decided deterministically
    # -- global namespace first, then most serialized fields -- and
    # every collision is manifest-recorded, never silent.
    by_simple = {}
    for canon, fl in emitted.items():
        by_simple.setdefault(canon.split(".")[-1], []).append((canon, fl))
    collisions = []
    for simple, cands in by_simple.items():
        if simple in types and any(types[simple] is fl for _, fl in cands):
            continue
        winner = sorted(cands, key=lambda cf: ("." in cf[0], -len(cf[1]), cf[0]))[0]
        types[simple] = winner[1]
        if len(cands) > 1:
            collisions.append({"simple_name": simple, "winner": winner[0],
                                "losers": [c for c, _ in cands if c != winner[0]]})
    manifest.append({"collisions": collisions})
    for cls_full, fname, t in resolver.unresolved:
        manifest.append({"class": cls_full, "field": fname, "type": t,
                         "decision": "unresolved:emitted-as-unknown"})
    return types, {"classes_emitted": len(emitted), "classes_skipped": skipped,
                   "fields": manifest, "unresolved": [
                       {"class": c, "field": f, "type": t}
                       for c, f, t in resolver.unresolved]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args()
    if a.dump is None:  # historical seat behaviour
        seat = pathlib.Path.home() / ".local/share/pax/pixelart-yusha-prototype-20261220"
        a.dump = str(seat / "work/dumper/dump.cs")
        a.out = a.out or str(seat / "work/types.json")
    a.manifest = a.manifest or (str(pathlib.Path(a.out).with_suffix(".manifest.json"))
                                if a.out else None)
    types, manifest = generate(a.dump)
    pathlib.Path(a.out).write_text(json.dumps(types))
    if a.manifest:
        pathlib.Path(a.manifest).write_text(json.dumps(manifest, indent=1))
    print(f"types classes: {len(types)} (emitted {manifest['classes_emitted']}, "
          f"skipped {len(manifest['classes_skipped'])})")
    if manifest["unresolved"]:
        print(f"UNRESOLVED field types ({len(manifest['unresolved'])}):", file=sys.stderr)
        for u in manifest["unresolved"][:50]:
            print(f"  {u['class']}.{u['field']}: {u['type']}", file=sys.stderr)
        if a.strict:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
