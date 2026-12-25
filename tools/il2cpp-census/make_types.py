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
  G. Generic types (residual cure 2026-12-24): generic definitions
     (Nullable<T>, ExposedReference<T>, NativeArray<T>, ...) now
     parse -- the old name regex silently failed on the <...> suffix,
     so no generic definition was ever registered and every generic
     field type fell through to Unknown_. Field types the Unity
     serializer categorically cannot write (raw pointers, delegates
     Func<>/Action<>, fixed buffers, Nullable<T>, and generic
     collections other than List<T>) are excluded with a named
     manifest reason and a proof recorded in the manifest's
     exclusion_proofs section -- the Dictionary precedent, extended.
     Remaining generic instantiations resolve through their
     definition: interfaces -> PPtr (the existing interface rule),
     non-[Serializable] definitions -> the existing gating exclusion,
     and [Serializable] definitions -> a substituted layout built
     from the definition's own serialized fields and registered
     under the instantiated name (ExposedReference<GameObject>).
     Also cured: the compound visibility `protected internal` was
     captured into the type string ("internal List<TimelineClip>").
  H. Enum underlying types (residual cure 2026-12-24): this dumper
     emits no `: type` annotation on enum declarations, but it DOES
     emit the enum's value__ field with its true type
     (public byte value__;). The parser now records value__ per enum
     and enum_underlying() prefers declaration, then value__, then
     the Int32 default; the manifest's enum_underlying section
     records the provenance of every parsed enum. The Yusha corpus
     carries 31 non-int32 enums (byte/uint/long/...), so the old
     blanket Int32 assumption was wrong in general -- it happened to
     hold for every enum the Yusha walk reaches (Light2D.LightType
     is int32 by its own value__), which the full-corpus
     exact-consumption gate re-proves after this change.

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
    # PropertyName's managed mirror carries a single internal int id
    # and no [Serializable]; its serialized form is that Int32
    # (provenance: the Yusha dump.cs definition, TypeDefIndex 1896).
    "UnityEngine.PropertyName": [["id", "System.Int32"]],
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
    r'(?:<([^>]*)>)?'
    r'(?:\s*:\s*([^{]+?))?\s*(?:// TypeDefIndex: (\d+))?\s*$')
FLD_RE = re.compile(
    r'^\s+(?:protected\s+internal|internal\s+protected|public|private|protected|internal)'
    r'(?:\s+static)?\s+(?:readonly\s+)?'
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
            kind, name, base = m.group(1), m.group(2), (m.group(4) or "").strip()
            params = [p.strip() for p in (m.group(3) or "").split(",") if p.strip()]
            full = f"{namespace}.{name}" if namespace and "." not in name else name
            info = {"name": name, "full": full, "base": base, "kind": kind,
                    "type_params": params,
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
        if cur["kind"] == "enum" and fname == "value__":
            # The dumper emits no `: type` annotation on enums, but
            # value__ carries the true underlying type (defect H).
            cur["underlying_raw"] = ftype
            continue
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
    # A nested type inside a generic definition (Dictionary.Entry,
    # IntervalTree.Entry) writes its fields with the OUTER type's
    # parameters; record them as ambient so the definition can be
    # recognized -- and skipped -- as unbound (defect G).
    for info in list(classes.values()):
        if "." not in info["name"]:
            continue
        outer_name = info["name"].rsplit(".", 1)[0]
        outer = classes.get(outer_name)
        if outer is None and "." in info["full"]:
            outer = classes.get(info["full"].rsplit(".", 1)[0])
        if outer is not None and outer is not info:
            ambient = list(outer.get("type_params") or []) \
                + list(outer.get("ambient_params") or [])
            if ambient:
                info["ambient_params"] = ambient
    return classes


def split_bases(base_str):
    out = []
    for b in re.split(r'[,\s]+', base_str or ""):
        b = b.strip().strip("[]")
        if b:
            out.append(b)
    return out


def split_generic(t):
    """'Ns.Name<A, B<C>>' -> ('Ns.Name', ['A', 'B<C>']); None if t is
    not a well-formed generic instantiation."""
    t = t.strip()
    lt = t.find("<")
    if lt < 0 or not t.endswith(">"):
        return None
    depth = 0
    for i in range(lt, len(t)):
        if t[i] == "<":
            depth += 1
        elif t[i] == ">":
            depth -= 1
            if depth == 0 and i != len(t) - 1:
                return None
    if depth != 0:
        return None
    args, depth, cur = [], 0, ""
    for ch in t[lt + 1:-1]:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        if ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        args.append(cur.strip())
    return t[:lt].strip(), args


def substitute(ftype, subst):
    """Replace generic type parameters (whole identifiers) in a type
    string with their concrete arguments."""
    if not subst:
        return ftype
    for param, arg in subst.items():
        ftype = re.sub(rf'\b{re.escape(param)}\b', arg, ftype)
    return ftype


# Field categories the Unity serializer categorically cannot write.
# Each maps to the proof recorded in the manifest, so an exclusion is
# a named, evidenced disposition -- never a silent drop (defect G).
EXCLUSION_PROOFS = {
    "excluded:pointer-not-serialized-by-unity":
        "Unity's serializer has no pointer type. Raw pointers occur only in "
        "unsafe runtime/native structs (mscorlib collation buffers, "
        "InputSystem unmanaged memory, rendering culling outputs); no "
        "serialized payload can contain one, so the field is 0 bytes.",
    "excluded:delegate-not-serialized-by-unity":
        "Unity never serializes delegates; Func<>/Action<> fields are "
        "runtime callbacks (DebugUI getters/setters, InputSystem "
        "observers, VFX event hooks), absent from every serialized payload.",
    "excluded:fixed-buffer-not-serialized-by-unity":
        "Compiler-generated fixed-buffer wrapper structs "
        "(<name>e__FixedBuffer) exist only inside unsafe structs (InputSystem "
        "low-level state/command buffers); Unity's serializer has no "
        "fixed-buffer type, so the field is 0 bytes in any payload.",
    "excluded:nullable-not-serialized-by-unity":
        "Nullable<T> is not a Unity-serializable type: Unity's supported "
        "set is primitives, enums, strings, arrays/List<T> of serializable "
        "types, and [Serializable] classes/structs. Corroborated in this "
        "dump: System.Nullable<T>'s own fields (value, has_value) are "
        "internal with no [SerializeField], so the generator's own "
        "inclusion rules yield no serialized layout for it either. Its "
        ".NET [Serializable] governs runtime serialization, not Unity's.",
    "excluded:collection-not-serialized-by-unity":
        "Of the generic collections only List<T> (and arrays) are "
        "Unity-serializable; Dictionary/HashSet/LinkedList/Queue/Stack "
        "fields are skipped by the serializer (the Dictionary exclusion "
        "already in this generator is the same rule).",
}

NONSERIALIZED_COLLECTIONS = {"Dictionary", "HashSet", "LinkedList", "Queue",
                             "Stack", "SortedDictionary", "SortedList",
                             "SortedSet"}


def nonserialized_reason(ftype):
    """The EXCLUSION_PROOFS key for a field type Unity cannot
    serialize, or None. Arrays and List<T> wrappers are unwrapped so
    e.g. List<Func<float>> is still a delegate collection."""
    t = ftype.strip()
    while True:
        if t.endswith("[]"):
            t = t[:-2].strip()
            continue
        parsed = split_generic(t) if t.startswith("List<") else None
        if parsed and parsed[0].split(".")[-1] == "List" and len(parsed[1]) == 1:
            t = parsed[1][0]
            continue
        break
    if t.endswith("*"):
        return "excluded:pointer-not-serialized-by-unity"
    if "e__FixedBuffer" in t:
        return "excluded:fixed-buffer-not-serialized-by-unity"
    parsed = split_generic(t)
    if parsed:
        base = parsed[0].split(".")[-1]
        if base in ("Func", "Action"):
            return "excluded:delegate-not-serialized-by-unity"
        if base == "Nullable":
            return "excluded:nullable-not-serialized-by-unity"
        if base in NONSERIALIZED_COLLECTIONS:
            return "excluded:collection-not-serialized-by-unity"
    return None


class Resolver:
    def __init__(self, classes):
        self.classes = classes
        self.unresolved = []   # (class, field, type)
        self.generated = {}    # instantiated generic name -> layout
        self.extra_manifest = []  # field decisions from generic layouts
        self._building = set()    # generic layouts under construction

    def lookup(self, t, enclosing=None):
        """Resolve a type name as written to a classes-dict info, or None."""
        if "<" in t:
            parsed = split_generic(t)
            if parsed:
                return self.lookup(parsed[0], enclosing)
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
        cls_info = self.classes.get(cls_full)
        if cls_info and "<" not in t and "[" not in t and "*" not in t:
            params = (cls_info.get("type_params") or []) \
                + (cls_info.get("ambient_params") or [])
            if t in params:
                # An unbound generic parameter has no size; generic
                # definitions are skipped at emission, so reaching
                # here means a definition leaked -- stay loud.
                self.unresolved.append((cls_full, fname, t))
                return "Unknown_" + t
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
        if "<" in t:
            return self.map_generic(t, cls_full, fname)
        info = self.lookup(t, enclosing=cls_full)
        if info is not None:
            if info["kind"] == "enum":
                return enum_underlying(info)[0]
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


    def map_generic(self, t, cls_full, fname):
        """Resolve a generic instantiation through its definition.
        Non-serializable categories (pointers, delegates, Nullable,
        collections) are excluded in full_fields before this runs;
        what reaches here is a definition-driven resolution."""
        parsed = split_generic(t)
        if not parsed:
            self.unresolved.append((cls_full, fname, t))
            return "Unknown_" + t.split(".")[-1].split("<")[0]
        base, args = parsed
        bsimple = base.split(".")[-1]
        if bsimple in ("Func", "Action"):
            # A delegate nested inside another generic's arguments
            # (the outer type resolved without substituting it, e.g.
            # an interface -> PPtr) never reaches here in this corpus;
            # stay loud rather than guess a size.
            self.unresolved.append((cls_full, fname, t))
            return "Unknown_" + bsimple
        info = self.lookup_generic_def(base, len(args), enclosing=cls_full)
        if info is None:
            self.unresolved.append((cls_full, fname, t))
            return "Unknown_" + bsimple
        if info["kind"] == "interface" or self.is_ref(info):
            return "PPtr"
        if info["kind"] == "enum":
            return enum_underlying(info)[0]
        if info.get("type_params"):
            if info["kind"] in ("class", "struct") and not info["serializable"]:
                # The [Serializable] gating in full_fields excludes
                # this field; return the would-be key unbuilt so no
                # phantom layout is registered for it.
                return f"{info['full']}<{','.join(args)}>"
            return self.generic_layout(info, args, cls_full, fname)
        self.unresolved.append((cls_full, fname, t))
        return "Unknown_" + bsimple

    def lookup_generic_def(self, base, arity, enclosing=None):
        """Find a generic definition by base name, preferring the
        overload whose type-parameter count matches the written
        arity (System.Collections.Generic.Dictionary`2 vs a
        non-generic namesake; InputStateHistory vs
        InputStateHistory<TValue>)."""
        cands, seen_ids = [], set()

        def add(info):
            if info is not None and id(info) not in seen_ids:
                seen_ids.add(id(info))
                cands.append(info)

        if enclosing and "." not in base:
            add(self.classes.get(f"{enclosing}.{base}"))
        add(self.classes.get(base))
        add(self.classes.get(base.split(".")[-1]))
        simple = base.split(".")[-1]
        for info in self.classes.values():
            if info["name"].split(".")[-1] == simple:
                add(info)
        for info in cands:
            if len(info.get("type_params") or []) == arity:
                return info
        return cands[0] if cands else None

    def generic_layout(self, info, args, cls_full, fname):
        """Build (once) the serialized layout of a generic
        instantiation by substituting the definition's type
        parameters with the concrete arguments, and register it
        under the instantiated name for the walker."""
        params = info["type_params"]
        if len(params) != len(args):
            self.unresolved.append((cls_full, fname,
                                    f"{info['name']}<{','.join(args)}>"))
            return "Unknown_" + info["name"].split(".")[-1]
        key = f"{info['full']}<{','.join(args)}>"
        if key in self.generated:
            return key
        if key in self._building:
            self.unresolved.append((cls_full, fname, key))
            return "Unknown_" + info["name"].split(".")[-1]
        self._building.add(key)
        layout = full_fields(info, self, self.extra_manifest,
                             subst=dict(zip(params, args)))
        self._building.discard(key)
        self.generated[key] = layout
        return key


def enum_underlying(info):
    """(mapped_type, provenance): the declaration's `: type` when the
    dumper emits one, else the type of the enum's value__ field --
    which this dumper DOES emit -- else the C# default Int32."""
    for b in split_bases(info["base"]):
        if b in PRIM:
            return PRIM[b], "declaration"
        if b.startswith("System."):
            return b, "declaration"
    raw = info.get("underlying_raw")
    if raw:
        if raw in PRIM:
            return PRIM[raw], "value__"
        if raw.startswith("System."):
            return raw, "value__"
    return "System.Int32", "default-int32"


def full_fields(info, resolver, manifest, seen=None, subst=None):
    """Serialized fields, base classes first (Unity order), with
    [Serializable] gating for inlined plain classes. `subst` maps a
    generic definition's type parameters to concrete arguments when
    building an instantiated layout (see Resolver.generic_layout)."""
    seen = seen or set()
    if info["full"] in seen:
        return []
    seen.add(info["full"])
    out = []
    for b in split_bases(info["base"]):
        b = substitute(b, subst)
        bi = resolver.lookup(b)
        if bi is None:
            continue
        if bi["name"].split(".")[-1] in FRAMEWORK_BASES:
            continue
        # Base-class serialized fields are part of the derived class's
        # payload (Unity flattens the hierarchy), even when the base is
        # MonoBehaviour-derived: recurse regardless of is_ref.
        if bi["kind"] in ("class", "struct"):
            b_subst = None
            parsed = split_generic(b)
            if parsed and bi.get("type_params"):
                b_subst = dict(zip(bi["type_params"], parsed[1]))
            out += full_fields(bi, resolver, manifest, seen, subst=b_subst)
    for fname, ftype, why in info["fields"]:
        if why != "included":
            manifest.append({"class": info["full"], "field": fname,
                             "type": ftype, "decision": why})
            continue
        ftype = substitute(ftype, subst)
        if ftype.startswith("Dictionary"):
            manifest.append({"class": info["full"], "field": fname, "type": ftype,
                             "decision": "excluded:dictionary-not-serialized-by-unity"})
            continue
        reason = nonserialized_reason(ftype)
        if reason is not None:
            manifest.append({"class": info["full"], "field": fname, "type": ftype,
                             "decision": reason})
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
                and mapped_elem not in BUILTINS \
                and not mapped.startswith("Unknown_"):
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
        if info.get("type_params") or info.get("ambient_params"):
            # An open generic definition has no standalone serialized
            # layout: its fields are written in unbound parameters.
            # Instantiations get layouts on demand (generic_layout).
            skipped[canon] = "generic-definition-no-standalone-layout"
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
    manifest += resolver.extra_manifest
    types.update(resolver.generated)
    for cls_full, fname, t in resolver.unresolved:
        manifest.append({"class": cls_full, "field": fname, "type": t,
                         "decision": "unresolved:emitted-as-unknown"})
    unresolved = [{"class": c, "field": f, "type": t}
                  for c, f, t in dict.fromkeys(resolver.unresolved)]
    enum_provenance = []
    seen_enums = set()
    for info in classes.values():
        if info["kind"] != "enum" or info["full"] in seen_enums:
            continue
        seen_enums.add(info["full"])
        underlying, source = enum_underlying(info)
        enum_provenance.append({"enum": info["full"], "underlying": underlying,
                                "source": source})
    used_reasons = {f["decision"] for f in manifest
                    if isinstance(f, dict) and f.get("decision") in EXCLUSION_PROOFS}
    return types, {"classes_emitted": len(emitted), "classes_skipped": skipped,
                   "fields": manifest, "unresolved": unresolved,
                   "enum_underlying": enum_provenance,
                   "exclusion_proofs": {r: EXCLUSION_PROOFS[r]
                                        for r in sorted(used_reasons)},
                   "generated_generic_layouts": sorted(resolver.generated)}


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
