# il2cpp-census — Unity IL2CPP MonoBehaviour layout toolset

Fleet home for the Python census pipeline that turns an IL2CPP game's
metadata into serialized-field layouts and walks raw MonoBehaviour
payloads with them. (The Rust fathom MCP indexes the metadata slice;
this toolset consumes Il2CppDumper output — dump.cs — plus the bundle
payload census.)

## Pieces

- `make_types.py` — the layout generator. Parses dump.cs, emits
  `types.json` ({ClassName: [[field, managed_type], ...]}) plus a
  `types.manifest.json` recording every field decision (included /
  excluded + reason / unresolved). Nothing is silently dropped.
- `il2cpp_mb_values.py` — the payload walker. Consumes payloads.jsonl
  ({class, path_id, data_hex}) against types.json and emits field
  values; `--check` is the exact-consumption gate (exits 1 unless
  every payload of every class consumes its bytes exactly).

## The gate

```sh
python3 il2cpp_mb_values.py --self-test
python3 -m unittest discover -s tests -v
python3 make_types.py --dump dump.cs --out types.json
python3 il2cpp_mb_values.py --types types.json --payloads payloads.jsonl --check
```

Verified 2026-12-24 against the Yusha census: 1,695/1,695 game
payloads and 906/906 Light2D payloads consume exactly (baseline with
the pre-cure generator: 294/1,695 under the original walker
semantics). Cure record: hatch
`~/workspace/census-layout-generator-cure-20261224/RECORD.md`.

## Serialization rules implemented (Unity 2020.3, IL2CPP)

- Serialized field = public, or `[SerializeField]` anywhere in the
  field's attribute block; never `[NonSerialized]`, static, const, or
  `readonly`.
- A field whose type is a plain class/struct without `[Serializable]`
  is not serialized (0 bytes); UnityEngine.Object-derived types and
  interfaces are PPtrs (int32 fileID + int64 pathID).
- Enums serialize as their underlying type (default int32); nested
  types resolve by their dotted names.
- Base-class serialized fields are part of the derived payload,
  base-first.
- Alignment: bool reads 1 byte, then the stream aligns to 4
  (kAlignBytes); 2-byte primitives align to 2; everything else aligns
  to 4 before reading; strings are int32 length + bytes padded to 4;
  primitive arrays are packed blocks; the stream aligns to 4 after
  any array.
- Builtin layouts (Color, Gradient, AnimationCurve, Keyframe,
  ParticleSystem.MinMaxCurve/MinMaxGradient, LayerMask, ...) are
  carried by the generator under canonical names, proven against the
  game's own typetrees.
