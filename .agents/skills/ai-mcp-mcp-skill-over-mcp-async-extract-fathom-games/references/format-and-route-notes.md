# Recorded format & route notes (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The section below is the original text, unedited.
## Recorded format & route notes — clean-room programme trio (2026-12-19)

- **Mono IL census route.** For Mono-backend Unity titles, monodis
  typedef/field/method tables recover the whole state model in
  minutes (Magic Coin: 82 typedefs) and ilspycmd gives full source;
  take the census before any decompile decision.
- **NovelScr CSV.** A minimal VN scenario format exists outside
  Ren'Py: the whole TextAsset is concatenated, split on `#` into
  records, each record split on commas (image / text / SE /
  voice). `census_dialogue_tree` is Ren'Py-shaped and returns an
  empty graph on it — census from source + TextAsset extraction
  instead. Companion warning: `%P######` codes show stat effects
  can travel *inside* dialogue strings, parsed positionally;
  estate formats keep effects out-of-band.
- **IL2CPP expansion refusal is correct behaviour.** On an IL2CPP
  holding, `expand_unity_monobehaviours` refusing every object
  ("class not found in Managed metadata" — Heroin's Battle Arena,
  2,295/2,295) is the rung working as designed; the layout source
  is the il2cpp-index slice, not Managed metadata. Do not file it
  as a tooling gap.
- **One-off proprietary archives: parse in-lane, with controls.**
  Where fathom has no rung for a one-off format family (Inmin
  `.pac`/`.idx` + `.dat`: UTF-16LE names, `0xFF00FF00` markers,
  `:DATA` i32 cell streams in `0xFFFF`-padded slots), a purpose-
  built in-lane parser closes the layer; its positive controls are
  per-entry bounds checks and sequence contiguity/gaplessness
  (772/772 entries, 9/9 non-empty archives). A general rung is a
  separate commission decision, not the default.

### Godot PCK format 4 — directory offsets are file_base-relative

For PCK format 4 (Godot 4.7.1, Modification App, proven
2026-12-12): directory entry offsets are relative to
`file_base` — absolute offset = entry offset + file_base
(112 in the title of record). The naive absolute reading
MD5-mismatches every entry; under the corrected rule all
18,828 entries MD5-verify. Path lengths include NUL
padding to 4 B. Verify any new PCK title with a sampled
MD5 check under the corrected rule before trusting a
census built on the naive one.

## UnityPy and IL2CPP route notes (2026-12-19 fold-back)

> **UnityPy container trap (Hypnosis Master 2026-12-11; Hypnosis2 2026-12-01):**
> `env.container` can spin indefinitely on some titles' bundles while loads
> are instant. Route: `env.objects` + `read_typetree()`; take the asset-path
> census from the title's own logs/catalog where present. Never call
> `env.container` unguarded on an uncensused title.

> **Protected-metadata family (Hypnosis2, rung 2026-12-15):** a repacked
> v29.1 metadata (128 B inserted head block, per-section counter-XOR
> `ks[i]=(i+φ)&0xFF`, 36 B→32 B method repack, heap inserted byte) is fully
> invertible statically; reference implementation `assemble2.py` beside
> hypnosis2-metadata-rung-20261215/RECORD.md. A bad-magic metadata is a
> transform question, not a dead end — and Il2CppDumper/Cpp2IL fail at the
> same gate, so do not report the title unrecoverable from their failure.

> **Surrogate-mangled extractions (Hypnosis2 FATHOM §4.3):** UnityPy string
> round-trips can replace invalid bytes with U+DC80–DCFF surrogates; such
> `.bytes` copies are corrupt as bytes. De-mangle before any binary parse
> and mark mangled copies in the evidence tree.

