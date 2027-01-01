# Decompiler verification — typedef completeness + value-digest version deltas

Two verification methods for decompilation work, carried from the
Maji_Iki full-RE programme (Owner ruling 2026-12-20, gap G-04).
They verify a decompilation and a version delta; neither is a
fathom tool, and neither substitutes for the ILSpy route itself
or for `inspect_managed_assembly`'s ECMA-335 inventory.

Sources of record: hatch
`~/workspace/full-re-animation-20261219/MAJI-RE.md` §0;
`MAJI-CLOSURE.md` §1.1, §1.7, §1.10–1.11 and Addendum A §A.1
(same directory); the census of record hatch
`~/workspace/maji-iki-build-20261219/CENSUS-0551.md`.

## (a) Typedef completeness cross-check

A decompiler can exit cleanly and still drop a type. Prove it
did not:

1. Count the typedef rows in the source assembly independently
   of the decompiler: `monodis --typedef` over the assembly.
2. Match that row count against the admission scan's TypeDef
   count for the same assembly — the count taken when the
   artefact was admitted, before decompilation.
3. Equality is the proof: the decompilation dropped no type.
   A mismatch stops the leg — the recovered tree is not cited
   as complete until the discrepancy is resolved.

Worked instance (Maji_Iki 0.551, `Assembly-CSharp.dll`,
2,999,808 B): ILSpy `ilspycmd 11.3.0.10298` in project mode
exited 0 with an empty error log, 178 `.cs` files, 218,363
lines. `monodis --typedef` counted **437 typedef rows**
(436 types + `<Module>`), matching the admission scan's
TypeDef count for 0.551 exactly — no type was dropped by the
decompiler. (0.470 comparison, same method: 297 TypeDefs /
294 types / 145,706 lines recovered.)

## (b) Value-digest version-delta method

A version delta is established by census and digest, never
argued from file sizes:

1. Take a TypeDef / line census of both versions (method (a)'s
   counts, per version).
2. Take a class-count census of both versions' data trees
   (per-class object counts, same classes both sides).
3. Compare the serialized values themselves: expand the
   assets in question and compare their value digests. Digest
   equality pose-for-pose (asset-for-asset) proves no value
   was added, removed, or altered in that layer — whatever the
   container or assembly sizes did.
4. State the delta as the census and digest facts. A size
   change (for example a DLL growing) is not evidence about
   any particular asset, class, or value.

Worked instance — CENSUS-0551 (0.551 vs 0.470):

- Four `SexPoseData` assets in both versions (0.470
  `resources.assets` path_ids 8602–8605; 0.551 path_ids
  9041–9044). **Value digests are identical pose-for-pose**
  (fathom expand, 0.551: 9041 `2c784329…` = 8602,
  9042 `20ac9e98…` = 8603, 9043 `0f65ec1b…` = 8604,
  9044 `c0762959…` = 8605). No pose added, removed, or
  altered. Clips live inside `SexPoseData` (28 clips across
  the four poses per the S1 freeze); identical digests ⇒
  identical clips. The AnimationClip class is empty in both
  versions.
- Class-count deltas (0.470 → 0.551): all objects
  21,356 → 20,651 (−705); Sprite 5,201 → 5,544 (+343);
  Texture2D 299 → 446 (+147); AudioClip 520 → 527 (+7);
  Mesh 493 → 493 (0); Material 452 → 463 (+11);
  MonoBehaviour 129 → 134 (+5); TextAsset 198 → 121 (−77);
  Shader 60 → 66 (+6).
- Code census delta: TypeDefs 297 → 437 (+140);
  `Assembly-CSharp.dll` 2,019,328 → 2,999,808 B (+48.5%).
  The size figure is reported as a census fact only — the
  pose-layer verdict above rests on the digests, not on it.

Delta verdict as the method states it: 0.551 adds no poses,
no clips, and no binding changes; it adds content volume and
substantial code, and drops 77 TextAssets.
