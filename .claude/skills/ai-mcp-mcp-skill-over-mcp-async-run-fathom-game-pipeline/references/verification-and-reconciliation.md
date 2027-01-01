# Verification and reconciliation — the post-leg procedures

Three named procedures, folded into this skill 2026-12-20
(gap register G-02, G-03, G-10, with G-05), each preserved
with the worked instance it was practised on in the
full-RE programme (hatch
`~/workspace/full-re-animation-20261219/`). They run after
the legs, before any completeness word is used: Leg 2's
claims are verified claim by claim, claimed landings are
reconciled against the state of record, and every proof
artefact is re-verified from the file on disk.

## 1. Claim-anchored verification table (G-02)

**Procedure.** Take the prior spec-level document for the
title (the MAP / SPEC-RE / census the pipeline inherited).
Every claim in it is re-checked against the source or the
decompiled code — not against the document's own evidence —
and given exactly one verdict, with an exact file:line
anchor for the check:

- `CONFIRMED` — the source says what the claim says.
- `CORRECTED` — the mechanism stands, a stated detail is
  wrong; the correction is written, with its anchor.
- `COMPLETED` — the claim was absent or unspecified in the
  prior document and the check establishes it now.
- `STRUCK` — no such thing exists in the source; the claim
  is removed, in the document that carried it, dated
  (Rule 13).

No row is left verdictless, and a row with no source
evidence either way is recorded as such, not silently
dropped. The same corrections are filed in the prior
document itself, in place, dated.

**Worked instance — Maji_Iki** (`MAJI-RE.md` §6,
reconciliation against MAP.md; corrections filed in MAP.md
§7, dated 2026-12-19):

| MAP row | Verdict | Code anchor |
|---|---|---|
| A-1 named-part rig compositing | CONFIRMED, extended | `Adv.cs:3040-3111`; `SexPoseData.cs:226-260` |
| A-2 SexPoseData sparse keyframes / ease vocabulary | CONFIRMED | `SexPoseData.cs:418-485, 603-618` |
| A-3 UV cell stepped, never interpolated | CONFIRMED | `SexPoseData.cs:520-601`; `Tex.cs:104-107` |
| A-4 three clocks | CORRECTED | Female fallback L=628 not 1000 (`SexPoseData.cs:204`); boy default advance 2.5/tick, not 10 (`BoyADV.cs:907, 1063-1066`) |
| A-5 additive clip layers | CONFIRMED for female/root; CORRECTED for boy parts | `Adv.cs:3348-3371`; boy route `Adv.cs:3449-3510` + `BoyADV.cs:689-707` |
| A-6 phase-clock event tracks | CORRECTED / expanded | `SexPoseData.cs:81-111`; `Adv.cs:3113-3220` |
| A-7 reaction bindings | CONFIRMED | `Adv.cs:3252-3263` |
| A-8 still-set sequencing | CONFIRMED, extended | `AdvAnimController.cs:40-72` |
| A-10 BallChainSimulation REFERENCE | CONFIRMED (disposition stands, parameters recovered) | `BallChainSimulation.cs:44-45, 56-73` |
| A-11 FrameSpurt | CORRECTED for 0.551 | `MenuSubChara.cs:540-…, 757-786, 1133-1145` |
| A-13 Zoom | CONFIRMED as surface-level | `Adv.cs:853-857, 6392-6394` |
| X-3 boy-clock modulation excluded from frozen spec | CONFIRMED as a ruling; premise enlarged | `BoyADV.cs:900-924` |
| X-4 Unity 2D Animation stack rejected | CONFIRMED | Zero `Animator`/U2D.Animation/SpriteSkin references in the recovered 0.551 code (full-tree rg) |
| PLAN Q9 "nominal 30 Hz logic tick" | CORRECTED in mechanism | 30 is a render-rate cap (`MainSystem.cs:5, 109`); deterministic mode steps 60 Hz (`:81-91`) |

Rows A-9, A-12, A-14, B-1…B-12, X-1, X-2: no runtime-code
evidence in that leg contradicted them; A-9 (flipY) is
corrected in mechanism under A-5 (a runtime post-pass in
source, `Adv.cs:7248-7257`; freeze-time derivation is the
estate's equivalent, not the source's method).

**Worked instance — OpenSprite** (`OPENSPRITE-RE.md` §8,
26-row SPEC-RE table; source pinned at `cd86f71a`).
Verdicts, with anchors: (1) Hermite "Fritsch–Carlson-family"
— CORRECTED: harmonic-mean tangent = Fritsch–Butland, no FC
limiter (`motion.ts:69,147`, `guide.ts:47-52`; struck in
SPEC-RE). (2) Brief's "`ben()`" — STRUCK, no such symbol;
the function is `between` (`motion.ts:57`). (3) `between`
formula/guards/wrap — CONFIRMED (`motion.ts:57-77`).
(4) `cycle()` mechanism — COMPLETED, was unspecified
(`motion.ts:138-153`). (5) `frame()` loop blend — CONFIRMED
(`motion.ts:48-54`). (6) `mix` cel step "poses are 24
channels" — CORRECTED, minor (`motion.ts:45`). (7) Cel
channel never interpolates — CONFIRMED, extended
(`motion.ts:45,59`, `rig.ts:570`). (8) Playback fractional
mapping — COMPLETED (`main.ts:1476-1518`). (9) Recording
resampling — COMPLETED, was absent (`main.ts:1520-1528`).
(10) Capture prefs in `spriterig.capture.v1` — CONFIRMED,
completed (`main.ts:694-720`). (11) Live capture discipline
— CONFIRMED (`tracking.ts:246-256`). (12) Video framing
formula — CONFIRMED (`video.ts:87, 208-220`). (13) Floor =
"94th percentile" — CORRECTED, wording: sorted-array index
`floor(0.94·count)` (`video.ts:402`). (14) Guide validation
— CONFIRMED (`guide.ts:15-35`). (15) Guide Hermite + tanh
clamp — CONFIRMED (formula), CORRECTED (family name, row 1)
(`guide.ts:38-79`). (16) Torso blend "virtual indices 11/3"
— CORRECTED: ordinary joint transform slots 11/3
(`rig.ts:505-509`; struck in SPEC-RE). (17) Limb blend
weights 0.44/0.39, k 1.85/2.05 — CONFIRMED (`rig.ts:519-537`).
(18) Vertex blend + inverse-affine raster — CONFIRMED,
completed (`rig.ts:538, 684-691, 737-771`). (19) Renderer
adds offsets before FK — CORRECTED: no offsets for ch <11
(`rig.ts:633-635`). (20) Group-7 sway "hero-cel only" —
CORRECTED: two forms (`rig.ts:692-700`). (21) Root joints
with zero channel reuse neck transform — CONFIRMED
(`rig.ts:667`). (22) Optical flow = classical template
matching — CONFIRMED, completed (`flow.ts:1-160`).
(23) Dynamics springs/contact constants — CONFIRMED,
spot-verified (`dynamics.ts:20-207`). (24) FK `solve`,
stride scaling, ch-19 — CONFIRMED (`motion.ts:82-98`).
(25) Cel-atlas mechanism — COMPLETED (`rig.ts:569-611`).
(26) `stride()`/`example()` presets use `cycle` — CONFIRMED
(`motion.ts:154-261`).

## 2. Addendum-A reconciliation (G-03)

**Procedure.** After landings are claimed, run a separate
reconciliation pass against the landed state of record:

1. Every claimed landing is re-verified against its record
   or commit of record — hatch records read firsthand;
   primo git state checked read-only. Never against a
   summary, a lane's closing message, or this census's own
   earlier text.
2. Where the state of record contradicts a claim already
   filed, the strike is applied **in place** in the record
   that carried the claim (Rule 13): struck through, dated,
   pointing at the correcting evidence.
3. Discharged items are listed with their verifying anchor
   (commit hash read back, gate re-run result, file hash).
   Surviving residuals are restated, narrowed where the
   evidence narrows them — a narrowed residual is not a
   discharged one.
4. The pass restates the **true residual line** in full,
   superseding the earlier list where they differ.
5. The pass never declares completeness from itself. If a
   gate outside the reconciliation (native play, the
   Owner's eye) stands open, the addendum says so and the
   word waits on that gate, not on the reconciliation.

**Worked instances.** `MAJI-CLOSURE.md` "Addendum A"
(2026-12-19, evening): method paragraph as above; strikes
applied in place at §1.5, §1.6, §1.7, §1.10, §1.11, the
headline, and §3 items (3), (4), (5), (8); discharges
verified to anchors (part-binding 236/236; the `ntranch`
remote tip of the build branch read back as
`b6fe384498547a8efac2b140958d27a21eddb65c`; S4 gate re-run
PASS); §A.3 restates the true residual line; the addendum
expressly does not declare the title complete (§1.14
native-play gate stands). `OPENSPRITE-CLOSURE.md`
"Addendum A": same method; discharges verified to remote /
branch tips (`846a10df…` torogao, `e54faa55…` lumen,
`3a6ea37b…` ardor, `fca3df2c…` meister); §A.2 restates the
residual line and the completeness posture — not reported
"complete", the L8 keeper stress test + Owner eye verdict
being the outstanding Owner-present gate.

## 3. Blank-render integrity — re-verify from the reloaded file (G-10)

**Procedure.** A proof artefact's own statistics are taken
from the file **reloaded from disk**, never from the
producing lane's in-memory state, its pixel-check claims,
or its record. A lane's pixel-check claims do not describe
its own output. Concretely: reload the artefact; compute
the claimed statistics (coverage, non-blank channels,
visible-part counts) from the reloaded bytes; if the
reloaded file contradicts the claim, the claim is struck
in the record that carried it (Rule 13), the artefact
class reverts to unreconciled in the closure census, and
an independent lane re-verifies the underlying work before
any cured artefact is accepted — the cured artefact's
statistics likewise from its reloaded file.

**Worked instance.** The Maji_Iki part-binding lane
completed (236/236 bindings, textures 394/394) but its
pose-8602 proof render was **BLANK** while its record
claimed coverage (programme `RECORD.md` §"Pending external
input", 2026-12-19 14:36 PT). The bindings were
independently re-verified by the cure lane and found sound;
the cured render of record (hatch
`~/workspace/maji-iki-render-cure-20261219/pose-8602-render-cured.png`,
SHA-256 `b9380caa…`) carries its statistics from the
reloaded file: coverage 0.600170, 49/55 visible
(`MAJI-CLOSURE.md` §1.5 + Addendum A §A.1, which also
carries the lane record's own Rule-13 correction striking
its proof-render claims). Leg 2's Verify step in SKILL.md
carries the compressed form of this rule (the FR-06
reload-the-artefact rule); this section is its full form.

## 4. Independent-reference differential check (G-05)

**Procedure.** The strongest cheap correctness proof for a
landed implementation:

1. Sample the landed implementation **through its real
   CLI** — the consumer's actual launch path, not a test
   harness around its internals — over real data (a real
   clip / guide from the title, not a synthetic fixture).
2. Independently implement **only the verified formulas**
   (the RE record's formulas, nothing else the
   implementation does) in a separate reference — the
   worked instance used a Python reference written from
   the RE-2 §1–2 formulas.
3. Compare value-by-value over every sampled value and
   report agreement as **max |diff| over N values**, with
   N and the data named. Agreement at printing precision
   is stated as such, not rounded up to exactness.

**Worked instances** (`BUILD-OPENSPRITE.md` §4, run on
primo, natively, 2026-12-19; release binary
`sprite-motion 0.1.0`, SHA-256 prefix `3f6ab37e8e283dd6`):

- Upstream-authored **Run** preset clip (14 frames, 23
  channels, 24 fps), dumped to a clips file and sampled
  fractionally through the landed CLI (`sample`) at 7
  progress points × every frame: **2,254 channel values,
  max |diff| = 0.0** (exact).
- Real recorded guide `Ruby.guide.json` (19 channels),
  evaluated through `guide-eval` at 41 points per channel:
  **779 points, max |diff| = 5.7e-14** (JSON decimal
  printing precision; the underlying values agree).

**Script custody — named exception (2026-12-20).** The
worked instance's reference script lived in the lane seat
at primo `~/.local/share/pax/sprite-motion-leg4/ref_check.py`.
When this fold was executed (2026-12-20), that seat no
longer existed on primo (verified: the directory is absent
and no `ref_check.py` is found in the primo pax seats or
the sprite-motion mirror), so the script could not be
carried into `references/scripts/` as planned. The
procedure and its two instances above are the carried
form; the script itself is a seat-custody loss of the
same class as register entry G-26, and re-deriving it
from §4's formulas is a fresh act, not a recovery.

**Rebuilt (2026-12-20, Owner ruling 13:10 PT).** The
fresh act was commissioned and executed:
`references/scripts/ref_check.py` now exists — a new
implementation from this section's procedure and the
RE-2 §1–2 / §4 formulas (transcribed from upstream
`motion.ts` / `guide.ts`), with a provenance header
naming it a rebuild, not a recovery. The custody state
above is superseded: the script is no longer lost, but
the original bytes remain unrecovered. Gate basis: the
instances' data **survived** — `Ruby.guide.json` in two
byte-identical copies (sha256 `6343e93a…`, adaptation
seat examples + core test fixtures) and the Run preset
re-dumped from the surviving landed binary
(`sprite-motion 0.1.0`; hatch build tree, sha256
`10751c6e…` — a different build binary than primo's
`3f6ab37e…` of record, same version and source
lineage). Reproduced on hatch, 2026-12-20: Run clip
**2,254 values, max |diff| 0.0** (the recorded count
and figure); Ruby guide **779 points, max |diff| 0.0**
on the rebuild's grid — the original's recorded
5.7e-14 is its own grid's JSON-printing artefact, per
its record, not a figure this gate claims. Sampling
grids are reconstructions (the record pins counts, not
point placement): progress = k/7, guide t = 41 points
spanning each channel's key range. Negative control: a
wrapper binary perturbing one channel by +0.25 was
recovered as max |diff| exactly 0.25.
