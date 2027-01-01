# Addendum — media-discernment tools (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The section below is the original text, unedited.
## Addendum — media-discernment tools (2026-11-27)

Owner commission, 2026-11-27: fathom can now discern how to
hand-animate an individual media file. Two Read-class tools in
the **art provider** (`crates/fathom-art`, SPEC §9.5) — these
are media tools, NOT R11 game-extract rungs, and the "Pending,
do not invent" note above is untouched by them:

- `census_media_file` — one image file (PNG/JPEG/GIF; format
  sniffed from bytes, never the name; WebP and anything else
  refuses by name) → structured census: dimensions, sha-256,
  unique colours + mean gradient at the Sloane determination's
  standard 256 px box downscale, median-cut palette anchors,
  tonal steps (shadow/highlight), colour-zone register
  evidence. Deterministic: same bytes in, byte-identical
  envelope out.
- `discern_hand_animation` — a census envelope (or a file,
  chaining the census) → the four-state register reading
  (neutral_warm / flustered / overwhelmed / spent, or
  undetermined with the gap named), implied accent tracks
  (blink / breath / hair_strands / expression_travel /
  specular_tear, each basis measured or doctrine), the
  reproduction shading depth against the determination's G3
  family floor (≥ 12,000 colours, gradient ≥ 6.0), and the
  motion-only gaps as named unknowns. It discerns and reports;
  it generates nothing.

Landed on branch `pax/fathom-media-tools-20261127` @ a5f8e88
(catalog census of record 193 → 195), pushed byte-identical
via the Git Data API. Witness run over the Sloane banked
references + pass-1 frame:
`~/workspace/fathom-media-tools-20261127/WITNESS.md` — the
tool reproduces the determination's rich-vs-flat gap from the
files alone (references 32.7k–41.0k colours, all reading
overwhelmed; pass 1 at 2,572 colours, register undetermined).
Thresholds are the determination's own numbers, encoded once
in `crates/fathom-art/src/census.rs`; the witness set is the
calibration set of record until a wider corpus re-derives
them.

