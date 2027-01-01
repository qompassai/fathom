# Sprite class — `parse_sprite` (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The section below is the original text, unedited.
## Sprite class — `parse_sprite` (landed fathom 0.9.0, 2026-12-18)

Fathom 0.9.0 added the Sprite-class surface. Before it,
fathom recovered **zero** sprites — every payload was
refused and the class was oracle-only (extraction
closeout T1, the highest-value gap of the Maji_Iki
extraction).

The Unity 6000 lesson: Unity 6000 serializes one extra
field, `m_ScriptableObjects` — a counted PPtr array
after `m_Bones`. `parse_sprite` races the classic
layout against the 6000-era tail variant, and a
variant wins only by closing the payload exactly; no
variant is preferred by version sniffing.

Proof of record (Maji_Iki, Unity 6000.2.8f1):
**5,201/5,201 sprites** recovered, field agreement
**434/434** against the oracle, total extraction
**6,649 → 11,850** entries. A future Unity title's
sprites are a fathom-first surface now, not an
oracle route.

