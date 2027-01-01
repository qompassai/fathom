# Proof numbers — the credibility anchors (reference annex)

Moved verbatim from SKILL.md (2026-12-24, maintenance-suite SKILL_TOO_LONG cure). The section below is the original text, unedited.
## Proof numbers (the credibility anchors)

- **Census vs hand-made ground truth: 113/113 checks MATCH** across 9 Live2D models —
  moc3 sha256 / version / bytes, ordered parameter ids + ranges (min/max/default,
  cross-checked by an independent struct-level probe), drawables, parts, and model3
  groups, including honestly-empty EyeBlink/LipSync Ids.
- **Extraction vs UnityPy 1.25.2:** SerializedFile per-class object counts agree on all 8
  containers; **114/114 Texture2D metadata records agree on every field** (name, width,
  height, format, mip count, complete image size).
- **moc3 carving: 8/8 byte-identical.** The proof titles' moc3s are not TextAssets — they
  are byte arrays inside MonoBehaviour payloads, recovered by MOC3 magic scan + int32
  length-prefix carving, sha256-matching ground truth.
- Corpus-scale rung proofs exist per rung (RPA 88,394 entries / 0 refused; RGSS 15,726
  entries agreeing exactly with an independent Python walk; pak and dialogue counts in
  the gate report). Quote the gate report, not this summary, for those.

