# Ground truth — scoped expansion (measured 2026-12-20)

All figures from the Succubus Successor Leg A lane (pixel-art
full-RE programme), fathom 0.9.12 (source `c7a7013c…`, 324 tools),
seat primo `~/.local/share/pax/succubus-successor-re-20261220/`.
Record of record: hatch
`~/workspace/pixel-art-re-20261220/succubus-successor-delilahs-juicy-journey/CLOSURE.md`
§4a; prior gap: RECORD #250 §5/§7 (hatch
`~/workspace/originals-cleanroom-programme-20261204/succubus-successor-delilahs-juicy-journey/RECORD.md`).

## The gap

- Archived whole-holding expansion (`expand_mb.json`, sha256
  `1dd50bd9…`): 55,477 decoded / 14 refused of 55,491
  MonoBehaviours; 4,096 value samples retained.
- MonoBehaviour census of record: 55,491 MonoBehaviours, 201
  script classes, 0 files failed; PlayMakerFSM 17,433.

## Scoped runs

Per-scope outputs `fathom/expand_{resources,globalgamemanagers,
sharedassets0,sharedassets1,sharedassets2,level0,level1,level2}.json`.
FSM payloads value-retained per scope: level0 9, level1 211,
sharedassets0 248, sharedassets1 333, level2 1,891,
sharedassets2 1,900 — total 4,592 / 17,433. Residual 12,841.

## Recovered artefacts (proof-retained in-seat)

- `recovered/setting-values.json` — 741,873 B, sha256
  `d85ff1c369cbc09dd6366d2d584450627de421d1a23e0a19304f1039a85c391f`.
  AchievementSetting 34 rows; DialogDataSetting 60 groups
  (59 named + Null), 575 lines, 59 non-empty, 5 CG-typed;
  nameDatas 20; FontMappings 13; TMPMappings 13;
  R18FilterSetting buckets zh-TW 50 / zh 49 / ja 78 / en 32 /
  ko 19 / ru 14 keywords, maskCharacter 9679 (U+25CF),
  enableLogging false; WeaponSkinSetting 9 rows.
- `recovered/dialog-wiring-summary.json` — sha256
  `ee35be17703fa4d78b196dc99c39526a2e07fe127448ef04567a611815357942`.
- `recovered/target-values.json` — 140,494,672 B, sha256
  `e4af5de0fcb8caee5c108b407409b497455593c325317abe25d5a521883c78fe`.
- `recovered/fsm-tuning.json` — sha256
  `c4532ce202bc273d8056ffc434f155a779a735847b3c5a16fda9e795a5e98364`;
  1,301 FSMs with tuning variables. `@r4` examples: WalkSpeed
  `4019999a` = 2.4; Speed `41a00000` = 20.0 (big-endian IEEE-754
  bit pattern). Measured ATK values 4 / 18 / 40 / 48 / 50 / 52 /
  9999-sentinel; EXP 14 / 100; MAXHP 1 / 6 / 9 / 24 …
