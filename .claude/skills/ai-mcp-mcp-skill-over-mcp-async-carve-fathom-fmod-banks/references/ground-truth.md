# Ground truth — FMOD bank carve (measured 2026-12-06, re-derived 2026-12-20)

Sources of record: RECORD #250 §2/§8 (hatch
`~/workspace/originals-cleanroom-programme-20261204/succubus-successor-delilahs-juicy-journey/RECORD.md`)
and the Succubus Successor Leg A closure census §4c (hatch
`~/workspace/pixel-art-re-20261220/succubus-successor-delilahs-juicy-journey/CLOSURE.md`),
seat primo `~/.local/share/pax/succubus-successor-re-20261220/`.

## Carves

| Bank | Bank bytes | FSB5 offset | Carve bytes | Carve sha256 |
|---|---|---|---|---|
| PlayerBaseSound.bank | 43,325,408 | 985,312 | 42,340,096 | `782d94f9a23258c994faadbbc6a4574aa2456719211bf6473e26bb5099275ff1` |
| StageBGM.bank | 19,583,168 | 19,680 | 19,563,488 | `6184ef4e21c7e2129599c1039ae9ac1c9c789c69e698a49c74c150e3be76d8d9` |

Both carve sizes land exactly on the bank end
(offset + carve = bank bytes). Both sha256 values are identical
to the archived carves of record from the prior lane's .rar
holding of the same version (v1.0.021).

## Header census (on the carves)

- Seat artefacts: `fathom/fsb5_PlayerBaseSound.json` (sha256
  `30bae5df…`), `fathom/fsb5_StageBGM.json` (sha256 `97b418a6…`);
  carves at `fathom/carved-*.fsb5`.
- 1,150 (PlayerBaseSound, 4,662.526 s) + 18 (StageBGM,
  1,435.062 s) = 1,168 vorbis subsounds; total 6,097.588 s.
- Name structure: SE_Enemy 159 · SE_CG 80 · CV_Delilah 71 ·
  CV_CG 50 · SE_MainWeapon 48 · SE_Sex 46 · CV_Enemy 36 ·
  CV_Salome 34 · DefeatBossCG Ch1 29 / Ch2 32 / Ch3 24 · 18 BGM.

## Decode posture

vgmstream absent on primo in both lanes (`which vgmstream-cli`
/ `vgmstream` — none; no `/opt/*/bin` carrier). Decode HELD;
closure residual R3 (Leg A census). Prior lane's `.vgmstream-raw`
extraction set (1,150 + 18 files + manifests) survives in the
cleanroom archive (primo `/mnt/bulk2/cleanroom-archive-20261214/`).
The FMOD strings bank carries no plain-text event paths; event
names come from the FSB5 name table + the FMOD_EVENTS enum.
