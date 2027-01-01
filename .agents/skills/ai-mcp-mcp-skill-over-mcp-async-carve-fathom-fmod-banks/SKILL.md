---
name: ai-mcp-mcp-skill-over-mcp-async-carve-fathom-fmod-banks
description: >-
  Get from an FMOD Studio .bank file (a RIFF/FEV wrapper) to a censused FSB5 payload: derive the FSB5 offset per bank by locating the FSB5 magic inside the wrapper — never assume an offset — carve byte-exact to the bank end, prove the carve by hash-identity against any independent carve of record, then run fathom's FSB5 header census over the carved payload (vorbis subsound names, durations, rates), and hold the honest HELD posture when no decoder exists on the box. Use when a title's audio ships as .bank files and `census_fsb5_container` refuses the wrapper at offset 0, when a closure census must account for bank-resident audio, or when a prior lane's carve must be re-verified against a new holding. The raw-FSB5 census/decode/extract tools themselves are the sibling game-audio skill. Trigger keywords: FMOD bank, .bank, RIFF FEV wrapper, FSB5 carve, census_fsb5_container refusal, bank-resident audio, vgmstream absent, audio HELD.
compatibility: Requires the fathom MCP server (live seat session or installed build) serving the tools this skill covers.
metadata:
  origin_lane: pixel-art-re-20261220 (Succubus Successor Leg A); first proven RECORD #250 lane, 2026-12-06
  content_label: sfw
  covers_tools:
    - census_fsb5_container
  generated_from: CLOSURE.md of record (Succubus Successor, fathom 0.9.12, 2026-12-20) + RECORD #250 §2/§8 (2026-12-06)
---

# FMOD .bank carve — from RIFF/FEV wrapper to a censused FSB5 payload

Registered skill **SK-0688** (skill-trust registry, 2026-12-20).

> The FSB5 tools themselves — `census_fsb5_container`,
> `decode_fsb5`, `extract_fsb5_audio` — are operated by the
> sibling skill
> `ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio`.
> That family takes a **raw FSB5 target**. A `.bank` file is not
> one: it is a RIFF/FEV wrapper with the FSB5 payload inside it,
> and the census rung refuses it at offset 0 (confirmed cause,
> RECORD #250 §8). This skill is the step before the family: the
> carve. A fathom bank auto-carve rung extension is a named
> backlog item (RECORD #250 §8); until it lands, the carve is
> this deterministic in-lane step — do not claim the rung does it.

## The method

1. **Confirm the wrapper.** The `.bank` opens as RIFF/FEV, not
   FSB5. A `census_fsb5_container` refusal at offset 0 on a bank
   is the expected routing signal, not a defect — record it.
2. **Derive the offset per bank, never assume it.** Locate the
   `FSB5` magic inside this bank's bytes; that offset is this
   bank's carve start. Offsets differ per bank and per title
   (this title: 985,312 in one bank, 19,680 in the other).
   An offset carried over from another bank, another title, or a
   prior record is a guess, however plausible.
3. **Carve byte-exact to the bank end.** The carve is
   `bank[offset..bank_len]`; on every proven bank the carve size
   lands **exactly** on the bank end. A carve that does not land
   on the end is a finding against the offset — stop and
   re-derive; do not trim or pad to fit.
4. **Hash the carve; reconcile against any carve of record.**
   Where an independent carve exists (a prior lane, an archive),
   sha256 identity is the proof the new holding's payload is the
   censused payload, byte-for-byte — and it is what lets a prior
   name/duration census apply to the new holding without
   re-derivation. A hash mismatch ends the comparison; census
   the new carve on its own evidence.
5. **Header census on the carved payload.** Run
   `census_fsb5_container` on the carve (never on the wrapper):
   per subsound — name, codec, channels, sample rate, sample
   count, duration. Reconcile subsound count and total duration
   against the carve's own header arithmetic and any census of
   record.
6. **Decode only if a decoder is actually on the box — else
   HELD.** Check for the decoder firsthand (`which
   vgmstream-cli` / `vgmstream`, the `/opt/*/bin` carriers, and
   fathom's native `decode_fsb5` coverage for the codec at
   hand). If none covers the payload, the audio class is
   **HELD, not ingested**: headers censused, carves
   proof-retained, silence held, and the closure census carries
   the residual with its named cure (decoder intake). Never
   report a decode that did not run, and never let a HELD class
   read as an extracted one.

## Verification (Succubus Successor, two holdings, 2026-12-06 + 2026-12-20)

- PlayerBaseSound.bank (43,325,408 B): FSB5 at **985,312**,
  carve 42,340,096 B, sha256
  `782d94f9a23258c994faadbbc6a4574aa2456719211bf6473e26bb5099275ff1`.
- StageBGM.bank (19,583,168 B): FSB5 at **19,680**, carve
  19,563,488 B, sha256
  `6184ef4e21c7e2129599c1039ae9ac1c9c789c69e698a49c74c150e3be76d8d9`.
- Both carves land exactly on their bank ends, and both hashes
  are **identical to the archived carves of record** from the
  prior lane's different holding of the same version — the
  identity that carries the prior census forward.
- Header census on this holding: **1,150 + 18 = 1,168 vorbis
  subsounds**, exact vs record (PlayerBaseSound 4,662.526 s;
  StageBGM 1,435.062 s; SE_Enemy 159, SE_CG 80, CV_Delilah 71,
  CV_CG 50, SE_MainWeapon 48, SE_Sex 46 …).
- **Decode: HELD.** vgmstream is absent on primo (checked
  firsthand both lanes: no `vgmstream-cli`/`vgmstream`, no
  `/opt/*/bin` carrier). No decode was attempted; the class
  stands as closure residual R3. The prior lane's extracted
  `.vgmstream-raw` set (1,150 + 18 files + manifests) survives
  in the cleanroom archive.

Full figures: `references/ground-truth.md`.

## Failure modes

- **Assumed offsets** — the carve start is derived from this
  bank's magic location every time. A record's offset is a
  cross-check after derivation, never the derivation.
- **Censusing the wrapper** — the census runs on the carve. A
  refusal on the `.bank` is routing information; retrying the
  wrapper with different arguments is not a route.
- **Carve past / short of the end** — the end-landing is the
  carve's self-check. A mismatch is reported, not repaired by
  trimming.
- **HELD drift** — a header-censused, undecoded class reported
  downstream as "audio extracted" or "audio ingested" is the
  failure this skill exists to prevent. The HELD posture names
  the missing decoder and the retained bytes that make the
  decode finishable later without re-carving.

## Guardrails

- Preconditions: the .bank file is in hand and its FSB5 offset is derived from this bank's own bytes (FSB5 magic located inside the wrapper) before any carve.
- Forbidden: assuming an offset from a prior bank or title; retrying census_fsb5_container against the wrapper to make it census; padding or trimming a carve that does not land exactly on the bank end; marking a HELD audio class EXTRACTED.
- Stop conditions: the carve does not land exactly on the bank end — stop, re-derive the offset, and report the mismatch; no decoder on the box — the class is HELD, named with its cure, never read as extracted.
- Owner-escalation acts: decoder intake (e.g. vgmstream) and any closure-census disposition change stay Owner / programme acts.

## Outputs

- Artefacts: the carved FSB5 payload (byte-exact to the bank end) and its header census (vorbis subsound names, durations, rates), or the HELD record where no decoder exists.
- Homes: the calling lane's record home; carves are proof-retained there; this skill writes nothing of its own.
- Formats: raw FSB5 payload bytes; the census in the fathom FSB5 tools' own result shapes.
- Verification: the carve is proved by hash-identity against any independent carve of record; a hash match carries the prior census, a mismatch ends the comparison.
- Failure output: the mismatch or HELD state named with its numbers (offset, overshoot, subsound count); no census is issued on an unproved carve.
