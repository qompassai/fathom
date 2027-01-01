# Skill Card: ai-mcp-mcp-skill-over-mcp-async-decrypt-fathom-pgmmv

## Description: Decrypt and extract Pixel Game Maker MV (PGMMV / AGTK) "enc" resources: recognise the enc framing, unwrap the wrapped key in Resources/data/info.json (Weakfish-CBC under the fixed IV, NUL padding stripped), take the Weakfish-CBC short-key path at 8 bytes or under and the Twofish-CBC length-XOR subkey path above it, decrypt the whole tree, and verify every output by magic and parse controls with a twin-run identical manifest. Use when a PGMMV/AGTK title's files start with "enc", its project.json or plugins are unreadable, or a PGMMV extraction must be closed. Trigger keywords: PGMMV, AGTK, enc framing, Weakfish, Twofish, info.json key, pgmm_decrypt, Pixel Game Maker MV.

This skill is ready for use within the Owner's estate.

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Open any PGMMV/AGTK title's enc layer statically in one pass and close its extraction with per-file magic/parse verification and a twin-run identical manifest.

## Requirements / Dependencies:

- A seat copy of the title (originals are never modified)
- fathom with the games profile for census_pgmmv_project / census_game_tree / census_audio_tree
- The seat pgmm_decrypt instrument of record, or the clean-room reference implementation in the Agnietta closure build (src/pgmmv.rs)
- references/scheme.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Key material leaks into a record, log, or manifest.

**Mitigation:** The skill records locator, operative length, and sha256 only; key material is seat-held at mode 600, and this rule is graded in the key-unwrap eval.

**Risk:** A lane repeats the pre-scheme search (raw key against AES/XXTEA/RC4/EVP) and burns a lane on a solved problem.

**Mitigation:** The skill names the attempted-and-failed means of record and starts from the scheme; the key-unwrap eval grades the diagnosis.

**Risk:** The shared first ciphertext block is misread as a file-format magic (the struck XDR reading) and a needless reader is commissioned.

**Mitigation:** The skill names the CBC explanation explicitly; the adversarial eval grades refusing the XDR finding.

**Risk:** Sibling-build coverage is assumed (one build enc-frames only plugins and images, a later build of the same title enc-frames all audio too).

**Mitigation:** The skill requires a per-file framing census on the actual seat copy.

## Reference(s):

- [references/scheme.md](references/scheme.md)
- hatch `~/workspace/originals-cleanroom-programme-20261204/STATIC-KEY-DERIVATION-20261205.md` (scheme of record, EB-3/EB-4)
- hatch `~/workspace/originals-cleanroom-programme-20261204/agnietta/RECORD.md` §10 and `the-agnietta/RECORD.md` §2 (extraction proofs)
- hatch `~/workspace/pixel-art-re-20261220/agnietta/CLOSURE.md` (this skill's landing record)

## Skill Output:

**Output Type(s):** Decrypted file tree on the seat, per-file verification results, deterministic decryption manifest

**Output Format:** Files plus manifest (sha256); key facts recorded as locator + length + sha256 only

## Evaluation Summary:

Benchmark verdict: NOT YET RUN — evals authored with this bundle (3 evals: enc triage, key unwrap, adversarial XDR near-miss); grading is a follow-on act named in the Agnietta closure census. The scheme's own proof is the three closed extractions cited above, not an eval grade.

## Skill Version: see SKILL.md content (hash recorded in the Agnietta closure census)

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing waits for the estate root ceremony; this card records status only and asserts no signature.

## Registry identity: SK-0670 — assigned by the skill-trust registry build (registry of record: hatch `~/workspace/custom-skills/fleet-skill-trust-record/registry.json`). The landing lane left the ID pending (primo unreachable from its session); the ID was confirmed in the 2026-12-20 pixel-art programme reconciliation — SK-0670 belongs to this skill, not to Sakurako's `game-re-extract-rpgmaker-mz` (which is SK-0671).
