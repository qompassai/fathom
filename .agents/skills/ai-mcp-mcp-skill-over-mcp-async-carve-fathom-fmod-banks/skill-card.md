# Skill Card: ai-mcp-mcp-skill-over-mcp-async-carve-fathom-fmod-banks

## Description: Carve the FSB5 payload out of an FMOD Studio .bank (RIFF/FEV wrapper) — offset derived per bank from the FSB5 magic, never assumed; carve byte-exact to the bank end; hash-identity against independent carves of record — then header-census the carve with fathom's FSB5 census, holding the audio HELD when no decoder exists on the box.

This skill is ready for use within the Owner's estate. Its grade is PROVISIONAL — evals authored, not yet graded (calibration loop pending, estate-wide).

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Account for a title's bank-resident audio in a closure census; re-verify a prior lane's carve against a new holding; carry a prior bank census forward on hash identity.

## Requirements / Dependencies:

- fathom (`census_fsb5_container`) served with the games profile surface — operated via the sibling skill `ai-mcp-mcp-skill-over-mcp-async-decode-fathom-game-audio`
- A byte-level carve step in-lane (any exact slice tool); no external decoder is assumed
- Targets under the server's configured target roots
- scripts/: none
- references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reusing a prior bank's FSB5 offset on a new bank or title

**Mitigation:** The offset is derived from this bank's magic location every time; a record's offset is a cross-check only; graded by the assumed-offset eval

**Risk:** A header-censused but undecoded audio class drifting into records as extracted/ingested

**Mitigation:** The HELD posture is a named step of the method with its own eval (held-not-extracted); the closure residual names the missing decoder

**Risk:** Trimming or padding a carve that misses the bank end

**Mitigation:** End-landing is the carve's self-check; a mismatch is a finding against the offset, graded by the carve-end-check eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- RECORD #250 §2/§8 (first proof; the bank auto-carve backlog note)
- Closure census of record: hatch `~/workspace/pixel-art-re-20261220/succubus-successor-delilahs-juicy-journey/CLOSURE.md` §4c

## Skill Output:

**Output Type(s):** Carved FSB5 payloads (byte-exact, sha256 cited), per-bank offset/size derivations, FSB5 header censuses (subsound names/durations/rates), and a decode disposition (decoded with route named, or HELD with cure named)

**Output Format:** Files plus tool envelopes (JSON); counts cited with their evidence (bank, offset, SHA-256)

## Evaluation Summary:

NOT YET RUN — no graded evals exist for this skill; grade PROVISIONAL. Direct run evidence is recorded in references/ground-truth.md and BENCHMARK.md.

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing waits for the estate root ceremony; this card records status only and asserts no signature.
