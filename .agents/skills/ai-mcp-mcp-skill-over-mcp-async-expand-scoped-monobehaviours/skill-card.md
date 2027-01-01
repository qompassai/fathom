# Skill Card: ai-mcp-mcp-skill-over-mcp-async-expand-scoped-monobehaviours

## Description: Recover MonoBehaviour payload values lost to fathom expansion's per-run retention cap by expanding one SerializedFile at a time — largest first, Managed tree in scope — and joining values to classes through the (file, path_id) index; includes the @r4 big-endian float decode rule.

This skill is ready for use within the Owner's estate. Its grade is PROVISIONAL — evals authored, not yet graded (calibration loop pending, estate-wide).

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Close a closure census's ScriptableObject / FSM value gap; produce the proof-retained recovered-value JSON a clean-room build's value layer is generated from.

## Requirements / Dependencies:

- fathom 0.9.12 or later served with the unity provider surface (`expand_unity_monobehaviours`, `census_unity_monobehaviours`)
- The sibling operating skill `ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-unity` for the tools' call shapes and refusal contracts
- Targets under the server's configured target roots
- scripts/: none — the workflows are direct fathom tool calls plus seat-side joins
- references/ground-truth.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reporting decoded counts as recovered values (the original RECORD #250 gap)

**Mitigation:** The method separates decoded / digested / value-retained states and grades the distinction in the whole-run-is-not-recovery and residual-arithmetic evals

**Risk:** Little-endian misreading of @r4 float bit patterns producing plausible garbage tuning values

**Mitigation:** The big-endian decode rule is stated in the SKILL.md, proven on known values (4019999a = 2.4), and graded by the r4-endianness eval

**Risk:** Cross-file path_id collisions silently overwriting retained values in a flat join

**Mitigation:** The (file, path_id) join key is mandatory; per-scope outputs are retained separately; graded by the flat-join-collision eval

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- Closure census of record: hatch `~/workspace/pixel-art-re-20261220/succubus-successor-delilahs-juicy-journey/CLOSURE.md` §4a
- RECORD #250 §5/§7 (the whole-run retention gap this method answers)

## Skill Output:

**Output Type(s):** Per-scope expansion outputs, proof-retained recovered-value JSON (setting rows, dialogue wiring summaries, FSM tuning tables) with sha256 cited per artefact, and an arithmetic retained-vs-population residual

**Output Format:** Tool envelopes (JSON) plus seat-side JSON artefacts; counts cited with their evidence (file, path_id, SHA-256)

## Evaluation Summary:

NOT YET RUN — no graded evals exist for this skill; grade PROVISIONAL. Direct tool-run evidence is recorded in references/ground-truth.md and BENCHMARK.md.

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing waits for the estate root ceremony; this card records status only and asserts no signature.
