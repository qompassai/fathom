# Skill Card: ai-mcp-mcp-skill-over-mcp-async-census-fathom-shaders

## Description: Census, extract, resolve, and disassemble the compiled shaders of a Unity title with fathom's four shader tools — the class-48 parsed-form property walk and program-marker census, the Material -> Shader binding join, the validated compiled-blob tail resolution to carved DXBC programs and decompiled shader mathematics, and the standalone DXBC / SPIR-V disassembly census.

This skill is ready for use within the Owner's estate. Its grade is PROVISIONAL — evals authored, not yet graded (calibration loop pending, estate-wide).

## Owner — the Owner

### License/Terms of Use: No licence recorded — treated as unrestricted use within the estate under the Owner's no-licence standard (an estate posture, not a legal determination).

## Use Case: Inventory a Unity title's shader population and property contracts for a closure census; recover its compiled programs' mathematics for clean-room re-authoring; disassemble standalone DXBC containers and SPIR-V modules from any source.

## Requirements / Dependencies:

- fathom at main da84dcf or later (328 tools) served with the unity provider surface
- Targets under the server's configured target roots
- resolve_unity_shaders' decompile leg uses the system vkd3d-compiler / spirv-cross binaries as external oracles (versions recorded per run)
- scripts/: none — the workflows are direct fathom tool calls
- references/ground-truth.md and references/live-schema.md in this skill

**Requires API Key or External Credential:** No

**Credential Type(s):** [None identified]

## Known Risks and Mitigations:

**Risk:** Reading decompiled output as the original ShaderLab source

**Mitigation:** The honesty contract is stated in the SKILL.md workflow, the resolve tool's own description, and a graded eval (decompile-honesty)

**Risk:** Hand-carving DXBC bytes out of a Unity-wrapped payload at marker offsets

**Mitigation:** The census names the format instead of carving; extraction carves only validated containers; the wrapped-is-a-verdict eval grades the refusal

**Risk:** Guessing a legacy generation's parsed-form layout from the 6000 walk

**Mitigation:** The walk is generation-gated; other generations report payload_only with the version named

## Reference(s):

- [references/ground-truth.md](references/ground-truth.md)
- [references/live-schema.md](references/live-schema.md)
- fathom main da84dcf — crates/fathom-native/src/unity_shader_census.rs, unity_shader.rs, shader_bytecode.rs
- skill:§`census_unity_shaders`
- skill:§`resolve_unity_shaders`
- skill:§`disassemble_shader_bytecode`

## Skill Output:

**Output Type(s):** Shader censuses (payload identity, property contracts, program-format verdicts, Material bindings), extraction manifests with carved containers, resolved program censuses with decompiled mathematics, disassembly documents (chunk directories, reflection records, signature tables, token censuses, entry points, debug names)

**Output Format:** Tool envelopes (JSON); counts cited with their evidence (file, path_id, SHA-256)

## Evaluation Summary:

NOT YET RUN — no graded evals exist for this skill; grade PROVISIONAL. Direct tool-run evidence is recorded in references/ground-truth.md and BENCHMARK.md.

## Signature Status: UNSIGNED — no signature is attached. Estate skill signing waits for the estate root ceremony; this card records status only and asserts no signature.
