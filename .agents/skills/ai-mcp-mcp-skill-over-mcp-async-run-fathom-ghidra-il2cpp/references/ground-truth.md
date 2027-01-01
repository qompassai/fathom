# Ground truth — ghidra il2cpp family (CONTRACT-ONLY)

- Fathom eval suite (fathom-evals/1.1), ghidra suite RUN 2026-12-19
  against fathom 0.9.9 (primo mirror `evals/suites/ghidra.json`;
  results `evals/results/2026-12-19-0.9.9-ghidra.json`): 135 PASS /
  1 FAIL (GHIDRA-F1 on create_typedef, not this family).
  Per tool: il2cpp_apply 1/1, il2cpp_decompile 1/1, il2cpp_xrefs
  1/1 — each a CONTRACT eval only: with no IL2CPP Ghidra project
  under the sandbox roots, the call refuses target_unavailable
  naming the unresolved project path, before any engine work, and
  fabricates nothing.
- The positive paths are environment-bound and UNPROVEN: the tools
  operate on a real IL2CPP Ghidra project + script.json method map,
  artefacts of a Unity IL2CPP game analysis that the sandbox's
  native-ELF fixture cannot stand in for. A seeded-project probe
  reached the next validation layer; no successful apply,
  decompile, or xref result is on record. This skill claims
  exactly the refusal contracts and nothing more.
