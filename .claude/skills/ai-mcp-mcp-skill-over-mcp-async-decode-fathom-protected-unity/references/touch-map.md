# Touch map — ai-mcp-mcp-skill-over-mcp-async-decode-fathom-protected-unity

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - decode_mhy1_container
  - decode_mhy1_payload
  - decode_protected_metadata
  - extract_unity_media_objects
  - inspect_mhy1_container
  - inspect_protected_bundle
binaries:
  - unity
paths_read:
  - none named in the bundle text
paths_written:
  - none named in the bundle text
processes_services:
  - none named in the bundle text
sibling_skills:
  - none named in the bundle text
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md, references/ground-truth.md, references/live-schema.md, skill-card.md
  date: 2026-12-20
  verification: pending batch spot-verification

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  rows:
    - binary: unity
      provisioned_by: host
      note: licensed editor install on primo; not a nixpkgs artefact
