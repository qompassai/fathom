# Touch map — ai-mcp-mcp-skill-over-mcp-async-operate-fathom-godot

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - census_godot_project
  - decode_godot_save
  - decode_godot_textures
  - extract_godot_pck
  - inspect_godot_pck
  - session_info
  - transcode_godot_audio
binaries:
  - godot
paths_read:
  - none named in the bundle text
paths_written:
  - none named in the bundle text
processes_services:
  - none named in the bundle text
sibling_skills:
  - ai-mcp-mcp-skill-over-mcp-async-run-godot-pipeline (SK-0053)
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md, references/ground-truth.md, references/live-schema.md, skill-card.md
  date: 2026-12-20
  verification: pending batch spot-verification

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  flake: flake.nix + flake.lock in the bundle root
  rows:
    - binary: godot
      provisioned_by: flake
      flake_attrs: godot_4
