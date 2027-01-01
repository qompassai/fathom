# Touch map — ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - census_blend_file
  - census_pgmmv_project
  - census_python_app
  - census_tauri_assets
  - inspect_python_artifact
binaries:
  - blender
  - python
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
  flake: flake.nix + flake.lock in the bundle root
  rows:
    - binary: blender
      provisioned_by: host
      note: estate pins the official Blender build on primo (/opt/Blender); nixpkgs blender is not the build of record
    - binary: python
      provisioned_by: flake
      flake_attrs: python3
