# Touch map — ai-mcp-mcp-skill-over-mcp-async-run-fathom-async-tasks

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - census_game_tree
  - extract_zip_archive
binaries:
  - make
paths_read:
  - $HOME/workspace/fathom-seed-battery-20261219/ (machine: hatch or primo (mirror trees exist on both))
paths_written:
  - $HOME/workspace/fathom-seed-battery-20261219/RECORD.md (machine: hatch or primo (mirror trees exist on both))
processes_services:
  - none named in the bundle text
sibling_skills:
  - ai-mcp-mcp-task-async-author-task-surfaces (SK-0056)
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md, references/measured-basis.md, skill-card.md
  date: 2026-12-20
  verification: pending batch spot-verification

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  flake: flake.nix + flake.lock in the bundle root
  rows:
    - binary: make
      provisioned_by: flake
      flake_attrs: gnumake
