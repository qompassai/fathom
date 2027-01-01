# Touch map — ai-mcp-mcp-skill-over-mcp-async-run-fathom-dynamic-census

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - watch_clear
  - watch_hits
  - watch_set
binaries:
  - fathom-dyn.sh
  - fathom_watch_agent
  - fathom_watch_fixture
  - gdb
paths_read:
  - $HOME/workspace/gef-fathom-20261201/DETERMINATION.md (machine: hatch or primo (mirror trees exist on both))
  - $XDG_DATA_HOME/pax/fathom-dyn-20261201/ (machine: per-machine binding)
  - /opt/fathom/bin/ (machine: primo)
paths_written:
  - $HOME/workspace/gef-fathom-20261201/PILOT-RECORD.md (machine: hatch or primo (mirror trees exist on both))
processes_services:
  - none named in the bundle text
sibling_skills:
  - none named in the bundle text
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md
  date: 2026-12-20
  verification: pending batch spot-verification

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  flake: flake.nix + flake.lock in the bundle root
  rows:
    - binary: fathom-dyn.sh
      provisioned_by: host
      note: estate script
    - binary: fathom_watch_agent
      provisioned_by: host
      note: estate tool
    - binary: fathom_watch_fixture
      provisioned_by: host
      note: estate fixture tool
    - binary: gdb
      provisioned_by: flake
      flake_attrs: gdb
