# Touch map — ai-mcp-mcp-skill-over-mcp-async-operate-fathom-web-standin

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - inspect_web_capture
  - web_notion_tree
  - web_standin_record
  - web_standin_start
  - web_standin_stop
  - web_standin_verify
binaries:
  - curl
paths_read:
  - none named in the bundle text
paths_written:
  - none named in the bundle text
processes_services:
  - loopback service on port 18741 (as named in bundle text)
sibling_skills:
  - none named in the bundle text
external_services:
  - 127.0.0.1
  - example.test
  - noggi3d.notion.site

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md, references/ground-truth.md, references/live-schema.md, skill-card.md
  date: 2026-12-20
  verification: author spot-verified 2026-12-20 (batch mechanical-03 sample)

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  flake: flake.nix + flake.lock in the bundle root
  rows:
    - binary: curl
      provisioned_by: flake
      flake_attrs: curl
