# Touch map — ai-mcp-mcp-skill-over-mcp-async-run-fathom-game-pipeline

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - census_audio_tree
  - census_bepinex_package
  - census_dialogue_tree
  - census_game_tree
  - census_ui_tree
  - decode_fsb5
  - export_evidence_bundle
  - plan_bepinex_plugins
  - session_info
  - verify_evidence_bundle
binaries:
  - none named in the bundle text
paths_read:
  - $HOME/workspace/fleet-refinement-20261219/REGISTER.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/re-completeness-audit-20261219/ (machine: hatch or primo (mirror trees exist on both))
paths_written:
  - none named in the bundle text
processes_services:
  - none named in the bundle text
sibling_skills:
  - ai-mcp-mcp-skill-over-mcp-async-decode-fathom-packed-metadata (SK-0021)
  - ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games (SK-0030)
  - ai-mcp-mcp-skill-over-mcp-async-operate-fathom-intake (SK-0037)
  - ai-mcp-mcp-skill-over-mcp-async-prove-with-fathom (SK-0048)
  - ai-mcp-mcp-skill-over-mcp-async-run-fathom-async-tasks (SK-0050)
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md, references/measured-basis.md, skill-card.md
  date: 2026-12-20
  verification: pending batch spot-verification
