# Touch map — ai-mcp-mcp-skill-over-mcp-async-extract-fathom-game-assets

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - decode_unity_textures
  - extract_unity_audio_clips
  - extract_unity_bundle
  - extract_unity_payloads
  - extract_zip_archive
  - normalize_asset_tree
  - session_info
binaries:
  - unity
paths_read:
  - none named in the bundle text
paths_written:
  - none named in the bundle text
processes_services:
  - none named in the bundle text
sibling_skills:
  - ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games (SK-0030)
  - ai-mcp-mcp-skill-over-mcp-async-run-fathom-game-pipeline (SK-0052)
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
