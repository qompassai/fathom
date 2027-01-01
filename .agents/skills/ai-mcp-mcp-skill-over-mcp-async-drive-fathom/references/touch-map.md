# Touch map — ai-mcp-mcp-skill-over-mcp-async-drive-fathom

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - intake_declare
  - scan_gguf_artifact
  - scan_model_artifact
binaries:
  - fathom
  - fathom.bak-20261219-pre-fr01-fr05-0.9.9
  - fathom_watch_agent
paths_read:
  - $HOME/workspace/sglang-fleet-20261208/INTEGRATION.md (machine: hatch or primo (mirror trees exist on both))
  - $XDG_CONFIG_HOME/fathom/fathom.toml (machine: per-machine binding)
  - /opt/fathom/bin/fathom (machine: primo)
  - /opt/fathom/bin/fathom.bak-20261219-pre-fr01-fr05-0.9.9 (machine: primo)
  - /opt/fathom/bin/fathom_watch_agent (machine: primo)
  - /opt/fathom/config/ (machine: primo)
  - /opt/fathom/specs/agent-card.json (machine: primo)
  - /opt/fathom/tools/fathom-tui (machine: primo)
paths_written:
  - $HOME/workspace/fathom-opt-deploy-20261219/RECORD.md (machine: hatch or primo (mirror trees exist on both))
  - /opt/fathom/lib/libfathom_mono_collector.so (machine: primo)
processes_services:
  - none named in the bundle text
sibling_skills:
  - ai-mcp-mcp-skill-over-mcp-async-apply-fathom-patchscripts (SK-0018)
  - ai-mcp-mcp-skill-over-mcp-async-dissect-fathom-structures (SK-0022)
  - ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games (SK-0030)
  - ai-mcp-mcp-skill-over-mcp-async-inspect-fathom-mono-runtime (SK-0031)
  - ai-mcp-mcp-skill-over-mcp-async-run-fathom-dynamic-census (SK-0051)
  - ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory (SK-0054)
  - ai-mcp-mcp-skill-over-mcp-async-trace-fathom-pointer-chains (SK-0055)
  - models-gate-run (SK-0504)
  - models-gguf-radar-scan (SK-0505)
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted)
  sources: SKILL.md
  date: 2026-12-20
  verification: pending batch spot-verification

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  rows:
    - binary: fathom
      provisioned_by: mcp-server
    - binary: fathom.bak-20261219-pre-fr01-fr05-0.9.9
      provisioned_by: host
      note: pinned rollback binary on primo; an artefact of record, not a package
    - binary: fathom_watch_agent
      provisioned_by: host
      note: estate tool
