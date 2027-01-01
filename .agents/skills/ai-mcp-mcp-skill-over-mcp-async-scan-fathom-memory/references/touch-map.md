# Touch map — ai-mcp-mcp-skill-over-mcp-async-scan-fathom-memory

Orchestration skill over fathom's memory-scan family: it issues a seat handle for a live target process on primo and runs scan_new / scan_next / scan_results / scan_aob through fathom's process provider, persisting deterministic scan-session artefacts in fathom's state dir.

mcp_servers:
  - fathom — estate RE MCP server (primo /opt/fathom; scan family is provider `process`, served by the --profile observe and full profiles; the primo live operator config allow-lists the four scan tools)
mcp_tools:
  - scan_new
  - scan_next
  - scan_results
  - scan_aob
binaries:
  - fathom — /opt/fathom/bin/fathom (machine: primo; live-verified present 2026-12-20) — `fathom seat issue --pid <pid> --seat-root <dir> --purpose "<named gap>"` issues the target handle
paths_read:
  - the target process's memory, read via ptrace under the seat (machine: primo)
  - the seat root and the target binary under it — canonical path + SHA-256 are bound into the handle (machine: primo)
paths_written:
  - scan-session artefacts (fathom-scan-session/1) under the fathom state dir's scan-sessions/ (machine: primo; the state dir itself is set by the operator config, no concrete path in the bundle)
processes_services:
  - the target process, launched under the seat supervisor on primo (Yama ptrace scope 1 posture) — no port
sibling_skills:
  - none (the bundle notes a pointer-family sibling skill as not yet landed (lane L2), so no landed sibling is named)
external_services:
  - none (no external service is called)

provenance:
  generated_from: author knowledge + bundle text (+ live probe where done)
  sources: SKILL.md; live probe: primo /opt/fathom/bin/fathom confirmed 2026-12-20
  date: 2026-12-20
  verification: authored 2026-12-20 (batch authoring-01)

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  rows:
    - binary: fathom
      provisioned_by: mcp-server
