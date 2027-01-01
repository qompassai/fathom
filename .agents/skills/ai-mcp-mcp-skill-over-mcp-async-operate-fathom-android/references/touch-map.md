# Touch map — ai-mcp-mcp-skill-over-mcp-async-operate-fathom-android

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - census_android_device
  - force_stop_android_app
  - inspect_android_apk
  - install_android_apk
  - launch_android_activity
  - observe_browser
  - pull_android_apk
  - read_android_logcat
  - session_info
binaries:
  - adb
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
    - binary: adb
      provisioned_by: flake
      flake_attrs: android-tools
