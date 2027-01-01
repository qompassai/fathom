# Touch map — ai-mcp-mcp-skill-over-mcp-async-extract-fathom-games

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - fathom
mcp_tools:
  - census_audio_tree
  - census_bepinex_package
  - census_blend_file
  - census_dialogue_tree
  - census_game_tree
  - census_ui_tree
  - decode_unity_textures
  - extract_gamemaker_audio
  - extract_renpy_archive
  - extract_rgss_archive
  - extract_rpgmaker_dialogue
  - extract_unity_bundle
  - extract_unreal_pak
  - extract_xp3_archive
  - inspect_fbx_binary
  - inspect_gamemaker_datawin
  - inspect_gltf_model
  - inspect_iostore_container
  - inspect_rgss_archive
  - inspect_uasset_package
  - inspect_xp3_archive
  - parse_sprite
  - recover_cubism_models
binaries:
  - node
  - unity
paths_read:
  - $HOME/.GH/Qompass/fathom (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/fathom-game-extract-20261102/ (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/fathom-media-tools-20261127/WITNESS.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/third-party-tool-cleanroom-20261219/bepinex/SPEC.md (machine: hatch or primo (mirror trees exist on both))
  - $XDG_DATA_HOME/ntranch-game-re (machine: per-machine binding)
  - $XDG_DATA_HOME/pax/fathom-game-extract-20261102/ (machine: per-machine binding)
paths_written:
  - $HOME/workspace/aura2-fathom-20261201/ (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/extraction-creation-skills-20261206/C2.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/extraction-creation-skills-20261206/C3-LANDING.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/fathom-cubism-reconstruct-20261129/GATE-REPORT.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/maji-iki-build-20261219/CONSOLIDATION.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/remake-re-gaps-20261202/CRUNCHED-RECORD.md (machine: hatch or primo (mirror trees exist on both))
processes_services:
  - none named in the bundle text
sibling_skills:
  - ai-mcp-mcp-skill-over-mcp-async-drive-fathom (SK-0024)
  - fleet-census-reconcile (SK-0245)
  - game-re-intake (SK-0417)
  - game-re-read-bundle-native (SK-0421)
  - game-re-run-assetripper-rung (SK-0424)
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
    - binary: node
      provisioned_by: flake
      flake_attrs: nodejs
    - binary: unity
      provisioned_by: host
      note: licensed editor install on primo; not a nixpkgs artefact
