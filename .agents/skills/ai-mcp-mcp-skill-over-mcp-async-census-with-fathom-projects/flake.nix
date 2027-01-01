# ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects: provisioned environment, generated from
# references/touch-map.md by the skill-flakes tranche (2026-12-20).
# Regenerate at refresh; do not hand-edit the package list — cure
# the touch-map instead.
#
# Honesty: a closed environment + a pinned, hash-verified supply
# chain; NOT runtime confinement or sandboxing. On a Windows
# machine these flakes run in WSL2; on Android they run on the ADB
# host (Nix-on-Droid for declared on-device execution).
{
  description = "ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects: the environment this skill runs in";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/efdebbee251d09c87c475cbae68acb32e5dee5ec";
    skill-lib = {
      url = "path:../skill-lib";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { skill-lib, ... }:
    skill-lib.lib.mkSkillOutputs {
      name = "ai-mcp-mcp-skill-over-mcp-async-census-with-fathom-projects";
      packages = pkgs: with pkgs; [ python3 ];
      binaries = [ "python" ];
      aliases = { python = "python3"; };
    };
}
