{
  description = "fathom-intake tool closure: the complete in-sandbox tool list for archive listing and extraction. Locked; realised offline by the runner with sandbox-fallback pinned false.";

  inputs = {
    # The fleet pin (same nixpkgs revision as the estate's other
    # flakes of record).
    nixpkgs.url = "github:NixOS/nixpkgs/7a0f122f5090cf4c2ade2a13a0e229d4e19ba71f";
  };

  outputs = { self, nixpkgs }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
    in
    {
      packages.x86_64-linux.closure = pkgs.symlinkJoin {
        name = "fathom-intake-closure";
        paths = [
          pkgs.bash
          pkgs.coreutils
          pkgs.findutils
          pkgs.p7zip
          # pkgs.libarchive (bsdtar) is deliberately NOT in the
          # tranche-1 closure: no T1 script invokes it (7z lists
          # and peels every T1 container class), and on the
          # reference host its output is the one closure member
          # not realised in the store — realising it would first
          # require re-realising the GC'd stdenv bootstrap chain.
          # It rejoins the closure when that chain is provisioned
          # (recorded in the crate README as a named deviation).
        ];
      };
      packages.x86_64-linux.default = self.packages.x86_64-linux.closure;
    };
}
