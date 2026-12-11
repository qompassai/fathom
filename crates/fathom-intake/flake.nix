{
  description = "fathom-intake hermetic tool closure (tranche 1)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/7a0f122f5090cf4c2ade2a13a0e229d4e19ba71f";
    flake-utils.url = "github:numtide/flake-utils/11707dc2f618dd54ca8739b309ec4fc024de578b";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        packages.closure = pkgs.symlinkJoin {
          name = "fathom-intake-closure";
          paths = [
            pkgs.bash
            pkgs.coreutils
            pkgs.findutils
            # The archive opener is upstream 7-Zip (7zz). It
            # replaced pkgs.p7zip on 2026-12-11 (archive-cure):
            # the p7zip fork build in this pin cannot open RAR5
            # archives at all and its codec set predates the 7z
            # ARM64 BCJ filter, so two programme specimens failed
            # listing/extraction against it (Mental Revenge RAR5;
            # ihsa-remake ARM64-filter members). Upstream 7zz
            # opens and decodes both, and renders member names
            # as UTF-8 regardless of locale. libarchive (bsdtar)
            # remains a named deviation, as with tranche 1: no
            # T1 script invokes it (7zz lists and peels every T1
            # container class, RAR5 included), and its store
            # output was the one unrealised member of the
            # original closure - realising it would first require
            # re-realising the GC'd stdenv bootstrap chain it
            # rides on. It rejoins the closure when that chain is
            # provisioned.
            pkgs._7zz
          ];
        };
        packages.default = self.packages.${system}.closure;
      });
}
