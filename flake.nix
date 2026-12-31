{
  description = "Tron Linux Edition — local malware scanning and integrity checks";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      eachSystem = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      packages = eachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          tron-linux = pkgs.callPackage ./package.nix { };
          default = self.packages.${system}.tron-linux;
        }
      );
      checks = eachSystem (system: {
        inherit (self.packages.${system}) tron-linux;
        module =
          let
            script = import ./test-module.nix {
              nixpkgs = nixpkgs.outPath;
              host = system;
            };
          in
          nixpkgs.legacyPackages.${system}.writeShellScript "tron-scan-test" script;
      });
      nixosModules.default = import ./module.nix;
    };
}
