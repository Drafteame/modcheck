{
  description = "modcheck - Check Go dependencies for vulnerabilities and maintenance health";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            go
            golangci-lint
            go-task
            goreleaser
            goimports-reviser
            pre-commit
            commitizen
          ];

          shellHook = ''
            export GOROOT="${pkgs.go}/share/go"
          '';
        };
      }
    );
}
