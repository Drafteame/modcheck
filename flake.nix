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
        modcheckVersion = "0.2.1";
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

        packages.default = pkgs.buildGoModule {
          pname = "modcheck";
          version = modcheckVersion;

          subPackages = [ "cmd/modcheck" ];

          src = ./.;

          ldflags = [
            "-s"
            "-w"
            "-X 'main.version=nix-v${modcheckVersion}'"
          ];

          env.CGO_ENABLED = false;
          env.GOWORK = "off";

          vendorHash = "sha256-+GGFyOqJQxZhRemj5pjMiMpLPkTKw1M0LkjkOLl+FhY=";

          meta = {
            description = "Check Go dependencies for vulnerabilities and maintenance health";
            mainProgram = "modcheck";
          };
        };

        apps.default = flake-utils.lib.mkApp {
          drv = self.packages.${system}.default;
        };
      }
    );
}
