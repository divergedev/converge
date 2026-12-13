{
  description = "Nix dev shell for Converge — proof-carrying software factory control plane";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            go
            gopls
            golangci-lint
            buf
            protoc-gen-go
            protoc-gen-connect-go
            tlaplus18
            lefthook
            gitleaks
            jq
          ];

          shellHook = ''
            export GOPATH="$HOME/go"
            export PATH="$PATH:$GOPATH/bin"
          '';
        };
      }
    );
}
