{ pkgs ? import <nixpkgs> { } }: pkgs.mkShell {
  buildInputs = with pkgs; [ ];
  packages = with pkgs; [ bubblewrap ];
}
