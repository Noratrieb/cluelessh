{ pkgs ? import <nixpkgs> { }, ... }: pkgs.rustPlatform.buildRustPackage {
  src = pkgs.lib.cleanSource ./.;
  pname = "cluelessh";
  version = "0.1.0";
  cargoLock.lockFile = ./Cargo.lock;
  doCheck = false; # cluelesshd tests do crazy shit
}
