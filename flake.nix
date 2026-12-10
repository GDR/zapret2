{
  description = "zapret2 - DPI bypass tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        isLinux = pkgs.stdenv.isLinux;
      in
      {
        packages = {
          mdig = pkgs.stdenv.mkDerivation {
            pname = "mdig";
            version = "0.1.0";
            src = ./mdig;

            buildPhase = ''
              make mdig
            '';

            installPhase = ''
              mkdir -p $out/bin
              cp mdig $out/bin/
            '';
          };

          ip2net = pkgs.stdenv.mkDerivation {
            pname = "ip2net";
            version = "0.1.0";
            src = ./ip2net;

            buildPhase = ''
              make ip2net
            '';

            installPhase = ''
              mkdir -p $out/bin
              cp ip2net $out/bin/
            '';
          };

          go-blockcheck = pkgs.buildGoModule {
            pname = "go-blockcheck";
            version = "0.1.0";
            src = ./go-blockcheck;
            vendorHash = "sha256-M8fI92jMhJFYOP6ycj3sNOY3G/vL+yI7jA/Bz5NsbAU=";
            env.CGO_ENABLED = 0;
            subPackages = [ "cmd/blockcheck2" ];
            postInstall = ''
              mv $out/bin/blockcheck2 $out/bin/go-blockcheck
            '';
          };
        } // pkgs.lib.optionalAttrs isLinux {
          nfqws2 = pkgs.stdenv.mkDerivation {
            pname = "nfqws2";
            version = "0.1.0";
            src = ./nfq2;

            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [
              pkgs.zlib
              pkgs.libnetfilter_queue
              pkgs.libnfnetlink
              pkgs.libmnl
              pkgs.libcap
              pkgs.luajit
            ];

            buildPhase = ''
              make nfqws2
            '';

            installPhase = ''
              mkdir -p $out/bin
              cp nfqws2 $out/bin/
            '';
          };

          # The main blockcheck2 script with all dependencies wired in
          blockcheck2 = pkgs.writeShellScriptBin "blockcheck2" ''
            export PATH="${pkgs.lib.makeBinPath [
              self.packages.${system}.nfqws2
              self.packages.${system}.mdig
              self.packages.${system}.ip2net
              pkgs.curl
              pkgs.iptables
              pkgs.nmap       # for ncat
              pkgs.bind.host  # for 'host' command
              pkgs.coreutils
              pkgs.gnused
              pkgs.gnugrep
              pkgs.gawk
              pkgs.findutils
              pkgs.iproute2
              pkgs.procps
              pkgs.util-linux
              pkgs.bash
            ]}:$PATH"

            export NFQWS2="${self.packages.${system}.nfqws2}/bin/nfqws2"
            export MDIG="${self.packages.${system}.mdig}/bin/mdig"

            exec "${pkgs.bash}/bin/bash" "${self}/blockcheck2.sh" "$@"
          '';

          # Wrapped Go blockcheck2 with Linux runtime deps wired in
          blockcheck2-go = pkgs.writeShellScriptBin "blockcheck2-go" ''
            export PATH="${pkgs.lib.makeBinPath [
              self.packages.${system}.nfqws2
              pkgs.curl
              pkgs.nftables
              pkgs.iptables
              pkgs.coreutils
            ]}:$PATH"

            export ZAPRET_BASE="${self}"
            export NFQWS2="${self.packages.${system}.nfqws2}/bin/nfqws2"

            exec "${self.packages.${system}.go-blockcheck}/bin/go-blockcheck" "$@"
          '';
        };

        devShells.default = pkgs.mkShell {
          nativeBuildInputs = [ pkgs.pkg-config ];

          buildInputs = [
            pkgs.gnumake
            pkgs.go
            pkgs.zlib
            pkgs.luajit
          ] ++ pkgs.lib.optionals isLinux [
            pkgs.libnetfilter_queue
            pkgs.libnfnetlink
            pkgs.libmnl

            # Runtime deps for blockcheck2.sh and go-blockcheck
            pkgs.curl
            pkgs.nftables
            pkgs.iptables
            pkgs.nmap          # ncat
            pkgs.bind.host     # host/nslookup
            pkgs.iproute2
          ];

          shellHook = ''
            echo "zapret2 dev shell"
            echo "  Build:  make               (builds nfqws2, mdig, ip2net)"
            echo "  Build:  make go-blockcheck (builds Go blockcheck2)"
            echo "  Run:    sudo ./blockcheck2.sh"
            echo "  Run:    sudo ./binaries/my/go-blockcheck"
          '';
        };
      });
}
