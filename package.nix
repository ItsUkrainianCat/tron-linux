{
  lib,
  stdenvNoCC,
  python3,
  makeWrapper,
  clamav,
  yara,
  nix,
  pacman,
}:
stdenvNoCC.mkDerivation {
  pname = "tron-linux";
  version = "0.4.0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./tron.py
      ./aur.py
      ./test_aur.py
      ./vault.py
      ./remediation.py
      ./pacman_checks.py
      ./test_pacman.py
      ./test_remediation.py
      ./test_tron.py
    ];
  };
  nativeBuildInputs = [ makeWrapper ];
  nativeCheckInputs = [
    pacman
    nix
    python3
    clamav
    yara
  ];
  doCheck = true;
  checkPhase = ''
    python3 -m unittest -v
  '';
  installPhase = ''
    install -Dm644 -t "$out/lib/tron-linux" tron.py vault.py remediation.py pacman_checks.py aur.py
    makeWrapper ${python3}/bin/python3 "$out/bin/tron-linux" \
      --add-flags "-E -s $out/lib/tron-linux/tron.py" \
      --prefix PATH : ${
        lib.makeBinPath [
          clamav
          yara
        ]
      }
  '';
  meta = {
    description = "Local Linux malware triage and reversible quarantine";
    license = lib.licenses.mit;
    mainProgram = "tron-linux";
    platforms = lib.platforms.linux;
  };
}
