{
  lib,
  stdenvNoCC,
  python3,
  makeWrapper,
  clamav,
  yara,
}:
stdenvNoCC.mkDerivation {
  pname = "tron-linux";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./tron.py
      ./vault.py
      ./test_tron.py
    ];
  };
  nativeBuildInputs = [ makeWrapper ];
  nativeCheckInputs = [
    python3
    clamav
    yara
  ];
  doCheck = true;
  checkPhase = ''
    python3 -m unittest -v
  '';
  installPhase = ''
    install -Dm644 -t "$out/lib/tron-linux" tron.py vault.py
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
