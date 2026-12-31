{
  nixpkgs ? <nixpkgs>,
  host ? builtins.currentSystem,
}:
let
  system = import (nixpkgs + "/nixos") {
    system = host;
    configuration = {
      imports = [ ./module.nix ];
      system.stateVersion = "25.05";
      users.users.scanner.isNormalUser = true;
      services.tron-linux = {
        enable = true;
        user = "scanner";
        schedule = "weekly";
        paths = [ "/home/scanner/A Folder" ];
      };
    };
  };
  inherit (system) config;
  service = config.systemd.services.tron-linux;
in
assert config.services.clamav.updater.enable;
assert service.serviceConfig.User == "scanner";
assert service.serviceConfig.ProtectHome == "read-only";
assert config.systemd.timers.tron-linux.timerConfig.OnCalendar == "weekly";
assert builtins.all (
  a: a.assertion || !(system.pkgs.lib.hasPrefix "Scheduled Tron" a.message)
) config.assertions;
service.script
