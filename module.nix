{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.tron-linux;
  scheduled = cfg.schedule != null;
in
{
  options.services.tron-linux = {
    enable = lib.mkEnableOption "Tron Linux CLI and ClamAV signature updates";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix {}";
      description = "Tron Linux package.";
    };
    schedule = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional systemd OnCalendar expression for read-only scans.";
    };
    user = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Existing non-root account to run scheduled scans.";
    };
    paths = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Absolute files or directories to scan as the configured user.";
    };
  };
  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    services.clamav.updater.enable = lib.mkDefault true;
    assertions = [
      {
        assertion =
          !scheduled
          || (
            cfg.user != null
            && cfg.user != "root"
            && lib.hasAttr cfg.user config.users.users
            && config.users.users.${cfg.user}.isNormalUser
            && cfg.paths != [ ]
            && lib.all (lib.hasPrefix "/") cfg.paths
          );
        message = "Scheduled Tron scans require a normal user and absolute paths.";
      }
    ];
    systemd.services.tron-linux = lib.mkIf scheduled {
      description = "Tron Linux read-only scan (review findings in journal)";
      after = [ "clamav-freshclam.service" ];
      wants = lib.optional config.services.clamav.updater.enable "clamav-freshclam.service";
      script = ''
        exec ${lib.getExe cfg.package} scan --database /var/lib/clamav -- ${lib.escapeShellArgs cfg.paths}
      '';
      serviceConfig = {
        Type = "oneshot";
        User = cfg.user;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        UMask = "0077";
        Nice = 10;
        TimeoutStartSec = "4h";
      };
    };
    systemd.timers.tron-linux = lib.mkIf scheduled {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.schedule;
        Persistent = true;
        RandomizedDelaySec = "15m";
      };
    };
  };
}
