# Tron Linux Edition

An independent Linux fork of [Tron](https://github.com/bmrf/tron). The `linux` branch replaces the Windows scripts with a Python 3.11+ CLI. The original Windows tree is preserved in Git history at `552aa36`. The upstream MIT license is retained. ClamAV and YARA are separate dependencies under their own licenses.

## Quick start on NixOS

From the repository directory, with Nix flakes enabled, run as your ordinary user.

```sh
nix run . -- audit
nix run . -- update
nix run . -- run ~/Downloads
```

`update` contacts the ClamAV mirrors through FreshClam and writes signatures to `~/.local/share/tron-linux/clamav`. Repeat it regularly if you use this private database. Skip this step if your system already keeps a current ClamAV database. Scans prefer a system daily database in `/var/lib/clamav`, then the user database, then ClamAV's compiled default. Use `--database PATH` to select a trusted database explicitly.

For repeated use, `nix build` creates `./result/bin/tron-linux`. Without flakes, use `nix-build` with a recent nixpkgs channel. On other Linux systems, install Python 3.11+, ClamAV (including FreshClam), and optionally YARA 4.x. Run `./tron.py` in place of `tron-linux`.

## Commands

| Command | Scope |
| --- | --- |
| `tron-linux run ~/Downloads --verify` | Startup and process audit, file scan, then optional system integrity check |
| `tron-linux scan ~/Downloads --rules trusted.yar` | ClamAV plus optional YARA rules supplied by you |
| `tron-linux audit` | List immediate entries in selected systemd, cron and desktop autostart directories. Flag visible processes running temporary or deleted executables |
| `tron-linux verify` | Check the running NixOS store closure or use dpkg, RPM or pacman on recognized distributions |
| `tron-linux scan --json ~/Downloads` | Write a structured report to stdout |

Scan, audit, verify and run leave target files untouched. Exit **0** means no findings reported, **1** means review, and **2** means an error or incomplete check. Errors take priority. Check individual stages for simultaneous findings. `--timeout` is in seconds per external command, default 3600. Keep reports private because they can contain filenames, user names and process information.

NixOS verification runs `nix store verify --recursive --no-trust /run/current-system`. This compares store contents with registered hashes, skipping signature trust checks. It can be disk intensive. It does not repair the store, verify all mutable state, change generations, or rebuild the system.

Startup entries are inventory only. Deleted executables can be the result of ordinary upgrades. Engine limits, inaccessible processes, links, mounts and missing rules can limit coverage. ClamAV skips symlinks and filesystem boundaries. YARA skips symlinks but may traverse nested mounts. Select specific directories and use trusted rules. A negative scan cannot rule out compromise.

## Quarantine and restore

Inspect the report first. Choose one file yourself. Both operations preview unless you pass `--apply`.

```sh
tron-linux quarantine "$HOME/Downloads/example"
tron-linux quarantine "$HOME/Downloads/example" --apply
tron-linux list
tron-linux restore RECEIPT_ID
tron-linux restore RECEIPT_ID --apply
```

Quarantine accepts only a single-link regular file owned by your non-root user, under your home on the same filesystem, without set-ID bits. Use a real parent directory without group or world write permissions. Files move into `~/.tron-linux-quarantine` with mode 0600. Restore checks the recorded SHA-256 and refuses to replace an existing path. It restores basic permission bits. Receipts remain after restore. A missing payload can also indicate an interrupted move.

This is file storage, not process containment. It cannot stop an active process or prevent a process running as you from accessing your files. Avoid moving files while other processes are changing them. There is no automatic deletion, repair or quarantine.

## Optional NixOS service

Import the module from a local checkout reachable by your NixOS configuration, or use the flake output `nixosModules.default`. Replace the example account and path with your own.

```nix
{
  imports = [ ./tron-linux/module.nix ];
  services.tron-linux = {
    enable = true;
    user = "alice";
    paths = [ "/home/alice/Downloads" ];
    schedule = "weekly";
  };
}
```

Enabling the module installs the CLI and defaults `services.clamav.updater.enable` to true. Omit `schedule`, `user` and `paths` for CLI and updates alone. Scheduled scans use the system database, a normal user, a private network namespace, private temporary directories and read-only home access. Avoid temporary directories as scan targets. Findings and errors intentionally cause a nonzero service exit. Review `journalctl -u tron-linux.service` and `systemctl status clamav-freshclam.service`.

## Development

`nix flake check` runs unit tests, tests both real engines with harmless fixture signatures, evaluates a sample NixOS configuration and builds its scan script. It does not boot a VM. For direct tests use `python3 -m unittest -v` as a regular user. The engine test skips when either executable is missing.
