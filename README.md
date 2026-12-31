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

## Arch Linux and pacman

Run `./tron.py pacman` or `./tron.py pacman --json` with Python 3.11+ and the host's pacman on PATH. This command needs neither ClamAV nor sudo. The same checks run automatically in `verify` and `run --verify` on Arch Linux and recognized derivatives. Use the explicit command on a distribution whose os-release does not indicate Arch ancestry.

| pacman query | What to look for |
| --- | --- |
| `-Dkq` | Local database inconsistencies, conflicts and unsatisfied dependencies |
| `-Qkq` | Missing package-owned files |
| `-Qkk` | File property mismatches using installed package metadata. Missing mtree manifests mark the report incomplete |
| `-Qdtq` | Dependencies no longer required by other installed packages |
| `-Qmq` | Foreign packages absent from the configured sync databases, including many AUR packages |
| `-Qu` | Available upgrades according to cached repository data |

The last three queries are informational. Repository data may be stale. No databases are refreshed and no packages are installed, removed or upgraded. Inspect reported discrepancies before acting, especially locally modified configuration files. The checks rely on local metadata and cannot prove the integrity of the package database itself.

## NixOS repair

```sh
tron-linux repair
tron-linux repair --apply
```

The first command only verifies the running system and displays a plan. The second builds a fresh plan, verifies each reported path again, runs `nix store repair` on the confirmed set, and verifies the entire running closure again. Successful repairs leave the original findings in the report and return 0. Missing substitutes, insufficient daemon permissions, ambiguous diagnostics or failed repairs require review. A repair can partially complete. Keep recovery media available and avoid interrupting Nix during replacement. Only run a trusted build with a trusted Nix configuration.

This targets content corruption relative to the local Nix database. It cannot establish that the database itself is trustworthy. Automatic repair is NixOS-only. Other distributions retain their package verification commands.

## Rootkit checks and offline removal

```sh
tron-linux rootkits
tron-linux run --rootkits --verify ~/Downloads
tron-linux rootkits --root /mnt/offline --json
```

The live check compares loaded module names with sysfs, flags unsigned or force-loaded drivers, and verifies the current NixOS kernel module closure if available. The offline check skips running-kernel inspection. Both check for a global preload file and scan selected persistence and module locations with ClamAV and optional `--rules`. Links are skipped. Many NixOS entries are links into the store, so include `--verify` in a combined live run. A module warning or preload file can be legitimate.

For a confirmed malicious file, work from a trusted rescue system with a separate, inactive Linux tree. Keep a backup and ensure no other process is changing the tree. The tool rejects the live root but cannot determine whether another system is using a mounted volume. Never run code from the suspect installation. Inspect the evidence and independently confirm the expected SHA-256. These example commands preview a move and then perform it. Replace the example path and set `DIGEST` to the confirmed lowercase SHA-256.

```sh
tron-linux isolate --root /mnt/offline --sha256 "$DIGEST" etc/cron.d/example
tron-linux isolate --root /mnt/offline --sha256 "$DIGEST" etc/cron.d/example --apply
```

Save the JSON response outside the suspect tree. The file moves into a private `.tron-linux-isolated` directory at the offline root. To undo a false positive, use `recover` with the same original relative path and digest. Add `--apply` after previewing. Recovery refuses overwrites.

Only the areas listed in `remediation.py` are eligible. The file must be regular, single-linked, on the same device as the offline root, with no set-ID bits or linked parent directories. This removes individual files from their original paths. It does not unload code, rebuild an initramfs, repair firmware or certify a system free of rootkits. If kernel compromise is confirmed, rebuild from trusted media and rotate exposed credentials from a clean device.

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

This is file storage, not process containment. It cannot stop an active process or prevent a process running as you from accessing your files. Avoid moving files while other processes are changing them. Scans never initiate repairs or file moves.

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

`nix flake check` runs unit tests, tests both real engines with harmless fixture signatures, exercises corruption and repair in an isolated local Nix store, evaluates a sample NixOS configuration and builds its scan script. It does not boot a VM. For direct tests use `python3 -m unittest -v` as a regular user. The engine test skips when either executable is missing.
