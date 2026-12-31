# Tron Linux Edition

Review an Arch User Repository (AUR) package before you build it, check installed packages with pacman, or scan files for malware. On NixOS you can also verify and repair the running system’s Nix store paths.

[Quick start](#quick-start) · [AUR review](#review-an-aur-package-before-installing) · [pacman](#arch-linux-and-pacman) · [NixOS](#quick-start-on-nixos) · [File scans](#scan-files-for-malware) · [Troubleshooting](#troubleshooting)

## Quick start

With Git and **Python 3.11 or newer**, run these commands as your regular user. The AUR review needs no extra Python packages, AUR helper, or antivirus database.

```sh
git clone --branch linux https://github.com/ItsUkrainianCat/tron-linux.git
cd tron-linux
python3 --version
./tron.py aur --package yay --fetch
```

Replace `yay` with the AUR package name you want to check. This downloads the public recipe and maintainer information from the AUR. **It never builds or installs the package.**

### How to read the result

| Result | Exit code | What to do |
| --- | --- | --- |
| `OK` | 0 | No matching indicators. Read the recipe and its hooks before building. |
| `REVIEW` | 1 | Inspect the reported files and lines. For example, a `SKIP` checksum deserves a look at how the source is verified. |
| `ERROR` | 2 | The review was incomplete. Read the error and any findings, then retry after fixing the issue. |

To review the exact files you intend to build, point Tron at the directory containing `PKGBUILD`. The following example uses an existing yay cache and makes no network requests.

```sh
./tron.py aur "$HOME/.cache/yay/yay"
```

### Choose your next check

| Goal | Command from the repository directory |
| --- | --- |
| Review local yay, paru and makepkg caches | `./tron.py aur` |
| Check installed Arch packages | `./tron.py pacman` |
| Review startup entries and running processes | `./tron.py audit` |
| Save an AUR report for [revision comparison](#compare-revisions) | `./tron.py aur --package yay --fetch --json > yay-before.json` |
| See all commands or options | `./tron.py --help` or `./tron.py aur --help` |

The commands above do not modify installed packages. The JSON example writes a local report. To update an existing checkout, run `git pull --ff-only` from the repository directory.

## Quick start on NixOS

With Nix flakes enabled, you can run the public Linux branch directly without cloning the repository.

```sh
nix run github:ItsUkrainianCat/tron-linux/linux -- aur --package yay --fetch
```

For repeated use, run the following in the cloned repository. This builds the CLI with ClamAV and YARA and puts it on your current shell’s search path.

```sh
nix build
export PATH="$PWD/result/bin:$PATH"
tron-linux audit
```

Without flakes, replace `nix build` with `nix-build` using a recent nixpkgs channel. After pulling updates, rebuild to refresh `result`. See [NixOS repair](#nixos-repair) and [scheduled scans](#optional-nixos-service).

## Scan files for malware

The examples below use `tron-linux` for the packaged CLI. **If running from source, use `./tron.py` instead** and install ClamAV with FreshClam through your distribution. YARA 4.x is optional for `--rules`.

```sh
tron-linux update
tron-linux scan "$HOME/Downloads"
```

`update` contacts the ClamAV mirrors through FreshClam and writes signatures to `~/.local/share/tron-linux/clamav`. Repeat it regularly if you use this private database. Skip this step if your system already keeps a current ClamAV database. Scans prefer a system daily database in `/var/lib/clamav`, then the user database, then ClamAV's compiled default. Use `--database PATH` to select a trusted database explicitly.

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

## Review an AUR package before installing

Run `./tron.py aur` from this checkout with Python 3.11+, or use the packaged `tron-linux aur`. No root access, pacman, AUR helper or antivirus database is needed.

```sh
# Review local yay, paru and makepkg caches without network access
./tron.py aur
./tron.py aur --package yay
./tron.py aur --cache /path/to/custom/cache

# Review a local directory containing PKGBUILD
./tron.py aur ./path/to/recipe

# Request the current recipe and maintainer from the AUR before installing
./tron.py aur --package yay --fetch
```

The default search looks for package directories immediately under `$XDG_CACHE_HOME/yay`, `$XDG_CACHE_HOME/paru/clone` and `$XDG_CACHE_HOME/makepkg`, falling back to `~/.cache`. Use repeatable `--cache` options for other helper layouts. Local `--package` matches the directory name, which can be the package base for split packages. An empty cache gives an incomplete result. Cache contents may differ from the installed version.

Only `--fetch` sends a package name to aur.archlinux.org. It reads the AUR metadata and compressed package-base snapshot in memory. It never executes the recipe, invokes makepkg, extracts files to disk or downloads URLs declared by the recipe. The command runs independently of your AUR helper and does not block installs.

### Compare revisions

Save a single-package report **outside** the recipe directory, then compare it on a later review.

```sh
./tron.py aur --package yay --fetch --json > yay-before.json
./tron.py aur --package yay --fetch --baseline yay-before.json
```

Reports include file hashes, source declaration and maintainer comment fingerprints, and, when fetched, the AUR maintainer, package base and version. Use the same package for both runs. Changes prompt review, including ordinary version bumps. Local maintainer comments are self-reported. Only two fetched reports can compare actual AUR account names. Metadata and snapshot requests are separate and may straddle a new revision.

### Read the findings

The auditor checks PKGBUILD, .SRCINFO, install scripts and other recipe text for download commands, suspicious URLs, disabled checks, decoding, credential or browser paths, persistence and privilege changes. Findings include file names and line numbers where available. Exit 0 means no matching indicators, 1 means review findings, and 2 means incomplete coverage. Inspect any findings even on exit 2.

Local reviews exclude top-level .git, src and pkg directories and built .pkg.tar.zst, .pkg.tar.xz and .pkg.tar.gz archives. Limits include 512 entries, 2 MiB per file and 16 MiB per recipe or decompressed archive. Unsupported files, links and oversized input can produce incomplete results. The rules match text and can miss computed or obfuscated behavior. Review the exact checkout you plan to build, including hooks, dependencies and upstream sources. A clean report cannot establish that a package is safe.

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

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| `tron-linux: command not found` | From the cloned directory use `./tron.py --help`, or follow the Nix build steps above. |
| `No cached PKGBUILD found` | Use `./tron.py aur --package yay --fetch` for a public package or pass the directory containing your local PKGBUILD. |
| AUR request fails | Check the exact AUR package name and network access. For offline review, point the command at a local recipe directory. |
| pacman is missing | Run `pacman` checks on the Arch installation you want to inspect. AUR recipe review works independently. |
| ClamAV reports zero signatures | Run `tron-linux update` as your regular user and check that FreshClam finished successfully before scanning again. |

## Development

`nix flake check` runs unit tests, tests both real engines with harmless fixture signatures, exercises corruption and repair in an isolated local Nix store, evaluates a sample NixOS configuration and builds its scan script. It does not boot a VM. For direct tests use `python3 -m unittest -v` as a regular user. The engine test skips when either executable is missing.

## Project history and license

An independent Linux fork of [Tron](https://github.com/bmrf/tron). The `linux` branch replaces the Windows scripts with a Python 3.11+ CLI. The original Windows tree is preserved in Git history at `552aa36`. The upstream MIT license is retained. ClamAV and YARA are separate dependencies under their own licenses.
