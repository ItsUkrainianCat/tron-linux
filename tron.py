#!/usr/bin/env python3
"""Tron Linux Edition. Reports are advisory and never drive file moves."""

import argparse
import datetime as dt
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

import aur
import pacman_checks
import remediation
import vault


def result(name, status, details):
    return {"stage": name, "status": status, "details": details}


def run(name, command, timeout):
    try:
        p = subprocess.run(
            command,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return result(name, "error", str(exc))
    out, err = p.stdout.strip(), p.stderr.strip()
    if name == "ClamAV":
        # A scan can both detect files and fail to read others.
        hit = p.returncode == 1 or any(
            line.endswith(" FOUND") for line in out.splitlines()
        )
        error = (
            p.returncode not in (0, 1)
            or bool(err)
            or any(
                " ERROR" in line
                or line.startswith(
                    ("WARNING:", "ERROR:", "Total errors:", "Known viruses: 0")
                )
                for line in out.splitlines()
            )
        )
    else:
        # Package verification output may include legitimate configuration changes.
        hit, error = bool(out), p.returncode != 0 or bool(err)
    status = "error" if error else "review" if hit else "ok"
    return dict(
        result(name, status, "\n".join(filter(None, (out, err)))),
        exit_code=p.returncode,
        review=hit,
    )


def user_database():
    return Path.home() / ".local" / "share" / "tron-linux" / "clamav"


def update():
    if os.geteuid() == 0:
        raise ValueError("Run the per-user updater without sudo")
    directory = user_database()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        directory.is_symlink()
        or directory.stat().st_uid != os.getuid()
        or directory.stat().st_mode & 0o077
    ):
        raise ValueError("Expected a private, owned database directory")
    with tempfile.NamedTemporaryFile(mode="w", dir=directory) as config:
        config.write("DatabaseMirror database.clamav.net\n")
        config.flush()
        p = subprocess.run(
            ["freshclam", f"--config-file={config.name}", f"--datadir={directory}"],
            check=False,
            stdin=subprocess.DEVNULL,
        )
    if p.returncode not in (0, 1):
        return 2
    print("User database:", directory)
    return 0


def default_database():
    for directory in (Path("/var/lib/clamav"), user_database()):
        if any((directory / name).is_file() for name in ("daily.cvd", "daily.cld")):
            return directory
    return None


def scan(args, paths=None):
    targets = []
    for path in args.paths if paths is None else paths:
        path = path.absolute()
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            yield result(
                "Target", "error", f"Expected a regular file or directory: {path}"
            )
            continue
        targets.append(str(path))
    if not targets:
        return
    command = [
        "clamscan",
        "--recursive",
        "--infected",
        "--stdout",
        "--follow-dir-symlinks=0",
        "--follow-file-symlinks=0",
        "--cross-fs=no",
        "--alert-exceeds-max=yes",
    ]
    database = args.database or default_database()
    if database:
        command.append(f"--database={database.absolute()}")
    stage = run("ClamAV", command + targets, args.timeout)
    if stage["status"] == "error" and database is None:
        stage["details"] += (
            "\nIf signatures are missing, run tron-linux update as your normal user."
        )
    yield dict(
        stage,
        target=targets,
        database=str(database) if database else "engine default",
    )
    for path in targets:
        if args.rules:
            yield dict(
                run(
                    "YARA",
                    ["yara", "-N", "-r", str(args.rules.absolute()), str(path)],
                    args.timeout,
                ),
                target=str(path),
            )


def audit():
    home = Path.home()
    for folder, pattern in [
        (home / ".config/autostart", "*.desktop"),
        (home / ".config/systemd/user", "*"),
        (Path("/etc/systemd/system"), "*"),
        (Path("/etc/cron.d"), "*"),
    ]:
        try:
            entries = sorted(str(p) for p in folder.iterdir() if p.match(pattern))
        except FileNotFoundError:
            continue
        except OSError as exc:
            yield result("Startup inventory", "error", str(exc))
            continue
        yield result("Startup inventory", "info", entries)
    flagged = []
    for exe in Path("/proc").glob("[0-9]*/exe"):
        try:
            target = os.readlink(exe)
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if target.endswith(" (deleted)") or target.startswith(
            ("/tmp/", "/var/tmp/", "/dev/shm/")
        ):
            flagged.append({"pid": exe.parent.name, "executable": target})
    yield result(
        "Visible processes with temporary or deleted executables",
        "review" if flagged else "ok",
        flagged,
    )


def verify(distro, timeout):
    family = {distro.get("ID"), *distro.get("ID_LIKE", "").split()}
    if "nixos" in family:
        return remediation.nix_stage(
            "verify", [remediation.CURRENT], timeout, recursive=True
        )
    elif "debian" in family:
        command = ["dpkg", "--verify"]
    elif family & {"fedora", "rhel", "suse"}:
        command = ["rpm", "-Va", "--noscripts"]
    else:
        return result("Integrity", "error", "No verifier for this distribution")
    return dict(run("Integrity", command, timeout), command=command)


def verification_stages(distro, timeout):
    family = {distro.get("ID"), *distro.get("ID_LIKE", "").split()}
    if family & {
        "arch",
        "archlinux",
        "manjaro",
        "endeavouros",
        "garuda",
        "cachyos",
        "artix",
    }:
        return list(pacman_checks.checks(timeout))
    return [verify(distro, timeout)]


def rootkits(args):
    root = remediation.system_root(getattr(args, "root", Path("/")))
    if root == Path("/"):
        modules = Path("/run/current-system/kernel-modules")
        if modules.exists():
            yield remediation.nix_stage(
                "verify", [str(modules)], args.timeout, recursive=True
            )
        try:
            warnings = remediation.kernel_indicators()
            yield result(
                "Loaded module indicators", "review" if warnings else "ok", warnings
            )
        except OSError as exc:
            yield result("Loaded module indicators", "error", str(exc))
    targets = []
    for path, kind in remediation.locations(root):
        if kind != "scan":
            yield result("Skipped rootkit target", "info", f"{kind}: {path}")
            continue
        if path.name == "ld.so.preload":
            yield result("Review global library preload", "review", str(path))
        targets.append(path)
    if not targets:
        yield result("Rootkit targets", "error", "No supported locations available")
        return
    # Load the signature database once for all of the selected directories.
    yield from scan(args, targets)


def report(args):
    try:
        distro = platform.freedesktop_os_release()
    except OSError:
        distro = {"PRETTY_NAME": "Linux"}
    if args.action == "run":
        stages = [*audit(), *scan(args)]
        if args.rootkits:
            stages.extend(rootkits(args))
        if args.verify:
            stages.extend(verification_stages(distro, args.timeout))
    elif args.action == "aur":
        stages = list(aur.audit(args))
    elif args.action == "pacman":
        stages = list(pacman_checks.checks(args.timeout))
    elif args.action == "repair":
        if distro.get("ID") != "nixos":
            raise ValueError("Automatic store repair requires NixOS")
        stages = list(remediation.repair(args.apply, args.timeout))
    elif args.action == "rootkits":
        stages = list(rootkits(args))
    elif args.action == "scan":
        stages = list(scan(args))
    elif args.action == "audit":
        stages = list(audit())
    else:
        stages = verification_stages(distro, args.timeout)
    code = max(
        {"ok": 0, "info": 0, "review": 1, "error": 2}[s["status"]] for s in stages
    )
    data = {
        "timestamp": dt.datetime.now(dt.UTC).isoformat(),
        "system": distro.get("PRETTY_NAME"),
        "action": args.action,
        "stages": stages,
        "exit_code": code,
    }
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print("Tron Linux  |", data["system"], "|", args.action)
        for s in stages:
            print(
                f"[{s['status'].upper()}] {s['stage']}",
                ascii(s.get("target", "")) if "target" in s else "",
            )
            if s["details"]:
                # Keep terminal control characters in file names inert.
                for line in (
                    s["details"].splitlines()
                    if isinstance(s["details"], str)
                    else s["details"]
                ):
                    print("  ", ascii(line))
        print(
            [
                "No matching indicators. Manual review still required."
                if args.action == "aur"
                else "No findings reported.",
                "Review findings before taking action.",
                "Incomplete. Check errors and any findings above.",
            ][code]
        )
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tron-linux", description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name, desc in (
        ("aur", "statically review AUR recipes without building or installing"),
        ("run", "audit, scan, and optionally verify in one report"),
        (
            "pacman",
            "check pacman database, installed files and cached package inventories",
        ),
        ("repair", "verify running NixOS closure and plan repairs"),
        (
            "rootkits",
            "check rootkit indicators and scan persistence and module locations",
        ),
        ("scan", "ClamAV and optional YARA scan"),
        ("audit", "inventory startup entries and review visible processes"),
        ("verify", "verify installed package contents or the running NixOS closure"),
    ):
        p = actions.add_parser(name, help=desc)
        p.add_argument("--json", action="store_true", help="emit JSON to stdout")
        if name != "audit":
            p.add_argument(
                "--timeout", type=int, default=3600, help="seconds per command"
            )
        if name == "aur":
            aur.configure(p)
        if name == "repair":
            p.add_argument(
                "--apply",
                action="store_true",
                help="repair confirmed corrupt store paths then recheck",
            )
        if name == "rootkits":
            p.add_argument(
                "--root",
                type=Path,
                default=Path("/"),
                help="optional offline system root",
            )
        if name == "run":
            p.add_argument(
                "--rootkits", action="store_true", help="also check rootkit indicators"
            )
            p.add_argument(
                "--verify", action="store_true", help="also verify system packages"
            )
        if name in ("scan", "run", "rootkits"):
            p.add_argument(
                "--database", type=Path, help="override ClamAV database path"
            )
            p.add_argument(
                "--rules", type=Path, help="also run YARA using this trusted rule file"
            )
            if name != "rootkits":
                p.add_argument("paths", nargs="+", type=Path)
    for name, desc in (
        ("isolate", "remove a confirmed artifact from an offline Linux tree"),
        ("recover", "return an isolated artifact to its original offline path"),
    ):
        p = actions.add_parser(name, help=desc)
        p.add_argument("--root", type=Path, required=True, help="offline Linux tree")
        p.add_argument("--sha256", required=True, help="reviewed artifact SHA-256")
        p.add_argument("item", help="original path relative to the offline root")
        p.add_argument("--apply", action="store_true", help="execute the move")
    for name, desc in (
        ("quarantine", "move one owned file into private storage"),
        ("restore", "restore one quarantined file by ID"),
    ):
        p = actions.add_parser(name, help=desc)
        p.add_argument("item", metavar="FILE" if name == "quarantine" else "ID")
        p.add_argument(
            "--apply", action="store_true", help="perform the move (default is preview)"
        )
    actions.add_parser(
        "update", help="download ClamAV signatures for this user via freshclam"
    )
    actions.add_parser("list", help="list quarantine receipts")
    args = parser.parse_args(argv)
    if args.action == "aur":
        if args.fetch and (not args.package or args.cache):
            parser.error("--fetch requires --package NAME and cannot use --cache")
        if args.directory and args.cache:
            parser.error("choose a directory or --cache")
        if args.baseline and not (args.directory or args.package):
            parser.error("--baseline requires a directory or --package NAME")
    if getattr(args, "timeout", 1) < 1:
        parser.error("--timeout must be positive")
    try:
        if args.action in ("isolate", "recover"):
            print(
                json.dumps(
                    remediation.artifact(
                        args.root,
                        args.item,
                        args.sha256,
                        recover=args.action == "recover",
                        apply=args.apply,
                    ),
                    indent=2,
                )
            )
            return 0
        if args.action == "update":
            return update()
        if args.action in ("list", "quarantine", "restore"):
            print(json.dumps(vault.handle(args), indent=2))
            return 0
        return report(args)
    except (OSError, ValueError, KeyError) as exc:
        print("tron-linux:", ascii(str(exc)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
