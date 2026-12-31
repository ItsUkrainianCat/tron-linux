"""Nix closure repair and offline Linux artifact isolation."""

import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path

import vault

NIX = ["nix", "--extra-experimental-features", "nix-command", "--quiet"]
CURRENT = "/run/current-system"
MODIFIED = re.compile(
    r"^path '(/nix/store/[a-z0-9]{32}-[A-Za-z0-9+._?=-]+)' was modified!", re.MULTILINE
)


def nix_stage(operation, paths, timeout, recursive=False):
    command = [*NIX, "store", operation]
    if operation == "verify":
        if recursive:
            command.append("--recursive")
        command.append("--no-trust")
    command.extend(paths)
    stage = {"stage": f"Nix {operation}", "command": command, "status": "error"}
    try:
        p = subprocess.run(
            command,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            check=False,
            text=True,
            errors="replace",
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return dict(stage, details=str(exc))
    output = (p.stderr + "\n" + p.stdout).strip()
    if p.returncode == 0:
        stage["status"] = "ok"
    elif operation == "verify" and p.returncode == 1 and MODIFIED.search(output):
        stage["status"] = "review"
    return dict(stage, details=output, exit_code=p.returncode)


def repair(apply, timeout, closure=CURRENT):
    initial = nix_stage("verify", [closure], timeout, recursive=True)
    yield initial
    if initial["status"] != "review":
        return
    paths = sorted(set(MODIFIED.findall(initial["details"])))
    if not paths:
        yield {
            "stage": "Repair plan",
            "status": "error",
            "details": "Cannot identify corrupted paths from Nix. No repair attempted.",
        }
        return
    yield {"stage": "Repair plan", "status": "info", "details": paths}
    if not apply:
        return
    # A diagnostic line alone must never authorize a change.
    for path in paths:
        check = nix_stage("verify", [path], timeout)
        if check["status"] != "review" or MODIFIED.findall(check["details"]) != [path]:
            yield {
                "stage": "Repair cancelled",
                "status": "error",
                "details": f"Corruption no longer confirmed for {path}. Re-run the preview.",
            }
            return
    outcome = nix_stage("repair", paths, timeout)
    yield outcome
    final = nix_stage("verify", [closure], timeout, recursive=True)
    final["stage"] = "Nix post-repair verification"
    yield final
    if outcome["status"] == final["status"] == "ok":
        # The original finding remains in the report as history.
        initial["status"] = "info"


AREAS = (
    "etc/ld.so.preload",
    "etc/cron.d",
    "etc/init.d",
    "etc/systemd/system",
    "etc/modprobe.d",
    "etc/modules-load.d",
    "etc/udev/rules.d",
    "usr/local/lib",
    "usr/lib/modules",
    "lib/modules",
    "usr/lib/systemd/system",
)


def system_root(path, *, offline=False):
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a Linux system directory")
    if root == Path("/") and not offline:
        return root
    etc = root / "etc"
    if (
        root.samefile("/")
        or not etc.is_dir()
        or etc.is_symlink()
        or (Path("/etc").exists() and etc.samefile("/etc"))
    ):
        raise ValueError(
            "Use an offline Linux tree with a real, separate etc directory"
        )
    return root


def locations(root):
    # Never follow a link from an offline tree back into the rescue system.
    for name in AREAS:
        path = root / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if path.resolve(strict=False) != path:
            yield path, "link"
        elif stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode):
            yield path, "scan"
        else:
            yield path, "special"


def kernel_indicators():
    warnings = []
    # A taint can be legitimate, including third-party and unsigned drivers.
    for row in Path("/proc/modules").read_text().splitlines():
        name = row.split()[0]
        directory = Path("/sys/module") / name
        if not directory.is_dir():
            warnings.append(f"{name}: present in /proc/modules but absent from sysfs")
            continue
        try:
            flags = (directory / "taint").read_text().strip()
        except FileNotFoundError:
            continue
        if "E" in flags or "F" in flags:
            warnings.append(f"{name}: unsigned or force-loaded module (taint {flags})")
    return warnings


def artifact(root, item, digest, *, recover, apply):
    root = system_root(root, offline=True)
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Supply the reviewed file's lowercase SHA-256")
    if (
        item.startswith("/")
        or ".." in Path(item).parts
        or not any(item == area or item.startswith(area + "/") for area in AREAS)
    ):
        raise ValueError(
            "Expected a relative path in a supported startup or module location"
        )
    original = root / item
    if original.parent.resolve(strict=True) != original.parent:
        raise ValueError("Refusing a linked directory")
    # Refuse bind-mounted live directories, cross-device moves and aliases.
    live_parent = Path("/") / item
    if live_parent.parent.exists() and original.parent.samefile(live_parent.parent):
        raise ValueError("Refusing a live system directory")
    if root.stat().st_mode & 0o022 or original.parent.stat().st_mode & 0o022:
        raise ValueError("Unsafe offline directory permissions")
    storage = root / ".tron-linux-isolated"
    if os.path.lexists(storage):
        info = storage.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Unsafe isolation directory")
    key = hashlib.sha256(
        os.fsencode(str(original.relative_to(root))) + b"\0" + digest.encode()
    ).hexdigest()
    payload = storage / key
    source, dest = (payload, original) if recover else (original, payload)
    if os.path.lexists(dest):
        raise FileExistsError(f"Destination occupied: {dest}")
    info = source.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_dev != root.stat().st_dev
        or info.st_mode & 0o6000
    ):
        raise ValueError(
            "Require a same-device, single-link regular file without set-ID bits"
        )
    with os.fdopen(
        os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        if (
            not os.path.samestat(info, os.fstat(f.fileno()))
            or hashlib.file_digest(f, "sha256").hexdigest() != digest
        ):
            raise ValueError("Artifact identity or hash mismatch")
        if apply:
            if not recover:
                storage.mkdir(mode=0o700, exist_ok=True)
            if (
                not os.path.samestat(info, source.lstat())
                or source.lstat().st_ctime_ns != info.st_ctime_ns
            ):
                raise ValueError("Artifact changed during review")
            vault.move(source, dest)
            if not os.path.samestat(info, dest.lstat()):
                raise ValueError("Unexpected move result. Inspect the offline tree.")
    return {
        "source": str(source),
        "destination": str(dest),
        "sha256": digest,
        "applied": apply,
    }
