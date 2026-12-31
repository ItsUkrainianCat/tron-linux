"""Manual, same-filesystem quarantine for the calling user's own files."""

import ctypes
import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path


def move(source, dest):
    # Linux renameat2(RENAME_NOREPLACE) fails atomically on collisions and EXDEV.
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "renameat2"):
        raise ValueError("This libc lacks renameat2")
    if libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(dest), 1):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(dest))


def validate(path, home, vault):
    if (
        not path.is_absolute()
        or not path.is_relative_to(home)
        or path.is_relative_to(vault)
        or path.parent.resolve(strict=True) != path.parent
        or path.name in ("", ".", "..")
        or path.parent.stat().st_mode & 0o022
    ):
        raise ValueError(
            "Use a path inside your home, outside quarantine, with a private, real parent"
        )


def inspect(path):
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_mode & 0o6000
    ):
        raise ValueError(
            "Expected a single-link, user-owned regular file without set-ID bits"
        )
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        if not os.path.samestat(info, os.fstat(f.fileno())):
            raise ValueError("File changed during inspection")
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return info, digest


def handle(args):
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Run quarantine commands as your ordinary user")
    home = Path.home().resolve()
    root = home / ".tron-linux-quarantine"
    if root.is_symlink():
        raise ValueError("Quarantine cannot be a symlink")
    if root.exists():
        info = root.stat()
        if not root.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Unsafe quarantine permissions")
    if args.action == "list":
        return [
            dict(
                json.loads(p.read_text()),
                id=p.stem,
                present=p.with_suffix(".bin").exists(),
            )
            for p in sorted(root.glob("*.json"))
        ]
    putting = args.action == "quarantine"
    key = uuid.uuid4().hex if putting else args.item
    if not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("Invalid receipt ID")
    receipt = root / (key + ".json")
    payload = root / (key + ".bin")
    if putting:
        original = Path(args.item).absolute()
        validate(original, home, root)
        info, digest = inspect(original)
        record = {"path": str(original), "sha256": digest, "mode": info.st_mode & 0o777}
        source, dest = original, payload
    else:
        record = json.loads(receipt.read_text())
        original = Path(record["path"])
        validate(original, home, root)
        info, digest = inspect(payload)
        if digest != record["sha256"]:
            raise ValueError("Digest mismatch, refusing restore")
        if os.path.lexists(original):
            raise FileExistsError("Original path occupied")
        source, dest = payload, original
    if args.apply:
        if putting:
            root.mkdir(mode=0o700, exist_ok=True)
            with receipt.open("x") as f:
                json.dump(record, f)
        if not os.path.samestat(info, source.lstat()):
            raise ValueError("Source changed")
        move(source, dest)
        if not os.path.samestat(info, dest.lstat()):
            raise ValueError("Moved file changed, inspect quarantine manually")
        os.chmod(
            dest, 0o600 if putting else record["mode"] & 0o777, follow_symlinks=False
        )
    return dict(
        record, action=args.action, applied=args.apply, id=key if args.apply else None
    )
