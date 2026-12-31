"""Static AUR package review. Never source a recipe or extract an archive."""

import gzip
import hashlib
import http.client
import io
import json
import os
import re
import stat
import tarfile
import urllib.request
import zlib
from pathlib import Path

MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_ENTRIES = 512
NAME = re.compile(r"[a-z0-9@_+][a-z0-9@._+-]{0,254}")
HOST = "https://aur.archlinux.org"
RULES = {
    "Download piped to an interpreter": r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
    "Network command outside declarative sources": r"\b(?:curl|wget|socat|ncat|netcat|scp|rsync|nc)\s|/dev/(?:tcp|udp)/|\bgit\s+(?:clone|fetch|pull)\b|\b(?:requests\.(?:get|post)|urlopen)\(",
    "Unencrypted download": r"\b(?:http|ftp|git)://",
    "Review source host": r"https?://(?:[0-9.]+(?=[:/])|(?:pastebin\.com|bit\.ly|tinyurl\.com|transfer\.sh)/|[^/\s]+@)",
    "Disabled integrity or TLS check": r"\bSKIP\b|--(?:skipinteg|skipchecksums|skippgpcheck|no-check-certificate|insecure)\b|\bcurl\s+-[a-zA-Z]*k\b",
    "Dynamic execution or decoding": r"\beval\s|\bbase64\s+[^|;]*(?:-d\b|--decode)|\bxxd\s+-r|(?:\\x[0-9a-f]{2}){4,}|\b(?:bash|sh|python3?)\s+-c\b",
    "Credential or browser data path": r"\.(?:ssh|gnupg|aws|mozilla|password-store|kube)(?:/|\b)|\.config/(?:chromium|google-chrome|BraveSoftware|gh/)|\.git-credentials|/etc/shadow|\b(?:GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|SSH_AUTH_SOCK|Login Data|cookies\.sqlite)\b",
    "Startup or persistence change": r"(?:systemctl\s+[^;]*(?:enable|start)|\bcrontab\b|/etc/(?:cron|ld\.so\.preload|profile|systemd)|\.config/(?:autostart|systemd)|\.(?:bashrc|zshrc|profile)\b|authorized_keys|/usr/share/libalpm/hooks)",
    "Privilege or permission change": r"\b(?:sudo|doas|pkexec|setcap)\s|/etc/sudoers|\bchmod\s+(?:[2467][0-7]{3}|[ugoa]*\+s|777)\b",
}
PATTERNS = [(label, re.compile(rule, re.IGNORECASE)) for label, rule in RULES.items()]
SOURCE = re.compile(r"^\s*source(?:_\w+)?\s*\+?=")
INSTALL = re.compile(r"""^\s*install\s*=\s*['"]?([^'"\s;]+)""")
MAINTAINER = re.compile(r"^\s*#\s*Maintainer:\s*(.+)", re.IGNORECASE)


def valid_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Invalid AUR package name")
    return name


def bounded(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Review size limit exceeded")
    return data


def read_local(path):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError(f"Expected regular file: {path}")
        return bounded(f, MAX_FILE)


def local_files(directory, skipped):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected a real package directory")
    files = {}
    pending = [directory]
    recipe = directory / "PKGBUILD"
    if not stat.S_ISREG(recipe.lstat().st_mode):
        raise ValueError("PKGBUILD must be a regular file")
    files["PKGBUILD"] = read_local(recipe)
    size, count = len(files["PKGBUILD"]), 0
    while pending:
        folder = pending.pop()
        for path in folder.iterdir():
            if path == recipe:
                continue
            if (
                path.name in {".git", "src", "pkg"}
                and folder == directory
                and stat.S_ISDIR(path.lstat().st_mode)
            ):
                continue
            count += 1
            if count > MAX_ENTRIES:
                raise ValueError("Too many recipe entries")
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                pending.append(path)
            elif stat.S_ISREG(mode):
                if path.name.endswith((".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz")):
                    continue
                if size + path.stat().st_size > MAX_TOTAL:
                    skipped.append(f"Size limit: {path}")
                    continue
                try:
                    data = read_local(path)
                except (OSError, ValueError) as exc:
                    skipped.append(f"{path}: {exc}")
                    continue
                size += len(data)
                files[str(path.relative_to(directory))] = data
            else:
                skipped.append(f"Skipped link or special file: {path}")
    return files


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download(path, timeout, limit):
    client = urllib.request.build_opener(NoRedirect)
    with client.open(HOST + path, timeout=timeout) as response:
        return bounded(response, limit)


def snapshot(raw, base):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        archive = bounded(stream, MAX_TOTAL)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for count, member in enumerate(tar, 1):
            parts = member.name.split("/")
            if (
                count > MAX_ENTRIES
                or parts[0] != base
                or any(x in ("", ".", "..") for x in parts)
            ):
                raise ValueError("Unexpected snapshot layout")
            if member.isdir():
                continue
            name = "/".join(parts[1:])
            if (
                not name
                or name in files
                or not member.isfile()
                or member.issparse()
                or not 0 <= member.size <= MAX_FILE
            ):
                raise ValueError("Unsupported or duplicate snapshot entry")
            files[name] = bounded(tar.extractfile(member), MAX_FILE)
    return files


def fetch(name, timeout):
    from urllib.parse import quote

    valid_name(name)
    rpc = json.loads(
        download("/rpc/v5/info?arg%5B%5D=" + quote(name, safe=""), timeout, MAX_FILE)
    )
    rows = rpc.get("results") if isinstance(rpc, dict) else None
    if (
        not isinstance(rows, list)
        or len(rows) != 1
        or not isinstance(rows[0], dict)
        or rows[0].get("Name") != name
    ):
        raise ValueError("No matching AUR package metadata")
    row = rows[0]
    base = valid_name(row["PackageBase"])
    files = snapshot(
        download(
            "/cgit/aur.git/snapshot/" + quote(base, safe="") + ".tar.gz",
            timeout,
            MAX_TOTAL,
        ),
        base,
    )
    return files, {key: row[key] for key in ("Maintainer", "PackageBase", "Version")}


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def inspect(files, metadata, skipped):
    if "PKGBUILD" not in files or not files["PKGBUILD"].strip():
        raise ValueError("Missing or empty PKGBUILD")
    findings = []
    sources, maintainers, hooks = [], [], set()
    for name, data in sorted(files.items()):
        try:
            text = data.decode("utf-8")
            if "\0" in text:
                raise ValueError("NUL byte")
        except ValueError:
            skipped.append(f"Binary or non-UTF-8 file requires separate review: {name}")
            continue
        in_source = False
        for number, line in enumerate(text.splitlines(), 1):
            if len(line) > 16384:
                skipped.append(f"Overlong line in {name}:{number}")
                continue
            if name in {"PKGBUILD", ".SRCINFO"}:
                if match := MAINTAINER.match(line):
                    maintainers.append(match[1])
                if match := INSTALL.match(line):
                    hooks.add(match[1])
                if SOURCE.match(line) or in_source:
                    sources.append(line.strip())
                    in_source = ("(" in line or in_source) and ")" not in line
            if not line.lstrip().startswith("#"):
                for label, pattern in PATTERNS:
                    if pattern.search(line):
                        if len(findings) >= 500:
                            raise ValueError("Finding limit exceeded")
                        findings.append({"file": name, "line": number, "reason": label})
    for hook in sorted(hooks):
        if hook not in files:
            findings.append(
                {"file": hook, "reason": "Install script missing or dynamically named"}
            )
    if metadata and not metadata["Maintainer"]:
        findings.append({"reason": "AUR package has no current maintainer"})
    summary = {
        "files": {name: fingerprint(data) for name, data in sorted(files.items())},
        "source_hash": fingerprint("\n".join(sources).encode()),
        "maintainer_hash": fingerprint("\n".join(maintainers).encode()),
        "aur": metadata,
    }
    return summary, findings


def compare(previous, current):
    changes = []
    for key, label in (
        ("source_hash", "Source declarations"),
        ("maintainer_hash", "Maintainer comments"),
    ):
        if previous[key] != current[key]:
            changes.append({"reason": label + " changed"})
    if previous["aur"] and current["aur"]:
        for key in ("Maintainer", "PackageBase", "Version"):
            if previous["aur"][key] != current["aur"][key]:
                changes.append(
                    {
                        "reason": f"AUR {key} changed",
                        "before": previous["aur"][key],
                        "after": current["aur"][key],
                    }
                )
    elif bool(previous["aur"]) != bool(current["aur"]):
        changes.append({"reason": "AUR metadata unavailable for one revision"})
    old, new = previous["files"], current["files"]
    for name in sorted(set(old) | set(new)):
        if old.get(name) != new.get(name):
            change = (
                "added"
                if name not in old
                else "removed"
                if name not in new
                else "changed"
            )
            changes.append({"file": name, "reason": "Recipe file " + change})
    return changes


def discover(args):
    if args.fetch:
        yield args.package, None
        return
    if args.directory:
        directory = args.directory.absolute()
        yield directory.name, directory
        return
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    roots = args.cache or [cache / "yay", cache / "paru/clone", cache / "makepkg"]
    seen = set()
    for root in roots:
        root = root.absolute()
        if root.is_symlink() or (args.cache and not root.is_dir()):
            raise ValueError(f"Invalid cache directory: {root}")
        if not root.exists():
            continue
        for directory in sorted(root.iterdir()):
            if args.package and directory.name != args.package:
                continue
            if directory in seen or not directory.is_dir():
                continue
            if directory.is_symlink():
                raise ValueError(f"Linked cache directory: {directory}")
            if os.path.lexists(directory / "PKGBUILD"):
                seen.add(directory)
                yield directory.name, directory


def audit(args):
    try:
        previous = None
        if args.baseline:
            report = json.loads(read_local(args.baseline))
            stages = report["stages"]
            if (
                report["action"] != "aur"
                or len(stages) != 1
                or stages[0]["status"] == "error"
            ):
                raise ValueError(
                    "Use a successful single-package AUR JSON report as baseline"
                )
            previous = stages[0]["snapshot"]
        if args.package:
            valid_name(args.package)
        found = False
        for name, directory in discover(args):
            found = True
            target = str(directory) if directory else "AUR/" + name
            stage = {"stage": "AUR review", "target": target}
            try:
                skipped = []
                files, metadata = (
                    (local_files(directory, skipped), None)
                    if directory
                    else fetch(name, args.timeout)
                )
                summary, findings = inspect(files, metadata, skipped)
                if previous is not None:
                    findings.extend(compare(previous, summary))
                details = [f"Recipe files collected: {len(files)}", *skipped]
                if metadata:
                    details.append(metadata)
                details.extend(findings)
                yield dict(
                    stage,
                    status="error" if skipped else "review" if findings else "ok",
                    details=details,
                    snapshot=summary,
                )
            except (
                OSError,
                ValueError,
                tarfile.TarError,
                zlib.error,
                http.client.HTTPException,
                EOFError,
                KeyError,
                TypeError,
                AttributeError,
            ) as exc:
                yield dict(stage, status="error", details=str(exc))
        if not found:
            raise ValueError(
                "No cached PKGBUILD found. Specify a directory or use --package NAME --fetch."
            )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        RecursionError,
    ) as exc:
        yield {"stage": "AUR review", "status": "error", "details": str(exc)}


def configure(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("directory", nargs="?", type=Path, help="local recipe directory")
    group.add_argument(
        "--package", help="cache directory name or AUR name with --fetch"
    )
    parser.add_argument(
        "--cache",
        type=Path,
        action="append",
        help="override helper cache roots (repeatable)",
    )
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="fetch metadata and a snapshot from aur.archlinux.org",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help="compare with an earlier single-package JSON report",
    )
