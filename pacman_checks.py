"""Read-only pacman checks using the host database and cached repository data."""

import os
import re
import subprocess

CHECKS = (
    ("Local database and dependencies", "-Dkq"),
    ("Missing package files", "-Qkq"),
    ("Package file properties", "-Qkk"),
    ("Orphaned dependencies", "-Qdtq"),
    ("Foreign packages", "-Qmq"),
    ("Available upgrades (cached)", "-Qu"),
)


def classify(flag, code, out, err):
    if code not in (0, 1):
        return "error", out
    if flag == "-Dkq":
        if (
            code == 1
            and err
            and all(
                line.startswith("error: ")
                and any(
                    text in line
                    for text in (
                        " dependency for ",
                        "conflicts with",
                        "file exists in both",
                        "missing required file",
                    )
                )
                for line in err.splitlines()
            )
        ):
            return "review", out
        return ("error" if code or err else "ok"), out
    if flag == "-Qkk":
        # Quiet mode silently accepts installed packages without an mtree.
        lines = [
            line
            for line in out.splitlines()
            if not re.fullmatch(r".+: [0-9]+ total files?, [0-9]+ altered files?", line)
        ]
        if (
            lines
            or not out
            or any(not line.startswith("warning: ") for line in err.splitlines())
        ):
            return "error", "\n".join(lines) or (
                "No package metadata returned" if not out else ""
            )
        if code and not err:
            return "error", out
        return ("review" if err else "ok"), ""
    if err:
        return "error", out
    if flag == "-Qkq":
        if code and not out:
            return "error", "No installed package files could be checked"
        return ("review" if out else "ok"), out
    # Query filters exit 1 with empty output if there are no matches.
    if code and out:
        return "error", out
    return ("info" if out else "ok"), out


def checks(timeout, *, prefix=("pacman",)):
    for label, flag in CHECKS:
        command = [*prefix, "--color", "never", flag]
        stage = {"stage": f"pacman: {label}", "command": command}
        try:
            p = subprocess.run(
                command,
                capture_output=True,
                check=False,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                env={**os.environ, "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            yield dict(stage, status="error", details=str(exc))
            if isinstance(exc, OSError):
                return
            continue
        err = p.stderr.strip()
        status, output = classify(flag, p.returncode, p.stdout.strip(), err)
        yield dict(
            stage,
            status=status,
            exit_code=p.returncode,
            details="\n".join(filter(None, (output, err))),
        )
