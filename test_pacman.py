import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pacman_checks
import tron


class PacmanTests(unittest.TestCase):
    def test_detection(self):
        with patch("pacman_checks.checks", return_value=[{"stage": "pacman"}]):
            for distro in (
                {"ID": "arch"},
                {"ID": "other", "ID_LIKE": "arch linux"},
                {"ID": "manjaro"},
            ):
                self.assertEqual(
                    tron.verification_stages(distro, 3), [{"stage": "pacman"}]
                )

    def test_unavailable(self):
        with (
            patch.dict(os.environ, PATH="/missing"),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(tron.main(["pacman", "--json"]), 2)
            self.assertEqual(json.loads(out.getvalue())["stages"][0]["status"], "error")

    def test_filter_errors(self):
        for flag in ("-Qmq", "-Qdtq", "-Qu"):
            self.assertEqual(pacman_checks.classify(flag, 1, "", "")[0], "ok")
            self.assertEqual(
                pacman_checks.classify(flag, 0, "fixture", "error: invalid database")[
                    0
                ],
                "error",
            )


@unittest.skipUnless(shutil.which("pacman"), "requires pacman")
class DatabaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        root, db, config = base / "root", base / "db", base / "pacman.conf"
        root.mkdir()
        self.pkg = db / "local/fixture-1-1"
        self.pkg.mkdir(parents=True)
        (db / "local/ALPM_DB_VERSION").write_text("9\n")
        (db / "sync").mkdir()
        with tarfile.open(db / "sync/core.db", "w:gz"):
            pass
        config.write_text(
            "[options]\nSigLevel = Required DatabaseOptional\n[core]\nServer = file:///nonexistent\n"
        )
        (self.pkg / "desc").write_text(
            "%NAME%\nfixture\n\n%VERSION%\n1-1\n\n%REASON%\n1\n\n"
        )
        (self.pkg / "files").write_text("%FILES%\nexample\n\n")
        self.file = root / "example"
        self.file.write_bytes(b"hello\n")
        self.file.chmod(0o644)
        stamp = int(self.file.stat().st_mtime)
        digest = hashlib.sha256(self.file.read_bytes()).hexdigest()
        spec = f"#mtree\n./example type=file mode=0644 uid={os.getuid()} gid={os.getgid()} size=6 time={stamp} sha256digest={digest}\n"
        (self.pkg / "mtree").write_bytes(gzip.compress(spec.encode()))
        self.prefix = [
            "pacman",
            "--config",
            str(config),
            "--root",
            str(root),
            "--dbpath",
            str(db),
        ]

    def stages(self):
        return {
            s["command"][-1]: s for s in pacman_checks.checks(10, prefix=self.prefix)
        }

    def test_healthy(self):
        stages = self.stages()
        self.assertEqual(
            [s["status"] for s in stages.values()],
            ["ok", "ok", "ok", "info", "info", "ok"],
            stages,
        )
        self.assertIn("fixture", stages["-Qmq"]["details"])

    def test_findings(self):
        self.file.write_text("altered")
        with (self.pkg / "desc").open("a") as f:
            f.write("%DEPENDS%\nmissing\n\n")
        stages = self.stages()
        self.assertEqual(stages["-Dkq"]["status"], "review", stages)
        self.assertEqual(stages["-Qkk"]["status"], "review")
        self.file.unlink()
        self.assertEqual(self.stages()["-Qkq"]["status"], "review")

    def test_missing_manifest(self):
        (self.pkg / "mtree").unlink()
        self.assertEqual(self.stages()["-Qkk"]["status"], "error")
