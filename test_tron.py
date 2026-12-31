import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tron


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        env = patch.dict(os.environ, HOME=str(self.home))
        env.start()
        self.addCleanup(env.stop)
        self.file = self.home / "example file"
        self.file.write_text("harmless fixture: TRON_TEST_MARKER_643849")
        self.file.chmod(0o750)

    def cli(self, code, *args):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(
                tron.main(list(map(str, args))), code, out.getvalue() + err.getvalue()
            )
        return json.loads(out.getvalue()) if out.getvalue() else None

    def test_roundtrip(self):
        self.cli(0, "quarantine", self.file)
        self.assertEqual(list(self.home.iterdir()), [self.file])
        key = self.cli(0, "quarantine", "--apply", self.file)["id"]
        self.assertFalse(self.file.exists())
        self.assertTrue(self.cli(0, "list")[0]["present"])
        self.cli(0, "restore", key)
        self.assertFalse(self.file.exists())
        self.file.write_text("replacement")
        self.cli(2, "restore", key, "--apply")
        self.assertEqual(self.file.read_text(), "replacement")
        self.file.unlink()
        self.cli(0, "restore", key, "--apply")
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o750)
        self.assertTrue(self.file.read_text().startswith("harmless"))

    def test_refusals(self):
        link = self.home / "link"
        link.symlink_to(self.file)
        self.cli(2, "quarantine", link, "--apply")
        self.cli(2, "restore", "../../escape", "--apply")
        link.unlink()
        link.hardlink_to(self.file)
        self.cli(2, "quarantine", self.file, "--apply")
        link.unlink()
        key = self.cli(0, "quarantine", self.file, "--apply")["id"]
        payload = self.home / ".tron-linux-quarantine" / (key + ".bin")
        self.assertEqual(payload.stat().st_mode & 0o777, 0o600)
        payload.write_text("changed")
        self.cli(2, "restore", key, "--apply")

    def test_empty_signatures(self):
        with patch(
            "tron.subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 0, "Known viruses: 0\nScanned files: 1", ""
            ),
        ):
            self.cli(2, "scan", "--json", self.file)

    def test_combined(self):
        with (
            patch(
                "tron.subprocess.run",
                return_value=subprocess.CompletedProcess(
                    [], 0, "Known viruses: 42", ""
                ),
            ),
            patch("tron.audit", return_value=[tron.result("inventory", "info", [])]),
        ):
            report = self.cli(0, "run", "--json", self.file)
            self.assertEqual(
                [s["stage"] for s in report["stages"]], ["inventory", "ClamAV"]
            )

    def test_update(self):
        def fake_update(cmd, **kwargs):
            self.assertEqual(cmd[0], "freshclam")
            self.assertEqual(cmd[2], f"--datadir={tron.user_database()}")
            cfg = Path(cmd[1].split("=", 1)[1])
            self.assertEqual(cfg.read_text(), "DatabaseMirror database.clamav.net\n")
            return subprocess.CompletedProcess(cmd, 0)

        with (
            patch("tron.subprocess.run", side_effect=fake_update),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(tron.main(["update"]), 0)
        self.assertEqual(list(tron.user_database().iterdir()), [])

    def test_nix(self):
        with patch(
            "tron.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ):
            data = tron.verify({"ID": "nixos"}, 1)
            self.assertIn("--recursive", data["command"])
            self.assertNotIn("--repair", data["command"])
            self.assertEqual(data["command"][-1], "/run/current-system")

    def test_incomplete(self):
        with patch.dict(os.environ, PATH="/does-not-exist"):
            self.cli(2, "scan", "--json", self.file)
        with patch(
            "tron.subprocess.run", side_effect=subprocess.TimeoutExpired("clamscan", 1)
        ):
            self.cli(2, "scan", "--json", self.file)
        with patch(
            "tron.subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 1, "example: marker FOUND", "permission denied"
            ),
        ):
            self.assertTrue(
                self.cli(2, "scan", "--json", self.file)["stages"][0]["review"]
            )

    @unittest.skipUnless(
        shutil.which("clamscan") and shutil.which("yara"), "need both engines"
    )
    def test_engines(self):
        marker = "TRON_TEST_MARKER_643849"
        db = self.home / "test.ndb"
        db.write_text(f"Tron.Fixture:0:*:{marker.encode().hex()}\n")
        rules = self.home / "fixture.yar"
        rules.write_text(
            'rule Fixture { strings: $a = "' + marker + '" condition: $a }'
        )
        args = ["scan", "--json", "--database", db, "--rules", rules, self.file]
        hits = self.cli(1, *args)
        self.assertEqual([s["status"] for s in hits["stages"]], ["review", "review"])
        self.file.write_text("ordinary text without a match")
        self.cli(0, *args)
        db.unlink()
        self.cli(2, *args)
