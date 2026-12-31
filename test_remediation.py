import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import remediation
import tron


class RemediationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.item = "etc/cron.d/example"
        self.file = self.root / self.item
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(b"TRON_OFFLINE_FIXTURE_3248")
        self.digest = hashlib.sha256(self.file.read_bytes()).hexdigest()

    def cli(self, code, *args):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(
                tron.main(list(map(str, args))), code, out.getvalue() + err.getvalue()
            )
        return json.loads(out.getvalue()) if out.getvalue() else None

    def test_offline_round_trip(self):
        args = ["--root", self.root, "--sha256", self.digest, self.item]
        self.cli(0, "isolate", *args)
        self.assertTrue(self.file.exists())
        dest = Path(self.cli(0, "isolate", *args, "--apply")["destination"])
        self.assertFalse(self.file.exists())
        self.assertEqual(dest.parent.stat().st_mode & 0o777, 0o700)
        self.file.write_text("replacement")
        self.cli(2, "recover", *args, "--apply")
        self.assertEqual(self.file.read_text(), "replacement")
        self.file.unlink()
        self.cli(0, "recover", *args, "--apply")
        self.assertEqual(
            hashlib.sha256(self.file.read_bytes()).hexdigest(), self.digest
        )

    def test_refuse_unsafe_targets(self):
        for root, path, digest in [
            ("/", self.item, self.digest),
            (self.root, "etc/cron.d/../../example", self.digest),
            (self.root, "/etc/cron.d/example", self.digest),
            (self.root, "etc/passwd", self.digest),
            (self.root, self.item, "0" * 64),
        ]:
            self.cli(2, "isolate", "--root", root, "--sha256", digest, path, "--apply")
        link = self.root / "etc/init.d"
        link.symlink_to(self.file.parent)
        self.cli(
            2,
            "isolate",
            "--root",
            self.root,
            "--sha256",
            self.digest,
            "etc/init.d/example",
            "--apply",
        )
        (self.root / ".tron-linux-isolated").symlink_to(self.root)
        self.cli(
            2,
            "isolate",
            "--root",
            self.root,
            "--sha256",
            self.digest,
            self.item,
            "--apply",
        )
        self.assertTrue(self.file.exists())

    @unittest.skipUnless(shutil.which("clamscan"), "requires ClamAV")
    def test_rootkit_scan(self):
        db = self.root / "test.ndb"
        db.write_text("Tron.Offline:0:*:" + self.file.read_bytes().hex() + "\n")
        (self.root / "etc/ld.so.preload").write_text("/opt/fixture.so")
        (self.root / "etc/init.d").symlink_to("/tmp")
        report = self.cli(
            1, "rootkits", "--json", "--root", self.root, "--database", db
        )
        self.assertIn("Tron.Offline", report["stages"][-1]["details"])
        self.assertIn("Skipped rootkit target", [s["stage"] for s in report["stages"]])
        self.assertTrue(self.file.exists())

    def test_nix_errors_are_not_repaired(self):
        for code in (1, 4, 5):
            with patch(
                "remediation.subprocess.run",
                return_value=subprocess.CompletedProcess([], code, "", "error"),
            ) as proc:
                self.assertEqual(
                    list(remediation.repair(True, 10))[-1]["status"], "error"
                )
                proc.assert_called_once()

    def test_changed_plan(self):
        path = "/nix/store/" + "1" * 32 + "-example"
        with patch(
            "remediation.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 1, "", f"path '{path}' was modified!"),
                subprocess.CompletedProcess([], 0, "", ""),
            ],
        ) as proc:
            self.assertEqual(list(remediation.repair(True, 10))[-1]["status"], "error")
            self.assertEqual(proc.call_count, 2)

    @unittest.skipUnless(shutil.which("nix"), "requires Nix")
    def test_real_nix_repair(self):
        # This store, its only substituter and the damaged object live in the fixture.
        store = self.root / "local"
        cache = (self.root / "cache").as_uri()
        env = {
            "NIX_REMOTE": f"local?root={store}",
            "HOME": str(self.root),
            "NIX_CONFIG": f"experimental-features = nix-command\nsubstitute = true\nsubstituters = {cache}",
        }
        with patch.dict(os.environ, env):
            path = subprocess.check_output(
                ["nix", "store", "add-file", str(self.file)], text=True
            ).strip()
            subprocess.run(["nix", "copy", "--to", cache, path], check=True)
            obj = store / path.lstrip("/")
            self.assertTrue(obj.resolve().is_relative_to(self.root))
            obj.chmod(0o600)
            obj.write_bytes(b"changed")
            plan = list(remediation.repair(False, 30, path))
            self.assertEqual(plan[1]["details"], [path])
            self.assertEqual(obj.read_bytes(), b"changed")
            stages = list(remediation.repair(True, 30, path))
            self.assertEqual(
                [s["status"] for s in stages], ["info", "info", "ok", "ok"], stages
            )
            self.assertEqual(obj.read_bytes(), self.file.read_bytes())
