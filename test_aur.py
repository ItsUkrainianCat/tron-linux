import contextlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aur
import tron


def archive(names, kind=tarfile.REGTYPE):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as tar:
        for name in names:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            data = b"pkgname=fixture\n"
            entry.size = len(data) if kind == tarfile.REGTYPE else 0
            tar.addfile(entry, io.BytesIO(data))
    return output.getvalue()


class AuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.pkg = self.base / "yay/fixture"
        self.pkg.mkdir(parents=True)
        self.recipe = self.pkg / "PKGBUILD"
        self.recipe.write_text("pkgname=fixture\n")
        env = patch.dict(os.environ, XDG_CACHE_HOME=str(self.base))
        env.start()
        self.addCleanup(env.stop)

    def cli(self, code, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(
                tron.main(["aur", "--json", *map(str, args)]), code, out.getvalue()
            )
        data = json.loads(out.getvalue())
        self.assertEqual(data["exit_code"], code)
        return data

    def test_offline_caches(self):
        for name in ("paru/clone/example", "makepkg/custom"):
            pkg = self.base / name
            pkg.mkdir(parents=True)
            (pkg / "PKGBUILD").write_text("pkgname=demo")
        with patch("aur.download", side_effect=AssertionError("network")):
            self.assertEqual(len(self.cli(0)["stages"]), 3)
            self.assertEqual(len(self.cli(0, "--package", "fixture")["stages"]), 1)
            self.cli(2, "--package", "absent")
            self.cli(0, "--cache", self.base / "makepkg")

    def test_never_execute(self):
        marker = self.base / "unexpected"
        self.recipe.write_text(f"touch {marker}\ninstall=fixture.install\n")
        (self.pkg / "fixture.install").write_text(
            "echo ~/.ssh/\necho ~/.config/autostart\necho sudo example\n"
        )
        with patch("subprocess.Popen", side_effect=AssertionError("process")):
            findings = self.cli(1, self.pkg)["stages"][0]["details"][1:]
        self.assertEqual([f["line"] for f in findings], [1, 2, 3])
        self.assertFalse(marker.exists())

    def test_indicators(self):
        self.recipe.write_text(
            "source=('http://127.0.0.1/demo')\nsha256sums=('SKIP')\necho base64 --decode\necho curl example.invalid\ninstall=missing.install\n"
        )
        findings = self.cli(1, self.pkg)["stages"][0]["details"]
        for keyword in (
            "Unencrypted",
            "host",
            "integrity",
            "decoding",
            "Network",
            "missing",
        ):
            self.assertIn(keyword, str(findings))

    def test_revision(self):
        report = self.base / "previous.json"
        report.write_text(json.dumps(self.cli(0, self.pkg)))
        self.cli(0, self.pkg, "--baseline", report)
        self.recipe.write_text(
            "# Maintainer: fixture\nsource=('https://example.org/asset')\n"
        )
        (self.pkg / "extra").write_text("text")
        data = self.cli(1, self.pkg, "--baseline", report)["stages"][0]["details"]
        for text in (
            "Maintainer comments changed",
            "Source declarations changed",
            "file added",
            "file changed",
        ):
            self.assertIn(text, str(data))
        report.write_text("[]")
        self.cli(2, self.pkg, "--baseline", report)

    def test_fetch_and_change(self):
        report = self.base / "previous.json"

        def fetch(maintainer):
            rpc = {
                "results": [
                    {
                        "Name": "fixture",
                        "PackageBase": "base",
                        "Maintainer": maintainer,
                        "Version": "1",
                    }
                ]
            }
            return patch(
                "aur.download",
                side_effect=[json.dumps(rpc), archive(["base/PKGBUILD"])],
            )

        args = ["--package", "fixture", "--fetch"]
        with fetch("first"):
            report.write_text(json.dumps(self.cli(0, *args)))
        with fetch("next"):
            data = self.cli(1, *args, "--baseline", report)
            self.assertIn("AUR Maintainer changed", str(data))
        with fetch(None):
            self.cli(1, *args)
        with patch("aur.download", side_effect=AssertionError("network")):
            self.cli(2, "--package", "../other", "--fetch")

    def test_local_refusals(self):
        self.recipe.unlink()
        self.cli(2, self.pkg)
        self.recipe.symlink_to(self.base / "elsewhere")
        self.cli(2, self.pkg)
        self.recipe.unlink()
        self.recipe.write_bytes(b"\x00")
        self.cli(2, self.pkg)
        self.recipe.write_bytes(b"A" * (aur.MAX_FILE + 1))
        self.cli(2, self.pkg)

    def test_partial_findings(self):
        self.recipe.write_text("sha256sums=('SKIP')")
        (self.pkg / "asset").write_bytes(b"\x00")
        (self.pkg / "large").write_bytes(b"X" * (aur.MAX_FILE + 1))
        result = self.cli(2, self.pkg)
        self.assertIn("Disabled integrity", str(result))
        self.assertIn("Binary or non-UTF-8", str(result))

    def test_snapshot_refusals(self):
        for names in (
            ["base/../outside"],
            ["/abs"],
            ["other/PKGBUILD"],
            ["base/file"] * 2,
        ):
            with self.assertRaises(ValueError):
                aur.snapshot(archive(names), "base")
        with self.assertRaises(ValueError):
            aur.snapshot(archive(["base/file"], tarfile.SYMTYPE), "base")
        with patch("aur.MAX_TOTAL", 100), self.assertRaises(ValueError):
            aur.snapshot(archive(["base/file"]), "base")
