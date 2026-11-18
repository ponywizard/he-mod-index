#!/usr/bin/env python3
"""Offline deployment-policy checks; no root, server, credentials or API access."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest import mock


class BubblewrapProfileTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.enable = runpy.run_path(str(Path(__file__).with_name("deploy-audit-pipeline.py")))["enable_bwrap_profile"]
        self.restriction = self.root / "proc/sys/kernel/apparmor_restrict_unprivileged_userns"
        self.restriction.parent.mkdir(parents=True)
        self.restriction.write_text("1\n")
        self.source = self.root / "usr/share/apparmor/extra-profiles/bwrap-userns-restrict"
        self.source.parent.mkdir(parents=True)
        self.source.write_text("profile bwrap /usr/bin/bwrap { allow userns, }\nprofile unpriv_bwrap { audit deny capability, }\n")
        self.profiles = self.root / "etc/apparmor.d"
        self.profiles.mkdir(parents=True)
        self.target = self.profiles / self.source.name
        self.command = mock.Mock()
        self.patch = mock.patch.dict(self.enable.__globals__, {"run": self.command})
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def enable_profile(self):
        with mock.patch("os.chown"), contextlib.redirect_stdout(io.StringIO()):
            self.enable(self.root)

    def test_installs_exact_profile_and_reloads_idempotently(self):
        for _ in range(2):
            self.enable_profile()
            self.assertEqual(self.target.read_bytes(), self.source.read_bytes())
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o644)
            self.assertEqual(self.restriction.read_text(), "1\n")
        self.assertEqual(self.command.call_count, 2)
        self.command.assert_called_with("apparmor_parser", "-r", str(self.target), timeout=60)

    def test_unrestricted_or_non_apparmor_hosts_unchanged(self):
        self.restriction.write_text("0\n")
        self.enable_profile()
        self.restriction.unlink()
        self.enable_profile()
        self.assertFalse(self.target.exists())
        self.command.assert_not_called()

    def test_respects_operator_overrides_including_dangling_links(self):
        for directory in ("disable", "force-complain"):
            override = self.profiles / directory / self.target.name
            override.parent.mkdir()
            override.symlink_to(self.target)
            with self.assertRaisesRegex(RuntimeError, "operator override"):
                self.enable_profile()
            override.unlink()
        self.command.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_preserves_custom_profile(self):
        self.target.write_text("custom policy")
        with self.assertRaisesRegex(RuntimeError, "differs"):
            self.enable_profile()
        self.assertEqual(self.target.read_text(), "custom policy")
        self.command.assert_not_called()

    def test_rejects_conflicting_policy(self):
        other = self.profiles / "usr.bin.bwrap"
        other.write_text("profile custom /usr/bin/bwrap { allow userns, }")
        with self.assertRaisesRegex(RuntimeError, "needs inspection"):
            self.enable_profile()
        self.assertFalse(self.target.exists())
        self.command.assert_not_called()

    def test_missing_packaged_policy_stops_deployment(self):
        self.source.unlink()
        with self.assertRaisesRegex(RuntimeError, "missing"):
            self.enable_profile()
        self.command.assert_not_called()

    def test_parser_failure_stops_deployment(self):
        self.command.side_effect = subprocess.CalledProcessError(1, "apparmor_parser")
        with self.assertRaises(subprocess.CalledProcessError):
            self.enable_profile()
        self.assertEqual(self.restriction.read_text(), "1\n")


if __name__ == "__main__":
    unittest.main()
