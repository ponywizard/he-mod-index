#!/usr/bin/env python3
"""Offline deployment-policy checks; no root, server, credentials or API access."""
import contextlib
import fcntl
import io
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


class AuditPackagesTest(unittest.TestCase):
    def setUp(self):
        self.ensure = runpy.run_path(str(Path(__file__).with_name("deploy-audit-pipeline.py")))["ensure_audit_packages"]

    def test_configured_dependencies_do_not_invoke_apt(self):
        states = "".join(p + "\tok\tinstalled\n" for p in ("apparmor-profiles", "bubblewrap", "python3-venv", "clamav", "clamav-freshclam"))
        install = mock.Mock()
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, states)), \
                mock.patch.dict(self.ensure.__globals__, {"run": install}):
            self.ensure()
        install.assert_not_called()

    def test_missing_and_unconfigured_dependencies_are_installed(self):
        states = "bubblewrap\tok\tinstalled\npython3-venv\tok\thalf-configured\n"
        install = mock.Mock()
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, states)), \
                mock.patch.dict(self.ensure.__globals__, {"run": install}):
            self.ensure()
        self.assertEqual(install.call_args_list, [
            mock.call("apt-get", "update", timeout=300),
            mock.call("apt-get", "install", "-y", "apparmor-profiles", "python3-venv", "clamav", "clamav-freshclam", timeout=600, env=mock.ANY),
        ])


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


class WorkerDrainTest(unittest.TestCase):
    def test_waits_for_running_worker_without_interrupting_or_starting_work(self):
        wait = runpy.run_path(str(Path(__file__).with_name("deploy-audit-pipeline.py")))["wait_for_audit_worker"]
        command = mock.Mock(side_effect=[SimpleNamespace(stdout=s) for s in ("activating", "active", "inactive")])
        with mock.patch.dict(wait.__globals__, {"run": command}), mock.patch("time.sleep") as sleep, contextlib.redirect_stdout(io.StringIO()):
            wait()
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(command.call_count, 3)
        command.assert_called_with("systemctl", "show", "he-mod-index-audit.service", "--property=ActiveState", "--value")

    def test_timeout_stops_before_deployment(self):
        wait = runpy.run_path(str(Path(__file__).with_name("deploy-audit-pipeline.py")))["wait_for_audit_worker"]
        command = mock.Mock(return_value=SimpleNamespace(stdout="activating"))
        with mock.patch.dict(wait.__globals__, {"run": command}), mock.patch("time.monotonic", side_effect=[0, 1801]), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "before site downtime"):
                wait()


class ServiceLockTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "audit-pipeline.lock"
        self.lock = runpy.run_path(str(Path(__file__).with_name("deploy-audit-pipeline.py")))["service_lock"]
        self.account = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())

    def test_new_lock_is_owned_by_service_and_private(self):
        with mock.patch("os.fchown", wraps=os.fchown) as chown:
            with self.lock(self.path, self.account):
                self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
                chown.assert_called_once_with(mock.ANY, self.account.pw_uid, self.account.pw_gid)
                with self.assertRaises(BlockingIOError):
                    with self.lock(self.path, self.account):
                        self.fail("Lock must remain exclusive")
        with self.lock(self.path, self.account):
            pass

    def test_existing_lock_inode_and_content_retained(self):
        self.path.write_text("marker")
        self.path.chmod(0o644)
        inode = self.path.stat().st_ino
        with self.lock(self.path, self.account):
            self.assertEqual(self.path.stat().st_ino, inode)
            self.assertEqual(self.path.read_text(), "marker")
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_busy_lock_is_not_modified(self):
        self.path.write_text("")
        self.path.chmod(0o644)
        with self.path.open("r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch("os.fchown") as chown:
                with self.assertRaises(BlockingIOError):
                    with self.lock(self.path, self.account):
                        self.fail("Busy lock must not proceed")
                chown.assert_not_called()
                self.assertEqual(self.path.stat().st_mode & 0o777, 0o644)

    def test_symlink_and_hardlink_rejected(self):
        original = self.path.with_name("original")
        original.write_text("preserve")
        self.path.symlink_to(original)
        with self.assertRaises(OSError):
            with self.lock(self.path, self.account):
                self.fail("Symlink accepted")
        self.path.unlink()
        os.link(original, self.path)
        with self.assertRaisesRegex(RuntimeError, "Unexpected"):
            with self.lock(self.path, self.account):
                self.fail("Hardlink accepted")
        self.assertEqual(original.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
