#!/usr/bin/env python3
"""Offline checks of the staging runner; no sudo, service DB, or API access."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


class RegressionBudgetTest(unittest.TestCase):
    def test_corrected_context_preserves_original_allowance_and_reports(self):
        runner = runpy.run_path(str(Path(__file__).with_name("run-audit-pilot.py")))
        run = runner["run_regression"]
        uid, gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def sandbox_path(value):
                path = Path(value)
                return root / str(path).lstrip("/") if path.is_absolute() else path

            env_file = sandbox_path("/etc/he-mod-index.env")
            env_file.parent.mkdir(parents=True)
            env_file.write_text("INGEST_BUDGET_USD=20\nOPENAI_KEY=synthetic-test-key\n")
            base = sandbox_path("/srv/he-mod-index/audit-pilot")
            old = base / "regression-sol-xhigh-v1"
            old.mkdir(parents=True)
            original_budget = json.dumps({"starting_micros": 2821424, "ceiling_micros": 4821424}).encode()
            (old / "budget.json").write_bytes(original_budget)
            (old / "results").mkdir()
            (old / "results" / "summary.json").write_text("original failed baseline")
            bundle = root / "bundle"
            bundle.mkdir()
            blobs = {"he-mod-index": b"inert placeholder", "regression.json": b'{"inspections":{}}'}
            calls = []

            def command(args, **kwargs):
                calls.append(args)
                self.assertEqual(kwargs["user"], uid)
                self.assertEqual(kwargs["group"], gid)
                if args[-1] == "status":
                    return subprocess.CompletedProcess(args, 0, '{"spent_or_reserved_micros":3079668}', "")
                self.assertEqual(args[2], "regression")
                self.assertEqual(args[args.index("--budget") + 1], "4.821424")
                self.assertIn("regression-sol-xhigh-v2", args[args.index("--out") + 1])
                return subprocess.CompletedProcess(args, 0)

            # Exercise repeated invocations: neither can create a new allowance.
            with mock.patch.dict(run.__globals__, {"Path": sandbox_path}), \
                    mock.patch("os.geteuid", return_value=0), mock.patch("os.chown"), mock.patch("os.fchown"), \
                    mock.patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=uid, pw_gid=gid)), \
                    mock.patch("subprocess.run", side_effect=command), contextlib.redirect_stdout(io.StringIO()):
                for _ in range(2):
                    run(bundle, {"regression": True, "revision": "test"}, blobs, False)
            self.assertEqual(len(calls), 6)
            self.assertEqual((old / "budget.json").read_bytes(), original_budget)
            self.assertEqual((old / "results" / "summary.json").read_text(), "original failed baseline")
            self.assertFalse((base / "regression-sol-xhigh-v2" / "budget.json").exists())
            self.assertEqual(json.loads((bundle / "results" / "run.json").read_text())["regression_cumulative_ceiling_usd"], 4.821424)


if __name__ == "__main__":
    unittest.main()
