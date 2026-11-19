#!/usr/bin/env python3
"""Offline pilot staging checks; no sudo, live database or provider calls."""
import contextlib
import hashlib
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


class MultiPilotTests(unittest.TestCase):
    def fixture(self, root):
        bundle = root / "bundle"
        bundle.mkdir()
        blobs = {"he-mod-index": b"inert executable fixture", "mirror.zip": b"inert package fixture"}
        for name, data in blobs.items():
            (bundle / name).write_bytes(data)
        manifest = {"revision": "fixture", "mod_id": 19, "url": "https://u.pone.rs/mgssnjgv.zip",
                    "files": {name: hashlib.sha256(data).hexdigest() for name, data in blobs.items()},
                    "artifact_sha256": hashlib.sha256(blobs["mirror.zip"]).hexdigest()}
        (bundle / "manifest.json").write_text(json.dumps(manifest))
        return bundle, manifest

    def test_tampered_bundle_rejected(self):
        module = runpy.run_path(str(Path(__file__).with_name("run-audit-multipass.py")))
        with tempfile.TemporaryDirectory() as temp:
            bundle, _ = self.fixture(Path(temp))
            module["verified_bundle"](bundle)
            (bundle / "mirror.zip").write_bytes(b"changed bytes")
            with self.assertRaisesRegex(RuntimeError, "Checksum mismatch"):
                module["verified_bundle"](bundle)

    def test_service_identity_caps_and_private_export(self):
        self.check_service_export(False)

    def test_continuation_uses_child_cache_and_flag(self):
        self.check_service_export(True)

    def check_service_export(self, resume):
        module = runpy.run_path(str(Path(__file__).with_name("run-audit-multipass.py")))
        run = module["main"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle, manifest = self.fixture(root)
            if resume:
                manifest["resume_note_overflow"] = True
                (bundle / "manifest.json").write_text(json.dumps(manifest))
            def path(value):
                p = Path(value)
                return root / str(p).lstrip("/") if p.is_absolute() and not p.is_relative_to(root) else p
            config = path("/etc/he-mod-index.env")
            config.parent.mkdir(parents=True)
            config.write_text('INGEST_BUDGET_USD="20"\nOPENAI_KEY=synthetic-test-key\n')
            cache = path("/srv/he-mod-index/data/audits/multipass-sol-xhigh-v1") / manifest["artifact_sha256"]
            cache.mkdir(parents=True)
            marker = cache / "pass-01.attempt.json"
            marker.write_text("durable original attempt")
            if resume:
                cache = cache / "flow-overflow-continuation-v1"
                cache.mkdir()
            calls = []
            report = {"state": "incomplete", "source_passes": 2, "completed_source_passes": 2,
                      "cross_file_completed": True, "findings": []}
            def command(args, **kwargs):
                calls.append(args)
                self.assertEqual(kwargs["user"], os.getuid())
                self.assertEqual(kwargs["group"], os.getgid())
                self.assertEqual(kwargs["extra_groups"], [])
                if args[-1] == "status":
                    return subprocess.CompletedProcess(args, 0, '{"spent_or_reserved_micros":7589698}', '')
                self.assertEqual(args[2], "multipass")
                self.assertEqual(args[args.index("--budget")+1], "20")
                self.assertEqual(args[args.index("--allowance")+1], "4")
                self.assertIn("--recover-scenes", args)
                self.assertEqual("--resume-note-overflow" in args, resume)
                if "--prepare-only" in args:
                    return subprocess.CompletedProcess(args, 0, '{"prepared":true,"model_calls":0}', '')
                (cache / "report.json").write_text(json.dumps(report))
                (cache / ("final.json" if resume else "pass-01.json")).write_text('{"result":{"summary":"inert"}}')
                return subprocess.CompletedProcess(args, 0, json.dumps(report), '')
            output = io.StringIO()
            with mock.patch.dict(run.__globals__, {"Path": path, "__file__": str(bundle / "run.py")}), \
                 mock.patch("sys.argv", ["run.py"]), mock.patch("os.geteuid", return_value=0), \
                 mock.patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())), \
                 mock.patch("os.chown"), mock.patch("os.fchown"), \
                 mock.patch("subprocess.run", side_effect=command), contextlib.redirect_stdout(output):
                run()
                run()
            self.assertNotIn("synthetic-test-key", output.getvalue())
            self.assertEqual(marker.read_text(), "durable original attempt")
            self.assertEqual(len(calls), 8)
            summary = json.loads((bundle / "results/run.json").read_text())
            self.assertTrue(summary["configuration_preserved"])
            self.assertEqual(summary["application_cap_usd"], 20)
            self.assertEqual(summary["modal_monthly_cap_usd"], 15)
            self.assertFalse(summary["public_badges_changed_by_pilot"])
            self.assertFalse((bundle / "results/plan.json").exists())
            if resume:
                self.assertTrue((bundle / "results/final.json").exists())
                self.assertFalse((bundle / "results/pass-01.json").exists())


if __name__ == "__main__":
    unittest.main()
