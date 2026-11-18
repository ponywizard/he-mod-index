#!/usr/bin/env python3
"""Offline checks for the infrastructure ledger; never contacts Modal."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

bridge = runpy.run_path(str(Path(__file__).with_name('modal-recovery.py')))


class Reservations(unittest.TestCase):
    def test_month_cap_failure_retention_and_rollover(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'usage.json'
            reserve = bridge['reserve_monthly']
            reserve(path, '2026-11', 10, 'image_build', 'fixture', 15)
            reserve(path, '2026-11', 1490, 'sandbox', 'fixture', 15)
            before = path.read_bytes()
            with self.assertRaisesRegex(RuntimeError, 'cap reached'):
                reserve(path, '2026-11', 1, 'sandbox', 'fixture', 15)
            self.assertEqual(path.read_bytes(), before)
            reserve(path, '2026-12', 1, 'sandbox', 'fixture', 15)
            data = json.loads(path.read_text())
            self.assertEqual(sum(r['reserved_cents'] for r in data['2026-11']), 1500)
            self.assertEqual(sum(r['reserved_cents'] for r in data['2026-12']), 1)
            for cents, cap in [(-1, 15), (1, 16), (1, 0)]:
                with self.assertRaises(ValueError):
                    reserve(path, '2026-12', cents, 'sandbox', 'fixture', cap)

    def test_validation_survives_optimized_python(self):
        with self.assertRaises(ValueError):
            bridge['require'](False)


if __name__ == '__main__':
    unittest.main()
