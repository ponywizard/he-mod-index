"""Offline tests of dispatch, evidence and the shared production ledger."""
from contextlib import ExitStack
import fcntl
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import modal_clamav as scanner

bridge = runpy.run_path(str(Path(__file__).with_name('modal-recovery.py')))


class ModalScannerTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.args = SimpleNamespace(clamav=self.tmp / 'input', out=self.tmp / 'out.json',
                                    cache=self.tmp / 'cache', env_file='unused', monthly_cap=15)
        self.args.clamav.write_bytes(b'extends Node\n')
        self.credentials = Mock()
        self.modal = Mock()
        stack.enter_context(patch.dict(sys.modules, {'modal': self.modal}))
        base = self.modal.Image.from_registry.return_value
        self.image = base.add_local_file.return_value.run_commands.return_value.build.return_value
        self.image.object_id = 'im-test'
        self.modal.Image.from_id.return_value = self.image
        self.sb = self.modal.Sandbox.create.return_value
        self.sb.object_id = 'sb-test'
        self.sb.terminate.return_value = 137
        self.proc = self.sb.exec.return_value
        self.proc.returncode = 0
        self.response = {'sha256': hashlib.sha256(self.args.clamav.read_bytes()).hexdigest(),
                         'size': self.args.clamav.stat().st_size, 'exit_code': 0,
                         'diagnostics': '', 'output': 'ClamAV 1.5/28202/date\nstdin: OK\n'}
        self.proc.stdout = [json.dumps(self.response)]
        self.locked = []
        def reserve(*args):
            # A recovery invocation must see the reservation under its usual lock.
            with (self.args.cache / 'lock').open('a') as lock:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.locked.append(args[3])
            return bridge['reserve_monthly'](*args)
        self.reserve = reserve

    def run_scan(self):
        scanner.scan_package(self.args, bridge['save'], self.credentials, self.reserve)

    def ledger_rows(self):
        return json.loads((self.args.cache / 'usage.json').read_text())[scanner.utc_now().strftime('%Y-%m')]

    def test_scan_once_under_lock_and_read_cached_exact_result(self):
        with patch.object(scanner.time, 'clock_gettime_ns', side_effect=[0, 8_000_000_001]):
            self.run_scan()
        self.assertEqual(self.locked, ['clamav_image', 'clamav_scan_40s'])
        kw = self.modal.Sandbox.create.call_args.kwargs
        self.assertTrue(kw['block_network'])
        self.assertEqual((kw['cpu'], kw['memory'], kw['timeout']), ((1, 1), (2048, 2048), 40))
        self.assertEqual((kw['runtime'], kw['secrets'], kw['include_oidc_identity_token']), ('vm', [], False))
        self.sb.filesystem.copy_from_local.assert_called_once_with(self.args.clamav, '/tmp/package')
        self.assertEqual(json.loads(self.args.out.read_text()), self.response)
        self.sb.terminate.assert_called_once_with(wait=True)
        rows = self.ledger_rows()
        self.assertEqual(rows[-1]['completed_seconds'], 11)
        self.run_scan()
        self.assertEqual(self.ledger_rows(), rows)
        self.modal.Sandbox.create.assert_called_once()
        self.credentials.assert_called_once()
        cached = next(self.args.cache.rglob(self.response['sha256'] + '.json'))
        record = json.loads(cached.read_text())
        record['image_id'] = 'im-stale'
        cached.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'image mismatch'):
            self.run_scan()
        self.modal.Sandbox.create.assert_called_once()

    def test_mismatched_bytes_and_uncertain_calls_remain_held(self):
        self.response['sha256'] = '0' * 64
        self.proc.stdout = [json.dumps(self.response)]
        with self.assertRaises(ValueError):
            self.run_scan()
        self.sb.terminate.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, 'held'):
            self.run_scan()
        self.modal.Sandbox.create.assert_called_once()
        self.assertFalse(self.args.out.exists())
        self.assertNotIn('completed_seconds', self.ledger_rows()[-1])

    def test_unconfirmed_termination_holds_full_long_scan_even_on_cache_hit(self):
        data = b'x' * (1 + (1 << 20))
        self.args.clamav.write_bytes(data)
        self.response.update(sha256=hashlib.sha256(data).hexdigest(), size=len(data))
        self.proc.stdout = [json.dumps(self.response)]
        self.sb.terminate.return_value = None
        with self.assertRaisesRegex(RuntimeError, 'Unconfirmed'):
            self.run_scan()
        self.assertFalse(self.args.out.exists())
        with self.assertRaisesRegex(ValueError, 'image mismatch'):
            self.run_scan()
        self.modal.Sandbox.create.assert_called_once()
        self.assertEqual(bridge['prepaid_seconds'](self.ledger_rows()), 10)

    def test_changed_bytes_and_day_have_separate_attempts(self):
        self.run_scan()
        self.args.clamav.write_bytes(b'new')
        self.response.update(sha256=hashlib.sha256(b'new').hexdigest(), size=3)
        self.proc.stdout = [json.dumps(self.response)]
        self.run_scan()
        from datetime import datetime, timedelta, timezone
        with patch.object(scanner, 'utc_now', return_value=datetime.now(timezone.utc) + timedelta(days=1)):
            self.run_scan()
        self.assertEqual(self.locked.count('clamav_image'), 2)
        self.assertEqual(self.modal.Sandbox.create.call_count, 3)

    def test_build_failure_is_durable_and_cap_prevents_dispatch(self):
        self.args.cache.mkdir()
        self.args.monthly_cap = 1
        ledger = self.args.cache / 'usage.json'
        month = scanner.utc_now().strftime('%Y-%m')
        bridge['reserve_monthly'](ledger, month, 100, 'sandbox', 'recovery', 1)
        with self.assertRaisesRegex(RuntimeError, 'cap reached'):
            self.run_scan()
        self.modal.App.lookup.assert_not_called()
        self.args.monthly_cap = 15
        self.modal.Image.from_registry.side_effect = RuntimeError('build failure')
        with self.assertRaisesRegex(RuntimeError, 'build failure'):
            self.run_scan()
        with self.assertRaisesRegex(RuntimeError, 'held'):
            self.run_scan()
        self.modal.Image.from_registry.assert_called_once()
        self.modal.Sandbox.create.assert_not_called()

    def test_short_slots_share_a_cent_and_cannot_cross_month_or_cap(self):
        ledger = self.tmp / 'ledger.json'
        reserve = bridge['reserve_monthly']
        reserve(ledger, '2026-12', 99, 'sandbox', 'legacy', 1)
        for i in range(4):
            reserve(ledger, '2026-12', 1, 'clamav_scan_40s', str(i), 1)
        with self.assertRaisesRegex(RuntimeError, 'cap reached'):
            reserve(ledger, '2026-12', 1, 'clamav_scan_40s', 'next', 1)
        reserve(ledger, '2027-01', 1, 'clamav_scan_40s', 'new-month', 1)
        rows = json.loads(ledger.read_text())
        self.assertEqual(sum(r['reserved_cents'] for r in rows['2026-12']), 100)
        self.assertEqual([r['artifact'] for r in rows['2026-12'][1:]], ['0','1','2','3'])
        self.assertEqual(rows['2027-01'][0]['reserved_cents'], 1)

    def test_prepaid_seconds_only_reused_after_confirmed_completion(self):
        ledger = self.tmp / 'ledger.json'
        reserve = bridge['reserve_monthly']
        month = '2026-12'
        legacy = [{'reserved_cents': 98, 'kind': 'sandbox'},
                  {'reserved_cents': 1, 'kind': 'clamav_scan_40s', 'artifacts': ['old']}]
        ledger.write_text(json.dumps({month: legacy}))
        complete = reserve(ledger, month, 1, 'clamav_scan_150s', 'large', 1)
        with self.assertRaisesRegex(RuntimeError, 'cap reached'):
            reserve(ledger, month, 1, 'clamav_scan_40s', 'small', 1)
        complete(10)
        finish = reserve(ledger, month, 1, 'clamav_scan_150s', 'second', 1)
        finish(20)
        with self.assertRaisesRegex(RuntimeError, 'cap reached'):
            reserve(ledger, month, 1, 'clamav_scan_150s', 'third', 1)
        reserve(ledger, month, 1, 'clamav_scan_40s', 'short', 1)
        with self.assertRaisesRegex(RuntimeError, 'cap reached'):
            reserve(ledger, month, 1, 'sandbox', 'recovery', 1)
        reserve(ledger, '2027-01', 1, 'clamav_scan_40s', 'new', 1)
        data = json.loads(ledger.read_text())
        self.assertEqual(data[month][:2], legacy)
        self.assertEqual([r['reserved_cents'] for r in data[month][2:]], [1, 0, 0])
        self.assertEqual(bridge['prepaid_seconds'](data[month]), 90)
        self.assertEqual(data['2027-01'][0]['reserved_cents'], 1)

    def test_stale_completion_and_corrupt_prepaid_time_fail_closed(self):
        ledger = self.tmp / 'ledger.json'
        reserve = bridge['reserve_monthly']
        month = '2026-12'
        with self.assertRaisesRegex(ValueError, 'Unknown scan timeout'):
            reserve(ledger, month, 1, 'clamav_scan_300s', 'large', 1)
        complete = reserve(ledger, month, 1, 'clamav_scan_40s', 'one', 1)
        reserve(ledger, month, 1, 'sandbox', 'recovery', 1)
        with self.assertRaisesRegex(RuntimeError, 'changed'):
            complete(1)
        rows = json.loads(ledger.read_text())[month]
        for update in [{'completed_seconds': -1}, {'reserved_cents': 0}, {'timeout': 400}]:
            ledger.write_text(json.dumps({month: [dict(rows[0], **update), rows[1]]}))
            with self.assertRaises(ValueError):
                reserve(ledger, month, 1, 'clamav_scan_40s', 'two', 1)

if __name__ == '__main__':
    unittest.main()
