import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import tlsexp

NOW = datetime(2024, 1, 1, tzinfo=timezone.utc)
HOST = tlsexp.Host('pypi.org', 443)


class EvaluateTest(unittest.TestCase):
    @mock.patch('tlsexp.certificate_expiry')
    def test_ok_outside_threshold(self, expiry):
        expiry.return_value = datetime(2024, 2, 1, tzinfo=timezone.utc)
        result = tlsexp.evaluate([HOST], 10, now=NOW)[0]
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.days_left, 31)

    @mock.patch('tlsexp.certificate_expiry')
    def test_expiring_inside_threshold(self, expiry):
        expiry.return_value = datetime(2024, 1, 10, tzinfo=timezone.utc)
        result = tlsexp.evaluate([HOST], 10, now=NOW)[0]
        self.assertEqual(result.status, 'expiring')
        self.assertEqual(result.days_left, 9)

    @mock.patch('tlsexp.certificate_expiry')
    def test_error_is_reported(self, expiry):
        expiry.side_effect = OSError('connection refused')
        result = tlsexp.evaluate([HOST], 10, now=NOW)[0]
        self.assertEqual(result.status, 'error')
        self.assertIn('refused', result.detail)
        self.assertIsNone(result.days_left)


class AttentionTest(unittest.TestCase):
    def test_ok_does_not_need_attention(self):
        result = tlsexp.Result('pypi.org', 443, '2024-02-01', 31, 'ok')
        self.assertFalse(tlsexp.needs_attention([result]))

    def test_error_needs_attention(self):
        result = tlsexp.Result('pypi.org', 443, '', None, 'error', 'timeout')
        self.assertTrue(tlsexp.needs_attention([result]))


if __name__ == '__main__':
    unittest.main()
