import csv
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import tlsexp


class WriteCsvTest(unittest.TestCase):
    def test_writes_header_and_rows(self):
        results = [
            tlsexp.Result('pypi.org', 443, '2024-02-01', 31, 'ok'),
            tlsexp.Result('docs.python.org', 443, '', None, 'error', 'timeout'),
        ]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'reports' / 'expiry.csv'
            tlsexp.write_csv(path, results)
            rows = list(csv.reader(path.read_text(encoding='utf-8').splitlines()))
        self.assertEqual(rows[0][0], 'host')
        self.assertEqual(rows[1][3], '31')
        self.assertEqual(rows[2][3], '')


class FormatTableTest(unittest.TestCase):
    def test_contains_status_and_days(self):
        results = [tlsexp.Result('pypi.org', 443, '2024-02-01', 31, 'ok')]
        text = tlsexp.format_table(results)
        self.assertIn('HOST', text)
        self.assertIn('pypi.org', text)
        self.assertIn('ok', text)


class MainTest(unittest.TestCase):
    def test_empty_host_file_returns_input_error(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'hosts.txt'
            path.write_text('# no hosts\n', encoding='utf-8')
            with redirect_stdout(io.StringIO()):
                code = tlsexp.main([str(path)])
        self.assertEqual(code, tlsexp.EXIT_INPUT)

    def test_negative_days_returns_input_error(self):
        with redirect_stdout(io.StringIO()):
            code = tlsexp.main(['missing.txt', '--days', '-1'])
        self.assertEqual(code, tlsexp.EXIT_INPUT)


if __name__ == '__main__':
    unittest.main()
