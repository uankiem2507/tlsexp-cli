import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import tlsexp


class ParseHostLineTest(unittest.TestCase):
    def test_plain_host(self):
        host = tlsexp.parse_host_line('pypi.org')
        self.assertEqual(host, tlsexp.Host('pypi.org', 443))

    def test_custom_port(self):
        host = tlsexp.parse_host_line('docs.python.org:8443')
        self.assertEqual(host, tlsexp.Host('docs.python.org', 8443))

    def test_comment_and_blank(self):
        self.assertIsNone(tlsexp.parse_host_line(''))
        self.assertIsNone(tlsexp.parse_host_line('   '))
        self.assertIsNone(tlsexp.parse_host_line('# note'))

    def test_invalid_port_raises(self):
        with self.assertRaises(ValueError):
            tlsexp.parse_host_line('pypi.org:https')


class LoadHostsTest(unittest.TestCase):
    def test_reads_hosts_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'hosts.txt'
            path.write_text('# comment\npypi.org\n\ndocs.python.org:8443\n', encoding='utf-8')
            hosts = tlsexp.load_hosts(path)
        self.assertEqual(hosts, [tlsexp.Host('pypi.org', 443), tlsexp.Host('docs.python.org', 8443)])


if __name__ == '__main__':
    unittest.main()
