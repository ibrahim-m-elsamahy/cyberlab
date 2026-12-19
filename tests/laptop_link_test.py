import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / 'laptop' / 'cyberlab_link.py'
spec = importlib.util.spec_from_file_location('cyberlab_link', path)
link = importlib.util.module_from_spec(spec)
spec.loader.exec_module(link)


class LaptopLinkSecurityTest(unittest.TestCase):
    def test_private_targets_only_by_default(self):
        self.assertTrue(link.valid_target('192.168.56.101', False))
        self.assertTrue(link.valid_target('192.168.56.0/24', False))
        self.assertFalse(link.valid_target('192.168.56.0/23', False))
        self.assertFalse(link.valid_target('8.8.8.8', False))
        self.assertTrue(link.valid_target('8.8.8.8', True))
        self.assertFalse(link.valid_target('127.0.0.1;id', False))
        self.assertFalse(link.valid_target('$(id)', False))

    def test_failure_lockout(self):
        ip = '192.0.2.10'
        link.clear_failures(ip)
        for _ in range(link.MAX_FAILURES):
            link.record_failure(ip)
        self.assertTrue(link.is_locked_out(ip))
        link.clear_failures(ip)
        self.assertFalse(link.is_locked_out(ip))


if __name__ == '__main__':
    unittest.main()
