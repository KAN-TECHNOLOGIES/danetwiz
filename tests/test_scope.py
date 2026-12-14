import unittest
import ipaddress
from scope import target_allowed


class ScopeTests(unittest.TestCase):
    def test_target_inside_primary_scope_is_allowed(self):
        self.assertTrue(target_allowed("192.168.10.5", ipaddress.ip_network("192.168.10.0/24")))

    def test_other_private_subnet_is_denied_by_default(self):
        self.assertFalse(target_allowed("192.168.11.5", ipaddress.ip_network("192.168.10.0/24")))

    def test_public_target_is_denied(self):
        self.assertFalse(target_allowed("8.8.8.8", ipaddress.ip_network("192.168.10.0/24")))


if __name__ == "__main__":
    unittest.main()
