import unittest
from unittest.mock import patch
import ipaddress
import scanner


class ScannerTests(unittest.TestCase):
    @patch("scanner.run")
    def test_nmap_parser_keeps_only_open_port_blocks(self, mocked_run):
        xml = """<?xml version="1.0"?>
        <nmaprun><host>
          <ports>
            <port protocol="tcp" portid="22">
              <state state="open" />
              <service name="ssh" product="OpenSSH" version="9.2" />
            </port>
            <port protocol="tcp" portid="23">
              <state state="closed" />
              <service name="telnet" />
            </port>
            <port protocol="tcp" portid="445">
              <state state="open" />
              <service name="microsoft-ds" />
              <script id="smb-protocols" output="NT LM 0.12 (SMBv1)"></script>
            </port>
          </ports>
        </host></nmaprun>"""
        mocked_run.side_effect = ["", xml]
        result = scanner.enrich_device(
            "192.168.10.8",
            scope=ipaddress.ip_network("192.168.10.0/24")
        )
        self.assertEqual([p["port"] for p in result["ports"]], [22, 445])
        self.assertEqual(result["ports"][0]["product"], "OpenSSH")
        self.assertEqual(result["ports"][0]["version"], "9.2")
        self.assertTrue(result["smbv1_supported"])

    @patch("scanner.subprocess.run")
    def test_run_never_invokes_shell(self, mocked_run):
        mocked_run.return_value.stdout = "ok"
        mocked_run.return_value.stderr = ""
        self.assertEqual(scanner.run(["echo", "ok"]), "ok")
        self.assertFalse(mocked_run.call_args.kwargs["shell"])


if __name__ == "__main__":
    unittest.main()
