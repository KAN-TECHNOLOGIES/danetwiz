import unittest
from security_assessment import assess_network, assess_device


class SecurityAssessmentTests(unittest.TestCase):
    def test_telnet_is_reported_as_exposure_not_confirmed_cve(self):
        device = {"ip": "192.168.10.2", "ports": [
            {"proto": "tcp", "port": 23, "service": "telnet"}
        ]}
        findings = assess_device(device, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["status"], "needs_verification")
        self.assertEqual(findings[0]["type"], "exposure")

    def test_udp_port_does_not_trigger_tcp_service_rule(self):
        device = {"ip": "192.168.10.2", "ports": [
            {"proto": "udp", "port": 23, "service": "unknown"}
        ]}
        self.assertEqual(assess_device(device, []), [])

    def test_cve_requires_exact_product_and_version_match(self):
        feed = [{
            "cve": "CVE-2025-1234",
            "product": "OpenSSH",
            "affected_versions": ["8.2"],
            "severity": "high",
            "summary": "Test record",
            "remediation": "Upgrade"
        }]
        match = {"ip": "192.168.10.2", "ports": [
            {"proto": "tcp", "port": 22, "service": "ssh",
             "product": "OpenSSH", "version": "8.2"}
        ]}
        mismatch = {"ip": "192.168.10.3", "ports": [
            {"proto": "tcp", "port": 22, "service": "ssh",
             "product": "OpenSSH", "version": "8.2p1"}
        ]}
        self.assertEqual(len(assess_device(match, feed)), 1)
        self.assertEqual(assess_device(mismatch, feed), [])

    def test_smbv1_support_is_reported(self):
        device = {"ip": "192.168.10.4", "smbv1_supported": True, "ports": []}
        findings = assess_device(device, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "SMBv1 protocol supported")
        self.assertEqual(findings[0]["severity"], "high")

    def test_network_counts_findings(self):
        data = {"lan": {"subnet": "192.168.10.0/24", "devices": [
            {"ip": "192.168.10.2", "ports": [
                {"proto": "tcp", "port": 23, "service": "telnet"}
            ]}
        ]}}
        report = assess_network(data)
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(report["severity_counts"]["high"], 1)


if __name__ == "__main__":
    unittest.main()
