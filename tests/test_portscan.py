import unittest
from unittest.mock import patch

from netwatch import api
from netwatch.portscan import get_port_info, parse_port_range


class TestPortscan(unittest.TestCase):
    def test_parse_port_range(self):
        self.assertEqual(parse_port_range("22,80,443"), [22, 80, 443])
        self.assertEqual(parse_port_range("80-83"), [80, 81, 82, 83])
        self.assertEqual(parse_port_range("443, 80-82, 22, 80"), [22, 80, 81, 82, 443])

    def test_get_port_info_known_and_unknown(self):
        smb = get_port_info(445)
        self.assertEqual(smb["service"], "smb")
        self.assertEqual(smb["risk"], "high")
        self.assertTrue(len(smb["steps"]) >= 3)

        rpc = get_port_info(135)
        self.assertEqual(rpc["service"], "msrpc")
        self.assertEqual(rpc["risk"], "medium")

        adb = get_port_info(5555)
        self.assertEqual(adb["risk"], "critical")

        custom = get_port_info(44444)
        self.assertEqual(custom["service"], "unknown")
        self.assertEqual(custom["risk"], "low")
        self.assertTrue(len(custom["steps"]) >= 1)

    @patch("netwatch.portscan.scan_ports", return_value={135: "msrpc", 139: "netbios-ssn", 445: "smb"})
    def test_api_ports_returns_hardening_guide(self, _mock_scan):
        api.set_api_token(None)
        client = api.app.test_client()
        res = client.post("/api/ports", json={"target": "192.168.20.5"})
        self.assertEqual(res.status_code, 200)
        ports = res.get_json()["data"]
        self.assertEqual(len(ports), 3)
        by_port = {p["port"]: p for p in ports}
        self.assertEqual(by_port[445]["risk"], "high")
        self.assertIn("SMB", by_port[445]["purpose"])
        self.assertTrue(len(by_port[139]["steps"]) >= 2)


if __name__ == "__main__":
    unittest.main()
