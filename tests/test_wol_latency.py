import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from netwatch import api, db, utils


class TestWakeOnLanAndLatency(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = db.DB_PATH
        fd, self._tmp_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        db.DB_PATH = self._tmp_path
        db.init_db()
        api.set_api_token(None)
        self.client = api.app.test_client()

    def tearDown(self):
        api.set_api_token(None)
        db.DB_PATH = self._orig_db_path
        if os.path.exists(self._tmp_path):
            os.remove(self._tmp_path)

    def test_build_wol_packet_formats(self):
        pkt_colon = utils.build_wol_packet("AA:BB:CC:DD:EE:FF")
        pkt_dash = utils.build_wol_packet("aa-bb-cc-dd-ee-ff")
        pkt_bare = utils.build_wol_packet("aabbccddeeff")
        self.assertEqual(len(pkt_colon), 102)
        self.assertEqual(pkt_colon[:6], b"\xff" * 6)
        self.assertEqual(pkt_colon[6:], bytes.fromhex("aabbccddeeff") * 16)
        self.assertEqual(pkt_colon, pkt_dash)
        self.assertEqual(pkt_colon, pkt_bare)

    def test_build_wol_packet_invalid_mac(self):
        with self.assertRaises(ValueError):
            utils.build_wol_packet("not-a-mac")
        with self.assertRaises(ValueError):
            utils.build_wol_packet("ZZ:BB:CC:DD:EE:FF")

    @patch("socket.socket")
    def test_send_wol_broadcasts_udp(self, mock_sock_cls):
        mock_sock = MagicMock()
        mock_sock_cls.return_value.__enter__.return_value = mock_sock

        norm = utils.send_wol("AA-BB-CC-11-22-33", broadcast="192.168.1.255", port=9)
        self.assertEqual(norm, "aa:bb:cc:11:22:33")
        mock_sock.sendto.assert_called_once()
        pkt, addr = mock_sock.sendto.call_args[0]
        self.assertEqual(len(pkt), 102)
        self.assertEqual(addr, ("192.168.1.255", 9))

    def test_parse_ping_rtt_ms(self):
        self.assertEqual(
            utils._parse_ping_rtt_ms("Reply from 192.168.1.1: bytes=32 time=4ms TTL=64"),
            4.0,
        )
        self.assertEqual(
            utils._parse_ping_rtt_ms("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"),
            0.5,
        )
        self.assertEqual(
            utils._parse_ping_rtt_ms("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=12.4 ms"),
            12.4,
        )
        self.assertIsNone(utils._parse_ping_rtt_ms("Request timed out."))
        self.assertIsNone(utils._parse_ping_rtt_ms(""))

    @patch("netwatch.utils.send_wol", return_value="aa:bb:cc:11:22:33")
    def test_api_wol_endpoint(self, _mock_wol):
        # Missing MAC -> 400
        res = self.client.post("/api/wol", json={})
        self.assertEqual(res.status_code, 400)

        # Valid MAC -> 200 and recorded in actions
        res = self.client.post("/api/wol", json={"mac": "AA:BB:CC:11:22:33", "ip": "192.168.1.50"})
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["data"]["sent"])
        actions = db.recent_actions(limit=5)
        self.assertEqual(actions[0][2], "192.168.1.50")
        self.assertEqual(actions[0][3], "wol")

    @patch("netwatch.utils.ping_latency_ms", return_value=7.5)
    def test_api_ping_endpoint(self, _mock_ping):
        res = self.client.post("/api/ping", json={"ip": "192.168.1.1"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()["data"]
        self.assertTrue(data["reachable"])
        self.assertEqual(data["latency_ms"], 7.5)

    @patch("netwatch.utils.measure_latencies", return_value={"192.168.1.10": 5.2})
    @patch("netwatch.utils.get_live_ips", return_value={"192.168.1.10"})
    @patch("netwatch.utils.get_default_gateway", return_value="192.168.1.1")
    def test_hosts_includes_latency(self, _gw, _live, _lat):
        db.record_sighting("192.168.1.10", "aa:bb:cc:dd:ee:99", "Workstation", "Dell", "pc", "Windows")
        res = self.client.get("/api/hosts")
        self.assertEqual(res.status_code, 200)
        hosts = res.get_json()["data"]
        self.assertEqual(hosts[0]["latency_ms"], 5.2)


if __name__ == "__main__":
    unittest.main()
