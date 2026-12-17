import os
import tempfile
import unittest
from unittest.mock import patch

from netwatch import db, router_api


class TestRouterPlugins(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = db.DB_PATH
        fd, self._tmp_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        db.DB_PATH = self._tmp_path
        db.init_db()

    def tearDown(self):
        db.DB_PATH = self._orig_db_path
        if os.path.exists(self._tmp_path):
            os.remove(self._tmp_path)

    def test_router_settings_masks_and_preserves_password(self):
        saved = db.save_router_settings({
            "enabled": True,
            "driver": "openwrt",
            "host": "192.168.1.1",
            "username": "root",
            "password": "my-router-password",
        })
        self.assertEqual(saved["password"], "")
        self.assertTrue(saved["has_password"])

        # Updating host with blank password preserves existing secret
        saved2 = db.save_router_settings({"host": "192.168.20.1", "password": ""})
        self.assertEqual(saved2["host"], "192.168.20.1")
        self.assertTrue(saved2["has_password"])
        self.assertEqual(db.get_router_settings(include_password=True)["password"], "my-router-password")

    def test_openwrt_lease_parsing(self):
        client = router_api.get_router("openwrt", host="192.168.1.1", username="root", password="pw")
        with patch.object(client, "_request_json") as mock_req:
            mock_req.side_effect = [
                {"result": [0, {"ubus_rpc_session": "sid-123"}]},
                {"result": [0, {"dhcp_leases": [
                    {"macaddr": "AA:BB:CC:11:22:33", "ipaddr": "192.168.1.50", "hostname": "Johns-iPhone"},
                    {"macaddr": "11:22:33:44:55:66", "ipaddr": "192.168.1.51", "hostname": "*"},
                ]}]},
            ]
            leases = client.get_dhcp_leases()
            self.assertEqual(len(leases), 1)
            self.assertEqual(leases[0]["mac"], "aa:bb:cc:11:22:33")
            self.assertEqual(leases[0]["hostname"], "Johns-iPhone")

    def test_mikrotik_lease_parsing(self):
        client = router_api.get_router("mikrotik", host="192.168.88.1", username="admin", password="pw")
        with patch.object(client, "_request_json", return_value=[
            {"mac-address": "DE:AD:BE:EF:00:01", "address": "192.168.88.20", "host-name": "Galaxy-S24"},
        ]):
            leases = client.get_dhcp_leases()
            self.assertEqual(leases, [{"mac": "de:ad:be:ef:00:01", "ip": "192.168.88.20", "hostname": "Galaxy-S24"}])

    def test_generic_json_adguard_parsing(self):
        client = router_api.get_router("generic-json", host="192.168.1.2:3000")
        with patch.object(client, "_request_json", return_value={
            "leases": [{"mac": "aa-bb-cc-dd-ee-ff", "ip": "192.168.1.99", "hostname": "Living-Room-TV"}]
        }):
            leases = client.get_dhcp_leases()
            self.assertEqual(leases[0]["mac"], "aa:bb:cc:dd:ee:ff")
            self.assertEqual(leases[0]["hostname"], "Living-Room-TV")


if __name__ == "__main__":
    unittest.main()
