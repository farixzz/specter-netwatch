import unittest
from unittest.mock import patch

from netwatch import api, bandwidth


class TestBandwidthTracker(unittest.TestCase):
    def test_download_upload_and_top_hog(self):
        tracker = bandwidth.BandwidthTracker(subnet_cidr="192.168.1.0/24")

        # 192.168.1.10 downloads 200 KB from external IP 8.8.8.8
        tracker.record_packet("8.8.8.8", "192.168.1.10", 200 * 1024)
        # 192.168.1.10 uploads 50 KB to external IP 1.1.1.1
        tracker.record_packet("192.168.1.10", "1.1.1.1", 50 * 1024)
        # 192.168.1.20 downloads 10 KB
        tracker.record_packet("8.8.4.4", "192.168.1.20", 10 * 1024)
        # Multicast / broadcast / loopback should be ignored
        tracker.record_packet("127.0.0.1", "224.0.0.251", 5000)

        meta = {
            "192.168.1.10": {"mac": "aa:bb:cc:00:00:10", "hostname": "Gaming-PC", "device_type": "pc"},
            "192.168.1.20": {"mac": "aa:bb:cc:00:00:20", "hostname": "Phone", "device_type": "phone"},
        }
        snap = tracker.snapshot(elapsed_sec=1.0, device_meta=meta)

        self.assertEqual(snap["device_count"], 2)
        self.assertEqual(snap["total_rx_bps"], 210 * 1024)
        self.assertEqual(snap["total_tx_bps"], 50 * 1024)
        self.assertEqual(len(snap["history"]), 1)

        # Sorted by live speed descending; Gaming-PC is #1 and flagged as top hog (>= 100 KB/s)
        top = snap["devices"][0]
        self.assertEqual(top["ip"], "192.168.1.10")
        self.assertEqual(top["hostname"], "Gaming-PC")
        self.assertTrue(top["is_top_hog"])
        self.assertEqual(top["total_bytes"], 250 * 1024)

        second = snap["devices"][1]
        self.assertEqual(second["ip"], "192.168.1.20")
        self.assertFalse(second["is_top_hog"])

        # Next snapshot with no new packets -> rates drop to 0, cumulative totals remain
        snap2 = tracker.snapshot(elapsed_sec=1.0, device_meta=meta)
        self.assertEqual(snap2["total_bps"], 0.0)
        self.assertEqual(snap2["devices"][0]["total_bytes"], 250 * 1024)
        self.assertFalse(snap2["devices"][0]["is_top_hog"])

        # Reset clears everything
        tracker.reset()
        snap3 = tracker.snapshot(elapsed_sec=1.0)
        self.assertEqual(snap3["device_count"], 0)
        self.assertEqual(len(snap3["history"]), 1)

    def test_lan_to_lan_counts_both_sides(self):
        tracker = bandwidth.BandwidthTracker(subnet_cidr="192.168.1.0/24")
        tracker.record_packet("192.168.1.5", "192.168.1.6", 4096)
        snap = tracker.snapshot(elapsed_sec=1.0)
        by_ip = {d["ip"]: d for d in snap["devices"]}
        self.assertEqual(by_ip["192.168.1.5"]["tx_bps"], 4096.0)
        self.assertEqual(by_ip["192.168.1.6"]["rx_bps"], 4096.0)


class TestBandwidthAPI(unittest.TestCase):
    def setUp(self):
        api.set_api_token(None)
        bandwidth.monitor.reset()
        self.client = api.app.test_client()

    def test_status_and_reset_endpoints(self):
        res = self.client.get("/api/bandwidth/status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()["data"]
        self.assertFalse(data["running"])
        self.assertEqual(data["device_count"], 0)

        res = self.client.post("/api/bandwidth/reset")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["data"]["reset"])

    @patch("netwatch.utils.is_admin", return_value=False)
    def test_start_requires_admin(self, _mock_admin):
        res = self.client.post("/api/bandwidth/start", json={"promisc": True})
        self.assertEqual(res.status_code, 403)


if __name__ == "__main__":
    unittest.main()
