import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from netwatch import alerts, api, db


class TestAlertsAndTrust(unittest.TestCase):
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

    def test_trusted_devices_db_case_insensitive(self):
        self.assertFalse(db.is_trusted("AA:BB:CC:DD:EE:01"))
        db.set_trusted("AA:BB:CC:DD:EE:01", True)
        self.assertTrue(db.is_trusted("aa:bb:cc:dd:ee:01"))
        self.assertIn("aa:bb:cc:dd:ee:01", db.get_trusted_macs())

        db.set_trusted("aa:bb:cc:dd:ee:01", False)
        self.assertFalse(db.is_trusted("AA:BB:CC:DD:EE:01"))

    def test_alert_settings_persistence(self):
        defaults = db.get_alert_settings()
        self.assertFalse(defaults["enabled"])
        self.assertEqual(defaults["ntfy_server"], "https://ntfy.sh")

        saved = db.save_alert_settings({
            "enabled": True,
            "alert_on_new_only": True,
            "discord_webhook": "https://discord.com/api/webhooks/123/abc",
            "ntfy_topic": "my-lan-alerts",
        })
        self.assertTrue(saved["enabled"])
        self.assertTrue(saved["alert_on_new_only"])
        self.assertEqual(db.get_alert_settings()["ntfy_topic"], "my-lan-alerts")

    @patch("urllib.request.urlopen")
    def test_dispatch_alert_all_three_channels(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"ok"
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        cfg = {
            "enabled": True,
            "discord_webhook": "https://discord.com/api/webhooks/1/tok",
            "telegram_bot_token": "123:ABC",
            "telegram_chat_id": "99999",
            "ntfy_server": "https://ntfy.sh",
            "ntfy_topic": "specter-test",
        }
        res = alerts.dispatch_alert(
            title="🚨 Intruder",
            message="Unknown device joined",
            fields={"IP": "192.168.1.99", "MAC": "de:ad:be:ef:00:01"},
            settings=cfg,
        )
        self.assertTrue(res["sent_any"])
        self.assertEqual(res["channels"]["discord"], "ok")
        self.assertEqual(res["channels"]["telegram"], "ok")
        self.assertEqual(res["channels"]["ntfy"], "ok")
        self.assertEqual(mock_urlopen.call_count, 3)

        # Verify Telegram payload
        urls = [call[0][0].full_url for call in mock_urlopen.call_args_list]
        self.assertTrue(any("api.telegram.org/bot123:ABC/sendMessage" in u for u in urls))
        self.assertTrue(any("ntfy.sh/specter-test" in u for u in urls))

    @patch("netwatch.alerts.dispatch_alert")
    def test_notify_device_joined_policy(self, mock_dispatch):
        # Disabled -> suppressed
        db.save_alert_settings({"enabled": False, "ntfy_topic": "test"})
        self.assertFalse(alerts.notify_device_joined("192.168.1.50", "aa:00:00:00:00:01", "Phone", is_new=True, is_trusted=False, async_send=False))
        mock_dispatch.assert_not_called()

        # Enabled, trusted device -> suppressed
        db.save_alert_settings({"enabled": True, "alert_on_new_only": False, "ntfy_topic": "test"})
        self.assertFalse(alerts.notify_device_joined("192.168.1.50", "aa:00:00:00:00:01", "Phone", is_new=False, is_trusted=True, async_send=False))
        mock_dispatch.assert_not_called()

        # Enabled, alert_on_new_only=True, returning untrusted -> suppressed
        db.save_alert_settings({"enabled": True, "alert_on_new_only": True, "ntfy_topic": "test"})
        self.assertFalse(alerts.notify_device_joined("192.168.1.50", "aa:00:00:00:00:01", "Phone", is_new=False, is_trusted=False, async_send=False))
        mock_dispatch.assert_not_called()

        # Enabled, alert_on_new_only=True, brand-new untrusted -> fires!
        self.assertTrue(alerts.notify_device_joined("192.168.1.50", "aa:00:00:00:00:01", "Phone", is_new=True, is_trusted=False, async_send=False))
        mock_dispatch.assert_called_once()

    @patch("netwatch.utils.measure_latencies", return_value={})
    @patch("netwatch.utils.get_live_ips", return_value=set())
    @patch("netwatch.utils.get_default_gateway", return_value="192.168.1.1")
    def test_api_trust_and_settings_endpoints(self, _gw, _live, _lat):
        db.record_sighting("192.168.1.42", "aa:bb:cc:dd:ee:42", "Laptop", "Dell", "pc", "Windows")

        # Initially untrusted
        hosts = self.client.get("/api/hosts").get_json()["data"]
        self.assertFalse(hosts[0]["trusted"])

        # Mark trusted
        res = self.client.post("/api/trust", json={"mac": "aa:bb:cc:dd:ee:42", "trusted": True})
        self.assertEqual(res.status_code, 200)
        hosts = self.client.get("/api/hosts").get_json()["data"]
        self.assertTrue(hosts[0]["trusted"])

        # Save & fetch alert settings
        res = self.client.post("/api/alerts/settings", json={"enabled": True, "ntfy_topic": "home-net"})
        self.assertEqual(res.status_code, 200)
        fetched = self.client.get("/api/alerts/settings").get_json()["data"]
        self.assertTrue(fetched["enabled"])
        self.assertEqual(fetched["ntfy_topic"], "home-net")


if __name__ == "__main__":
    unittest.main()
