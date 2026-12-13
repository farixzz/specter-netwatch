import os
import tempfile
import unittest
from unittest.mock import patch

from netwatch import api, audit, db


class TestAPI(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = db.DB_PATH
        fd, self._tmp_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        db.DB_PATH = self._tmp_path
        db.init_db()
        audit._latest_audit = None
        api.set_api_token(None)
        self.client = api.app.test_client()

    def tearDown(self):
        api.set_api_token(None)
        audit._latest_audit = None
        db.DB_PATH = self._orig_db_path
        if os.path.exists(self._tmp_path):
            os.remove(self._tmp_path)

    def test_auth_disabled_by_default(self):
        res = self.client.get("/api/auth/status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["data"]["auth_required"])

    def test_auth_token_enforcement(self):
        api.set_api_token("super-secret-token")

        # Without token -> 401
        res = self.client.get("/api/schedules")
        self.assertEqual(res.status_code, 401)
        self.assertTrue(res.get_json()["auth_required"])

        # Wrong token -> 401
        res = self.client.get("/api/schedules", headers={"X-API-Token": "wrong"})
        self.assertEqual(res.status_code, 401)

        # Valid X-API-Token header -> 200
        res = self.client.get("/api/schedules", headers={"X-API-Token": "super-secret-token"})
        self.assertEqual(res.status_code, 200)

        # Valid Authorization Bearer -> 200
        res = self.client.get(
            "/api/schedules",
            headers={"Authorization": "Bearer super-secret-token"},
        )
        self.assertEqual(res.status_code, 200)

        # Valid query param (used by SSE EventSource) -> 200
        res = self.client.get("/api/schedules?token=super-secret-token")
        self.assertEqual(res.status_code, 200)

        # /api/auth/status stays reachable without token
        res = self.client.get("/api/auth/status")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["data"]["auth_required"])
        self.assertFalse(res.get_json()["data"]["authenticated"])

    @patch("netwatch.utils.get_live_ips", return_value={"192.168.1.10"})
    @patch("netwatch.utils.get_default_gateway", return_value="192.168.1.1")
    def test_status_hosts_and_rename(self, _mock_gw, _mock_live):
        db.record_sighting("192.168.1.10", "aa:bb:cc:dd:ee:01", "", "Apple", "phone", "iOS")

        res = self.client.get("/api/status")
        self.assertEqual(res.status_code, 200)
        st = res.get_json()["data"]
        self.assertEqual(st["known_count"], 1)
        self.assertEqual(st["online_count"], 1)

        # Hosts includes suggested_name when unnamed
        res = self.client.get("/api/hosts")
        self.assertEqual(res.status_code, 200)
        hosts = res.get_json()["data"]
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["suggested_name"], "Apple iPhone")

        # Rename persists alias
        res = self.client.post("/api/rename", json={"mac": "aa:bb:cc:dd:ee:01", "name": "My iPhone"})
        self.assertEqual(res.status_code, 200)

        hosts = self.client.get("/api/hosts").get_json()["data"]
        self.assertEqual(hosts[0]["hostname"], "My iPhone")
        self.assertEqual(hosts[0]["custom_name"], "My iPhone")
        self.assertEqual(hosts[0]["suggested_name"], "")

    def test_schedule_validation(self):
        # Invalid time format
        res = self.client.post("/api/schedules", json={
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.25",
            "start_time": "25:00",
            "end_time": "07:00",
        })
        self.assertEqual(res.status_code, 400)

        # Identical start & end
        res = self.client.post("/api/schedules", json={
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.25",
            "start_time": "22:00",
            "end_time": "22:00",
        })
        self.assertEqual(res.status_code, 400)

        # Valid overnight schedule
        res = self.client.post("/api/schedules", json={
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.25",
            "label": "Kids Bedtime",
            "days": [0, 1, 2, 3, 4],
            "start_time": "22:00",
            "end_time": "07:00",
        })
        self.assertEqual(res.status_code, 200)
        sid = res.get_json()["data"]["id"]

        res = self.client.patch(f"/api/schedules/{sid}/toggle", json={"enabled": False})
        self.assertEqual(res.status_code, 200)

        res = self.client.delete(f"/api/schedules/{sid}")
        self.assertEqual(res.status_code, 200)

    def test_audit_persistence_and_history_endpoint(self):
        db.save_audit({
            "timestamp": "2026-11-21T12:00:00+00:00",
            "score": 88,
            "grade": "B",
            "status": "Good",
            "devices_audited": 4,
            "summary": {"critical": 0, "high": 1, "medium": 0, "low": 1},
            "findings": [],
        })
        # Cold cache should reload persisted report from SQLite
        audit._latest_audit = None
        res = self.client.get("/api/audit")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["data"]["score"], 88)

        hist = self.client.get("/api/audit/history").get_json()["data"]
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["grade"], "B")


if __name__ == "__main__":
    unittest.main()
