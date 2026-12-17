import os
import tempfile
import unittest

from netwatch import db


class TestDB(unittest.TestCase):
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

    def test_sighting_alias_and_case_insensitivity(self):
        db.record_sighting("192.168.1.10", "AA:BB:CC:DD:EE:FF", "iphone-orig", "Apple", "phone", "iOS")
        rows = db.known_devices()
        self.assertEqual(len(rows), 1)
        mac, ip, host, vendor, last_seen, dtype, os_hint = rows[0]
        self.assertEqual(mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(ip, "192.168.1.10")
        self.assertEqual(host, "iphone-orig")
        self.assertEqual(dtype, "phone")
        self.assertEqual(os_hint, "iOS")

        # Alias overrides resolved hostname regardless of MAC casing
        db.set_alias("AA:BB:CC:DD:EE:FF", "Mom's iPhone")
        self.assertEqual(db.get_alias("aa:bb:cc:dd:ee:ff"), "Mom's iPhone")
        self.assertEqual(db.get_aliases(), {"aa:bb:cc:dd:ee:ff": "Mom's iPhone"})

        rows = db.known_devices()
        self.assertEqual(rows[0][2], "Mom's iPhone")

        # Clearing alias reverts to resolved hostname
        db.set_alias("aa:bb:cc:dd:ee:ff", "")
        self.assertIsNone(db.get_alias("aa:bb:cc:dd:ee:ff"))
        self.assertEqual(db.known_devices()[0][2], "iphone-orig")

    def test_update_fingerprint_and_hostname(self):
        db.record_sighting("192.168.1.20", "11:22:33:44:55:66", "", "Samsung")
        db.update_fingerprint("11:22:33:44:55:66", "tv", "Tizen")
        db.update_hostname("11:22:33:44:55:66", "Living-Room-TV")

        row = db.known_devices()[0]
        self.assertEqual(row[2], "Living-Room-TV")
        self.assertEqual(row[5], "tv")
        self.assertEqual(row[6], "Tizen")

    def test_schedules_crud(self):
        sid = db.create_schedule("aa:bb:cc:00:00:01", "192.168.1.50", "Bedtime", "[0,1,2,3,4]", "22:00", "07:00")
        items = db.list_schedules()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], sid)
        self.assertEqual(items[0]["enabled"], 1)

        db.toggle_schedule(sid, False)
        self.assertEqual(db.list_schedules()[0]["enabled"], 0)

        db.delete_schedule(sid)
        self.assertEqual(db.list_schedules(), [])

    def test_audit_persistence(self):
        self.assertIsNone(db.get_latest_audit_record())
        self.assertEqual(db.list_audits(), [])

        report1 = {
            "timestamp": "2026-11-21T10:00:00+00:00",
            "score": 75,
            "grade": "C",
            "status": "Fair",
            "devices_audited": 5,
            "summary": {"critical": 1, "high": 1, "medium": 0, "low": 0},
            "findings": [{"severity": "critical", "title": "Telnet Open", "device_ip": "192.168.1.1"}],
        }
        report2 = {
            "timestamp": "2026-11-21T11:00:00+00:00",
            "score": 95,
            "grade": "A",
            "status": "Secure",
            "devices_audited": 5,
            "summary": {"critical": 0, "high": 0, "medium": 1, "low": 0},
            "findings": [],
        }

        db.save_audit(report1)
        db.save_audit(report2)

        latest = db.get_latest_audit_record()
        self.assertIsNotNone(latest)
        self.assertEqual(latest["score"], 95)
        self.assertEqual(latest["grade"], "A")

        history = db.list_audits(limit=10)
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["score"], 95)
        self.assertEqual(history[1]["score"], 75)

    def test_preserves_non_empty_hostname_and_fingerprint(self):
        db.record_sighting("192.168.1.33", "aa:bb:cc:11:22:33", "pixel-8-pro", "Google", "phone", "Android")
        # Subsequent quick sweep with empty hostname/type should NOT wipe resolved metadata
        db.record_sighting("192.168.1.34", "aa:bb:cc:11:22:33", "", "", "", "")

        rows = db.known_devices()
        self.assertEqual(len(rows), 1)
        mac, ip, host, vendor, _last_seen, dtype, os_hint = rows[0]
        self.assertEqual(mac, "aa:bb:cc:11:22:33")
        self.assertEqual(ip, "192.168.1.34")
        self.assertEqual(host, "pixel-8-pro")
        self.assertEqual(vendor, "Google")
        self.assertEqual(dtype, "phone")
        self.assertEqual(os_hint, "Android")


if __name__ == "__main__":
    unittest.main()
