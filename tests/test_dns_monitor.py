import unittest
from unittest.mock import patch

from netwatch import dns_monitor


class TestDnsTracker(unittest.TestCase):
    def test_classify_domain_categories(self):
        self.assertEqual(dns_monitor.classify_domain("stats.doubleclick.net")[0], "tracker")
        self.assertEqual(dns_monitor.classify_domain("telemetry.xiaomi.com")[0], "tracker")
        self.assertEqual(dns_monitor.classify_domain("evil-c2.duckdns.org")[0], "suspicious")
        self.assertEqual(dns_monitor.classify_domain("beacon.malicious.xyz")[0], "suspicious")
        self.assertEqual(dns_monitor.classify_domain("a8f92k49d0s8f7a6g5h4j3k2l1928374.example.com")[0], "suspicious")
        self.assertEqual(dns_monitor.classify_domain("api.github.com")[0], "cloud")
        self.assertEqual(dns_monitor.classify_domain("example.org")[0], "normal")

    def test_record_query_aggregation_and_reset(self):
        tracker = dns_monitor.DnsTracker()
        meta = {"192.168.1.10": {"hostname": "Smart-TV", "device_type": "tv"}}

        # PTR reverse lookups should be ignored
        self.assertIsNone(tracker.record_query("192.168.1.10", "1.1.168.192.in-addr.arpa", "PTR"))

        ev1 = tracker.record_query("192.168.1.10", "ads.doubleclick.net.", "A", device_meta=meta)
        ev2 = tracker.record_query("192.168.1.10", "ads.doubleclick.net", "AAAA", device_meta=meta)
        ev3 = tracker.record_query("192.168.1.20", "secret-box.duckdns.org", "A")

        self.assertEqual(ev1["category"], "tracker")
        self.assertEqual(ev1["hostname"], "Smart-TV")
        self.assertEqual(ev2["domain"], "ads.doubleclick.net")
        self.assertEqual(ev3["category"], "suspicious")

        snap = tracker.snapshot()
        self.assertEqual(snap["counts"]["total"], 3)
        self.assertEqual(snap["counts"]["tracker"], 2)
        self.assertEqual(snap["counts"]["suspicious"], 1)
        self.assertEqual(snap["unique_domains"], 2)
        self.assertEqual(snap["top_domains"][0]["domain"], "ads.doubleclick.net")
        self.assertEqual(snap["top_domains"][0]["count"], 2)

        tracker.reset()
        snap2 = tracker.snapshot()
        self.assertEqual(snap2["counts"]["total"], 0)
        self.assertEqual(snap2["unique_domains"], 0)


if __name__ == "__main__":
    unittest.main()
