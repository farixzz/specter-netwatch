import json
import os
import shutil
import tempfile
import time
import unittest

from netwatch import blocker


class TestBlockerState(unittest.TestCase):
    def setUp(self):
        self._orig_dir = blocker._STATE_DIR
        self._tmp_dir = tempfile.mkdtemp(prefix="netwatch_blocks_test_")
        blocker._STATE_DIR = self._tmp_dir

    def tearDown(self):
        blocker._STATE_DIR = self._orig_dir
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def test_record_router_block_and_stop(self):
        mac = "AA:BB:CC:DD:EE:01"
        blocker.record_router_block("192.168.1.50", mac)
        self.assertTrue(blocker.is_blocked(mac))

        active = blocker.list_active_blocks()
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["method"], "router")
        self.assertEqual(active[0]["target_mac"], "aa:bb:cc:dd:ee:01")

        self.assertTrue(blocker.stop_block(mac))
        self.assertFalse(blocker.is_blocked(mac))
        self.assertEqual(blocker.list_active_blocks(), [])

    def test_prunes_expired_timed_pause_and_dead_pid(self):
        expired_mac = "aa:bb:cc:dd:ee:02"
        with open(blocker._pid_file(expired_mac), "w") as f:
            json.dump(
                {
                    "pid": os.getpid(),
                    "target_ip": "192.168.1.51",
                    "target_mac": expired_mac,
                    "gateway_ip": "192.168.1.1",
                    "started": time.time() - 120.0,
                    "duration": 10.0,
                },
                f,
            )

        dead_mac = "aa:bb:cc:dd:ee:03"
        with open(blocker._pid_file(dead_mac), "w") as f:
            json.dump(
                {
                    "pid": 99999999,
                    "target_ip": "192.168.1.52",
                    "target_mac": dead_mac,
                    "gateway_ip": "192.168.1.1",
                    "started": time.time(),
                    "duration": None,
                },
                f,
            )

        self.assertFalse(blocker.is_blocked(expired_mac))
        self.assertEqual(blocker.list_active_blocks(), [])
        self.assertFalse(os.path.exists(blocker._pid_file(expired_mac)))
        self.assertFalse(os.path.exists(blocker._pid_file(dead_mac)))


if __name__ == "__main__":
    unittest.main()
