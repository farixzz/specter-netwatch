import unittest
from datetime import datetime

from netwatch.api import is_schedule_active


class TestSchedules(unittest.TestCase):
    def test_same_day_window(self):
        # Monday (weekday=0) 10:00 inside 09:00 -> 17:00
        mon_10 = datetime(2026, 11, 23, 10, 0)
        self.assertTrue(is_schedule_active([0, 1, 2, 3, 4], "09:00", "17:00", mon_10))

        # Exact start inclusive, exact end exclusive
        mon_09 = datetime(2026, 11, 23, 9, 0)
        mon_17 = datetime(2026, 11, 23, 17, 0)
        self.assertTrue(is_schedule_active([0], "09:00", "17:00", mon_09))
        self.assertFalse(is_schedule_active([0], "09:00", "17:00", mon_17))

        # Wrong day (Sunday weekday=6)
        sun_10 = datetime(2026, 11, 22, 10, 0)
        self.assertFalse(is_schedule_active([0, 1, 2, 3, 4], "09:00", "17:00", sun_10))

    def test_overnight_window_before_and_after_midnight(self):
        # Bedtime schedule: Mon-Fri (0..4), 22:00 -> 07:00
        weekdays = [0, 1, 2, 3, 4]

        # Friday 23:30 (weekday=4) -> active
        fri_2330 = datetime(2026, 11, 27, 23, 30)
        self.assertTrue(is_schedule_active(weekdays, "22:00", "07:00", fri_2330))

        # Saturday 02:00 (weekday=5, prev_day=4 Friday) -> still active!
        sat_0200 = datetime(2026, 11, 28, 2, 0)
        self.assertTrue(is_schedule_active(weekdays, "22:00", "07:00", sat_0200))

        # Saturday 07:00 -> ended
        sat_0700 = datetime(2026, 11, 28, 7, 0)
        self.assertFalse(is_schedule_active(weekdays, "22:00", "07:00", sat_0700))

        # Saturday 23:00 (weekday=5 not in weekdays) -> inactive
        sat_2300 = datetime(2026, 11, 28, 23, 0)
        self.assertFalse(is_schedule_active(weekdays, "22:00", "07:00", sat_2300))

        # Sunday 02:00 (weekday=6, prev_day=5 Saturday not in weekdays) -> inactive
        sun_0200 = datetime(2026, 11, 29, 2, 0)
        self.assertFalse(is_schedule_active(weekdays, "22:00", "07:00", sun_0200))

    def test_sunday_to_monday_rollover(self):
        # Sunday only (weekday=6), 23:00 -> 06:00
        mon_0100 = datetime(2026, 11, 23, 1, 0)  # Monday, prev_day = Sunday (6)
        self.assertTrue(is_schedule_active([6], "23:00", "06:00", mon_0100))

    def test_empty_or_identical_times(self):
        now = datetime(2026, 11, 23, 12, 0)
        self.assertFalse(is_schedule_active([], "09:00", "17:00", now))
        self.assertFalse(is_schedule_active([0, 1, 2], "12:00", "12:00", now))


if __name__ == "__main__":
    unittest.main()
