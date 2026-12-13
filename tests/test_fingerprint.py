import unittest

from netwatch import fingerprint as fp


class TestFingerprint(unittest.TestCase):
    def test_suggest_name_gateway(self):
        self.assertEqual(
            fp.suggest_name("TP-Link Technologies", fp.TYPE_ROUTER, "", is_gateway=True),
            "TP-Link Router",
        )
        self.assertEqual(
            fp.suggest_name("", fp.TYPE_UNKNOWN, "", is_gateway=True),
            "Wi-Fi Router",
        )

    def test_suggest_name_apple_variants(self):
        self.assertEqual(fp.suggest_name("Apple, Inc.", fp.TYPE_PHONE, "iOS"), "Apple iPhone")
        self.assertEqual(fp.suggest_name("Apple, Inc.", fp.TYPE_MAC, "macOS"), "Apple Mac")
        self.assertEqual(fp.suggest_name("Apple, Inc.", fp.TYPE_TABLET, "iPadOS"), "Apple iPad")
        self.assertEqual(fp.suggest_name("Apple, Inc.", fp.TYPE_TV, "tvOS"), "Apple TV")

    def test_suggest_name_other_vendors(self):
        self.assertEqual(fp.suggest_name("Samsung Electronics", fp.TYPE_TV, ""), "Samsung Smart TV")
        self.assertEqual(fp.suggest_name("Samsung Electronics", fp.TYPE_PHONE, "Android"), "Samsung Galaxy")
        self.assertEqual(fp.suggest_name("Xiaomi Communications", fp.TYPE_PHONE, "Android"), "Xiaomi Smartphone")
        self.assertEqual(fp.suggest_name("Sony Interactive", fp.TYPE_GAME, ""), "PlayStation")
        self.assertEqual(fp.suggest_name("Raspberry Pi Foundation", fp.TYPE_IOT, "Linux"), "Raspberry Pi")
        self.assertEqual(fp.suggest_name("HP Inc.", fp.TYPE_PRINTER, ""), "HP Printer")
        self.assertEqual(fp.suggest_name("", fp.TYPE_UNKNOWN, ""), "")

    def test_oui_and_hostname_scoring(self):
        self.assertIn(fp.TYPE_PHONE, fp._score_oui("Apple, Inc."))
        self.assertIn(fp.TYPE_ROUTER, fp._score_oui("TP-Link"))
        self.assertIn(fp.TYPE_MAC, fp._score_hostname("Johns-MacBook-Pro"))
        self.assertIn(fp.TYPE_PHONE, fp._score_hostname("Galaxy-S24"))


if __name__ == "__main__":
    unittest.main()
