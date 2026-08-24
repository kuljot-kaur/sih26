import unittest
from parsers.ip_utils import is_private_ip, get_geolocation, extract_ip_from_received

class TestIPUtils(unittest.TestCase):
    def test_is_private_ip(self):
        self.assertTrue(is_private_ip("127.0.0.1"))
        self.assertTrue(is_private_ip("::1"))
        self.assertTrue(is_private_ip("10.0.0.1"))
        self.assertTrue(is_private_ip("192.168.1.100"))
        self.assertTrue(is_private_ip("172.16.0.1"))
        self.assertTrue(is_private_ip("172.31.255.255"))
        self.assertFalse(is_private_ip("8.8.8.8"))
        self.assertFalse(is_private_ip("185.159.1.1"))
        self.assertTrue(is_private_ip(""))

    def test_get_geolocation_private(self):
        geo = get_geolocation("192.168.1.1")
        self.assertEqual(geo["country"], "Internal")
        self.assertEqual(geo["city"], "Local Network")

    def test_get_geolocation_mock_db(self):
        geo = get_geolocation("8.8.8.8")
        self.assertEqual(geo["country"], "United States")
        self.assertEqual(geo["city"], "Mountain View")

    def test_get_geolocation_fallback(self):
        geo = get_geolocation("99.99.99.99")
        self.assertIn("country", geo)
        self.assertIn("city", geo)
        self.assertIn("latitude", geo)
        self.assertIn("longitude", geo)

    def test_extract_ip_from_received(self):
        header1 = "from mail.example.com ([192.168.1.1]) by mx.google.com"
        header2 = "from unknown (HELO badhost) (185.159.12.3) by mail.dest.com"
        header3 = "no ip here"
        
        self.assertEqual(extract_ip_from_received(header1), "192.168.1.1")
        self.assertEqual(extract_ip_from_received(header2), "185.159.12.3")
        self.assertEqual(extract_ip_from_received(header3), "")

if __name__ == "__main__":
    unittest.main()
