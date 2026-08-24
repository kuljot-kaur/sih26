import unittest
from parsers.email_parser import parse_eml

SAMPLE_EML = """From: "PayPal Support <security@paypa1.com>" <security@paypa1.com>
To: target@company.com
Subject: URGENT: Account Suspension Notice
Message-ID: <12345@paypa1.com>
Received: from mail.paypa1.com ([185.159.12.3]) by mx.google.com with ESMTPS; Mon, 24 Aug 2026 12:00:00 -0000
Received: from internal.router ([192.168.1.1]) by mail.paypa1.com; Mon, 24 Aug 2026 11:59:00 -0000

Dear User,
Your account is locked. Please visit http://paypa1-verify-now.com to fix this.
"""

class TestEmailParser(unittest.TestCase):
    def test_parse_eml_basic(self):
        res = parse_eml(SAMPLE_EML)
        self.assertIn("headers", res)
        self.assertIn("routing_hops", res)
        self.assertIn("deception_indicators", res)
        self.assertIn("body_text", res)

    def test_routing_hops_extracted(self):
        res = parse_eml(SAMPLE_EML)
        hops = res["routing_hops"]
        self.assertGreaterEqual(len(hops), 1)
        # Hop numbers should increment from 1
        self.assertEqual(hops[0]["hop_number"], 1)

    def test_url_extraction(self):
        res = parse_eml(SAMPLE_EML)
        urls = res["deception_indicators"]["suspicious_urls"]
        self.assertIn("http://paypa1-verify-now.com", urls)

    def test_attachment_extraction(self):
        res = parse_eml(SAMPLE_EML)
        self.assertIn("attachments", res)
        # Verify process_attachments helper
        from parsers.email_parser import process_attachments
        raw_att = [{
            "filename": "invoice_urgent.exe",
            "mail_content_type": "application/x-msdownload",
            "payload": "TVqQAAMAAAAEAAAA", # MZ header base64 sample
        }]
        parsed = process_attachments(raw_att)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["filename"], "invoice_urgent.exe")
        self.assertTrue(parsed[0]["is_executable"])
        self.assertTrue(parsed[0]["is_suspicious"])
        self.assertIsNotNone(parsed[0]["sha256"])

if __name__ == "__main__":
    unittest.main()
