import unittest
import io
from fastapi.testclient import TestClient
from main import app

class TestAPI(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_root_endpoint(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("message", response.json())

    def test_analyze_eml_endpoint_success(self):
        eml_bytes = b"""From: "PayPal Security <alert@paypa1.com>" <alert@paypa1.com>
To: target@company.com
Subject: Account Verification Required
Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail

Dear Customer,
Please verify your credentials at http://paypa1-verify-login.com
"""
        files = {"file": ("test_sample.eml", io.BytesIO(eml_bytes), "message/rfc822")}
        response = self.client.post("/api/analyze", files=files)
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("summary", data)
        self.assertIn("routing_hops", data)
        self.assertIn("authenticity_checks", data)
        self.assertIn("deception_indicators", data)
        self.assertIn("ai_forensic_explanation", data)
        self.assertIn("mitigation_playbooks", data)

    def test_analyze_unsupported_file_extension(self):
        files = {"file": ("malicious.exe", io.BytesIO(b"binary data"), "application/octet-stream")}
        response = self.client.post("/api/analyze", files=files)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Only .eml or .txt files are supported", response.json()["detail"])

if __name__ == "__main__":
    unittest.main()
