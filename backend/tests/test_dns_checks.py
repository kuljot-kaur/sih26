import unittest
from intelligence.dns_checks import parse_authentication_results

class TestDNSChecks(unittest.TestCase):
    def test_empty_header(self):
        res = parse_authentication_results("")
        self.assertEqual(res, {"spf": "none", "dkim": "none", "dmarc": "none"})

    def test_parse_spf_pass(self):
        header = "mx.google.com; spf=pass (google.com: domain of user@example.com designates 1.2.3.4 as permitted sender)"
        res = parse_authentication_results(header)
        self.assertEqual(res["spf"], "pass")

    def test_parse_dkim_fail(self):
        header = "mx.google.com; dkim=fail header.i=@example.com"
        res = parse_authentication_results(header)
        self.assertEqual(res["dkim"], "fail")

    def test_parse_dmarc_pass(self):
        header = "mx.google.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com"
        res = parse_authentication_results(header)
        self.assertEqual(res["dmarc"], "pass")

if __name__ == "__main__":
    unittest.main()
