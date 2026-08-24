import unittest
from intelligence.llm_analyzer import analyze_forensics_with_llm

class TestLLMAnalyzer(unittest.TestCase):
    def test_fallback_mock_without_api_key(self):
        # Ensure fallback returns proper structure when GEMINI_API_KEY is not set or empty
        res = analyze_forensics_with_llm("Suspicious email text", {"from": "test@test.com"})
        self.assertIn("summary", res)
        self.assertIn("risk_score", res["summary"])
        self.assertIn("classification", res["summary"])
        self.assertIn("deception_indicators", res)
        self.assertIn("ai_forensic_explanation", res)
        self.assertIn("mitigation_playbooks", res)
        self.assertIn("yara_rule", res["mitigation_playbooks"])
        self.assertIn("soar_script", res["mitigation_playbooks"])

if __name__ == "__main__":
    unittest.main()
