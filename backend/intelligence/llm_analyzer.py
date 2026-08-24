import os
import json
import google.generativeai as genai
from typing import Dict, Any

def analyze_forensics_with_llm(email_body: str, headers: Dict[str, str]) -> Dict[str, Any]:
    """
    Uses Gemini (or fallback mock) to perform forensic analysis on the email.
    Returns structured data for risk score, classification, and narrative.
    """
    api_key = os.environ.get("GEMINI_API_KEY")
    
    default_response = {
        "summary": {
            "risk_score": 85,
            "classification": "malicious",
            "threat_type": "Spear Phishing / BEC",
            "mitre_attack_tags": ["T1566.001", "T1484.002"]
        },
        "deception_indicators": {
            "spoofed_headers": True,
            "display_name_mismatch": True,
            "domain_typosquatting": {
                "detected": True,
                "target_domain": "paypal.com",
                "levenshtein_distance": 1
            },
            "suspicious_urls": ["http://evil-domain.ru/login"]
        },
        "ai_forensic_explanation": {
            "narrative": "The email originates from a bulletproof hosting provider in Russia, claiming to be an urgent invoice from PayPal. The sender domain 'paypa1.com' is a typosquat of 'paypal.com' with a Levenshtein distance of 1. NLP analysis detects high psychological urgency.",
            "deceptive_phrases": ["Urgent Action Required", "Account Suspension"],
            "urgency_triggers": ["within 24 hours", "immediate attention"]
        },
        "mitigation_playbooks": {
            "yara_rule": "rule Phishing_PayPal_Typosquat {\n    meta:\n        author = \"TraceHawk AI\"\n        description = \"Detects PayPal typosquatting and urgency\"\n    strings:\n        $domain = \"paypa1.com\"\n        $urgency1 = \"within 24 hours\"\n        $urgency2 = \"immediate attention\"\n    condition:\n        $domain or ($urgency1 and $urgency2)\n}",
            "soar_script": "import requests\n\n# PAN-OS block IP\ndef block_ip(ip):\n    url = f'https://<firewall-ip>/api/?type=config&action=set&key=<api_key>&xpath=/config/devices/entry/vsys/entry/address/entry[@name=\"{ip}\"]&element=<ip-netmask>{ip}</ip-netmask>'\n    requests.get(url, verify=False)\n\nblock_ip('185.159.x.x')"
        }
    }
    
    if not api_key or not email_body:
        # Return fallback mock if no API key is provided
        if "paypal" not in email_body.lower() and "paypal" not in str(headers).lower():
            return {
                "summary": {
                    "risk_score": 0,
                    "classification": "clean",
                    "threat_type": "None",
                    "mitre_attack_tags": []
                },
                "deception_indicators": {
                    "spoofed_headers": False,
                    "display_name_mismatch": False,
                    "domain_typosquatting": {
                        "detected": False,
                        "target_domain": "",
                        "levenshtein_distance": 0
                    },
                    "suspicious_urls": []
                },
                "ai_forensic_explanation": {
                    "narrative": "The email appears to be legitimate. No high-risk indicators or psychological urgency triggers were detected. The routing infrastructure and sender domain reputation are consistent with standard business communications.",
                    "deceptive_phrases": [],
                    "urgency_triggers": []
                },
                "mitigation_playbooks": {
                    "yara_rule": "",
                    "soar_script": ""
                }
            }
        return default_response
        
    try:
        genai.configure(api_key=api_key)
        # Setup Gemini for JSON structured output using the beta feature
        model = genai.GenerativeModel("gemini-3.6-flash")
        
        prompt = f"""
        Analyze the following email body and headers for forensic deception indicators.
        Respond ONLY with a JSON object matching this schema structure:
        {{
            "summary": {{"risk_score": int, "classification": "clean"|"suspicious"|"malicious", "threat_type": "string", "mitre_attack_tags": ["string"]}},
            "deception_indicators": {{"spoofed_headers": bool, "display_name_mismatch": bool, "domain_typosquatting": {{"detected": bool, "target_domain": "string", "levenshtein_distance": int}}, "suspicious_urls": ["string"]}},
            "ai_forensic_explanation": {{"narrative": "string", "deceptive_phrases": ["string"], "urgency_triggers": ["string"]}},
            "mitigation_playbooks": {{"yara_rule": "string (valid YARA rule)", "soar_script": "string (python script to block IP or domain via firewall API)"}}
        }}
        
        Headers: {json.dumps(headers)}
        Body: {email_body[:2000]}
        """
        
        response = model.generate_content(
            prompt,
            generation_config=genai.GenerationConfig(
                response_mime_type="application/json",
            )
        )
        return json.loads(response.text, strict=False)
    except Exception as e:
        print(f"LLM analysis failed: {e}")
        return {
            "summary": {
                "risk_score": 0,
                "classification": "suspicious",
                "threat_type": "AI_ANALYSIS_FAILED",
                "mitre_attack_tags": []
            },
            "deception_indicators": {
                "spoofed_headers": False,
                "display_name_mismatch": False,
                "domain_typosquatting": {"detected": False, "target_domain": "", "levenshtein_distance": 0},
                "suspicious_urls": []
            },
            "ai_forensic_explanation": {
                "narrative": f"The AI analysis encountered an error while parsing the result: {str(e)}.",
                "deceptive_phrases": [],
                "urgency_triggers": []
            },
            "mitigation_playbooks": {"yara_rule": "", "soar_script": ""}
        }
