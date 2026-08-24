from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import json
from dotenv import load_dotenv

load_dotenv(override=True)
from parsers.email_parser import parse_eml
from intelligence.dns_checks import parse_authentication_results
from intelligence.llm_analyzer import analyze_forensics_with_llm

app = FastAPI(title="Email Forensic Dossier API", version="1.0.0")

# Enable CORS for Next.js frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # For hackathon demo, allow all
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {"message": "Email Forensic Dossier API is running"}

@app.post("/api/analyze")
async def analyze_email(file: UploadFile = File(...)):
    if not file.filename.endswith(('.eml', '.txt')):
        raise HTTPException(status_code=400, detail="Only .eml or .txt files are supported")
        
    try:
        content = await file.read()
        eml_text = content.decode("utf-8", errors="ignore")
        
        # 1. Parse EML and extract routing / basic indicators
        parsed_data = parse_eml(eml_text)
        
        # 2. DNS / Authentication checks (mocked for demo via header extraction)
        # We would typically parse 'Authentication-Results' header
        # but for demonstration we'll just check if it exists in the raw text or fallback
        auth_results_header = ""
        # Very basic extraction just for demo:
        for line in eml_text.split('\n'):
            if line.lower().startswith('authentication-results:'):
                auth_results_header = line.split(':', 1)[1].strip()
                break
                
        # Extract domain for live DNS lookup
        domain = None
        from_header = parsed_data.get("headers", {}).get("from", "")
        if "@" in from_header:
            domain_part = from_header.split("@")[-1].strip(">").strip()
            if domain_part:
                domain = domain_part
                
        auth_checks = parse_authentication_results(auth_results_header, domain)
        
        # 3. LLM Forensic Analysis
        llm_analysis = analyze_forensics_with_llm(parsed_data["body_text"], parsed_data["headers"])
        
        # 4. Construct Final JSON matching email_forensic_schema.json
        final_dossier = {
            "headers": parsed_data.get("headers", {}),
            "summary": llm_analysis.get("summary", {}),
            "routing_hops": parsed_data["routing_hops"],
            "authenticity_checks": auth_checks,
            "deception_indicators": {
                # Merge parser indicators and LLM deeper indicators
                "spoofed_headers": llm_analysis.get("deception_indicators", {}).get("spoofed_headers", False),
                "display_name_mismatch": parsed_data["deception_indicators"]["display_name_mismatch"],
                "domain_typosquatting": parsed_data["deception_indicators"]["domain_typosquatting"],
                "suspicious_urls": list(set(parsed_data["deception_indicators"]["suspicious_urls"] + llm_analysis.get("deception_indicators", {}).get("suspicious_urls", [])))
            },
            "attachments": parsed_data.get("attachments", []),
            "ai_forensic_explanation": llm_analysis.get("ai_forensic_explanation", {}),
            "mitigation_playbooks": llm_analysis.get("mitigation_playbooks", {})
        }
        
        return final_dossier
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
