import re
import authres
import dns.resolver
from typing import Dict, Optional

def _check_live_spf(domain: str) -> str:
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for rdata in answers:
            txt_record = rdata.to_text().strip('"')
            if txt_record.startswith('v=spf1'):
                return "pass" # For simplicity, if record exists we say pass/found
    except Exception:
        pass
    return "none"

def _check_live_dmarc(domain: str) -> str:
    try:
        answers = dns.resolver.resolve(f'_dmarc.{domain}', 'TXT')
        for rdata in answers:
            txt_record = rdata.to_text().strip('"')
            if txt_record.startswith('v=DMARC1'):
                return "pass"
    except Exception:
        pass
    return "none"

def parse_authentication_results(auth_results_header: str, domain: Optional[str] = None) -> Dict[str, str]:
    """
    Parses the Authentication-Results header to extract SPF, DKIM, and DMARC results.
    If the header is missing, defaults to 'none', and optionally falls back to live DNS checks.
    """
    results = {
        "spf": "none",
        "dkim": "none",
        "dmarc": "none"
    }
    
    if auth_results_header and auth_results_header.strip():
        header_str = auth_results_header.strip()
        if not header_str.lower().startswith("authentication-results:"):
            header_str = "Authentication-Results: " + header_str

        try:
            # Parse the header using authres
            parsed = authres.AuthenticationResultsHeader.parse(header_str)
            
            for res in parsed.results:
                if isinstance(res, authres.SPFAuthenticationResult):
                    results["spf"] = str(res.result).lower()
                elif isinstance(res, authres.DKIMAuthenticationResult):
                    results["dkim"] = str(res.result).lower()
                elif isinstance(res, authres.DMARCAuthenticationResult):
                    results["dmarc"] = str(res.result).lower()
                    
        except Exception:
            # Fallback regex parsing if authres strict RFC parser fails
            spf_match = re.search(r"spf\s*=\s*([a-z]+)", auth_results_header, re.IGNORECASE)
            if spf_match:
                results["spf"] = spf_match.group(1).lower()
                
            dkim_match = re.search(r"dkim\s*=\s*([a-z]+)", auth_results_header, re.IGNORECASE)
            if dkim_match:
                results["dkim"] = dkim_match.group(1).lower()
                
            dmarc_match = re.search(r"dmarc\s*=\s*([a-z]+)", auth_results_header, re.IGNORECASE)
            if dmarc_match:
                results["dmarc"] = dmarc_match.group(1).lower()

    # Active DNS Fallback for empty or 'none' results
    if domain:
        if results["spf"] == "none":
            results["spf"] = _check_live_spf(domain)
        if results["dmarc"] == "none":
            results["dmarc"] = _check_live_dmarc(domain)

    return results

