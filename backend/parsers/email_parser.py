import mailparser
import re
import hashlib
import base64
from datetime import datetime
from typing import Dict, Any, List
from .ip_utils import get_geolocation, is_private_ip, extract_ip_from_received

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf",
    ".ps1", ".jar", ".iso", ".img", ".docm", ".xlsm", ".pptm", ".hta", ".dll", ".zip", ".rar"
}

EXECUTABLE_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".jar", ".dll", ".hta"}

def process_attachments(attachments_raw: list) -> List[Dict[str, Any]]:
    parsed_attachments = []
    for att in attachments_raw:
        filename = att.get("filename") or "unnamed_attachment"
        content_type = att.get("mail_content_type") or att.get("content-type") or "application/octet-stream"
        
        raw_data = b""
        payload = att.get("payload")
        if isinstance(payload, bytes):
            raw_data = payload
        elif isinstance(payload, str):
            try:
                raw_data = base64.b64decode(payload)
            except Exception:
                raw_data = payload.encode('utf-8', errors='ignore')
                
        size_bytes = len(raw_data) if raw_data else att.get("size", 0)
        md5_hash = hashlib.md5(raw_data).hexdigest() if raw_data else "d41d8cd98f00b204e9800998ecf8427e"
        sha256_hash = hashlib.sha256(raw_data).hexdigest() if raw_data else "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        
        ext = "." + filename.split(".")[-1].lower() if "." in filename else ""
        is_exec = ext in EXECUTABLE_EXTENSIONS
        is_suspicious = ext in SUSPICIOUS_EXTENSIONS or is_exec
        
        risk_desc = "Clean"
        if is_exec:
            risk_desc = f"High Risk: Executable/Script payload type ({ext})"
        elif is_suspicious:
            risk_desc = f"Medium Risk: Potentially dangerous container/macro format ({ext})"
            
        parsed_attachments.append({
            "filename": filename,
            "content_type": content_type,
            "size_bytes": size_bytes,
            "md5": md5_hash,
            "sha256": sha256_hash,
            "is_executable": is_exec,
            "is_suspicious": is_suspicious,
            "risk_description": risk_desc
        })
        
    return parsed_attachments

def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

TARGET_DOMAINS = ["paypal.com", "microsoft.com", "google.com", "apple.com", "acme-corp.com", "amazon.com"]

def check_typosquatting(domain: str) -> Dict[str, Any]:
    if not domain:
        return {"detected": False, "target_domain": "", "levenshtein_distance": 0}
        
    domain_lower = domain.lower()
    for target in TARGET_DOMAINS:
        if domain_lower == target:
            return {"detected": False, "target_domain": "", "levenshtein_distance": 0} # Exact match is not typosquatting
            
        dist = levenshtein_distance(domain_lower, target)
        if 1 <= dist <= 2: # Typosquatting threshold
            return {"detected": True, "target_domain": target, "levenshtein_distance": dist}
            
    return {"detected": False, "target_domain": "", "levenshtein_distance": 0}

def parse_eml(eml_content: str) -> Dict[str, Any]:
    """Parses raw EML content into structured data, focusing on routing and deception."""
    mail = mailparser.parse_from_string(eml_content)
    
    # Extract Hop Data from Received headers (bottom-up approach)
    received_headers = mail.headers.get("Received", [])
    if isinstance(received_headers, str):
        received_headers = [received_headers]
        
    hops = []
    hop_number = 1
    
    # Parse bottom-up (oldest to newest)
    for rh in reversed(received_headers):
        ip = extract_ip_from_received(rh)
        if ip:
            geo = get_geolocation(ip)
            internal = is_private_ip(ip)
            
            # Extract timestamp if possible
            timestamp_match = re.search(r";\s*(.*)$", rh)
            timestamp = timestamp_match.group(1).strip() if timestamp_match else datetime.utcnow().isoformat() + "Z"
            
            hops.append({
                "hop_number": hop_number,
                "ip_address": ip,
                "hostname": "unknown", # Usually parsed from the 'from' or 'by' part of Received
                "timestamp": timestamp,
                "geolocation": geo,
                "is_internal_relay": internal
            })
            hop_number += 1
            
    # Check for display name mismatch
    from_header = mail.headers.get("From", "")
    if isinstance(from_header, list):
        from_header = from_header[0] if from_header else ""
    if isinstance(from_header, tuple) and len(from_header) == 2:
        name, addr = from_header
        from_header = f'"{name}" <{addr}>' if name else addr
        
    display_name_mismatch = False
    sender_domain = ""
    if "<" in from_header and ">" in from_header:
        display_name = from_header.split("<")[0].strip()
        email_addr = from_header.split("<")[1].split(">")[0].strip()
        if "@" in email_addr:
            sender_domain = email_addr.split("@")[-1].strip()
        # Basic heuristic: if display name looks like an email but doesn't match the actual address
        if "@" in display_name and email_addr.lower() not in display_name.lower():
            display_name_mismatch = True
    elif "@" in from_header:
        sender_domain = from_header.split("@")[-1].strip()
            
    typosquatting = check_typosquatting(sender_domain)
            
    # Extract URLs from body
    urls = []
    if mail.text_plain:
        urls = re.findall(r"(https?://[^\s]+)", mail.text_plain[0])
    
    # Parse attachments
    attachments = process_attachments(mail.attachments)
    
    to_header = mail.headers.get("To", "")
    if isinstance(to_header, list):
        to_header_str = []
        for t in to_header:
            if isinstance(t, tuple) and len(t) == 2:
                name, addr = t
                to_header_str.append(f'"{name}" <{addr}>' if name else addr)
            else:
                to_header_str.append(str(t))
        to_header = ", ".join(to_header_str)
        
    return {
        "headers": {
            "from": from_header,
            "to": to_header,
            "subject": mail.headers.get("Subject", ""),
            "message_id": mail.headers.get("Message-ID", "")
        },
        "routing_hops": hops,
        "deception_indicators": {
            "spoofed_headers": False, # Basic placeholder
            "display_name_mismatch": display_name_mismatch,
            "domain_typosquatting": typosquatting,
            "suspicious_urls": urls
        },
        "attachments": attachments,
        "body_text": mail.text_plain[0] if mail.text_plain else ""
    }

