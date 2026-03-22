import email
import re
from email import policy
from urllib.parse import urlparse

def extract_urls(text):
    pattern = r'https?://[^\s\'"<>]+'
    return list(set(re.findall(pattern, text or "")))

def get_domain(url):
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
        return domain
    except:
        return ""

def extract_sender_ip(received_headers):
    if not received_headers:
        return None
    if isinstance(received_headers, str):
        received_headers = [received_headers]
    for header in received_headers:
        match = re.search(r'\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)', header)
        if match:
            ip = match.group(1)
            if not ip.startswith(('10.', '192.168.', '172.')):
                return ip
    return None

def parse_eml(filepath):
    result = {
        "filepath": filepath,
        "from": "", "to": "", "subject": "",
        "date": "", "reply_to": "", "return_path": "",
        "sender_ip": None, "mailer": "",
        "spf": "", "dkim": "", "dmarc": "",
        "urls": [], "domains": [],
        "attachments": [], "body_text": "",
    }
    try:
        with open(filepath, "rb") as f:
            msg = email.message_from_bytes(f.read(), policy=policy.compat32)
    except FileNotFoundError:
        print(f"  [!] File not found: {filepath}")
        return result

    result["from"]        = str(msg.get("From", ""))
    result["to"]          = str(msg.get("To", ""))
    result["subject"]     = str(msg.get("Subject", ""))
    result["date"]        = str(msg.get("Date", ""))
    result["reply_to"]    = str(msg.get("Reply-To", ""))
    result["return_path"] = str(msg.get("Return-Path", ""))
    result["mailer"]      = str(msg.get("X-Mailer", ""))

    # Extract SPF/DKIM/DMARC
    auth_results = str(msg.get("Authentication-Results", ""))
    result["spf"]  = "pass" if "spf=pass"  in auth_results.lower() else "fail" if "spf=fail"  in auth_results.lower() else "unknown"
    result["dkim"] = "pass" if "dkim=pass" in auth_results.lower() else "fail" if "dkim=fail" in auth_results.lower() else "unknown"
    result["dmarc"]= "pass" if "dmarc=pass"in auth_results.lower() else "fail" if "dmarc=fail"in auth_results.lower() else "unknown"

    # Extract sender IP from Received headers
    received = msg.get_all("Received", [])
    result["sender_ip"] = extract_sender_ip([str(r) for r in received])

    # Walk MIME parts
    all_urls = []
    for part in msg.walk():
        content_type = part.get_content_type()
        disposition  = str(part.get("Content-Disposition", ""))

        if "attachment" in disposition:
            filename = part.get_filename() or "unknown"
            payload  = part.get_payload(decode=True) or b""
            result["attachments"].append({
                "filename": filename,
                "type": content_type,
                "size_bytes": len(payload),
            })
            continue

        if content_type in ("text/plain", "text/html"):
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    body = payload.decode("utf-8", errors="replace")
                    result["body_text"] += body
                    all_urls.extend(extract_urls(body))
            except:
                pass

    result["urls"]    = list(set(all_urls))
    result["domains"] = list(set(get_domain(u) for u in result["urls"] if get_domain(u)))
    return result
