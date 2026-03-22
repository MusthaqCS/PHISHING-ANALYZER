from config import MALICIOUS_IPS, MALICIOUS_DOMAINS, PHISHING_KEYWORDS, TRUSTED_DOMAINS

def check_sender(parsed):
    findings, score = [], 0
    sender   = parsed.get("from", "").lower()
    reply_to = parsed.get("reply_to", "").lower()

    for domain in MALICIOUS_DOMAINS:
        if domain in sender:
            findings.append(f"Malicious sender domain: {domain}")
            score += 40

    if reply_to and reply_to not in sender and reply_to != "none":
        findings.append(f"Reply-To mismatch — sender: {sender[:40]} | reply-to: {reply_to[:40]}")
        score += 20

    for trusted in TRUSTED_DOMAINS:
        if trusted in sender:
            findings.append(f"Sender domain is trusted: {trusted}")
            score -= 15
    return findings, score

def check_auth(parsed):
    findings, score = [], 0
    spf   = parsed.get("spf",  "unknown")
    dkim  = parsed.get("dkim", "unknown")
    dmarc = parsed.get("dmarc","unknown")

    if spf   == "fail": findings.append("SPF check FAILED — sender not authorised"); score += 25
    if dkim  == "fail": findings.append("DKIM signature FAILED — email may be forged"); score += 25
    if dmarc == "fail": findings.append("DMARC check FAILED — domain alignment issue"); score += 20
    if spf   == "pass": findings.append("SPF check passed"); score -= 10
    if dkim  == "pass": findings.append("DKIM signature verified"); score -= 10
    return findings, score

def check_urls(parsed):
    findings, score = [], 0
    for url in parsed.get("urls", []):
        for bad in MALICIOUS_DOMAINS:
            if bad in url:
                findings.append(f"Malicious URL: {url[:80]}")
                score += 35
        if "redirect=" in url.lower() or "url=" in url.lower():
            findings.append(f"Suspicious redirect in URL: {url[:80]}")
            score += 15
    return findings, score

def check_sender_ip(parsed):
    findings, score = [], 0
    ip = parsed.get("sender_ip")
    if ip and ip in MALICIOUS_IPS:
        findings.append(f"Email from known malicious IP: {ip}")
        score += 45
    return findings, score

def check_keywords(parsed):
    findings, score = [], 0
    text = (parsed.get("subject","") + " " + parsed.get("body_text","")).lower()
    hits = [kw for kw in PHISHING_KEYWORDS if kw in text]
    if hits:
        findings.append(f"Phishing keywords found: {', '.join(hits[:5])}")
        score += min(len(hits) * 8, 30)
    return findings, score

def check_attachments(parsed):
    findings, score = [], 0
    DANGEROUS = [".exe",".js",".vbs",".bat",".ps1",".iso",".macro"]
    for att in parsed.get("attachments", []):
        for ext in DANGEROUS:
            if att["filename"].lower().endswith(ext):
                findings.append(f"Dangerous attachment: {att['filename']}")
                score += 30
    return findings, score

def get_verdict(score):
    if score >= 60: return "Malicious",  "#ef4444"
    if score >= 25: return "Suspicious", "#eab308"
    return "Clean", "#22c55e"

def analyze(parsed):
    all_findings, total_score = [], 0
    check_results = {}
    for name, fn in [
        ("Sender Analysis",  check_sender),
        ("Auth Checks",      check_auth),
        ("URL Analysis",     check_urls),
        ("Sender IP",        check_sender_ip),
        ("Keyword Analysis", check_keywords),
        ("Attachments",      check_attachments),
    ]:
        findings, score = fn(parsed)
        all_findings.extend(findings)
        total_score += score
        check_results[name] = {"findings": findings, "score": score}

    total_score = max(0, min(total_score, 100))
    verdict, color = get_verdict(total_score)
    return {
        "verdict": verdict, "verdict_color": color,
        "score": total_score, "findings": all_findings,
        "check_results": check_results, "parsed": parsed,
    }
