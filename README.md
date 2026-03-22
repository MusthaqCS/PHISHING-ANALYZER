# Phishing Email Analyzer

**Author:** Musthaq Rasooldeen  
**Degree:** BSc (Hons) Cybersecurity — Wrexham Glyndwr University  

## Overview
A Python-based phishing email analysis tool that parses raw .eml files,
extracts headers, URLs and attachments, checks SPF/DKIM/DMARC authentication,
runs 6 detection rules, classifies emails as Clean/Suspicious/Malicious,
and generates a professional HTML analyst report.

## Results from Real Phishing Emails
- 🔴 Malicious  : Detected fake Microsoft emails with Reply-To mismatch
- 🟡 Suspicious : Detected DMARC failures and domain spoofing
- 🟢 Clean      : Correctly identified legitimate emails

## Detection Rules
1. Sender domain check — malicious domain list
2. Reply-To mismatch — common phishing technique
3. SPF / DKIM / DMARC authentication checks
4. URL analysis — malicious domain and redirect detection
5. Phishing keyword scanning
6. Dangerous attachment detection

## How to Run
```bash
# Add .eml files to samples/ folder
python3 main.py
```

## Project Structure
```
phishing_analyzer/
├── main.py              # Entry point
├── config.py            # Configuration and rules
├── email_parser.py      # .eml parsing module
├── verdict_engine.py    # 6 detection rules
├── report_generator.py  # HTML report generation
└── samples/             # .eml files to analyze
```

## Tools & Technologies
- Python 3
- email library (RFC 2822 parsing)
- regex (URL and IP extraction)
- SPF / DKIM / DMARC analysis
- HTML/CSS report generation
