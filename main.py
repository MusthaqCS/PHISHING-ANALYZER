import os, sys, glob
from email_parser     import parse_eml
from verdict_engine   import analyze
from report_generator import generate_html_report
from config           import REPORT_OUTPUT

BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║            Phishing Email Analyzer  v1.0                      ║
║                 by Musthaq Rasooldeen                         ║
║          BSc Cybersecurity — Wrexham Glyndwr University       ║
╚═══════════════════════════════════════════════════════════════╝"""

ICON = {"Malicious":"🔴","Suspicious":"🟡","Clean":"🟢"}

def main():
    print(BANNER)
    eml_files = sorted(glob.glob("samples/*.eml"))
    if not eml_files:
        print("\n  [!] No .eml files found in samples/\n")
        return

    print(f"\n[1/3] Found {len(eml_files)} email(s)...")
    results = []
    print("\n[2/3] Analyzing...\n")

    for path in eml_files:
        fname  = os.path.basename(path)
        parsed = parse_eml(path)
        result = analyze(parsed)
        results.append(result)
        icon   = ICON.get(result["verdict"],"⚪")
        print(f"  {icon}  {result['verdict']:<12} Score:{result['score']:>3}/100  {fname}")
        print(f"       From   : {parsed.get('from','')[:60]}")
        print(f"       Subject: {parsed.get('subject','')[:60]}")
        if result["findings"]:
            for f in result["findings"][:3]:
                print(f"       ⚠  {f}")
        print()

    counts = {"Malicious":0,"Suspicious":0,"Clean":0}
    for r in results:
        v = r["verdict"]
        if v in counts: counts[v] += 1

    print(f"  {'═'*50}")
    print(f"  SUMMARY — {len(results)} emails analyzed")
    print(f"  🔴 Malicious : {counts['Malicious']}")
    print(f"  🟡 Suspicious: {counts['Suspicious']}")
    print(f"  🟢 Clean     : {counts['Clean']}")
    print(f"  {'═'*50}")

    print(f"\n[3/3] Generating report...")
    generate_html_report(results, REPORT_OUTPUT)
    print(f"\n  ✓ Done! Open: {os.path.abspath(REPORT_OUTPUT)}\n")

if __name__ == "__main__":
    main()
