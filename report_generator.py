from datetime import datetime
from config import ANALYST_NAME, ORGANISATION

def generate_html_report(results, output_path):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    counts = {"Malicious":0,"Suspicious":0,"Clean":0}
    for r in results:
        v = r.get("verdict","Clean")
        if v in counts: counts[v] += 1

    cards = ""
    for i, r in enumerate(results, 1):
        p       = r["parsed"]
        verdict = r["verdict"]
        score   = r["score"]
        color   = r["verdict_color"]
        fname   = p["filepath"].split("/")[-1]

        findings_html = "".join(
            f'<div style="padding:6px 0;border-bottom:1px solid #1e293b;font-size:13px;color:#cbd5e1">⚠ {f}</div>'
            for f in r["findings"]
        ) or '<div style="color:#64748b;font-size:13px">No findings</div>'

        url_html = "".join(
            f'<div style="padding:3px 0"><code style="color:#7dd3fc;font-size:11px;word-break:break-all">{u}</code></div>'
            for u in p.get("urls",[])[:10]
        ) or '<div style="color:#64748b;font-size:12px">No URLs found</div>'

        spf_color  = "#22c55e" if p.get("spf")=="pass"  else "#ef4444" if p.get("spf")=="fail"  else "#94a3b8"
        dkim_color = "#22c55e" if p.get("dkim")=="pass" else "#ef4444" if p.get("dkim")=="fail" else "#94a3b8"
        dmarc_color= "#22c55e" if p.get("dmarc")=="pass"else "#ef4444" if p.get("dmarc")=="fail"else "#94a3b8"

        cards += f"""
        <div style="background:#0f172a;border-radius:12px;padding:24px;margin-bottom:24px;border-left:4px solid {color}">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:20px">
            <div>
              <div style="font-size:16px;font-weight:700;color:#e2e8f0">📧 {fname}</div>
              <div style="font-size:13px;color:#94a3b8;margin-top:4px">{p.get('subject','(no subject)')[:80]}</div>
              <div style="font-size:12px;color:#64748b;margin-top:2px">From: {p.get('from','')[:60]}</div>
            </div>
            <div style="text-align:right">
              <div style="background:{color};color:#fff;padding:6px 18px;border-radius:20px;font-weight:800;font-size:14px">{verdict}</div>
              <div style="color:#94a3b8;font-size:12px;margin-top:4px">Risk Score: {score}/100</div>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;margin-bottom:16px">
            <div style="background:#1e293b;border-radius:8px;padding:12px">
              <div style="font-size:11px;color:#475569;text-transform:uppercase;margin-bottom:8px">Email Auth</div>
              <div style="font-size:12px">SPF: <span style="color:{spf_color};font-weight:700">{p.get('spf','?').upper()}</span></div>
              <div style="font-size:12px">DKIM: <span style="color:{dkim_color};font-weight:700">{p.get('dkim','?').upper()}</span></div>
              <div style="font-size:12px">DMARC: <span style="color:{dmarc_color};font-weight:700">{p.get('dmarc','?').upper()}</span></div>
            </div>
            <div style="background:#1e293b;border-radius:8px;padding:12px">
              <div style="font-size:11px;color:#475569;text-transform:uppercase;margin-bottom:8px">Headers</div>
              <div style="font-size:12px;color:#94a3b8">IP: <span style="color:#f87171">{p.get('sender_ip','Unknown')}</span></div>
              <div style="font-size:12px;color:#94a3b8">Reply-To: <span style="color:#fbbf24">{p.get('reply_to','—')[:30]}</span></div>
              <div style="font-size:12px;color:#94a3b8">URLs: <span style="color:#e2e8f0">{len(p.get('urls',[]))}</span></div>
            </div>
            <div style="background:#1e293b;border-radius:8px;padding:12px">
              <div style="font-size:11px;color:#475569;text-transform:uppercase;margin-bottom:8px">Attachments</div>
              <div style="font-size:24px;font-weight:800;color:#e2e8f0">{len(p.get('attachments',[]))}</div>
              <div style="font-size:11px;color:#64748b">files attached</div>
            </div>
          </div>
          <div style="background:#1e293b;border-radius:8px;padding:14px;margin-bottom:12px">
            <div style="font-size:11px;color:#475569;text-transform:uppercase;margin-bottom:8px">Findings</div>
            {findings_html}
          </div>
          <div style="background:#1e293b;border-radius:8px;padding:14px">
            <div style="font-size:11px;color:#475569;text-transform:uppercase;margin-bottom:8px">Extracted URLs</div>
            {url_html}
          </div>
        </div>"""

    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>Phishing Analysis Report</title>
<style>*{{margin:0;padding:0;box-sizing:border-box}}body{{font-family:'Segoe UI',sans-serif;background:#020617;color:#e2e8f0;padding:32px}}</style>
</head><body>
<div style="background:#0f172a;border-left:4px solid #3b82f6;border-radius:10px;padding:20px 28px;margin-bottom:28px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
  <div><div style="font-size:22px;font-weight:700;color:#60a5fa">🎣 Phishing Email Analysis Report</div>
  <div style="font-size:13px;color:#94a3b8;margin-top:4px">{ORGANISATION} · Analyst: {ANALYST_NAME} · {now}</div></div>
  <div style="display:flex;gap:12px">
    <div style="text-align:center;background:#450a0a;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#ef4444">{counts['Malicious']}</div><div style="font-size:11px;color:#94a3b8">MALICIOUS</div></div>
    <div style="text-align:center;background:#422006;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#eab308">{counts['Suspicious']}</div><div style="font-size:11px;color:#94a3b8">SUSPICIOUS</div></div>
    <div style="text-align:center;background:#052e16;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#22c55e">{counts['Clean']}</div><div style="font-size:11px;color:#94a3b8">CLEAN</div></div>
  </div>
</div>
{cards}
<div style="margin-top:24px;color:#334155;font-size:12px;text-align:center">Phishing Email Analyzer · Built by {ANALYST_NAME}</div>
</body></html>"""

    import os
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)
    print(f"  [✓] Report saved → {output_path}")
