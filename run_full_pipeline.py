import json
import socket
import requests
import whois
import csv
import os
import webbrowser
from datetime import datetime

QUEUE_FILE = "suspicious_domains_queue.json"
EVIDENCE_FILE = "gathered_evidence.json"
REPORT_FILE = "threat_analysis_report.json"
CSV_FILE = "threat_report.csv"
HTML_FILE = "threat_dashboard.html"

# ==========================================
# PART 1: GENERATE / INITIALIZE QUEUE
# ==========================================
def generate_queue():
    print("\n--- [1/4] Initializing Domain Queue ---")
    
    test_domains = [
        {"domain": "sbi-kyc-verification-portal.online", "detection_reason": "Exact/Combo Match: 'sbi'"},
        {"domain": "flipkart-offer-claim.tech", "detection_reason": "Exact/Combo Match: 'flipkart'"},
        {"domain": "paytm-loging-update.site", "detection_reason": "Typosquat Match: 'paytm-loging'"},
        {"domain": "amazn-support-security.xyz", "detection_reason": "Typosquat Match: 'amazn'"},
        {"domain": "google.com", "detection_reason": "Exact/Combo Match: 'google'"}
    ]

    if not os.path.exists(QUEUE_FILE) or os.path.getsize(QUEUE_FILE) == 0:
        with open(QUEUE_FILE, "w", encoding="utf-8") as f:
            for entry in test_domains:
                entry["seen_at"] = datetime.utcnow().isoformat()
                f.write(json.dumps(entry) + "\n")
        print(f"[✓] Created default '{QUEUE_FILE}'.")
    else:
        print(f"[✓] Found existing queue file '{QUEUE_FILE}'.")

# ==========================================
# PART 2: GATHER LIVE EVIDENCE
# ==========================================
def resolve_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return "Unresolved / Offline"

def check_http_status(domain):
    for scheme in ["https://", "http://"]:
        url = f"{scheme}{domain}"
        try:
            response = requests.get(url, timeout=3, headers={"User-Agent": "Mozilla/5.0"})
            return {"url": url, "status_code": response.status_code, "is_live": True}
        except Exception:
            continue
    return {"url": f"http://{domain}", "status_code": None, "is_live": False}

def get_whois_info(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        registrar = w.registrar[0] if isinstance(w.registrar, list) else w.registrar
        return {"registrar": str(registrar) if registrar else "Unknown", "creation_date": str(creation_date) if creation_date else "Unknown"}
    except Exception:
        return {"registrar": "Unknown", "creation_date": "Unknown"}

def collect_evidence():
    print("\n--- [2/4] Gathering Live Domain Evidence ---")
    with open(QUEUE_FILE, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]

    evidence_records = []
    for line in lines:
        item = json.loads(line)
        domain = item.get("domain")
        print(f"[*] Fetching active telemetry for: {domain} ...")
        
        ip_addr = resolve_ip(domain)
        http_data = check_http_status(domain)
        whois_data = get_whois_info(domain)

        evidence_records.append({
            "domain": domain,
            "detection_reason": item.get("detection_reason"),
            "ip_address": ip_addr,
            "http_status": http_data,
            "whois": whois_data,
            "analyzed_at": datetime.utcnow().isoformat()
        })

    with open(EVIDENCE_FILE, "w", encoding="utf-8") as f:
        json.dump(evidence_records, f, indent=2)

    print(f"[✓] Telemetry saved to '{EVIDENCE_FILE}'.")

# ==========================================
# PART 3: THREAT CLASSIFICATION & SCORING
# ==========================================
def calculate_risk(item):
    score = 0
    reasons = []

    detection = item.get("detection_reason", "")
    ip = item.get("ip_address", "")
    http = item.get("http_status", {})
    whois_info = item.get("whois", {})

    if "Exact/Combo" in detection:
        score += 35
        reasons.append("Exact brand match (+35)")
    elif "Typosquat" in detection or "CT Match" in detection:
        score += 30
        reasons.append("Typosquat/CT Match (+30)")

    if ip != "Unresolved / Offline":
        score += 20
        reasons.append("Active DNS (+20)")
    else:
        score -= 10
        reasons.append("Offline DNS (-10)")

    if http.get("is_live"):
        score += 25
        reasons.append(f"HTTP Server Active ({http.get('status_code')}) (+25)")

    if whois_info.get("creation_date") != "Unknown":
        score += 20
        reasons.append("Registered Domain Record (+20)")

    final_score = max(0, min(100, score))
    severity = "CRITICAL / HIGH" if final_score >= 70 else ("MEDIUM" if final_score >= 40 else "LOW")
    return final_score, severity, reasons

def classify_threats():
    print("\n--- [3/4] Running AI Risk Scoring Engine ---")
    with open(EVIDENCE_FILE, "r", encoding="utf-8") as f:
        evidence = json.load(f)

    reports = []
    for item in evidence:
        domain = item.get("domain")
        score, severity, factors = calculate_risk(item)

        reports.append({
            "domain": domain,
            "risk_score": score,
            "severity": severity,
            "risk_factors": factors
        })

    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        json.dump(reports, f, indent=2)

    print(f"[✓] Risk analysis report saved to '{REPORT_FILE}'.")

# ==========================================
# PART 4: EXPORT TO CSV & HTML DASHBOARD
# ==========================================
def generate_reports():
    print("\n--- [4/4] Generating CSV & Interactive Dashboard ---")
    with open(REPORT_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. Generate CSV
    with open(CSV_FILE, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["Domain", "Risk Score", "Severity", "Risk Factors"])
        for item in data:
            writer.writerow([
                item.get("domain"),
                item.get("risk_score"),
                item.get("severity"),
                "; ".join(item.get("risk_factors", []))
            ])
    print(f"[✓] Exported CSV to '{CSV_FILE}'")

    # 2. Generate HTML Dashboard
    total_domains = len(data)
    critical_count = sum(1 for d in data if d.get("risk_score", 0) >= 70)
    medium_count = sum(1 for d in data if 40 <= d.get("risk_score", 0) < 70)
    low_count = sum(1 for d in data if d.get("risk_score", 0) < 40)

    rows_html = ""
    for item in data:
        score = item.get("risk_score", 0)
        badge_class = "critical" if score >= 70 else ("medium" if score >= 40 else "low")
        factors = "".join([f"<li>{f}</li>" for f in item.get("risk_factors", [])])

        rows_html += f"""
        <tr>
            <td><strong>{item.get('domain')}</strong></td>
            <td><strong>{score} / 100</strong></td>
            <td><span class="badge badge-{badge_class}">{item.get('severity')}</span></td>
            <td><ul style="margin:0; padding-left:15px; font-size:13px; color:#a0aec0;">{factors}</ul></td>
        </tr>
        """

    html_content = f"""<!DOCTYPE html>
<html>
<head>
    <title>AI Threat Intelligence Dashboard</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #0f172a; color: #f8fafc; margin: 30px; }}
        h1 {{ color: #38bdf8; margin-bottom: 5px; }}
        p.sub {{ color: #94a3b8; margin-top: 0; font-size: 14px; }}
        .stats-container {{ display: flex; gap: 15px; margin: 25px 0; }}
        .stat-card {{ background-color: #1e293b; border: 1px solid #334155; padding: 15px 20px; border-radius: 8px; flex: 1; text-align: center; }}
        .stat-value {{ font-size: 28px; font-weight: bold; margin-bottom: 5px; }}
        .stat-label {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; }}
        table {{ width: 100%; border-collapse: collapse; background-color: #1e293b; border-radius: 8px; overflow: hidden; border: 1px solid #334155; }}
        th {{ background-color: #334155; padding: 12px 15px; text-align: left; font-size: 13px; text-transform: uppercase; color: #cbd5e1; }}
        td {{ padding: 12px 15px; border-top: 1px solid #334155; font-size: 14px; color: #e2e8f0; }}
        .badge {{ padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 11px; display: inline-block; }}
        .badge-critical {{ background-color: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid #ef4444; }}
        .badge-medium {{ background-color: rgba(245, 158, 11, 0.2); color: #fde047; border: 1px solid #f59e0b; }}
        .badge-low {{ background-color: rgba(16, 185, 129, 0.2); color: #6ee7b7; border: 1px solid #10b981; }}
    </style>
</head>
<body>
    <h1>AI Threat Intelligence Dashboard</h1>
    <p class="sub">Automated Domain Risk Assessment & Certificate Stream Analysis</p>

    <div class="stats-container">
        <div class="stat-card">
            <div class="stat-value" style="color: #38bdf8;">{total_domains}</div>
            <div class="stat-label">Total Analyzed</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color: #ef4444;">{critical_count}</div>
            <div class="stat-label">Critical / High</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color: #f59e0b;">{medium_count}</div>
            <div class="stat-label">Medium Risk</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color: #10b981;">{low_count}</div>
            <div class="stat-label">Low Risk / Inactive</div>
        </div>
    </div>

    <table>
        <thead>
            <tr>
                <th>Domain Name</th>
                <th>Risk Score</th>
                <th>Severity</th>
                <th>Key Factors</th>
            </tr>
        </thead>
        <tbody>
            {rows_html}
        </tbody>
    </table>
</body>
</html>
"""

    with open(HTML_FILE, "w", encoding="utf-8") as htmlfile:
        htmlfile.write(html_content)
    print(f"[✓] Exported HTML Dashboard to '{HTML_FILE}'")

# ==========================================
# MAIN PIPELINE EXECUTION
# ==========================================
if __name__ == "__main__":
    generate_queue()
    collect_evidence()
    classify_threats()
    generate_reports()
    
    print("\n==================================================")
    print(" [✓] SUCCESS: PIPELINE COMPLETE!")
    print(" Opening dashboard in browser...")
    print("==================================================")
    
    webbrowser.open(os.path.abspath(HTML_FILE))