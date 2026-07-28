import json
import socket
import os
import requests
import whois
from datetime import datetime

QUEUE_FILE = "suspicious_domains_queue.json"
EVIDENCE_FILE = "gathered_evidence.json"
REPORT_FILE = "threat_analysis_report.json"

# ==========================================
# PART 1: GENERATE TEST QUEUE
# ==========================================
def generate_queue():
    print("\n--- [1/3] Generating Test Domain Queue ---")
    test_domains = [
        {
            "domain": "sbi-kyc-verification-portal.online",
            "detection_reason": "Exact/Combo Match: 'sbi'",
            "seen_at": datetime.utcnow().isoformat()
        },
        {
            "domain": "flipkart-offer-claim.tech",
            "detection_reason": "Exact/Combo Match: 'flipkart'",
            "seen_at": datetime.utcnow().isoformat()
        },
        {
            "domain": "paytm-loging-update.site",
            "detection_reason": "Typosquat Match: 'paytm-loging' near 'paytm'",
            "seen_at": datetime.utcnow().isoformat()
        },
        {
            "domain": "amazn-support-security.xyz",
            "detection_reason": "Typosquat Match: 'amazn' near 'amazon'",
            "seen_at": datetime.utcnow().isoformat()
        },
        {
            "domain": "google.com",
            "detection_reason": "Exact/Combo Match: 'google'",
            "seen_at": datetime.utcnow().isoformat()
        }
    ]

    with open(QUEUE_FILE, "w", encoding="utf-8") as f:
        for entry in test_domains:
            f.write(json.dumps(entry) + "\n")

    print(f"[✓] Created '{QUEUE_FILE}' with {len(test_domains)} test domains.")

# ==========================================
# PART 2: GATHER EVIDENCE (IP, HTTP, WHOIS)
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
    print("\n--- [2/3] Gathering Domain Evidence ---")
    with open(QUEUE_FILE, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]

    evidence_records = []
    for line in lines:
        item = json.loads(line)
        domain = item.get("domain")
        print(f"[*] Analyzing live evidence for: {domain} ...")
        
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

    print(f"[✓] Saved evidence records to '{EVIDENCE_FILE}'.")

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
    elif "Typosquat" in detection:
        score += 30
        reasons.append("Typosquat pattern (+30)")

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
    print("\n--- [3/3] AI Threat Classification Report ---")
    with open(EVIDENCE_FILE, "r", encoding="utf-8") as f:
        evidence = json.load(f)

    reports = []
    print("==================================================")
    print("         AI THREAT ENGINE SCORING SUMMARY         ")
    print("==================================================\n")

    for item in evidence:
        domain = item.get("domain")
        score, severity, factors = calculate_risk(item)

        print(f"[*] Domain: {domain}")
        print(f"    ├─ Risk Score: {score}/100")
        print(f"    ├─ Severity:   {severity}")
        print(f"    └─ Factors:    {', '.join(factors)}\n")

        reports.append({
            "domain": domain,
            "risk_score": score,
            "severity": severity,
            "risk_factors": factors
        })

    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        json.dump(reports, f, indent=2)

    print(f"==================================================")
    print(f"[✓] SUCCESS: Threat report saved to '{REPORT_FILE}'!")
    print(f"==================================================")

# ==========================================
# MAIN EXECUTION PIPELINE
# ==========================================
if __name__ == "__main__":
    generate_queue()
    collect_evidence()
    classify_threats()