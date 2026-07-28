import json
import socket
import os
import requests
import whois
from datetime import datetime

QUEUE_FILE = "suspicious_domains_queue.json"
EVIDENCE_FILE = "gathered_evidence.json"

def print_banner():
    print("==================================================")
    print("   AI Threat Engine - Step 2: Evidence Collector ")
    print("==================================================")

def resolve_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return "Unresolved / Offline"

def check_http_status(domain):
    for scheme in ["https://", "http://"]:
        url = f"{scheme}{domain}"
        try:
            response = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
            return {
                "url": url,
                "status_code": response.status_code,
                "is_live": True,
                "server": response.headers.get("Server", "Unknown")
            }
        except Exception:
            continue
    return {"url": f"http://{domain}", "status_code": None, "is_live": False, "server": "None"}

def get_whois_info(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        registrar = w.registrar
        if isinstance(registrar, list):
            registrar = registrar[0]

        return {
            "registrar": str(registrar) if registrar else "Unknown",
            "creation_date": str(creation_date) if creation_date else "Unknown",
            "country": str(w.country) if w.country else "Unknown"
        }
    except Exception:
        return {"registrar": "Unknown", "creation_date": "Unknown", "country": "Unknown"}

def process_queue():
    if not os.path.exists(QUEUE_FILE):
        print(f"[!] Queue file '{QUEUE_FILE}' not found. Run Step 1 first!")
        return

    with open(QUEUE_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()

    if not lines:
        print("[!] No domains in queue yet.")
        return

    print(f"[+] Found {len(lines)} domain(s) in queue. Starting evidence gathering...\n")

    evidence_records = []

    for line in lines:
        if not line.strip():
            continue
        item = json.loads(line.strip())
        domain = item.get("domain")
        
        print(f"[*] Analyzing Domain: {domain}")
        
        # 1. Resolve IP
        ip_address = resolve_ip(domain)
        print(f"    ├─ IP Address: {ip_address}")
        
        # 2. HTTP Check
        http_data = check_http_status(domain)
        print(f"    ├─ HTTP Status: {http_data['status_code']} (Live: {http_data['is_live']})")
        
        # 3. WHOIS Lookup
        whois_data = get_whois_info(domain)
        print(f"    └─ Registrar: {whois_data['registrar']} | Created: {whois_data['creation_date']}\n")

        evidence_payload = {
            "domain": domain,
            "detection_reason": item.get("detection_reason"),
            "ip_address": ip_address,
            "http_status": http_data,
            "whois": whois_data,
            "analyzed_at": datetime.utcnow().isoformat()
        }
        evidence_records.append(evidence_payload)

    # Save to gathered_evidence.json
    with open(EVIDENCE_FILE, "w", encoding="utf-8") as f:
        json.dump(evidence_records, f, indent=2)

    print(f"[✓] Evidence gathering complete! Results saved to '{EVIDENCE_FILE}'.")

if __name__ == "__main__":
    print_banner()
    process_queue()