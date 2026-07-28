import json
import logging
import certstream
from datetime import datetime

QUEUE_FILE = "suspicious_domains_queue.json"

# Target brand keywords to detect
KEYWORDS = ["sbi", "flipkart", "paytm", "amazon", "amazn", "google", "bank", "kyc", "verify", "secure"]

def callback(message, context):
    if message.get("message_type") != "certificate_update":
        return

    domains = message.get("data", {}).get("leaf_cert", {}).get("all_domains", [])

    for domain in domains:
        clean_domain = domain.lstrip("*.").lower()

        for kw in KEYWORDS:
            if kw in clean_domain:
                print(f"[!] DETECTED SUSPICIOUS DOMAIN: {clean_domain} (Matched: '{kw}')")

                entry = {
                    "domain": clean_domain,
                    "detection_reason": f"Live CT Match for keyword '{kw}'",
                    "seen_at": datetime.utcnow().isoformat()
                }

                with open(QUEUE_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry) + "\n")
                break

def on_open():
    print("==================================================")
    print("   Live CertStream Monitor - ACTIVE & LISTENING   ")
    print("==================================================")
    print("[+] Watching live certificate transparency logs globally...\n")

def on_error(instance, exception):
    print(f"[!] CertStream Exception: {exception}")

if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    certstream.listen_for_events(
        callback, 
        on_open=on_open, 
        on_error=on_error, 
        url="wss://certstream.calidog.io/"
    )