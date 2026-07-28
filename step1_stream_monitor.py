import json
import logging
import certstream
import difflib

QUEUE_FILE = "suspicious_domains_queue.json"

# Brands to monitor
TARGET_BRANDS = [
    "flipkart", "myntra", "meesho", "ajio", "nykaa", "jiomart", 
    "tatacliq", "snapdeal", "blinkit", "zepto", "swiggy", "zomato",
    "paytm", "phonepe", "gpay", "sbi", "yono", "hdfc", "icici", "axisbank", 
    "kotak", "pnb", "bob", "indusind", "cred", "razorpay", "mobikwik",
    "microsoft", "google", "apple", "adobe", "chatgpt", "openai", 
    "linkedin", "dropbox", "canva", "zoom", "github",
    "amazon", "ebay", "walmart", "aliexpress", "dhl", "fedex", "ups",
    "instagram", "facebook", "whatsapp", "telegram", "tiktok", "snapchat",
    "binance", "metamask", "trustwallet", "coinbase", "netflix", "spotify"
]

SCAM_WORDS = [
    "login", "verify", "secure", "update", "kyc", "reward", 
    "offer", "support", "account", "claim", "free", "portal"
]

def print_banner():
    print("==================================================")
    print("   AI Threat Engine - Step 1: Stream Monitor      ")
    print("==================================================")
    print(f"[+] Monitoring live SSL certificates globally...")
    print(f"[+] Tracking {len(TARGET_BRANDS)} brands for fake domain creation...")
    print(f"[+] Writing flagged domains to: {QUEUE_FILE}\n")

def inspect_domain(domain_name):
    domain_clean = domain_name.lower().lstrip("*.").split('.')[0]
    
    for brand in TARGET_BRANDS:
        # 1. Combosquatting / Exact Brand Match
        if brand in domain_clean:
            return f"Exact/Combo Match: '{brand}'"

        # 2. Typosquatting Match (Missing or swapped letters)
        parts = domain_clean.split('-')
        for part in parts:
            if len(part) < 3:
                continue
            similarity = difflib.SequenceMatcher(None, brand, part).ratio()
            if similarity >= 0.80 and part != brand:
                return f"Typosquat Match: '{part}' near '{brand}' ({int(similarity*100)}% match)"

    # 3. Scam Word Match
    for word in SCAM_WORDS:
        if word in domain_clean and any(b[:3] in domain_clean for b in TARGET_BRANDS):
            return f"Scam Pattern Match: '{word}'"

    return None

def process_certificate(message, context):
    if message.get("message_type") != "certificate_update":
        return

    data = message.get("data", {})
    leaf_cert = data.get("leaf_cert", {})
    all_domains = leaf_cert.get("all_domains", [])

    for domain in all_domains:
        clean_domain = domain.lstrip("*.")
        detection_reason = inspect_domain(clean_domain)
        
        if detection_reason:
            alert_payload = {
                "domain": clean_domain,
                "detection_reason": detection_reason,
                "seen_at": data.get("seen")
            }
            print(f"[ALERT] Suspicious Domain Issued -> {clean_domain} | Reason: {detection_reason}")
            
            try:
                with open(QUEUE_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(alert_payload) + "\n")
            except Exception as e:
                print(f"[ERROR] Failed to save domain: {e}")

if __name__ == "__main__":
    print_banner()
    logging.basicConfig(level=logging.ERROR)
    try:
        certstream.listen_for_events(process_certificate, url="wss://certstream.calidog.io/")
    except KeyboardInterrupt:
        print("\n[+] Monitor stopped manually.")