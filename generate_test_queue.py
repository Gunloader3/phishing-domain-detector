import json
from datetime import datetime

# Simulated live captured domains matching your target brand list
TEST_DOMAINS = [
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
        "detection_reason": "Typosquat Match: 'paytm-loging' near 'paytm' (88% match)",
        "seen_at": datetime.utcnow().isoformat()
    },
    {
        "domain": "amazn-support-security.xyz",
        "detection_reason": "Typosquat Match: 'amazn' near 'amazon' (83% match)",
        "seen_at": datetime.utcnow().isoformat()
    },
    {
        "domain": "google.com",
        "detection_reason": "Exact/Combo Match: 'google'",
        "seen_at": datetime.utcnow().isoformat()
    }
]

QUEUE_FILE = "suspicious_domains_queue.json"

with open(QUEUE_FILE, "w", encoding="utf-8") as f:
    for entry in TEST_DOMAINS:
        f.write(json.dumps(entry) + "\n")

print(f"[✓] Successfully injected {len(TEST_DOMAINS)} test domains into '{QUEUE_FILE}'!")