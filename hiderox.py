import os
import requests
import re

# --- Keys from env, no hardcoding ---
THREATFOX_KEY = os.environ.get("THREATFOX_KEY")
VT_KEY = os.environ.get("VT_API_KEY")

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
VT_HEADERS = {"x-apikey": VT_KEY}

def detect_type(ioc):
    # hash = 32, 40, 64 hex chars
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", ioc):
        return "hash"
    if re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", ioc):
        return "ip"
    if ioc.startswith("http"):
        return "url"
    return "domain"

def check_threatfox(ioc):
    print("\n--- [ ThreatFox ] ---")
    if not THREATFOX_KEY:
        print("No THREATFOX_KEY found")
        return
    h = {"Auth-Key": THREATFOX_KEY}
    r = requests.post(THREATFOX_URL, json={"query": "search_ioc", "search_term": ioc}, headers=h, timeout=30)
    data = r.json()
    if data.get("query_status") != "ok":
        print(f"Not found / Error: {data.get('query_status')}")
        return
    for d in data.get("data", [])[:3]:
        print(f"Threat: {d.get('threat_type')} | Malware: {d.get('malware')} | Confidence: {d.get('confidence_level')}% | First seen: {d.get('first_seen')}")

def check_vt(ioc):
    print("\n--- [ VirusTotal ] ---")
    if not VT_KEY:
        print("No VT_API_KEY found")
        return
    typ = detect_type(ioc)
    # VT endpoint changes by type
    if typ == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif typ == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif typ == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    else:
        print("VT URL lookup needs URL ID encoding, use domain/IP/hash for now")
        return

    r = requests.get(url, headers=VT_HEADERS, timeout=30)
    if r.status_code == 404:
        print("Not found on VT")
        return
    if r.status_code != 200:
        print(f"VT Error: {r.status_code}")
        return

    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    print(f"Malicious: {stats.get('malicious')} | Suspicious: {stats.get('suspicious')} | Harmless: {stats.get('harmless')} | Undetected: {stats.get('undetected')}")
    rep = r.json()["data"]["attributes"].get("reputation")
    if rep is not None:
        print(f"Reputation score: {rep}")

if __name__ == "__main__":
    ioc = input("Paste IOC (domain / IP / hash): ").strip()
    check_threatfox(ioc)
    check_vt(ioc)
