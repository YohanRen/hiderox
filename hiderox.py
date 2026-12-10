import os
import requests
import re

THREATFOX_KEY = os.environ.get("THREATFOX_KEY")
VT_KEY = os.environ.get("VT_API_KEY")
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
VT_HEADERS = {"x-apikey": VT_KEY}

def detect_type(ioc):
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
        return False
    h = {"Auth-Key": THREATFOX_KEY}
    r = requests.post(THREATFOX_URL, json={"query": "search_ioc", "search_term": ioc}, headers=h, timeout=30)
    data = r.json()
    if data.get("query_status") != "ok":
        print("Not found on ThreatFox")
        return False
    for d in data.get("data", [])[:3]:
        print(f"Threat: {d.get('threat_type')} | Malware: {d.get('malware')} | Confidence: {d.get('confidence_level')}% | First seen: {d.get('first_seen')}")
    return True

def check_vt(ioc):
    print("\n--- [ VirusTotal ] ---")
    if not VT_KEY:
        print("No VT_API_KEY found")
        return 0
    typ = detect_type(ioc)
    if typ == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif typ == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif typ == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    else:
        print("Use domain/IP/hash for VT check")
        return 0
    r = requests.get(url, headers=VT_HEADERS, timeout=30)
    if r.status_code == 404:
        print("Not found on VT")
        return 0
    if r.status_code != 200:
        print(f"VT Error: {r.status_code}")
        return 0
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    mal = stats.get('malicious', 0)
    sus = stats.get('suspicious', 0)
    print(f"Malicious: {mal} | Suspicious: {sus} | Harmless: {stats.get('harmless')} | Undetected: {stats.get('undetected')}")
    return mal

if __name__ == "__main__":
    ioc = input("Paste IOC (domain / IP / hash): ").strip()
    tf_found = check_threatfox(ioc)
    vt_mal = check_vt(ioc)

    print("\n=== [ VERDICT ] ===")
    if vt_mal >= 5:
        print("VERDICT: MALICIOUS - BLOCK / ADD TO DENYLIST")
    elif vt_mal >= 1 or tf_found:
        print("VERDICT: SUSPICIOUS - MONITOR / INVESTIGATE FURTHER")
    else:
        print("VERDICT: CLEAN / LOW RISK - NO ACTION NEEDED")
