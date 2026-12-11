import os
import requests
import re
from datetime import datetime

try:
    with open(".env") as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                os.environ.setdefault(k, v)
except:
    pass

VT_KEY = os.environ.get("VT_API_KEY")
OTX_KEY = os.environ.get("OTX_KEY")
THREATFOX_KEY = os.environ.get("THREATFOX_KEY")
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY")

def detect_type(ioc):
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ioc):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", ioc):
        return "hash"
    if ioc.startswith("http"):
        return "url"
    if "." in ioc and " " not in ioc:
        return "domain"
    return "unknown"

def check_vt(ioc):
    print("\n--- [ VirusTotal ] ---")
    if not VT_KEY:
        print("No VT_API_KEY found")
        return 0
    t = detect_type(ioc)
    if t == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif t == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif t == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    else:
        print("VirusTotal: IP, Domain or Hash required")
        return 0
    try:
        r = requests.get(url, headers={"x-apikey": VT_KEY}, timeout=30)
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        m = stats.get('malicious', 0)
        print(f"Malicious: {m} | Suspicious: {stats.get('suspicious', 0)} | Harmless: {stats.get('harmless', 0)}")
        return m
    except Exception as e:
        print(f"VirusTotal Error: {e}")
        return 0

def check_threatfox(ioc):
    print("\n--- [ ThreatFox ] ---")
    if not THREATFOX_KEY:
        print("No THREATFOX_KEY found")
        return False
    try:
        r = requests.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_ioc", "search_term": ioc}, headers={"Auth-Key": THREATFOX_KEY}, timeout=30)
        data = r.json()
        if data.get("query_status") == "ok":
            print(f"ThreatFox: FOUND - {len(data.get('data', []))} records")
            for d in data.get("data", [])[:2]:
                print(f"Malware: {d.get('malware')} | Threat: {d.get('threat_type')}")
            return True
        else:
            print("ThreatFox: No record found")
            return False
    except Exception as e:
        print(f"ThreatFox Error: {e}")
        return False

def check_otx(ioc):
    print("\n--- [ AlienVault OTX ] ---")
    if not OTX_KEY:
        print("No OTX_KEY found")
        return 0
    t = detect_type(ioc)
    if t == "ip":
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ioc}/general"
    elif t == "domain":
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc}/general"
    elif t == "hash":
        url = f"https://otx.alienvault.com/api/v1/indicators/file/{ioc}/general"
    else:
        print("OTX: IP, Domain or Hash required")
        return 0
    try:
        r = requests.get(url, headers={"X-OTX-API-KEY": OTX_KEY}, timeout=30)
        data = r.json()
        pulses = data.get("pulse_info", {}).get("count", 0)
        print(f"Pulses: {pulses} threat reports found")
        for p in data.get("pulse_info", {}).get("pulses", [])[:3]:
            print(f"Pulse: {p.get('name')}")
        return pulses
    except Exception as e:
        print(f"OTX Error: {e}")
        return 0

def check_abuseipdb(ioc):
    print("\n--- [ AbuseIPDB ] ---")
    if detect_type(ioc) != "ip":
        print("AbuseIPDB: IP address only")
        return 0
    if not ABUSE_KEY:
        print("No ABUSEIPDB_KEY found")
        return 0
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check", headers={"Key": ABUSE_KEY, "Accept": "application/json"}, params={"ipAddress": ioc, "maxAgeInDays": "90"}, timeout=30)
        d = r.json().get("data", {})
        score = d.get('abuseConfidenceScore', 0)
        print(f"Abuse Score: {score}% | Reports: {d.get('totalReports', 0)} | Country: {d.get('countryCode')} | ISP: {d.get('isp')}")
        return score
    except Exception as e:
        print(f"AbuseIPDB Error: {e}")
        return 0

def save_blocked(ioc, ioc_type, vt_mal, abuse_score):
    try:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open("blocked.txt", "a") as f:
            f.write(f"{now} | {ioc_type} | {ioc} | VT Malicious: {vt_mal} | AbuseIPDB: {abuse_score}%\n")
        print("Saved to blocked.txt")
    except Exception as e:
        print(f"Could not save to blocked.txt: {e}")

def show_verdict(vt_mal, fox_found, otx_pulses, abuse_score, ioc):
    print("\n================ FINAL VERDICT ================")
    if vt_mal >= 10 or abuse_score >= 80 or (vt_mal >= 5 and fox_found):
        print(f"VERDICT: MALICIOUS - BLOCK {ioc}")
        print("Reason: High malicious score across multiple engines")
        save_blocked(ioc, detect_type(ioc), vt_mal, abuse_score)
    elif vt_mal >= 1 or abuse_score >= 20 or fox_found or otx_pulses >= 10:
        print(f"VERDICT: SUSPICIOUS - MONITOR {ioc}")
        print("Reason: Some engines flagged this indicator, but it is not confirmed as malware")
    else:
        print(f"VERDICT: CLEAN - SAFE {ioc}")
        print("Reason: No engine confirmed this indicator as malicious")
    print("===============================================")

while True:
    ioc = input("\nEnter IP / Domain / Hash (or 'exit'): ").strip()
    if ioc.lower() == "exit":
        break
    print(f"\nChecking {ioc} - Type: {detect_type(ioc)}")
    vt_mal = check_vt(ioc)
    fox_found = check_threatfox(ioc)
    otx_pulses = check_otx(ioc)
    abuse_score = check_abuseipdb(ioc)
    show_verdict(vt_mal, fox_found, otx_pulses, abuse_score, ioc)
