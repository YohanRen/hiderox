import requests, sys

ioc = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
print(f"[*] Checking {ioc} with ThreatFox...")

url = "https://threatfox-api.abuse.ch/api/v1/"
data = {"query": "search_ioc", "search_term": ioc}
r = requests.post(url, json=data, timeout=15)
j = r.json()

if j.get("query_status") == "ok":
    print("[+] FOUND - MALICIOUS")
    for item in j["data"][:3]:
        print(f" - {item.get('threat_type')} | {item.get('malware')} | {item.get('confidence_level')}%")
else:
    print("[-] Not found in ThreatFox - likely clean / unknown")
