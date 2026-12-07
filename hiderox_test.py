import requests
key = "e5b0fe2e9a9ff81de7d67cc21f8f8513c002100d20564d46"
url = "https://threatfox-api.abuse.ch/api/v1/"
headers = {"Auth-Key": key}
r = requests.post(url, json={"query": "get_iocs", "days": 7}, headers=headers, timeout=30)
j = r.json()
print("Status:", j.get("query_status"))
print("Total:", len(j.get("data", [])))
if j.get("data"):
    ioc = j["data"][0]["ioc"]
    print(f"[*] Fresh IOC: {ioc}")
    r2 = requests.post(url, json={"query": "search_ioc", "search_term": ioc}, headers=headers, timeout=15)
    j2 = r2.json()
    print("Check:", j2.get("query_status"))
    for item in j2["data"][:2]:
        print(f" - {item.get('threat_type')} | {item.get('malware')} | {item.get('confidence_level')}%")
else:
    print(j)
