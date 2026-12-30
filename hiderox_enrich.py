import os
import sys

import requests

from hiderox import THREATFOX_KEY, refang_ioc


def main() -> None:
    api_key = THREATFOX_KEY or os.environ.get("THREATFOX_KEY")
    if not api_key:
        print("Error: THREATFOX_KEY not found. Set it in .env or your environment.")
        raise SystemExit(1)

    ioc = refang_ioc(sys.argv[1]) if len(sys.argv) > 1 else "8.8.8.8"
    print(f"[*] Checking {ioc} with ThreatFox...")

    url = "https://threatfox-api.abuse.ch/api/v1/"
    headers = {"Auth-Key": api_key}
    data = {"query": "search_ioc", "search_term": ioc}
    try:
        r = requests.post(url, json=data, headers=headers, timeout=15)
        if r.status_code != 200:
            print(f"[!] ThreatFox Error: HTTP {r.status_code}")
            raise SystemExit(1)
        j = r.json()
    except (requests.RequestException, ValueError) as e:
        print(f"[!] ThreatFox Error: {e}")
        raise SystemExit(1)

    if not isinstance(j, dict):
        print("[!] ThreatFox Error: Unexpected response format")
        raise SystemExit(1)

    if j.get("query_status") == "ok" and isinstance(j.get("data"), list):
        print("[+] FOUND - MALICIOUS")
        for item in j["data"][:3]:
            print(
                f" - {item.get('threat_type')} | {item.get('malware')} | "
                f"{item.get('confidence_level')}%"
            )
    else:
        print("[-] Not found in ThreatFox - likely clean / unknown")


if __name__ == "__main__":
    main()
