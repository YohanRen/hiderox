import argparse
import csv
import base64
import ipaddress
import os
import re
import socket
import time
from datetime import datetime
from urllib.parse import quote, urlparse

import requests

try:
    with open(".env", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("'\""))
except FileNotFoundError:
    pass

VT_KEY = os.environ.get("VT_API_KEY")
OTX_KEY = os.environ.get("OTX_KEY")
THREATFOX_KEY = os.environ.get("THREATFOX_KEY")
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY")
SHODAN_KEY = os.environ.get("SHODAN_API_KEY") or os.environ.get("SHODAN_KEY")

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Hiderox-IOC-Enrichment/1.2"})

def refang_ioc(raw: str) -> str:
    cleaned = raw.strip()
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = cleaned.replace("[:]", ":")
    return cleaned

def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False

def is_public_ipv4(value: str) -> bool:
    try:
        return ipaddress.IPv4Address(value).is_global
    except ValueError:
        return False

def detect_type(ioc: str) -> str:
    if is_valid_ipv4(ioc):
        return "ip"
    if re.match(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$", ioc):
        return "hash"
    if ioc.lower().startswith(("http://", "https://")):
        return "url"
    if "." in ioc and " " not in ioc and "/" not in ioc:
        return "domain"
    return "unknown"

def extract_ip_from_url(url: str) -> str | None:
    hostname = urlparse(url).hostname
    if hostname and is_valid_ipv4(hostname):
        return hostname
    return None

def resolve_domain(hostname: str) -> str | None:
    if not hostname:
        return None
    if is_valid_ipv4(hostname):
        return hostname
    try:
        ip = socket.gethostbyname(hostname)
        return ip if is_valid_ipv4(ip) else None
    except OSError:
        print(f"DNS: Could not resolve {hostname}")
        return None

def check_vt(ioc: str, ioc_type: str) -> int:
    print("\n--- [ VirusTotal ] ---")
    if not VT_KEY:
        print("No VT_API_KEY found")
        return -1
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif ioc_type == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif ioc_type == "url":
        uid = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{uid}"
    else:
        print("VirusTotal: IP, Domain, URL or Hash required")
        return 0
    try:
        r = SESSION.get(url, headers={"x-apikey": VT_KEY}, timeout=15)
        if r.status_code == 404:
            print("VirusTotal: Not found in VT")
            return 0
        if r.status_code == 429:
            print("VirusTotal: Rate limit exceeded (4 lookups/min on free tier)")
            return -1
        if r.status_code != 200:
            print(f"VirusTotal Error: HTTP {r.status_code}")
            return -1
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        print(f"Malicious: {malicious} | Suspicious: {stats.get('suspicious', 0)} | Harmless: {stats.get('harmless', 0)}")
        return malicious
    except requests.RequestException as e:
        print(f"VirusTotal Error: {e}")
        return -1

def check_otx(ioc: str, ioc_type: str) -> int:
    print("\n--- [ AlienVault OTX ] ---")
    if ioc_type == "ip" and not is_public_ipv4(ioc):
        print("OTX: Skipped (private/non-routable IP)")
        return -1
    if not OTX_KEY:
        print("No OTX_KEY found")
        return 0
    types = {"ip": "IPv4", "domain": "domain", "hash": "file", "url": "URL"}
    if ioc_type not in types:
        print("OTX: Unsupported IOC type")
        return -1
    url = f"https://otx.alienvault.com/api/v1/indicators/{types[ioc_type]}/{quote(ioc, safe='')}/general"
    try:
        r = SESSION.get(url, headers={"X-OTX-API-KEY": OTX_KEY}, timeout=15)
        if r.status_code == 404:
            print("OTX: Not found in OTX")
            return 0
        if r.status_code != 200:
            print(f"OTX Error: HTTP {r.status_code}")
            return -1
        d = r.json()
        pulses = d.get("pulse_info", {}).get("count", 0)
        print(f"Pulses: {pulses} | Reputation: {d.get('reputation', 0)}")
        if d.get("country_name"):
            print(f"Country: {d.get('country_name')}")
        return pulses
    except requests.RequestException as e:
        print(f"OTX Error: {e}")
        return -1

def check_threatfox(ioc: str) -> int:
    print("\n--- [ ThreatFox ] ---")
    if not THREATFOX_KEY:
        print("No THREATFOX_KEY found")
        return -1
    try:
        r = SESSION.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": THREATFOX_KEY},
            json={"query": "search_ioc", "search_term": ioc},
            timeout=15,
        )
        if r.status_code != 200:
            print(f"ThreatFox Error: HTTP {r.status_code}")
            return -1
        d = r.json()
        if d.get("query_status") != "ok":
            print("Not found in ThreatFox")
            return 0
        data = d.get("data") or []
        exact = [i for i in data if (i.get("ioc") or i.get("ioc_value") or "").lower().rstrip("/") == ioc.lower().rstrip("/")]
        print(f"Found: {len(exact)} exact result(s), {len(data)-len(exact)} related (ignored)")
        if not exact:
            return 0
        for item in exact[:3]:
            print(f"Malware: {item.get('malware_printable')} | Type: {item.get('threat_type')} | Confidence: {item.get('confidence_level')}%")
        return max((int(i.get("confidence_level") or 0) for i in exact), default=0)
    except requests.RequestException as e:
        print(f"ThreatFox Error: {e}")
        return -1

def check_abuse(ip: str) -> int:
    print("\n--- [ AbuseIPDB ] ---")
    if not is_public_ipv4(ip):
        print("AbuseIPDB: Skipped (private/non-routable IP)")
        return -1
    if not ABUSE_KEY:
        print("No ABUSEIPDB_KEY found")
        return -1
    try:
        r = SESSION.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=15,
        )
        if r.status_code != 200:
            print(f"AbuseIPDB Error: HTTP {r.status_code}")
            return -1
        d = r.json().get("data", {})
        score = d.get("abuseConfidenceScore", 0)
        print(f"Abuse Score: {score}% | Reports: {d.get('totalReports', 0)}")
        print(f"Country: {d.get('countryCode')} | ISP: {d.get('isp')}")
        return score
    except requests.RequestException as e:
        print(f"AbuseIPDB Error: {e}")
        return -1

def check_shodan(ip: str) -> tuple[int, bool]:
    print("\n--- [ Shodan ] ---")
    if not is_public_ipv4(ip):
        print("Shodan: Skipped (private/non-routable IP)")
        return 0, False
    if not SHODAN_KEY:
        print("No SHODAN_API_KEY found in .env")
        return 0, False
    try:
        r = SESSION.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": SHODAN_KEY}, timeout=15)
        if r.status_code == 404:
            print("Shodan: No host data found")
            return 0, False
        if r.status_code != 200:
            print(f"Shodan API: HTTP {r.status_code}, trying InternetDB...")
            r2 = SESSION.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
            if r2.status_code == 404:
                print("Shodan: No host data found")
                return 0, False
            if r2.status_code != 200:
                print(f"InternetDB Error: HTTP {r2.status_code}")
                return 0, False
            d2 = r2.json()
            hostnames = d2.get("hostnames") or []
            vulns = d2.get("vulns") or []
            tags = d2.get("tags") or []
            ports = d2.get("ports") or []
            is_tor = any("tor" in h.lower() for h in hostnames) or "tor" in tags
            print(f"Hostnames: {hostnames}")
            print(f"Open Ports: {ports}")
            print(f"Tags: {tags}")
            print(f"Vulns: {vulns if vulns else 'None found'}")
            return len(ports), is_tor
        d = r.json()
        hostnames = d.get("hostnames") or []
        vulns = list(d.get("vulns") or [])
        is_tor = any("tor" in h.lower() for h in hostnames)
        print(f"Org: {d.get('org')} | ISP: {d.get('isp')}")
        print(f"Country: {d.get('country_name')} | City: {d.get('city')}")
        print(f"OS: {d.get('os')}")
        print(f"Open Ports: {d.get('ports')}")
        print(f"Hostnames: {hostnames}")
        print(f"Vulns: {vulns[:10] if vulns else 'None found'}")
        return len(vulns), is_tor
    except requests.RequestException as e:
        print(f"Shodan Error: {e}")
        return 0, False

def save_blocked(ioc: str, ioc_type: str, vt_mal: int, abuse_score: int) -> None:
    try:
        if os.path.exists("blocked.txt"):
            with open("blocked.txt", encoding="utf-8") as f:
                if any(f"| {ioc} |" in line for line in f):
                    print("Already logged in blocked.txt")
                    return
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open("blocked.txt", "a", encoding="utf-8") as f:
            f.write(f"{now} | {ioc_type} | {ioc} | VT Malicious: {vt_mal} | AbuseIPDB: {abuse_score}%\n")
        print("Saved to blocked.txt")
    except OSError as e:
        print(f"Could not save to blocked.txt: {e}")

def show_verdict(ioc, ioc_type, vt_mal, fox_found, otx_pulses, abuse_score, shodan_vulns=0, is_tor=False) -> str:
    print("\n---------- FINAL VERDICT ----------")
    if vt_mal >= 5 or (ioc_type == "ip" and abuse_score >= 80) or (abuse_score >= 50 and is_tor):
        verdict = "MALICIOUS"
        print(f"VERDICT: MALICIOUS - BLOCK {ioc}")
        if is_tor and abuse_score >= 50 and vt_mal < 5:
            reason = "AbuseIPDB 50%+ on Tor hostname"
        elif ioc_type == "ip" and abuse_score >= 80:
            reason = "AbuseIPDB confidence 80%+"
        else:
            reason = "High malicious score across multiple engines"
        print(f"Reason: {reason}")
        save_blocked(ioc, ioc_type, vt_mal, abuse_score)
    elif fox_found >= 90:
        verdict = "MALICIOUS"
        print(f"VERDICT: MALICIOUS - BLOCK {ioc}")
        print(f"Reason: ThreatFox high confidence ({fox_found}%)")
        save_blocked(ioc, ioc_type, vt_mal, abuse_score)
    elif vt_mal >= 1 or (ioc_type == "ip" and abuse_score >= 20) or fox_found > 0 or otx_pulses >= 10 or shodan_vulns >= 1:
        verdict = "SUSPICIOUS"
        print(f"VERDICT: SUSPICIOUS - MONITOR {ioc}")
        print("Reason: Some engines flagged this indicator, but it is not confirmed as malware")
    elif vt_mal < 0 and fox_found < 0 and otx_pulses < 0:
        verdict = "UNKNOWN"
        print("VERDICT: UNKNOWN - NO ENGINE RESPONDED, TRY AGAIN")
    else:
        verdict = "CLEAN"
        print(f"VERDICT: CLEAN - SAFE {ioc}")
        print("Reason: No engine confirmed this indicator as malicious")
    print("-----------------------------------")
    return verdict

def check_ioc(raw_input: str) -> str:
    ioc = refang_ioc(raw_input)
    fox_ioc = ioc
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):\d+", ioc)
    if m:
        ioc = m.group(1)
        print(f"[*] IP:port detected, checking IP: {ioc}")
    ioc_type = detect_type(ioc)
    if ioc_type == "unknown":
        print(f"\n[!] Unrecognized IOC format: {ioc}")
        return "UNKNOWN"
    print(f"\n[*] IOC: {ioc} | Type: {ioc_type}")
    vt_mal = check_vt(ioc, ioc_type)
    otx_pulses = check_otx(ioc, ioc_type)
    fox_found = check_threatfox(fox_ioc)
    target_ip = None
    if ioc_type == "ip":
        target_ip = ioc
    elif ioc_type == "url":
        target_ip = extract_ip_from_url(ioc) or resolve_domain(urlparse(ioc).hostname or "")
    elif ioc_type == "domain":
        target_ip = resolve_domain(ioc)
    if target_ip and ioc_type != "ip":
        print(f"[*] Resolved IP: {target_ip}")
    if target_ip:
        abuse_score = check_abuse(target_ip)
        shodan_vulns, is_tor = check_shodan(target_ip)
    else:
        abuse_score = 0
        shodan_vulns, is_tor = 0, False
    return show_verdict(ioc, ioc_type, vt_mal, fox_found, otx_pulses, abuse_score, shodan_vulns, is_tor)

def run_batch(filename: str, delay: int, csv_file: str | None = None) -> None:
    try:
        with open(filename, encoding="utf-8") as f:
            iocs = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    except FileNotFoundError:
        print(f"[!] File not found: {filename}")
        return
    counts = {"CLEAN": 0, "SUSPICIOUS": 0, "MALICIOUS": 0, "UNKNOWN": 0}
    results = []
    for i, ioc in enumerate(iocs, 1):
        print(f"\n[{i}/{len(iocs)}] {ioc}")
        verdict = check_ioc(ioc)
        counts[verdict] = counts.get(verdict, 0) + 1
        results.append((ioc, verdict))
        print("\n" + "-" * 50)
        if i < len(iocs) and delay > 0:
            print(f"[*] Waiting {delay}s for VirusTotal rate limit...")
            time.sleep(delay)
    print("\n===== BATCH SUMMARY =====")
    for ioc, verdict in results:
        print(f"{verdict:<12} {ioc}")
    print(f"\nTotal: {len(iocs)} | Clean: {counts['CLEAN']} | Suspicious: {counts['SUSPICIOUS']} | Malicious: {counts['MALICIOUS']} | Unknown: {counts['UNKNOWN']}")
    if csv_file:
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "ioc", "type", "verdict"])
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for ioc, verdict in results:
                writer.writerow([now, ioc, detect_type(refang_ioc(ioc)), verdict])
        print(f"[*] CSV saved to {csv_file}")

def main() -> None:
    parser = argparse.ArgumentParser(description="HideRox IOC checker")
    parser.add_argument("--batch", help="File with one IOC per line")
    parser.add_argument("--delay", type=int, default=15, help="Seconds between IOCs (default 15)")
    parser.add_argument("--csv", help="Save batch results to CSV file")
    args = parser.parse_args()
    print("=" * 50)
    print("  HIDEROX - IOC Enrichment Tool")
    print("  VT | OTX | ThreatFox | AbuseIPDB | Shodan")
    print("=" * 50)
    print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    if args.batch:
        run_batch(args.batch, args.delay, args.csv)
        return
    while True:
        raw_input = input("\nEnter IOC (IP/domain/hash/url) or 'q' to quit: ").strip()
        if raw_input.lower() in ("q", "quit", "exit"):
            break
        if not raw_input:
            continue
        check_ioc(raw_input)
        print("\n" + "-" * 50)

if __name__ == "__main__":
    main()
