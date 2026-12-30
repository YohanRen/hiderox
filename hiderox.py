import argparse
import base64
import csv
import time
import ipaddress
import os
import re
import socket
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlparse

import requests

_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$")


def load_env(env_path: str | Path | None = None) -> None:
    """Load key=value pairs from .env without external dependencies."""
    candidates: list[Path] = []
    if env_path is not None:
        candidates.append(Path(env_path))
    else:
        cwd_env = Path(".env")
        script_env = Path(__file__).resolve().parent / ".env"
        candidates.append(cwd_env)
        if script_env.resolve() != cwd_env.resolve():
            candidates.append(script_env)

    for path in candidates:
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    if k.startswith("export "):
                        k = k[7:].strip()
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                        v = v[1:-1]
                    if k:
                        os.environ.setdefault(k, v)
            return
        except OSError:
            continue


load_env()

VT_KEY = os.environ.get("VT_API_KEY")
OTX_KEY = os.environ.get("OTX_KEY")
THREATFOX_KEY = os.environ.get("THREATFOX_KEY")
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY")
SHODAN_KEY = os.environ.get("SHODAN_API_KEY") or os.environ.get("SHODAN_KEY")

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Hiderox-IOC-Enrichment/1.1"})


def refang_ioc(raw: str) -> str:
    """Normalize defanged indicators (e.g., hxxp[:]//evil[.]com) into standard format."""
    cleaned = raw.strip()
    cleaned = cleaned.replace("[://]", "://").replace("(://)", "://")
    cleaned = cleaned.replace("[:]", ":").replace("(:)", ":")
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = cleaned.replace("[/]", "/")
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_public_ipv4(value: str) -> bool:
    try:
        ip_obj = ipaddress.IPv4Address(value)
        return ip_obj.is_global and not ip_obj.is_multicast
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    candidate = value.rstrip(".")
    if not candidate or len(candidate) > 253 or "." not in candidate:
        return False
    labels = candidate.split(".")
    if len(labels) < 2:
        return False
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return False
    return bool(_TLD_RE.match(labels[-1]))


def split_ip_port(ioc: str) -> tuple[str, int | None]:
    """Split a valid IPv4:port indicator into (ip, port), or return (ioc, None)."""
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):(\d+)", ioc)
    if not m:
        return ioc, None
    ip_part, port_str = m.group(1), m.group(2)
    port = int(port_str)
    if is_valid_ipv4(ip_part) and 1 <= port <= 65535:
        return ip_part, port
    return ioc, None


def detect_type(ioc: str) -> str:
    if is_valid_ipv4(ioc):
        return "ip"
    if re.match(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$", ioc):
        return "hash"
    if ioc.lower().startswith(("http://", "https://")):
        if " " in ioc:
            return "unknown"
        try:
            parsed = urlparse(ioc)
            _ = parsed.port
        except ValueError:
            return "unknown"
        return "url" if parsed.hostname else "unknown"
    if is_valid_domain(ioc):
        return "domain"
    return "unknown"


def extract_ip_from_url(url: str) -> str | None:
    """Extract and validate an IPv4 host from a URL if present."""
    try:
        hostname = urlparse(url).hostname
    except ValueError:
        return None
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
        return 0

    encoded = quote(ioc, safe="")
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{encoded}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{encoded}"
    elif ioc_type == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{encoded}"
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
            return 0
        if r.status_code != 200:
            print(f"VirusTotal Error: HTTP {r.status_code}")
            return 0

        payload = r.json()
        if not isinstance(payload, dict):
            print("VirusTotal Error: Unexpected response format")
            return 0
        stats = (
            ((payload.get("data") or {}).get("attributes") or {}).get(
                "last_analysis_stats"
            )
            or {}
        )
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        print(f"Malicious: {malicious} | Suspicious: {suspicious} | Harmless: {harmless}")
        return malicious
    except (requests.RequestException, ValueError) as e:
        print(f"VirusTotal Error: {e}")
        return 0


def check_otx(ioc: str, ioc_type: str) -> int:
    print("\n--- [ AlienVault OTX ] ---")
    if ioc_type == "ip" and not is_public_ipv4(ioc):
        print("OTX: Skipped (private/non-routable IP)")
        return 0
    if not OTX_KEY:
        print("No OTX_KEY found")
        return 0

    types = {"ip": "IPv4", "domain": "domain", "hash": "file", "url": "URL"}
    if ioc_type not in types:
        print("OTX: Unsupported IOC type")
        return 0

    encoded_ioc = quote(ioc, safe="")
    url = f"https://otx.alienvault.com/api/v1/indicators/{types[ioc_type]}/{encoded_ioc}/general"

    try:
        r = SESSION.get(url, headers={"X-OTX-API-KEY": OTX_KEY}, timeout=15)
        if r.status_code == 404:
            print("OTX: Not found in OTX")
            return 0
        if r.status_code != 200:
            print(f"OTX Error: HTTP {r.status_code}")
            return 0

        d = r.json()
        if not isinstance(d, dict):
            print("OTX Error: Unexpected response format")
            return 0
        pulses = int((d.get("pulse_info") or {}).get("count") or 0)
        print(f"Pulses: {pulses} | Reputation: {d.get('reputation', 0)}")
        if d.get("country_name"):
            print(f"Country: {d.get('country_name')}")
        return pulses
    except (requests.RequestException, ValueError) as e:
        print(f"OTX Error: {e}")
        return 0


def check_threatfox(ioc: str) -> tuple[int, str]:
    print("\n--- [ ThreatFox ] ---")
    if not THREATFOX_KEY:
        print("No THREATFOX_KEY found")
        return 0, ""

    try:
        r = SESSION.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": THREATFOX_KEY},
            json={"query": "search_ioc", "search_term": ioc},
            timeout=15,
        )
        if r.status_code != 200:
            print(f"ThreatFox Error: HTTP {r.status_code}")
            return 0, ""

        d = r.json()
        if not isinstance(d, dict):
            print("ThreatFox Error: Unexpected response format")
            return 0, ""
        if d.get("query_status") != "ok":
            print("Not found in ThreatFox")
            return 0, ""

        data = d.get("data")
        if not isinstance(data, list) or not data:
            print("Not found in ThreatFox")
            return 0, ""
        print(f"Found: {len(data)} result(s)")
        for item in data[:3]:
            if not isinstance(item, dict):
                continue
            print(
                f"Malware: {item.get('malware_printable')} | "
                f"Type: {item.get('threat_type')} | "
                f"Confidence: {item.get('confidence_level')}%"
            )
        best = max((i for i in data if isinstance(i, dict)), key=lambda i: int(i.get("confidence_level") or 0), default={})
        return int(best.get("confidence_level") or 0), best.get("threat_type", "") or ""
    except (requests.RequestException, ValueError) as e:
        print(f"ThreatFox Error: {e}")
        return 0, ""


def check_abuse(ip: str) -> int:
    print("\n--- [ AbuseIPDB ] ---")
    if not is_public_ipv4(ip):
        print("AbuseIPDB: Skipped (private/non-routable IP)")
        return 0
    if not ABUSE_KEY:
        print("No ABUSEIPDB_KEY found")
        return 0

    try:
        r = SESSION.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=15,
        )
        if r.status_code != 200:
            print(f"AbuseIPDB Error: HTTP {r.status_code}")
            return 0

        payload = r.json()
        if not isinstance(payload, dict):
            print("AbuseIPDB Error: Unexpected response format")
            return 0
        d = payload.get("data") or {}
        if not isinstance(d, dict):
            print("AbuseIPDB Error: Unexpected response format")
            return 0
        score = int(d.get("abuseConfidenceScore") or 0)
        print(f"Abuse Score: {score}% | Reports: {d.get('totalReports', 0)}")
        print(f"Country: {d.get('countryCode')} | ISP: {d.get('isp')}")
        return score
    except (requests.RequestException, ValueError) as e:
        print(f"AbuseIPDB Error: {e}")
        return 0


def _is_tor_indicator(hostnames: list, tags: list) -> bool:
    return any("tor" in str(h).lower() for h in hostnames) or any(
        str(t).lower() == "tor" for t in tags
    )


def _check_shodan_internetdb(ip: str) -> tuple[int, bool]:
    r2 = SESSION.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
    if r2.status_code == 404:
        print("Shodan: No host data found")
        return 0, False
    if r2.status_code != 200:
        print(f"InternetDB Error: HTTP {r2.status_code}")
        return 0, False
    d2 = r2.json()
    if not isinstance(d2, dict):
        print("InternetDB Error: Unexpected response format")
        return 0, False
    hostnames = d2.get("hostnames") or []
    vulns = list(d2.get("vulns") or [])
    tags = d2.get("tags") or []
    ports = d2.get("ports") or []
    is_tor = _is_tor_indicator(hostnames, tags)
    print(f"Hostnames: {hostnames}")
    print(f"Open Ports: {ports}")
    print(f"Tags: {tags}")
    print(f"Vulns: {vulns[:10] if vulns else 'None found'}")
    return len(vulns), is_tor


def check_shodan(ip: str) -> tuple[int, bool]:
    print("\n--- [ Shodan ] ---")
    if not is_public_ipv4(ip):
        print("Shodan: Skipped (private/non-routable IP)")
        return 0, False

    try:
        if not SHODAN_KEY:
            print("No SHODAN_API_KEY found in .env, using InternetDB...")
            return _check_shodan_internetdb(ip)

        r = SESSION.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": SHODAN_KEY},
            timeout=15,
        )
        if r.status_code == 404:
            print("Shodan: No host data found")
            return 0, False
        if r.status_code != 200:
            print(f"Shodan API: HTTP {r.status_code}, trying InternetDB...")
            return _check_shodan_internetdb(ip)

        d = r.json()
        if not isinstance(d, dict):
            print("Shodan Error: Unexpected response format")
            return 0, False
        hostnames = d.get("hostnames") or []
        vulns = list(d.get("vulns") or [])
        tags = d.get("tags") or []
        is_tor = _is_tor_indicator(hostnames, tags)

        print(f"Org: {d.get('org')} | ISP: {d.get('isp')}")
        print(f"Country: {d.get('country_name')} | City: {d.get('city')}")
        print(f"OS: {d.get('os')}")
        print(f"Open Ports: {d.get('ports')}")
        print(f"Hostnames: {hostnames}")
        print(f"Vulns: {vulns[:10] if vulns else 'None found'}")
        return len(vulns), is_tor
    except (requests.RequestException, ValueError) as e:
        print(f"Shodan Error: {e}")
        return 0, False


def save_blocked(
    ioc: str,
    ioc_type: str,
    vt_mal: int,
    abuse_score: int,
    fox_conf: int = 0,
) -> None:
    try:
        if os.path.exists("blocked.txt"):
            with open("blocked.txt", encoding="utf-8") as f:
                for line in f:
                    parts = [part.strip() for part in line.split("|")]
                    if len(parts) >= 3 and parts[2] == ioc:
                        print("Already logged in blocked.txt")
                        return

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open("blocked.txt", "a", encoding="utf-8") as f:
            f.write(
                f"{now} | {ioc_type} | {ioc} | "
                f"VT Malicious: {vt_mal} | AbuseIPDB: {abuse_score}% | "
                f"ThreatFox: {fox_conf}%\n"
            )
        print("Saved to blocked.txt")
    except OSError as e:
        print(f"Could not save to blocked.txt: {e}")


def show_verdict(
    ioc: str,
    ioc_type: str,
    vt_mal: int,
    fox_found: int,
    otx_pulses: int,
    abuse_score: int,
    shodan_vulns: int = 0,
    is_tor: bool = False,
    fox_threat_type: str = "",
) -> str:
    print("\n---------- FINAL VERDICT ----------")
    if (
        vt_mal >= 5
        or abuse_score >= 80
        or (abuse_score >= 50 and is_tor)
        or fox_found >= 90
        or (fox_found >= 80 and fox_threat_type == "botnet_cc")
    ):
        verdict = "MALICIOUS"
        print(f"VERDICT: MALICIOUS - BLOCK {ioc}")
        if is_tor and abuse_score >= 50 and vt_mal < 5:
            reason = "AbuseIPDB 50%+ on Tor hostname"
        elif abuse_score >= 80:
            reason = "AbuseIPDB confidence 80%+"
        elif vt_mal >= 5:
            reason = "High malicious score across multiple engines"
        else:
            reason = f"ThreatFox high confidence ({fox_found}%)"
        print(f"Reason: {reason}")
        save_blocked(ioc, ioc_type, vt_mal, abuse_score, fox_found)
    elif (
        vt_mal >= 1
        or abuse_score >= 20
        or fox_found > 0
        or otx_pulses >= 10
        or shodan_vulns >= 1
    ):
        verdict = "SUSPICIOUS"
        print(f"VERDICT: SUSPICIOUS - MONITOR {ioc}")
        print("Reason: Some engines flagged this indicator, but it is not confirmed as malware")
    else:
        verdict = "CLEAN"
        print(f"VERDICT: CLEAN - SAFE {ioc}")
        print("Reason: No engine confirmed this indicator as malicious")
    print("-----------------------------------")
    return verdict



def check_ioc(raw_input):
    ioc = refang_ioc(raw_input)
    fox_ioc = ioc
    ip_part, port = split_ip_port(ioc)
    if port is not None:
        ioc = ip_part
        print(f"[*] IP:port detected, checking IP: {ioc}")
    ioc_type = detect_type(ioc)
    if ioc_type == "unknown":
        print(f"\n[!] Unrecognized IOC format: {ioc}")
        return None
    if ioc_type == "domain":
        ioc = ioc.rstrip(".")
        fox_ioc = ioc
    print(f"\n[*] IOC: {ioc} | Type: {ioc_type}")
    vt_mal = check_vt(ioc, ioc_type)
    otx_pulses = check_otx(ioc, ioc_type)
    fox_found, fox_threat_type = check_threatfox(fox_ioc)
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
    verdict = show_verdict(ioc=ioc, ioc_type=ioc_type, vt_mal=vt_mal, fox_found=fox_found, otx_pulses=otx_pulses, abuse_score=abuse_score, shodan_vulns=shodan_vulns, is_tor=is_tor, fox_threat_type=fox_threat_type)
    print("\n" + "-" * 50)
    return {"ioc": ioc, "type": ioc_type, "vt_malicious": vt_mal, "threatfox": fox_found, "otx_pulses": otx_pulses, "abuse_score": abuse_score, "shodan_vulns": shodan_vulns, "is_tor": is_tor, "verdict": verdict}

def run_batch(input_file, output_file):
    try:
        with open(input_file) as f:
            iocs = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    except FileNotFoundError:
        print(f"[!] File not found: {input_file}")
        return
    print(f"[*] Batch mode: {len(iocs)} IOCs from {input_file}")
    results = []
    for idx, raw in enumerate(iocs, 1):
        print(f"\n===== [{idx}/{len(iocs)}] {raw} =====")
        try:
            result = check_ioc(raw)
        except Exception as e:
            print(f"[!] Error checking {raw}: {e}")
            result = None
        if result:
            results.append(result)
        if idx < len(iocs):
            time.sleep(15)
    if not results:
        print("[!] No results to save")
        return
    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)
    print(f"\n[+] Saved {len(results)} results to {output_file}")

def main() -> None:
    parser = argparse.ArgumentParser(description="HIDEROX - IOC Enrichment Tool")
    parser.add_argument("-f", "--file", help="Input file with one IOC per line (batch mode)")
    parser.add_argument("-o", "--output", default="results.csv", help="CSV output file for batch mode (default: results.csv)")
    args = parser.parse_args()
    print("=" * 50)
    print("  HIDEROX - IOC Enrichment Tool")
    print("  VT | OTX | ThreatFox | AbuseIPDB | Shodan")
    print("=" * 50)
    print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    if args.file:
        run_batch(args.file, args.output)
        return
    while True:
        try:
            raw_input = input("\nEnter IOC (IP/domain/hash/url) or 'q' to quit: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            break
        if raw_input.lower() in ("q", "quit", "exit"):
            break
        if not raw_input:
            continue
        check_ioc(raw_input)


if __name__ == "__main__":
    main()
