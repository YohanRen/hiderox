# Hiderox — Multi-Source IOC Enrichment CLI

**Hiderox** is a lightweight Python command-line threat intelligence tool that automates initial Indicator of Compromise (IOC) triage. It detects indicator types automatically (IPv4, Domain, URL, MD5, SHA-1, SHA-256) and queries five major threat intelligence feeds simultaneously to produce an actionable verdict (`MALICIOUS`, `SUSPICIOUS`, or `CLEAN`).

Built for SOC analysts, threat intelligence researchers, and incident responders including full mobile terminal compatibility on **Android via Termux**.

---

## Key Features
* **Automatic IOC Type Detection:** Parses and routes IPv4 addresses, domains, URLs, and MD5/SHA-1/SHA-256 file hashes using regex validation.
* **5-Source Intelligence Enrichment:**
  * **VirusTotal:** Multi-engine malware detection counts (`Malicious / Suspicious / Harmless`).
  * **ThreatFox (abuse.ch):** Active malware family attribution and threat type matching.
  * **AlienVault OTX:** Community threat pulse correlation and honeypot telemetry.
  * **AbuseIPDB:** IP abuse confidence scoring and historical reporting context.
  * **Shodan:** IP enrichment - country, city, open ports, and known vulnerabilities (CVEs).
* **Batch Mode:** Enrich a file of IOCs (one per line) and export verdicts to CSV.
* **Automated Verdict & Denylist Logging:** Aggregates cross-feed telemetry into a clear triage recommendation and automatically logs confirmed malicious indicators to `blocked.txt`.
* **Tor Hostname Escalation:** If Shodan shows a Tor hostname and AbuseIPDB confidence is 50% or higher, the verdict escalates straight to `MALICIOUS - BLOCK`, even when VirusTotal has no verdict. Tuned after testing against a real Hajime report where the delivery URL scored only 56% on AbuseIPDB.
* **VirusTotal Threshold:** 5 or more malicious engines escalates to `MALICIOUS - BLOCK`; 1-4 stays `SUSPICIOUS - MONITOR` to avoid false positives from a single noisy engine. Lowered from 10 after a Mozi delivery URL with 8 malicious detections was under-classified.
* **ThreatFox Botnet C2 Escalation:** A ThreatFox `botnet_cc` match at 80% or higher confidence escalates straight to `MALICIOUS - BLOCK`. Tuned after 6 live botnet C2 indicators were under-classified as suspicious despite 100% ThreatFox confidence.

---

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/YohanRen/hiderox.git
   cd hiderox
    ```

2. **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

3. **Create a `.env` file** in the project folder with your API keys:
    ```
    VT_API_KEY=your_key_here
    OTX_KEY=your_key_here
    THREATFOX_KEY=your_key_here
    ABUSEIPDB_KEY=your_key_here
    SHODAN_API_KEY=your_key_here
    ```
    Never commit your `.env` file. It is already listed in `.gitignore`.

## Usage

```bash
python hiderox.py
```

Paste an IOC when prompted: an IP address, domain, URL, or file hash (MD5/SHA-1/SHA-256). For URLs, HideRox extracts the IP and also checks it against AbuseIPDB and Shodan.


### Batch mode

Create `iocs.txt` with one IOC per line, then run:

```bash
python hiderox.py -f iocs.txt -o results.csv
```

`-o/--output` is optional and defaults to `results.csv`. Blank lines are skipped, and each IOC is enriched and written as a row in the CSV.

## Example

A URL that VirusTotal had no verdict on was still caught by cross-source enrichment:

```
IOC: http://102.220.160.141/update.exe
VirusTotal: Malicious 0 | Harmless 0
OTX: Not found in OTX
AbuseIPDB: Score 100% | Reports 1991
Shodan: Nigeria, Osogbo | Ports [995, 587, 143, 80, 22, 443, 21116]
Shodan Vulns: CVE-2023-44487, CVE-2025-23419
VERDICT: MALICIOUS - BLOCK
```

A Hajime delivery URL on a Tor hostname, silent on VirusTotal, OTX and ThreatFox:

```
IOC: http://66.212.187.209:40514/.i
VirusTotal: Malicious 0 | Harmless 0
AbuseIPDB: Score 56% | Reports 20
Shodan: United States, Washington | Hostname 66.212.187.209.tor.pathcom.com
VERDICT: MALICIOUS - BLOCK
Reason: AbuseIPDB 50%+ on Tor hostname
```

## Tests

```bash
python -m unittest discover -v
```

## Threat Intelligence Reports

Reports produced using hiderox enrichment: [threat-intelligence-reports](https://github.com/YohanRen/threat-intelligence-reports)
