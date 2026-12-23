# Hiderox — Multi-Source IOC Enrichment CLI

**Hiderox** is a lightweight Python command-line threat intelligence tool that automates initial Indicator of Compromise (IOC) triage. It detects indicator types automatically (IPv4, Domain, URL, MD5, SHA-1, SHA-256) and queries four major threat intelligence feeds simultaneously to produce an actionable verdict (`MALICIOUS`, `SUSPICIOUS`, or `CLEAN`).

Built for SOC analysts, threat intelligence researchers, and incident responders including full mobile terminal compatibility on **Android via Termux**.

---

## Key Features
* **Automatic IOC Type Detection:** Parses and routes IPv4 addresses, domains, URLs, and MD5/SHA-1/SHA-256 file hashes using regex validation.
* **4-Source Intelligence Enrichment:**
  * **VirusTotal:** Multi-engine malware detection counts (`Malicious / Suspicious / Harmless`).
  * **ThreatFox (abuse.ch):** Active malware family attribution and threat type matching.
  * **AlienVault OTX:** Community threat pulse correlation and honeypot telemetry.
  * **AbuseIPDB:** IP abuse confidence scoring and historical reporting context.
* **Automated Verdict & Denylist Logging:** Aggregates cross-feed telemetry into a clear triage recommendation and automatically logs confirmed malicious indicators to `blocked.txt`.

---

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd hiderox
