# Hiderox - IOC Checker

Hiderox checks an Indicator of Compromise (domain / IP / hash) against ThreatFox, VirusTotal, AlienVault OTX and AbuseIPDB then gives you a clear VERDICT.

## Features
- Check IOC on ThreatFox (abuse.ch)
- Check IOC on VirusTotal
- Auto VERDICT: MALICIOUS / SUSPICIOUS / CLEAN

## Setup
git clone https://github.com/Kashmirkk/hiderox.git
cd hiderox
pip install requests
export THREATFOX_KEY="your-threatfox-key"
export VT_API_KEY="your-virustotal-key"

## Usage
python hiderox.py

Paste IOC when asked. Example hash 44d88612fea8a8f36de82e1278abb02f gives Malicious 66 and VERDICT MALICIOUS - BLOCK / ADD TO DENYLIST

## Disclaimer
For learning / SOC analysis. Use responsibly.
