# HIDEROX - Threat Intelligence Checker
by Hiderox | Powered by ThreatFox + VirusTotal

Check Domain / IP / Hash against ThreatFox + VirusTotal databases.
Catch Botnet C&C, Malware, Phishing, Vidar, etc.
Correlate 2 feeds for faster IOC triage.

## Install
pkg install python git
pip install requests
git clone https://github.com/YohanRen/hiderox.git
cd hiderox

## Setup API Keys (Free)
1. ThreatFox: Go to https://threatfox.abuse.ch - Create free account, copy your Auth-Key
2. VirusTotal: Go to https://www.virustotal.com - Sign up, copy your API Key

## Set Keys (no hardcoding)
export THREATFOX_KEY="your-threatfox-key"
export VT_API_KEY="your-vt-key"

## Run
python hiderox.py

Paste IOC (domain / IP / hash) when asked.
Example: google.com -> VT: 0 malicious, Clean
Example: 44d88612fea8a8f36de82e1278abb02f -> VT: 65 malicious, Malicious

## What it does
- ThreatFox: Checks historical threat intel, malware family, confidence
- VirusTotal: Checks current reputation, malicious / suspicious / harmless stats
- Verdict: Correlate both for Clean / Suspicious / Malicious decision
