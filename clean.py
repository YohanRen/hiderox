import datetime
import os
import re

import requests

from hiderox import THREATFOX_KEY, is_valid_ipv4, refang_ioc

URL = "https://threatfox-api.abuse.ch/api/v1/"
R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
C = "\033[96m"
P = "\033[95m"
W = "\033[0m"
B = "\033[1m"


def save(line: str) -> None:
    with open("results.txt", "a", encoding="utf-8") as f:
        f.write(f"{datetime.datetime.now()} | {line}\n")


def check(t: str, api_key: str) -> None:
    t = refang_ioc(t)
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", t):
        typ = "HASH"
    elif is_valid_ipv4(t):
        typ = "IP"
    else:
        typ = "DOMAIN / URL"
    print(C + "Type Detected: " + typ + W)
    try:
        resp = requests.post(
            URL,
            json={"query": "search_ioc", "search_term": t},
            headers={"Auth-Key": api_key},
            timeout=30,
        )
        if resp.status_code != 200:
            print(R + f"API Error: HTTP {resp.status_code}" + W)
            return
        r = resp.json()
    except (requests.RequestException, ValueError) as e:
        print(R + "Network Error: " + str(e) + W)
        return

    if not isinstance(r, dict):
        print(R + "API Error: Unexpected response format" + W)
        return

    d = r.get("data")
    status = r.get("query_status")
    print("Status:", status)
    if isinstance(d, str) or not d:
        print(G + "[+] No result / Clean - " + str(d) + W)
        save(f"{t} | {typ} | {status} | CLEAN")
        print("Saved!")
        return

    for x in d:
        if isinstance(x, dict):
            print("\n" + R + "[!] MALICIOUS FOUND [!]" + W)
            print("IOC:", x.get("ioc"))
            print("Type:", x.get("ioc_type"))
            print(Y + "Threat: " + str(x.get("threat_type_desc")) + W)
            print("Malware:", x.get("malware"))
            print("Confidence:", x.get("confidence_level"))
            print(R + "Compromised: " + str(x.get("is_compromised")) + W)
            print("First Seen:", x.get("first_seen"))
            print("Reporter:", x.get("reporter"))
            save(
                f"{t} | {typ} | {x.get('threat_type_desc')} | "
                f"{x.get('malware')} | Conf:{x.get('confidence_level')}"
            )
            print(G + "Saved to results.txt" + W)
        else:
            print(x)


def main() -> None:
    api_key = THREATFOX_KEY or os.environ.get("THREATFOX_KEY")
    if not api_key:
        print(R + "Error: THREATFOX_KEY not found. Set it in .env or your environment." + W)
        raise SystemExit(1)

    os.system("cls" if os.name == "nt" else "clear")
    print(
        P
        + B
        + """
██╗  ██╗██╗██████╗ ███████╗██████╗  ██████╗ ██╗  ██╗
██║  ██║██║██╔══██╗██╔════╝██╔══██╗██╔═══██╗╚██╗██╔╝
███████║██║██║  ██║█████╗  ██████╔╝██║   ██║ ╚███╔╝ 
██╔══██║██║██║  ██║██╔══╝  ██╔══██╗██║   ██║ ██╔██╗ 
██║  ██║██║██████╔╝███████╗██║  ██║╚██████╔╝██╔╝ ██╗
╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝
"""
        + W
    )
    print(C + "        [ Threat Intelligence Checker ]" + W)
    print(Y + "        by Hiderox | Powered by ThreatFox" + W)
    print("=" * 55)
    print(G + " [1] Check Single IOC (Domain / IP / Hash)" + W)
    print(G + " [2] View Saved Results" + W)
    print(G + " [3] Clear Results" + W)
    print(R + " [0] Exit" + W)
    print("=" * 55)

    while True:
        try:
            c = input("\nHiderox > Choose [1/2/3/0]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n" + P + "Bye Hiderox!" + W)
            break
        if c == "1":
            try:
                t = input("Paste Domain / IP / Hash: ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n" + P + "Bye Hiderox!" + W)
                break
            if t.lower() in ["exit", "quit"]:
                continue
            if t:
                check(t, api_key)
        elif c == "2":
            print("\n--- results.txt ---")
            try:
                with open("results.txt", encoding="utf-8") as f:
                    print(f.read())
            except FileNotFoundError:
                print("No results yet")
        elif c == "3":
            with open("results.txt", "w", encoding="utf-8") as f:
                f.write("")
            print(G + "Results cleared!" + W)
        elif c == "0":
            print(P + "Bye Hiderox!" + W)
            break
        else:
            print(R + "Invalid! Choose 1,2,3 or 0" + W)


if __name__ == "__main__":
    main()
