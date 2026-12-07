import requests, re, datetime, os
k=re.search(r'k="([^"]+)"', open("hiderox.py").read()).group(1)
u="https://threatfox-api.abuse.ch/api/v1/"
R="\033[91m"; G="\033[92m"; Y="\033[93m"; C="\033[96m"; P="\033[95m"; W="\033[0m"; B="\033[1m"
os.system("clear")
print(P+B+"""
██╗  ██╗██╗██████╗ ███████╗██████╗  ██████╗ ██╗  ██╗
██║  ██║██║██╔══██╗██╔════╝██╔══██╗██╔═══██╗╚██╗██╔╝
███████║██║██║  ██║█████╗  ██████╔╝██║   ██║ ╚███╔╝ 
██╔══██║██║██║  ██║██╔══╝  ██╔══██╗██║   ██║ ██╔██╗ 
██║  ██║██║██████╔╝███████╗██║  ██║╚██████╔╝██╔╝ ██╗
╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝
"""+W)
print(C+"        [ Threat Intelligence Checker ]"+W)
print(Y+"        by Hiderox | Powered by ThreatFox"+W)
print("="*55)
print(G+" [1] Check Single IOC (Domain / IP / Hash)"+W)
print(G+" [2] View Saved Results"+W)
print(G+" [3] Clear Results"+W)
print(R+" [0] Exit"+W)
print("="*55)
def save(line):
 open("results.txt","a").write(f"{datetime.datetime.now()} | {line}\n")
def check(t):
 if re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', t): typ="HASH"
 elif re.match(r'^\d+\.\d+\.\d+\.\d+$', t): typ="IP"
 else: typ="DOMAIN / URL"
 print(C+"Type Detected: "+typ+W)
 try:
  r=requests.post(u, json={"query":"search_ioc","search_term":t}, headers={"Auth-Key":k}, timeout=30).json()
 except Exception as e: print(R+"Network Error: "+str(e)+W); return
 d=r.get("data"); status=r.get("query_status")
 print("Status:", status)
 if isinstance(d, str) or not d:
  print(G+"[+] No result / Clean - "+str(d)+W); save(f"{t} | {typ} | {status} | CLEAN"); print("Saved!"); return
 for x in d:
  if isinstance(x, dict):
   print("\n"+R+"[!] MALICIOUS FOUND [!]"+W)
   print("IOC:", x.get("ioc")); print("Type:", x.get("ioc_type"))
   print(Y+"Threat: "+str(x.get("threat_type_desc"))+W)
   print("Malware:", x.get("malware")); print("Confidence:", x.get("confidence_level"))
   print(R+"Compromised: "+str(x.get("is_compromised"))+W)
   print("First Seen:", x.get("first_seen")); print("Reporter:", x.get("reporter"))
   save(f"{t} | {typ} | {x.get('threat_type_desc')} | {x.get('malware')} | Conf:{x.get('confidence_level')}")
   print(G+"Saved to results.txt"+W)
  else: print(x)
while True:
 c=input("\nHiderox > Choose [1/2/3/0]: ").strip()
 if c=="1":
  t=input("Paste Domain / IP / Hash: ").strip()
  if t.lower() in ["exit","quit"]: continue
  if t: check(t)
 elif c=="2":
  print("\n--- results.txt ---")
  try: print(open("results.txt").read())
  except: print("No results yet")
 elif c=="3":
  open("results.txt","w").write(""); print(G+"Results cleared!"+W)
 elif c=="0": print(P+"Bye Hiderox!"+W); break
 else: print(R+"Invalid! Choose 1,2,3 or 0"+W)