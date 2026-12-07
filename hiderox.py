import os
import requests

k = os.environ.get("THREATFOX_KEY")
u = "https://threatfox-api.abuse.ch/api/v1/"
h = {"Auth-Key": k}
t = input("Paste link: ")
r = requests.post(u, json={"query":"search_ioc","search_term":t}, headers=h, timeout=30)
print(r.text)
