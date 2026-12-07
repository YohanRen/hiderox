import requests
k="e5b0fe2e9a9ff81de7d67cc21f8f8513c002100d20564d46"
u="https://threatfox-api.abuse.ch/api/v1/"
h={"Auth-Key":k}
t=input("Paste link: ")
r=requests.post(u,json={"query":"search_ioc","search_term":t},headers=h,timeout=30)
print(r.json())