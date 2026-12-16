"""
Doorman - port knocking

De configuratie (knockd.conf) zegt letterlijk wat je moet doen:
  sequence    = 9001,9002,9003     -> klop in exact deze volgorde
  seq_timeout = 10                 -> de hele klop-reeks moet binnen 10s gebeuren
  cmd_timeout = 10                 -> /flag blijft daarna nog 10s open

Een "klop" is hier geen echt TCP-port-knock pakket, maar gewoon een
HTTP-aanvraag naar /knock/<poort>, zo staat het in de opdracht:

    GET /knock/9001
    GET /knock/9002
    GET /knock/9003
    GET /flag          <- meteen daarna, binnen de 10 seconden
"""

import requests
import re

BASE = "http://cns-test.idlab.uantwerpen.be:50023/"
SEQUENCE = [9001, 9002, 9003]
FLAG_RE = re.compile(r"cns{[^}]*}")


def main():
    session = requests.Session()   # zelfde "verbinding"/IP voor alle aanvragen

    # 1) Op de deur kloppen, in de juiste volgorde
    for poort in SEQUENCE:
        r = session.get(f"{BASE}/knock/{poort}", timeout=10)
        print(f"knock {poort}: status {r.status_code}  -> {r.text[:100]}")

    # 2) Onmiddellijk daarna de flag opvragen, binnen de 10s-tijdslimiet
    r = session.get(f"{BASE}/flag", timeout=10)
    print(f"\n/flag: status {r.status_code}")
    print(r.text)

    m = FLAG_RE.search(r.text)
    if m:
        print("\nFLAG:", m.group(0))
    else:
        print("\nGeen flag gevonden in de respons. Stuur deze volledige output door.")


if __name__ == "__main__":
    main()


