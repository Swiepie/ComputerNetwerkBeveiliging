"""
Challenge "Catalogue" - automatiseert de poortklop-sequentie die in de
opgave zelf volledig gedocumenteerd en toegelaten is (het is een opzettelijk
ingebouwd toegangsmechanisme, geen kwetsbaarheid): knock op 9001, 9002, 9003
in volgorde, binnen seq_timeout, en haal daarna meteen /flag op.
"""

import requests

BASE = "http://cns-test.idlab.uantwerpen.be"
KNOCK_SEQUENCE = [9001, 9002, 9003]  # uit knockd.conf
TIMEOUT = 5  # seconden per HTTP-request


def knock_and_fetch_flag() -> str:
    session = requests.Session()

    for port in KNOCK_SEQUENCE:
        url = f"{BASE}/knock/{port}"
        r = session.get(url, timeout=TIMEOUT)
        print(f"knock {port}: {r.status_code} {r.text.strip()}")

    # cmd_timeout = 10s, dus meteen opvragen na de laatste knock
    flag_res = session.get(f"{BASE}/flag", timeout=TIMEOUT)
    print(f"/flag: {flag_res.status_code}")
    return flag_res.text.strip()


if __name__ == "__main__":
    flag = knock_and_fetch_flag()
    print("\nFLAG:", flag)
