"""
"Phone Book" stijl oefening - ElGamal key-substitution aanval op een
directory-service die iedereen toelaat een publieke sleutel onder een
willekeurige naam te registreren.

Dit demonstreert exact de zwakte uit je samenvatting, Deel 1.1: een
sleuteluitwisseling zonder authenticatie van de publieke sleutel is kwetsbaar
voor substitutie. Door zelf een sleutelpaar te registreren onder de naam
"Bob", versleutelt Alice (die enkel de naam "Bob" opvraagt, niet een
geverifieerde identiteit) in werkelijkheid naar onze sleutel. Omdat we de
bijhorende private key kennen, kunnen we gewoon normaal ontcijferen - er wordt
geen enkele kwetsbaarheid in de ElGamal-wiskunde zelf misbruikt.

Pas BASE/veldnamen aan op basis van de echte JSON-vormen van de server
(print-statements tonen alles, zodat je snel kan aanpassen als een veldnaam
anders heet).
"""

import random

import requests

BASE = "http://cns-test.idlab.uantwerpen.be:50011"
MY_NAME = "Bob"  # naam waaronder we ONZE sleutel registreren


def get_params() -> tuple[int, int]:
    r = requests.get(f"{BASE}/params")
    r.raise_for_status()
    data = r.json()
    print("[params]", data)
    return int(data["p"]), int(data["g"])


def gen_keypair(p: int, g: int) -> tuple[int, int]:
    x = random.randrange(2, p - 2)
    y = pow(g, x, p)
    return x, y


def register(name: str, y: int) -> requests.Response:
    r = requests.post(f"{BASE}/directory", json={"name": name, "y": str(y)})
    print("[register]", r.status_code, r.text)
    return r


def list_directory() -> dict:
    r = requests.get(f"{BASE}/directory")
    data = r.json()
    print("[directory]", data)
    return data


def get_send(to: str) -> dict:
    r = requests.get(f"{BASE}/send", params={"to": to})
    r.raise_for_status()
    data = r.json()
    print("[send]", data)
    return data


def elgamal_decrypt(c1: int, c2: int, x: int, p: int) -> int:
    s = pow(c1, x, p)
    s_inv = pow(s, -1, p)  # Python 3.8+
    return (c2 * s_inv) % p


def int_to_bytes(m: int) -> bytes:
    length = max(1, (m.bit_length() + 7) // 8)
    return m.to_bytes(length, "big")


def main() -> None:
    p, g = get_params()

    x, y = gen_keypair(p, g)
    print(f"[keypair] x={x}")
    print(f"[keypair] y={y}")

    register(MY_NAME, y)
    list_directory()

    data = get_send(MY_NAME)

    # Pas deze veldnamen aan op basis van wat /send echt teruggeeft.
    c1 = int(data["c1"])
    c2 = int(data["c2"])

    m = elgamal_decrypt(c1, c2, x, p)
    secret = int_to_bytes(m)

    print("\n[+] Decrypted int:", m)
    print("[+] Decrypted bytes:", secret)
    try:
        print("[+] As text:", secret.decode())
    except UnicodeDecodeError:
        print("[+] (geen geldige UTF-8 tekst, laat als bytes staan)")


if __name__ == "__main__":
    main()
