"""
Hoofdstuk 6 - HTTP/RTSP Digest Authentication: offline dictionary attack
op een VOLLEDIG BEKENDE/gegeven response (realm, nonce, method, digest_uri,
username zijn uit het netwerkverkeer gehaald en gegeven in de oefening).

Dit script implementeert gewoon de formules uit je samenvatting (HA1, HA2,
response) en test ze tegen een wordlist. Het praat niet met enige server -
het rekent enkel na of een kandidaat-wachtwoord dezelfde response oplevert
als wat in de meegegeven oefening/capture staat.
"""

import hashlib


def md5hex(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def digest_response(username: str, realm: str, password: str,
                     method: str, digest_uri: str, nonce: str) -> str:
    ha1 = md5hex(f"{username}:{realm}:{password}")
    ha2 = md5hex(f"{method}:{digest_uri}")
    return md5hex(f"{ha1}:{nonce}:{ha2}")


def crack(target_response: str, username: str, realm: str,
          method: str, digest_uri: str, nonce: str, wordlist_path: str) -> str | None:
    with open(wordlist_path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            candidate = line.strip()
            if not candidate:
                continue
            if digest_response(username, realm, candidate, method, digest_uri, nonce) == target_response:
                return candidate
    return None


if __name__ == "__main__":
    # Vul hier de waarden in die je uit de opgave/capture haalt:
    USERNAME = "alice"
    REALM = "example.org"
    METHOD = "GET"
    DIGEST_URI = "/protected/resource"
    NONCE = "dcd98b7102dd2f0e8b11d0f600bfb0c093"
    TARGET_RESPONSE = "6629fae49393a05397450978507c4ef1"  # response uit het verkeer
    WORDLIST = "wordlist.txt"  # bv. Handshake/wordlist.txt of je eigen lijst

    found = crack(TARGET_RESPONSE, USERNAME, REALM, METHOD, DIGEST_URI, NONCE, WORDLIST)
    print("Gevonden wachtwoord:", found if found else "niet gevonden in wordlist")
