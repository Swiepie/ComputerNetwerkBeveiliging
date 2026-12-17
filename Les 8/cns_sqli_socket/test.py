import json
import time
import requests

BASE_URL = "http://cns-test.idlab.uantwerpen.be:50013/search"


def probe(label, payload, delay=1.0, timeout=6):
    try:
        r = requests.get(
            BASE_URL, params={"q": payload},
            headers={"Connection": "close"}, timeout=timeout,
        )        print(f"=== {label} -> Status {r.status_code} ===")
        try:
            data = r
            return data
        except ValueError:
            print(r.text[:500])
            return None
    except requests.RequestException as exc:
        print(f"{label} -> Fout: {exc}")
        return None
    finally:
        time.sleep(delay)


probe(
    "flag",
    "q='",
)