"""
Hoofdstuk 5.2 - Needham-Schroeder / basis-KDC: simulatie van de replay-attack
op stap 3, volledig lokaal (Alice, Bob, KDC en aanvaller X zijn alle vier
gesimuleerd in dit script, geen netwerkverkeer).

Doel: laten zien dat B niet kan detecteren dat een ticket oud is wanneer er
geen timestamp/nonce-binding in de ticket zit, en wat een timestamp wel
oplost.
"""

import os
import time


def xor_stream(key: bytes, data: bytes) -> bytes:
    """Triviale 'encryptie' met een keystream afgeleid van de key (enkel voor demo/leesbaarheid)."""
    stream = (key * (len(data) // len(key) + 1))[: len(data)]
    return bytes(a ^ b for a, b in zip(data, stream))


def make_old_ticket(k_b: bytes, k_s: bytes, id_a: str) -> bytes:
    payload = k_s + b"||" + id_a.encode()
    return xor_stream(k_b, payload)


def replay_without_timestamp(k_b: bytes, old_ticket: bytes) -> bool:
    """B ontvangt gewoon het oude ticket opnieuw: zonder timestamp kan hij niets afkeuren."""
    decrypted = xor_stream(k_b, old_ticket)
    k_s, id_a = decrypted.split(b"||")
    print(f"B decrypt ticket -> sessionkey={k_s!r}, claimed identity={id_a!r}")
    print("B heeft geen enkele manier om te weten dat dit een OUD ticket is -> replay slaagt.")
    return True


def replay_with_timestamp(k_b: bytes, old_ticket_with_ts: bytes, max_age_seconds: int = 60) -> bool:
    decrypted = xor_stream(k_b, old_ticket_with_ts)
    k_s, id_a, ts_bytes = decrypted.split(b"||")
    ts = float(ts_bytes.decode())
    age = time.time() - ts
    print(f"B ziet timestamp={ts}, leeftijd van ticket = {age:.1f}s")
    if age > max_age_seconds:
        print(f"-> ticket ouder dan {max_age_seconds}s: GEWEIGERD (replay gedetecteerd).")
        return False
    print("-> ticket nog geldig, geaccepteerd.")
    return True


if __name__ == "__main__":
    K_B = os.urandom(16)   # langdurige sleutel tussen KDC en Bob
    K_S = os.urandom(16)   # oude sessiesleutel die ooit gelekt is naar aanvaller X

    print("=== Zonder timestamp (kwetsbaar, zoals basis-protocol) ===")
    old_ticket = make_old_ticket(K_B, K_S, "Alice")
    replay_without_timestamp(K_B, old_ticket)

    print("\n=== Met timestamp in de ticket (oplossing) ===")
    payload = K_S + b"||Alice||" + str(time.time() - 3600).encode()  # 1 uur oud
    old_ticket_ts = xor_stream(K_B, payload)
    replay_with_timestamp(K_B, old_ticket_ts, max_age_seconds=60)
