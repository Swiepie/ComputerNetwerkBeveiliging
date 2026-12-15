"""
Opdracht "SSH" - rekenhulp voor de Diffie-Hellman key exchange van SSH
(zoals in je samenvatting, sectie Hoofdstuk 6.3).

heartbleed.py in de opdracht is leeg: vermoedelijk moet je zelf, op basis van
parameters die je uit een pcap/opgave haalt (p, g, e, f, ...), de gedeelde
sleutel K en/of de exchange hash H berekenen en vergelijken met een
gegeven/verwacht resultaat (bv. om te bewijzen dat een MITM onmogelijk is
zonder de hostkey, of net om een flag te reconstrueren uit een gegeven K).

Vul de parameters hieronder in zodra je ze uit je opgave/pcap hebt gehaald
(bv. met tshark/Wireshark op een meegeleverde capture - dat hoort niet bij
"live aanvallen", dit is gewoon de wiskunde narekenen).
"""

import hashlib


def compute_shared_secret(base: int, exponent: int, modulus: int) -> int:
    """K = base^exponent mod modulus (client: f^x mod p, server: e^y mod p)."""
    return pow(base, exponent, modulus)


def int_to_mpint_bytes(n: int) -> bytes:
    """SSH mpint-encodering: big-endian, met een leidende 0x00 als het hoogste bit gezet is."""
    if n == 0:
        return b"\x00"
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b


def ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def exchange_hash(V_C: bytes, V_S: bytes, I_C: bytes, I_S: bytes,
                   K_S: bytes, e: int, f: int, K: int,
                   hash_algo: str = "sha256") -> bytes:
    """
    H = hash( V_C || V_S || I_C || I_S || K_S || e || f || K )
    waarbij elk stuk als SSH-string (lengte-geprefixt) gecodeerd wordt,
    behalve e, f, K die als mpint gecodeerd worden (zelf al lengte-geprefixt
    via ssh_string(int_to_mpint_bytes(...))).
    """
    buf = b"".join([
        ssh_string(V_C), ssh_string(V_S),
        ssh_string(I_C), ssh_string(I_S),
        ssh_string(K_S),
        ssh_string(int_to_mpint_bytes(e)),
        ssh_string(int_to_mpint_bytes(f)),
        ssh_string(int_to_mpint_bytes(K)),
    ])
    h = hashlib.new(hash_algo)
    h.update(buf)
    return h.digest()


if __name__ == "__main__":
    # Voorbeeld-skelet - vervang door echte waarden uit je opgave/capture
    p = 23  # DH-groepmodulus (in echt gebruik enorm, hier klein voor demo)
    g = 5

    x = 6   # client private
    y = 15  # server private

    e = pow(g, x, p)
    f = pow(g, y, p)

    K_client = compute_shared_secret(f, x, p)
    K_server = compute_shared_secret(e, y, p)
    print(f"e={e} f={f}")
    print(f"K (client) = {K_client}")
    print(f"K (server) = {K_server}")
    assert K_client == K_server

    # H berekenen vereist ook V_C, V_S, I_C, I_S, K_S (host key blob) uit de capture:
    # H = exchange_hash(V_C, V_S, I_C, I_S, K_S, e, f, K_client)
    # print(H.hex())
