#!/usr/bin/env python3
"""
Offline TLS-sessie-decryptor voor de 'weak RSA server key' challenge.

Vereisten:
    pip install cryptography sympy

Gebruik:
    python3 decrypt_weak_rsa_tls.py challenge.pcap

Wat dit script doet:
    1. Parseert de pcap zelf (geen scapy/tshark nodig) en haalt de TCP-stream
       op poort 443 eruit.
    2. Herkent de onversleutelde TLS-handshake: ClientHello, ServerHello,
       Certificate, ClientKeyExchange, ChangeCipherSpec/Finished.
    3. Deze "oude server" gebruikt een niet-export maar wél veel te kort
       RSA-sleutelpaar (511 bit) voor de (statische) RSA-sleuteluitwisseling
       (cipher suite TLS_RSA_WITH_AES_128_CBC_SHA). Een modulus van die
       grootte is in een fractie van een seconde te ontbinden: p en q
       blijken bovendien ook nog eens extreem dicht bij elkaar te liggen,
       wat zelfs Fermat-factorisatie meteen zou laten slagen.
    4. Met p en q wordt de RSA private exponent d herberekend, waarmee de
       door de client verzonden encrypted premaster secret (uit
       ClientKeyExchange) ontsleuteld wordt.
    5. Via de TLS 1.0 PRF (RFC 2246 §5) wordt daaruit eerst de master
       secret en vervolgens het volledige key block (MAC-sleutels,
       encryptiesleutels, IV's voor beide richtingen) afgeleid.
    6. De Finished- en Application-Data-records worden met AES-128-CBC
       gedecrypt, met correcte IV-chaining (TLS 1.0 gebruikt géén
       expliciete per-record IV: de IV van elk record is het laatste
       ciphertext-blok van het vorige record in diezelfde richting).

LET OP: dit script gaat ervan uit dat elk TLS-record in zijn eigen TCP-
segment zit (geen coalescing/fragmentatie) — dat klopt voor deze
challenge-pcap.
"""

import sys
import struct
import hmac
import hashlib

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography import x509
except ImportError:
    print("Dit script heeft het 'cryptography' package nodig:")
    print("    pip install cryptography --break-system-packages")
    sys.exit(1)

try:
    from sympy import factorint
except ImportError:
    print("Dit script heeft het 'sympy' package nodig (voor het factoriseren):")
    print("    pip install sympy --break-system-packages")
    sys.exit(1)


# ---------------------------------------------------------------------------
# 1. Pcap + Ethernet/IP/TCP-parsing (pure Python, geen externe tools nodig)
# ---------------------------------------------------------------------------

def read_pcap(path):
    """Leest een klassieke (niet-pcapng) pcap-file in en geeft een lijst
    van ruwe pakket-bytes terug."""
    with open(path, "rb") as f:
        data = f.read()

    magic = data[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise ValueError("Geen klassiek pcap-bestand (magic number klopt niet)")

    offset = 24  # globale header is altijd 24 bytes
    pkts = []
    while offset < len(data):
        if offset + 16 > len(data):
            break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", data[offset:offset + 16])
        offset += 16
        pkt = data[offset:offset + incl_len]
        offset += incl_len
        pkts.append(pkt)
    return pkts


def parse_tcp_segment(pkt):
    """Geeft (src_ip, sport, dst_ip, dport, payload) terug voor een
    Ethernet+IPv4+TCP-frame, of None als dit geen zo'n frame is."""
    if len(pkt) < 14 + 20 + 20:
        return None
    ethertype = struct.unpack(">H", pkt[12:14])[0]
    if ethertype != 0x0800:
        return None  # geen IPv4

    ip = pkt[14:]
    if (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0xF) * 4
    proto = ip[9]
    if proto != 6:
        return None  # geen TCP
    src_ip = ".".join(str(b) for b in ip[12:16])
    dst_ip = ".".join(str(b) for b in ip[16:20])

    tcp = ip[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack(">HH", tcp[0:4])
    data_offset = (tcp[12] >> 4) * 4
    payload = tcp[data_offset:]
    return src_ip, sport, dst_ip, dport, payload


# ---------------------------------------------------------------------------
# 2. TLS record- en handshake-parsing
# ---------------------------------------------------------------------------

def iter_tls_records(data):
    """Splitst ruwe bytes op in TLS-records: (content_type, version, body)."""
    off = 0
    recs = []
    while off + 5 <= len(data):
        ctype, ver_major, ver_minor, length = struct.unpack(">BBBH", data[off:off + 5])
        body = data[off + 5:off + 5 + length]
        recs.append((ctype, (ver_major, ver_minor), body))
        off += 5 + length
    return recs


def iter_handshake_msgs(body):
    """Splitst de body van een handshake-record (type 22) op in losse
    handshake-berichten: (msg_type, msg_body)."""
    off = 0
    msgs = []
    while off + 4 <= len(body):
        mtype = body[off]
        mlen = struct.unpack(">I", b"\x00" + body[off + 1:off + 4])[0]
        mbody = body[off + 4:off + 4 + mlen]
        msgs.append((mtype, mbody))
        off += 4 + mlen
    return msgs


# TLS content types
CT_CHANGE_CIPHER_SPEC = 20
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23

# Handshake message types
HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2
HS_CERTIFICATE = 11
HS_SERVER_HELLO_DONE = 14
HS_CLIENT_KEY_EXCHANGE = 16
HS_FINISHED = 20


# ---------------------------------------------------------------------------
# 3. RSA-modulus factoriseren
# ---------------------------------------------------------------------------

def factor_weak_rsa_modulus(n):
    """Ontbindt een (te) kleine/zwakke RSA-modulus n in zijn twee
    priemfactoren p en q. sympy probeert hiervoor automatisch meerdere
    technieken (o.a. Pollard rho/p-1, en impliciet Fermat-achtig gedrag
    wanneer p en q dicht bij elkaar liggen)."""
    factors = factorint(n)
    primes = list(factors.keys())
    if len(primes) != 2 or any(exp != 1 for exp in factors.values()):
        raise RuntimeError(f"Onverwachte factorisatie van n: {factors}")
    p, q = primes
    assert p * q == n
    return p, q


# ---------------------------------------------------------------------------
# 4. TLS 1.0 PRF en key-derivation (RFC 2246 §5 / §6.3)
# ---------------------------------------------------------------------------

def p_hash(hash_func, secret, seed, out_len):
    out = b""
    a = seed
    while len(out) < out_len:
        a = hmac.new(secret, a, hash_func).digest()
        out += hmac.new(secret, a + seed, hash_func).digest()
    return out[:out_len]


def tls10_prf(secret, label, seed, out_len):
    """TLS 1.0/1.1 PRF: P_MD5(S1, ...) XOR P_SHA1(S2, ...), met S1/S2 de
    (overlappende) helften van het geheim."""
    half = (len(secret) + 1) // 2
    s1 = secret[:half]
    s2 = secret[len(secret) - half:]
    seed_full = label + seed
    md5_out = p_hash(hashlib.md5, s1, seed_full, out_len)
    sha1_out = p_hash(hashlib.sha1, s2, seed_full, out_len)
    return bytes(a ^ b for a, b in zip(md5_out, sha1_out))


# ---------------------------------------------------------------------------
# 5. AES-128-CBC-decryptie met TLS 1.0-stijl IV-chaining
# ---------------------------------------------------------------------------

def cbc_decrypt(ciphertext, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def strip_tls_padding_and_mac(plaintext, mac_len):
    pad_len = plaintext[-1]
    content_and_mac = plaintext[:-(pad_len + 1)]
    mac = content_and_mac[-mac_len:]
    content = content_and_mac[:-mac_len]
    return content, mac


# ---------------------------------------------------------------------------
# 6. Main
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print(f"Gebruik: {sys.argv[0]} <challenge.pcap>")
        sys.exit(1)

    pcap_path = sys.argv[1]
    print(f"[*] Pcap inlezen: {pcap_path}")
    pkts = read_pcap(pcap_path)

    tls_payloads = []  # (src_ip, dst_ip, payload) in volgorde, enkel TCP-segmenten met data
    for pkt in pkts:
        parsed = parse_tcp_segment(pkt)
        if parsed is None:
            continue
        src_ip, sport, dst_ip, dport, payload = parsed
        if payload and 443 in (sport, dport):
            tls_payloads.append((src_ip, dst_ip, payload))

    client_ip = tls_payloads[0][0]
    server_ip = tls_payloads[0][1]
    print(f"[*] Client: {client_ip}  Server: {server_ip}")

    client_random = server_random = None
    cert_der = None
    enc_premaster = None
    # per richting: lijst van (content_type, body) van alle post-handshake
    # encrypted records (Finished + Application Data), in volgorde
    enc_records = {"c2s": [], "s2c": []}
    seen_client_ccs = seen_server_ccs = False

    for src_ip, dst_ip, payload in tls_payloads:
        direction = "c2s" if src_ip == client_ip else "s2c"
        for ctype, ver, body in iter_tls_records(payload):
            if ctype == CT_HANDSHAKE and not (
                (direction == "c2s" and seen_client_ccs) or
                (direction == "s2c" and seen_server_ccs)
            ):
                for mtype, mbody in iter_handshake_msgs(body):
                    if mtype == HS_CLIENT_HELLO:
                        client_random = mbody[2:34]
                    elif mtype == HS_SERVER_HELLO:
                        server_random = mbody[2:34]
                    elif mtype == HS_CERTIFICATE:
                        tot_len = struct.unpack(">I", b"\x00" + mbody[0:3])[0]
                        off = 3
                        clen = struct.unpack(">I", b"\x00" + mbody[off:off + 3])[0]
                        off += 3
                        cert_der = mbody[off:off + clen]  # eerste cert = server cert
                    elif mtype == HS_CLIENT_KEY_EXCHANGE:
                        pml = struct.unpack(">H", mbody[0:2])[0]
                        enc_premaster = mbody[2:2 + pml]
            elif ctype == CT_CHANGE_CIPHER_SPEC:
                if direction == "c2s":
                    seen_client_ccs = True
                else:
                    seen_server_ccs = True
            elif ctype in (CT_HANDSHAKE, CT_APPLICATION_DATA):
                # na de eigen ChangeCipherSpec is dit versleutelde data
                # (Finished, resp. Application Data)
                enc_records[direction].append((ctype, body))

    if not all([client_random, server_random, cert_der, enc_premaster]):
        raise RuntimeError("Kon niet alle handshake-componenten in de pcap vinden")

    # --- RSA-publieke sleutel uit het servercertificaat halen ---
    cert = x509.load_der_x509_certificate(cert_der)
    pub_numbers = cert.public_key().public_numbers()
    n, e = pub_numbers.n, pub_numbers.e
    print(f"[*] RSA-modulus: {n.bit_length()} bit")

    # --- Zwakke modulus factoriseren ---
    print("[*] Modulus factoriseren...")
    p, q = factor_weak_rsa_modulus(n)
    print(f"[+] p = {p}")
    print(f"[+] q = {q}")
    print(f"[+] |p - q| = {abs(p - q)}  (p en q liggen opvallend dicht bij elkaar)")

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    # --- Premaster secret ontsleutelen (RSA + PKCS#1 v1.5-padding strippen) ---
    c = int.from_bytes(enc_premaster, "big")
    m = pow(c, d, n)
    em = m.to_bytes((n.bit_length() + 7) // 8, "big")
    if em[0:2] != b"\x00\x02":
        raise RuntimeError("Ongeldige PKCS#1 v1.5-padding na RSA-decryptie")
    sep = em.index(b"\x00", 2)
    premaster_secret = em[sep + 1:]
    print(f"[+] Premaster secret ({len(premaster_secret)} bytes): {premaster_secret.hex()}")

    # --- TLS 1.0 key-derivation ---
    master_secret = tls10_prf(premaster_secret, b"master secret",
                               client_random + server_random, 48)
    key_block = tls10_prf(master_secret, b"key expansion",
                           server_random + client_random, 104)

    MAC_LEN, KEY_LEN, IV_LEN = 20, 16, 16  # SHA1-MAC, AES-128, AES-blokgrootte
    off = 0
    client_mac_key = key_block[off:off + MAC_LEN]; off += MAC_LEN
    server_mac_key = key_block[off:off + MAC_LEN]; off += MAC_LEN
    client_key = key_block[off:off + KEY_LEN]; off += KEY_LEN
    server_key = key_block[off:off + KEY_LEN]; off += KEY_LEN
    client_iv = key_block[off:off + IV_LEN]; off += IV_LEN
    server_iv = key_block[off:off + IV_LEN]; off += IV_LEN

    # --- Records per richting decrypten, met IV-chaining ---
    def decrypt_direction(records, key, iv):
        out = []
        for ctype, body in records:
            pt = cbc_decrypt(body, key, iv)
            content, _mac = strip_tls_padding_and_mac(pt, MAC_LEN)
            out.append((ctype, content))
            iv = body[-IV_LEN:]  # laatste ciphertext-blok = IV van het volgende record
        return out

    c2s_plain = decrypt_direction(enc_records["c2s"], client_key, client_iv)
    s2c_plain = decrypt_direction(enc_records["s2c"], server_key, server_iv)

    print("\n" + "=" * 70)
    print("Gedecrypte TLS-records")
    print("=" * 70)

    flag = None
    for direction, records in (("client -> server", c2s_plain), ("server -> client", s2c_plain)):
        print(f"\n--- {direction} ---")
        for ctype, content in records:
            label = "Finished" if ctype == CT_HANDSHAKE else "Application Data"
            if ctype == CT_APPLICATION_DATA:
                text = content.decode(errors="replace")
                print(text)
                if "cns{" in text:
                    flag = text[text.index("cns{"): text.index("}", text.index("cns{")) + 1]
            else:
                print(f"  [{label}] {content.hex()}")

    print("\n" + "=" * 70)
    if flag:
        print(f"FLAG: {flag}")
    else:
        print("Geen flag gevonden in de applicatiedata; zie bovenstaande dump.")
    print("=" * 70)


if __name__ == "__main__":
    main()
