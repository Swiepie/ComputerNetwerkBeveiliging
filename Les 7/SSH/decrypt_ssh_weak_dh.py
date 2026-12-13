#!/usr/bin/env python3
"""
Offline SSH-sessie-decryptor voor de 'weak ephemeral DH exponent' challenge.

Vereisten:
    pip install cryptography

Gebruik:
    python3 decrypt_ssh_weak_dh.py ssh_capture.pcap

Wat dit script doet:
    1. Parseert de pcap zelf (geen scapy/tshark nodig) en haalt de TCP-stream
       op poort 22 eruit.
    2. Herkent de onversleutelde SSH2-handshake: version strings, KEXINIT,
       KEXDH_INIT (client public value e), KEXDH_REPLY (host key + server
       public value f) en NEWKEYS.
    3. De SSH-daemon op deze legacy jump host heeft een kapotte RNG: zijn
       ephemeral DH-exponent y (gebruikt om f = g^y mod p te berekenen) is
       maar 32 bit breed, terwijl p de standaard 2048-bit MODP Group 14
       prime is (RFC 3526). Dat maakt y vindbaar met een Baby-Step/
       Giant-Step (BSGS) discrete-log-aanval: O(2^16) stappen i.p.v.
       brute-force over 2^2048.
    4. Met y (of x, mocht die net zo zwak zijn) wordt het gedeelde geheim
       K = e^y mod p = f^x mod p herberekend.
    5. K + de exchange hash H leveren via de standaard SSH key-derivation
       (RFC 4253 §7.2) de sessiesleutels en IV's op voor beide richtingen.
    6. De AES-CTR-versleutelde kanaaldata wordt gedecrypt en alle
       SSH-berichten (inclusief de CHANNEL_DATA met de output van
       `cat /flag.txt`) worden getoond.

LET OP: dit script gaat ervan uit dat elk post-NEWKEYS SSH-pakket in zijn
eigen TCP-segment zit (geen coalescing/fragmentatie) — dat klopt voor deze
challenge-pcap. De MAC (hmac-sha2-256, 32 bytes) wordt per segment van het
einde afgeknipt vóór de AES-CTR-stream gedecrypt wordt, want de MAC zelf
is nooit versleuteld.
"""

import sys
import struct
import hashlib
import time

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    print("Dit script heeft het 'cryptography' package nodig:")
    print("    pip install cryptography --break-system-packages")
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
    """Geeft (src_ip, sport, dst_ip, dport, seq, flags, payload) terug voor
    een Ethernet+IPv4+TCP-frame, of None als dit geen zo'n frame is."""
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
    seq = struct.unpack(">I", tcp[4:8])[0]
    data_offset = (tcp[12] >> 4) * 4
    flags = tcp[13]
    payload = tcp[data_offset:]
    return src_ip, sport, dst_ip, dport, seq, flags, payload


# ---------------------------------------------------------------------------
# 2. SSH binary packet protocol helpers (RFC 4253)
# ---------------------------------------------------------------------------

def parse_ssh_packet(data):
    """Haalt de payload uit een onversleuteld SSH-pakket (length+padlen+
    payload+padding)."""
    pkt_len, pad_len = struct.unpack(">IB", data[:5])
    return data[5:5 + pkt_len - 1 - pad_len]


def read_mpint_raw(b, off):
    (ln,) = struct.unpack(">I", b[off:off + 4])
    raw = b[off:off + 4 + ln]
    val = int.from_bytes(b[off + 4:off + 4 + ln], "big")
    return val, raw, off + 4 + ln


def read_string_raw(b, off):
    (ln,) = struct.unpack(">I", b[off:off + 4])
    raw = b[off:off + 4 + ln]
    val = b[off + 4:off + 4 + ln]
    return val, raw, off + 4 + ln


def ssh_mpint_bytes(n):
    """Encodeert een positieve int als SSH 'mpint' (4-byte lengte + two's
    complement, met een extra 0x00 als het hoogste bit anders gezet zou
    zijn)."""
    if n == 0:
        return struct.pack(">I", 0)
    nbytes = (n.bit_length() + 7) // 8
    b = n.to_bytes(nbytes, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return struct.pack(">I", len(b)) + b


def ssh_string_bytes(b):
    return struct.pack(">I", len(b)) + b


def read_namelist(b, off):
    (ln,) = struct.unpack(">I", b[off:off + 4])
    s = b[off + 4:off + 4 + ln].decode()
    return s, off + 4 + ln


def parse_kexinit(payload):
    """Parseert een volledig SSH_MSG_KEXINIT-bericht en geeft de
    onderhandelde algoritmes terug."""
    off = 1 + 16  # msg code (20) + 16-byte cookie
    fields = {}
    names = ["kex", "host_key", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]
    for n in names:
        val, off = read_namelist(payload, off)
        fields[n] = val.split(",")[0]  # eerste (en hier enige) voorkeur
    return fields


# ---------------------------------------------------------------------------
# 3. Baby-Step/Giant-Step discrete-log-aanval op de zwakke DH-exponent
# ---------------------------------------------------------------------------

# RFC 3526 Group 14: standaard 2048-bit MODP-groep, generator g = 2.
GROUP14_HEX = """
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
"""
P = int(GROUP14_HEX.replace("\n", "").replace(" ", ""), 16)
G = 2


def discrete_log_bsgs(target, max_bits=32):
    """Vindt x zodat G^x mod P == target, gegeven dat 0 <= x < 2**max_bits.
    Baby-Step/Giant-Step: O(2**(max_bits/2)) i.p.v. brute-force O(2**max_bits)."""
    m = 1 << (max_bits // 2)
    print(f"[*] BSGS: baby-steptabel opbouwen ({m} entries)...")
    table = {}
    cur = 1
    for j in range(m):
        table[cur] = j
        cur = (cur * G) % P

    gm_inv = pow(pow(G, m, P), -1, P)

    print("[*] BSGS: giant steps...")
    cur2 = target
    for i in range(m):
        if cur2 in table:
            x = i * m + table[cur2]
            assert pow(G, x, P) == target
            return x
        cur2 = (cur2 * gm_inv) % P

    raise RuntimeError("Geen discrete log gevonden binnen de opgegeven bitbreedte")


# ---------------------------------------------------------------------------
# 4. SSH key-derivation (RFC 4253 §7.2)
# ---------------------------------------------------------------------------

CIPHER_KEYLEN = {"aes128-ctr": 16, "aes192-ctr": 24, "aes256-ctr": 32}
CIPHER_IVLEN = {"aes128-ctr": 16, "aes192-ctr": 16, "aes256-ctr": 16}
MAC_LEN = {"hmac-sha1": 20, "hmac-sha2-256": 32, "hmac-sha2-512": 64}


def derive_key(hash_algo, k_mpint, h, letter, session_id, keylen):
    data = k_mpint + h + letter + session_id
    out = hash_algo(data).digest()
    while len(out) < keylen:
        out += hash_algo(k_mpint + h + out).digest()
    return out[:keylen]


def ctr_decrypt(ciphertext, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def iter_ssh_packets(stream):
    """Splitst een gedecrypte SSH-bytestream op in losse berichten
    (msg_code, payload)."""
    out = []
    off = 0
    while off + 5 <= len(stream):
        pkt_len, pad_len = struct.unpack(">IB", stream[off:off + 5])
        if pkt_len == 0 or off + 4 + pkt_len > len(stream):
            break
        payload = stream[off + 5: off + 4 + pkt_len - pad_len]
        if payload:
            out.append((payload[0], payload[1:]))
        off += 4 + pkt_len
    return out


SSH_MSG = {20: "KEXINIT", 21: "NEWKEYS", 30: "KEXDH_INIT", 31: "KEXDH_REPLY",
           5: "SERVICE_REQUEST", 6: "SERVICE_ACCEPT", 50: "USERAUTH_REQUEST",
           52: "USERAUTH_SUCCESS", 90: "CHANNEL_OPEN", 91: "CHANNEL_OPEN_CONFIRMATION",
           94: "CHANNEL_DATA", 96: "CHANNEL_EOF", 98: "CHANNEL_REQUEST"}


# ---------------------------------------------------------------------------
# 5. Main
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print(f"Gebruik: {sys.argv[0]} <ssh_capture.pcap>")
        sys.exit(1)

    pcap_path = sys.argv[1]
    print(f"[*] Pcap inlezen: {pcap_path}")
    pkts = read_pcap(pcap_path)

    segments = []
    for pkt in pkts:
        parsed = parse_tcp_segment(pkt)
        if parsed is None:
            continue
        src_ip, sport, dst_ip, dport, seq, flags, payload = parsed
        if 22 in (sport, dport):
            segments.append((src_ip, sport, dst_ip, dport, payload))

    # client = wie het eerste pakket naar poort 22 stuurt
    client_ip = segments[0][0] if segments[0][3] == 22 else segments[0][2]
    server_ip = segments[0][2] if segments[0][3] == 22 else segments[0][0]
    print(f"[*] Client: {client_ip}  Server: {server_ip}")

    V_C = V_S = None
    I_C_payload = I_S_payload = None
    kexdh_init = kexdh_reply = None
    newkeys_seen = {"c2s": False, "s2c": False}
    cipher_stream = {"c2s": [], "s2c": []}
    kex_algos = None

    for src_ip, sport, dst_ip, dport, payload in segments:
        if not payload:
            continue
        direction = "c2s" if src_ip == client_ip else "s2c"

        if payload.startswith(b"SSH-"):
            if direction == "c2s":
                V_C = payload.rstrip(b"\r\n")
            else:
                V_S = payload.rstrip(b"\r\n")
            continue

        if newkeys_seen[direction]:
            # na NEWKEYS: alles is versleutelde kanaaldata. MAC (laatste
            # MAC_LEN bytes) wordt nu al afgeknipt, vóór de CTR-stream
            # gedecrypt wordt, want de MAC zelf is nooit versleuteld.
            mac_len = MAC_LEN.get(kex_algos["mac_" + direction], 32) if kex_algos else 32
            cipher_stream[direction].append(payload[:-mac_len])
            continue

        body = parse_ssh_packet(payload)
        msg_code = body[0]
        if msg_code == 20:  # KEXINIT
            if direction == "c2s":
                I_C_payload = body
                kex_algos = parse_kexinit(body)
            else:
                I_S_payload = body
        elif msg_code == 30:  # KEXDH_INIT
            kexdh_init = body
        elif msg_code == 31:  # KEXDH_REPLY
            kexdh_reply = body
        elif msg_code == 21:  # NEWKEYS
            newkeys_seen[direction] = True

    if not all([V_C, V_S, I_C_payload, I_S_payload, kexdh_init, kexdh_reply]):
        raise RuntimeError("Kon niet alle handshake-componenten in de pcap vinden")

    e_val, e_raw, _ = read_mpint_raw(kexdh_init, 1)
    off = 1
    hostkey_val, hostkey_raw, off = read_string_raw(kexdh_reply, off)
    f_val, f_raw, off = read_mpint_raw(kexdh_reply, off)

    print(f"[*] Onderhandelde KEX: {kex_algos['kex']}, host key: {kex_algos['host_key']}")
    print(f"[*] Cipher: {kex_algos['enc_c2s']} / MAC: {kex_algos['mac_c2s']}")
    print(f"[*] e (client public value): {e_val.bit_length()} bits")
    print(f"[*] f (server public value): {f_val.bit_length()} bits")

    # --- Discrete-log-aanval: de kwetsbare ephemeral exponent is 32 bit ---
    t0 = time.time()
    y = discrete_log_bsgs(f_val, max_bits=32)
    print(f"[+] Zwakke server-exponent y gevonden: {y}  (in {time.time() - t0:.2f}s)")

    # --- Gedeeld geheim en exchange hash H (RFC 4253 §8) ---
    K_val = pow(e_val, y, P)
    K_mpint = ssh_mpint_bytes(K_val)

    hash_name = kex_algos["kex"].split("-")[-1]  # bv. "sha256"
    hash_algo = getattr(hashlib, hash_name)

    hash_input = (
        ssh_string_bytes(V_C) + ssh_string_bytes(V_S) +
        ssh_string_bytes(I_C_payload) + ssh_string_bytes(I_S_payload) +
        ssh_string_bytes(hostkey_val) +
        e_raw + f_raw + K_mpint
    )
    H = hash_algo(hash_input).digest()
    session_id = H  # eerste kex, dus session_id == H
    print(f"[*] Exchange hash H: {H.hex()}")

    # --- Sessiesleutels afleiden (RFC 4253 §7.2) ---
    enc_name = kex_algos["enc_c2s"]
    keylen = CIPHER_KEYLEN[enc_name]
    ivlen = CIPHER_IVLEN[enc_name]

    IV_C2S = derive_key(hash_algo, K_mpint, H, b"A", session_id, ivlen)
    IV_S2C = derive_key(hash_algo, K_mpint, H, b"B", session_id, ivlen)
    ENC_C2S = derive_key(hash_algo, K_mpint, H, b"C", session_id, keylen)
    ENC_S2C = derive_key(hash_algo, K_mpint, H, b"D", session_id, keylen)

    # --- Kanaaldata decrypten ---
    c2s_plain = ctr_decrypt(b"".join(cipher_stream["c2s"]), ENC_C2S, IV_C2S)
    s2c_plain = ctr_decrypt(b"".join(cipher_stream["s2c"]), ENC_S2C, IV_S2C)

    print("\n" + "=" * 70)
    print("Gedecrypte SSH-berichten")
    print("=" * 70)

    flag = None
    for direction, plain in (("client -> server", c2s_plain), ("server -> client", s2c_plain)):
        print(f"\n--- {direction} ---")
        for msg_code, body in iter_ssh_packets(plain):
            name = SSH_MSG.get(msg_code, str(msg_code))
            print(f"  [{name}] {body!r}")
            if msg_code == 94:  # CHANNEL_DATA
                data_val, _, _ = read_string_raw(body, 4)
                text = data_val.decode(errors="replace")
                if "cns{" in text:
                    flag = text[text.index("cns{"): text.index("}", text.index("cns{")) + 1]

    print("\n" + "=" * 70)
    if flag:
        print(f"FLAG: {flag}")
    else:
        print("Geen flag gevonden in de kanaaldata; zie bovenstaande dump.")
    print("=" * 70)


if __name__ == "__main__":
    main()
