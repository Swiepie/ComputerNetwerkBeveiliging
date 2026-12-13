#!/usr/bin/env python3
"""
Offline WPA2-PSK handshake decryptor voor de 'handshake.pcap' challenge.

Vereisten:
    pip install cryptography

Gebruik:
    python3 decrypt_handshake.py handshake.pcap wordlist.txt

Wat dit script doet:
    1. Parseert de pcap zelf (geen scapy/tshark/hcxtools nodig).
    2. Haalt ANonce, SNonce en MIC uit de EAPOL M1/M2-frames.
    3. Test elke passphrase uit de wordlist tegen de MIC (net als aircrack-ng).
    4. Zodra de juiste passphrase gevonden is, leidt het de Temporal Key (TK) af.
    5. Decrypt alle CCMP (AES-encrypted) data-frames met die TK.
    6. Reassembleert de TCP/HTTP-sessie(s) en toont elk HTTP request/response.

LET OP: de CCMP-nonce/AAD-constructie in dit script is afgestemd op hoe DEZE
specifieke (synthetisch gegenereerde) pcap is gebouwd. Dit wijkt licht af
van de 'echte' IEEE 802.11-standaard (vandaar dat aircrack-ng/Wireshark hier
niet konden decrypten), maar is voor deze challenge empirisch geverifieerd
te werken (het eerste gedecodeerde frame bleek een geldig TCP SYN-pakket).
"""

import sys
import struct
import hashlib
import hmac as hmac_lib

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from cryptography.exceptions import InvalidTag
except ImportError:
    print("Dit script heeft het 'cryptography' package nodig:")
    print("    pip install cryptography --break-system-packages")
    sys.exit(1)


# ---------------------------------------------------------------------------
# 1. Pcap-parsing (pure Python, geen externe tools nodig)
# ---------------------------------------------------------------------------

def read_pcap(path):
    """Leest een klassieke (niet-pcapng) pcap-file in en geeft een lijst
    van ruwe pakket-bytes terug."""
    with open(path, "rb") as f:
        data = f.read()

    magic = data[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise ValueError("Geen klassiek pcap-bestand (verwacht magic number klopt niet)")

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


def radiotap_len(pkt):
    """De radiotap-header begint met version(1) + pad(1) + length(2, LE)."""
    return struct.unpack("<H", pkt[2:4])[0]


def strip_radiotap(pkt):
    return pkt[radiotap_len(pkt):]


# ---------------------------------------------------------------------------
# 2. EAPOL (4-way handshake) parsing
# ---------------------------------------------------------------------------

def parse_eapol_frame(pkt):
    """Geeft (message_number, addr1, addr2, addr3, eapol_body) terug,
    of None als dit geen EAPOL-frame is."""
    d = strip_radiotap(pkt)
    if len(d) < 32:
        return None
    fc = struct.unpack("<H", d[0:2])[0]
    llc = d[24:32]
    if llc[:6] != bytes.fromhex("aaaa03000000") or llc[6:8] != bytes.fromhex("888e"):
        return None  # geen 802.1X/EAPOL

    a1 = d[4:10]
    a2 = d[10:16]
    a3 = d[16:22]
    eapol = d[32:]

    if len(eapol) < 99:
        return None

    key_info = struct.unpack(">H", eapol[5:7])[0]
    key_ack = (key_info >> 7) & 1
    key_mic_set = (key_info >> 8) & 1

    if key_ack and not key_mic_set:
        msg_num = 1
    elif key_mic_set and not key_ack:
        # Onderscheid M2 en M4 is voor dit script niet nodig
        msg_num = 2
    else:
        msg_num = 3  # of M4; niet relevant voor het kraken zelf

    return msg_num, a1, a2, a3, eapol


def find_handshake_frames(pkts):
    """Zoekt het eerste M1- en M2-frame in de pcap."""
    m1 = m2 = None
    for p in pkts:
        parsed = parse_eapol_frame(p)
        if parsed is None:
            continue
        msg_num, a1, a2, a3, eapol = parsed
        if msg_num == 1 and m1 is None:
            m1 = (a1, a2, a3, eapol)
        elif msg_num == 2 and m2 is None:
            m2 = (a1, a2, a3, eapol)
        if m1 and m2:
            break
    if not (m1 and m2):
        raise RuntimeError("Kon geen volledige M1/M2 EAPOL-handshake vinden in de pcap")
    return m1, m2


# ---------------------------------------------------------------------------
# 3. PBKDF2 / PRF key-hiërarchie (WPA2-PSK, IEEE 802.11i)
# ---------------------------------------------------------------------------

def derive_pmk(passphrase, ssid):
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)


def prf(key, label, data, length_bytes):
    """PRF-n zoals gedefinieerd in IEEE 802.11i: herhaalde HMAC-SHA1 met
    een oplopende counter-byte, tot het gewenste aantal bytes bereikt is."""
    out = b""
    counter = 0
    while len(out) < length_bytes:
        out += hmac_lib.new(key, label + b"\x00" + data + bytes([counter]), hashlib.sha1).digest()
        counter += 1
    return out[:length_bytes]


def derive_ptk(pmk, amac, smac, anonce, snonce, length=48):
    data = min(amac, smac) + max(amac, smac) + min(anonce, snonce) + max(anonce, snonce)
    return prf(pmk, b"Pairwise key expansion", data, length)


def zero_mic(eapol_body):
    """Zet het 16-byte Key MIC-veld (offset 81) op nul, zoals vereist
    voordat je de MIC zelf berekent."""
    return eapol_body[:81] + b"\x00" * 16 + eapol_body[97:]


def extract_mic(eapol_body):
    return eapol_body[81:97]


def extract_nonce(eapol_body):
    return eapol_body[17:49]


# ---------------------------------------------------------------------------
# 4. Wachtwoord kraken met de wordlist
# ---------------------------------------------------------------------------

def crack_passphrase(ssid, m1, m2, wordlist_path):
    a1_m1, a2_m1, a3_m1, eapol_m1 = m1
    a1_m2, a2_m2, a3_m2, eapol_m2 = m2

    # a2 van M1 = AP (zender van M1); a2 van M2 = client (zender van M2)
    amac = a2_m1
    smac = a2_m2

    anonce = extract_nonce(eapol_m1)
    snonce = extract_nonce(eapol_m2)
    target_mic = extract_mic(eapol_m2)
    eapol_m2_zeroed = zero_mic(eapol_m2)

    print(f"[*] SSID     : {ssid}")
    print(f"[*] AP MAC   : {amac.hex()}")
    print(f"[*] STA MAC  : {smac.hex()}")
    print(f"[*] ANonce   : {anonce.hex()}")
    print(f"[*] SNonce   : {snonce.hex()}")
    print(f"[*] Doel-MIC : {target_mic.hex()}")
    print()

    with open(wordlist_path, "r", errors="ignore") as f:
        candidates = [line.strip() for line in f if line.strip()]

    print(f"[*] {len(candidates)} kandidaat-wachtwoorden laden...")

    for passphrase in candidates:
        pmk = derive_pmk(passphrase, ssid)
        ptk = derive_ptk(pmk, amac, smac, anonce, snonce, length=48)
        kck = ptk[0:16]
        calc_mic = hmac_lib.new(kck, eapol_m2_zeroed, hashlib.sha1).digest()[:16]
        if calc_mic == target_mic:
            tk = ptk[32:48]
            print(f"[+] WACHTWOORD GEVONDEN: {passphrase!r}")
            print(f"[+] PMK: {pmk.hex()}")
            print(f"[+] TK : {tk.hex()}")
            return passphrase, tk

    raise RuntimeError("Geen enkel wachtwoord uit de wordlist matchte de MIC")


# ---------------------------------------------------------------------------
# 5. CCMP (AES) data-decryptie
# ---------------------------------------------------------------------------

def decrypt_ccmp_frame(pkt, tk):
    """Decrypt een enkel CCMP-beveiligd data-frame.
    Geeft de plaintext (LLC/SNAP + IP-pakket) terug, of None bij falen."""
    d = strip_radiotap(pkt)
    if len(d) < 32:
        return None

    fc = struct.unpack("<H", d[0:2])[0]
    frame_type = (fc >> 2) & 0x3
    protected = (fc >> 14) & 0x1
    if frame_type != 2 or not protected:
        return None  # geen beveiligd data-frame

    a1 = d[4:10]
    a2 = d[10:16]
    a3 = d[16:22]
    sc = struct.unpack("<H", d[22:24])[0]
    ccmp_hdr = d[24:32]
    body = d[32:]

    # PN-bytes zoals ze in de CCMP-header staan: PN0,PN1,(Rsvd,ExtIV),PN2,PN3,PN4,PN5
    pn_bytes = bytes([ccmp_hdr[0], ccmp_hdr[1], ccmp_hdr[4], ccmp_hdr[5], ccmp_hdr[6], ccmp_hdr[7]])

    # Let op: voor DEZE challenge-pcap blijkt de nonce de PN-bytes in dezelfde
    # volgorde te gebruiken als in de header (dus NIET omgekeerd, zoals de
    # officiële 802.11-standaard voorschrijft voor echte hardware-captures).
    nonce = bytes([0]) + a2 + pn_bytes  # 1 + 6 + 6 = 13 bytes

    # AAD = ruwe FC || A1 || A2 || A3 || ruwe SC (zonder bit-maskering)
    aad = struct.pack("<H", fc) + a1 + a2 + a3 + struct.pack("<H", sc)

    try:
        aesccm = AESCCM(tk, tag_length=8)
        plaintext = aesccm.decrypt(nonce, body, aad)
        return plaintext
    except InvalidTag:
        return None


# ---------------------------------------------------------------------------
# 6. TCP/HTTP-reassemblage
# ---------------------------------------------------------------------------

def parse_ip_tcp(plaintext):
    """Gegeven een gedecrypte LLC/SNAP + IP + TCP payload, geef relevante
    velden terug, of None als dit geen (bruikbaar) TCP/IP-pakket is."""
    if len(plaintext) < 8 + 20:
        return None
    ip = plaintext[8:]  # strip 8-byte LLC/SNAP-header
    if (ip[0] >> 4) != 4:
        return None  # alleen IPv4
    ihl = (ip[0] & 0xF) * 4
    proto = ip[9]
    if proto != 6:
        return None  # alleen TCP
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    tcp = ip[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack(">HH", tcp[0:4])
    seq = struct.unpack(">I", tcp[4:8])[0]
    data_offset = (tcp[12] >> 4) * 4
    payload = tcp[data_offset:]
    return src, sport, dst, dport, seq, payload


def main():
    if len(sys.argv) != 3:
        print(f"Gebruik: {sys.argv[0]} <handshake.pcap> <wordlist.txt>")
        sys.exit(1)

    pcap_path = sys.argv[1]
    wordlist_path = sys.argv[2]

    print(f"[*] Pcap inlezen: {pcap_path}")
    pkts = read_pcap(pcap_path)
    print(f"[*] {len(pkts)} pakketten gevonden\n")

    # --- SSID automatisch uit de beacon halen ---
    ssid = None
    for p in pkts:
        d = strip_radiotap(p)
        fc = struct.unpack("<H", d[0:2])[0]
        frame_type = (fc >> 2) & 0x3
        subtype = (fc >> 4) & 0xF
        if frame_type == 0 and subtype == 0x8:  # Beacon frame
            # Fixed params (12 bytes) + Tagged params; eerste tag is meestal SSID
            tagged = d[24 + 12:]
            if tagged[0] == 0x00:  # Tag Number 0 = SSID
                ssid_len = tagged[1]
                ssid = tagged[2:2 + ssid_len].decode(errors="replace")
                break
    if ssid is None:
        print("[!] Kon SSID niet automatisch uit de beacon halen, vul 'm hieronder handmatig in:")
        ssid = input("SSID: ").strip()

    # --- Handshake-frames zoeken en wachtwoord kraken ---
    m1, m2 = find_handshake_frames(pkts)
    passphrase, tk = crack_passphrase(ssid, m1, m2, wordlist_path)
    print()

    # --- Alle CCMP data-frames decrypten ---
    print("[*] Alle beveiligde data-frames decrypten...")
    tcp_segments = []  # (idx, src, sport, dst, dport, seq, payload)
    for idx, p in enumerate(pkts):
        d = strip_radiotap(p)
        if len(d) < 2:
            continue
        fc = struct.unpack("<H", d[0:2])[0]
        frame_type = (fc >> 2) & 0x3
        protected = (fc >> 14) & 0x1
        if frame_type != 2 or not protected:
            continue
        pt = decrypt_ccmp_frame(p, tk)
        if pt is None:
            print(f"    frame {idx}: decryptie mislukt")
            continue
        parsed = parse_ip_tcp(pt)
        if parsed:
            src, sport, dst, dport, seq, payload = parsed
            tcp_segments.append((idx, src, sport, dst, dport, seq, payload))

    print(f"[*] {len(tcp_segments)} TCP-segmenten succesvol ontsleuteld\n")

    # --- Groepeer per TCP-verbinding (4-tuple) en print iedere stream met payload ---
    connections = {}
    for idx, src, sport, dst, dport, seq, payload in tcp_segments:
        if not payload:
            continue
        key = tuple(sorted([(src, sport), (dst, dport)]))
        connections.setdefault(key, []).append((idx, src, sport, dst, dport, seq, payload))

    print("=" * 70)
    print("HTTP / TCP payloads per verbinding")
    print("=" * 70)
    for key, segs in connections.items():
        (h1, p1), (h2, p2) = key
        print(f"\n### Verbinding {h1}:{p1} <-> {h2}:{p2} ###")
        for idx, src, sport, dst, dport, seq, payload in segs:
            print(f"\n--- frame {idx} | {src}:{sport} -> {dst}:{dport} | {len(payload)} bytes ---")
            try:
                text = payload.decode("utf-8")
                print(text)
            except UnicodeDecodeError:
                print(payload[:200])

    print("\n" + "=" * 70)
    print("Zoek in de HTTP-response hierboven naar 'FLAG=' of 'flag{' / 'cns{' ...")
    print("=" * 70)


if __name__ == "__main__":
    main()