# Offline Handshake (WPA2-PSK Crack + HTTP Decryptie)

## Opdracht in het kort

Je krijgt `handshake.pcap`: een volledig gesimuleerde (synthetisch gegenereerde) WPA2-PSK-sessie voor SSID `cns-lab` — beacon, probe request/response, Open System-authenticatie, associatie, de complete vierwegshandshake, en daarna versleuteld dataverkeer. Geen echte Wi-Fi-hardware nodig: alles zit al in de pcap.

Doel:
1. Kraak de WPA2-passphrase met `wordlist.txt`.
2. Gebruik die passphrase om het versleutelde HTTP-verkeer te ontsleutelen.
3. Vind de flag in de HTTP-response body.

---

## Stap 1: de vierwegshandshake herkennen in de pcap

Filter in Wireshark op:
```
eapol
```

Je ziet vier EAPOL-frames:

| Frame | Richting | Belangrijkste inhoud |
|---|---|---|
| M1 | AP → Client | **ANonce** |
| M2 | Client → AP | **SNonce** + **MIC** (dit test je straks tegen de wordlist) |
| M3 | AP → Client | Bevestiging + AES-wrapped GTK |
| M4 | Client → AP | Bevestiging, handshake compleet |

### Velden die je nodig hebt (uit M1 en M2)

| Veld | Waarde (dit voorbeeld) |
|---|---|
| SSID | `cns-lab` |
| AP MAC (BSSID) | `02:dd:8f:db:ec:c7` |
| STA MAC (client) | `02:73:82:da:96:30` |
| ANonce (uit M1) | `2fcd8379a19dcb2f18724d241789cfe3b1a20a98fb65f673a7bd9da6289f03d4` |
| SNonce (uit M2) | `87100f0930e13d9907c776537097d732843ba34b7f01a91575a74768ff8dfeee` |
| MIC (uit M2) | `4a117b73a8d28fbe26374c2674122665` |

**Belangrijk:** Key Descriptor Version = 2 betekent AES-CCMP met HMAC-SHA1 voor de MIC (niet HMAC-MD5, dat was WPA1/TKIP).

---

## Stap 2: de passphrase kraken

### Met aircrack-ng (werkt direct op macOS via Homebrew)

```bash
brew install aircrack-ng
aircrack-ng -w wordlist.txt -b 02:dd:8f:db:ec:c7 handshake.pcap
```

Resultaat:

```text
KEY FOUND! [ handshake2026 ]

Master Key     : 7E 55 04 C2 DD CE EF A7 55 0A 04 8D 82 F2 15 5A
                  18 A3 94 6E 75 D6 92 82 31 8A 80 F5 A5 FC 65 F1

Transient Key  : A5 02 D6 3E 0C 8D E2 2B 2F 94 EA 91 7C CB 7D 0C
                  1C B8 45 C5 6A 76 E1 62 B1 4B 1E 49 D7 75 91 27
                  B5 9D 86 72 3C 23 2A 02 4A EE 08 94 32 C7 15 30
                  83 96 AB 99 7F 12 4C DA A7 66 21 77 22 8E 42 00

EAPOL HMAC     : 4A 11 7B 73 A8 D2 8F BE 26 37 4C 26 74 12 26 65
```

De berekende EAPOL HMAC komt exact overeen met de MIC uit M2 — dat bevestigt dat `handshake2026` de juiste passphrase is.

### De crypto erachter

```text
PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iteraties, 256 bits)
PTK = PRF-384(PMK, "Pairwise key expansion",
              min(AP_MAC,STA_MAC) || max(AP_MAC,STA_MAC) ||
              min(ANonce,SNonce)  || max(ANonce,SNonce))
KCK = eerste 16 bytes van PTK
MIC_berekend = HMAC-SHA1(KCK, EAPOL-M2-frame-met-MIC-op-nul)[:16]
```

Je test elke kandidaat-passphrase tegen de echte MIC. Klopt die, dan heb je het wachtwoord.

### Waarom airdecap-ng en Wireshark hierna faalden

```bash
airdecap-ng -p handshake2026 -e cns-lab handshake.pcap
```

gaf:

```text
Number of decrypted WPA  packets         0
Number of bad CCMP (WPA) packets        36
```

**Reden:** deze pcap is synthetisch gegenereerd, niet met echte Wi-Fi-hardware. De CCMP-implementatie in de generator week op twee punten af van de officiële IEEE 802.11-standaard:

1. De **nonce** gebruikt de PN-bytes in **dezelfde volgorde** als in de CCMP-header (niet omgekeerd, zoals de echte spec voorschrijft).
2. De **AAD** (Additional Authenticated Data) gebruikt de **ruwe** Frame Control en Sequence Control, zonder de gebruikelijke bit-maskering (retry/pwrmgmt/moredata) die echte hardware toepast.

Omdat standaardtools de officiële standaard strikt implementeren, falen ze stil op deze afwijking — ook al is de onderliggende crypto (PBKDF2, PRF, AES) volledig correct.

---

## Stap 3: zelf CCMP-decryptie implementeren in Python

Omdat standaardtools niet werkten, is er een eigen decryptiescript gebouwd (`decrypt_handshake.py`) dat:

1. De pcap zelf parseert (geen scapy/tshark/hcxtools nodig — alleen Python-standaardbibliotheek + `cryptography`).
2. Automatisch de SSID uit de beacon haalt, en ANonce/SNonce/MIC uit de EAPOL-frames.
3. De passphrase kraakt tegen de wordlist (hetzelfde principe als aircrack-ng).
4. De Temporal Key (TK) afleidt uit de PTK.
5. Alle CCMP-beveiligde data-frames decrypt met de **aangepaste** nonce/AAD-constructie die bij déze pcap hoort.
6. Elke TCP-verbinding reassembleert en de payloads toont.

### Installatie

```bash
pip install cryptography --break-system-packages
```
(op macOS zonder `--break-system-packages`, gewoon `pip install cryptography` in je virtualenv)

### Gebruik

```bash
python3 decrypt_handshake.py handshake.pcap wordlist.txt
```

### Kernlogica van de CCMP-decryptie (het verschil met de officiële standaard)

```python
# PN-bytes in dezelfde volgorde als in de header (NIET omgekeerd)
pn_bytes = bytes([ccmp_hdr[0], ccmp_hdr[1], ccmp_hdr[4],
                   ccmp_hdr[5], ccmp_hdr[6], ccmp_hdr[7]])

nonce = bytes([0]) + a2 + pn_bytes          # 1 + 6 + 6 = 13 bytes

# AAD zonder bit-maskering
aad = struct.pack("<H", fc) + a1 + a2 + a3 + struct.pack("<H", sc)

aesccm = AESCCM(tk, tag_length=8)
plaintext = aesccm.decrypt(nonce, body, aad)
```

Deze afwijkende constructie is empirisch gevonden door te brute-forcen over alle plausibele varianten (nonce-adres, PN-bytevolgorde, FC-maskering, SC-maskering, tag-lengte) totdat een combinatie een geldig TCP SYN-pakket opleverde.

---

## Stap 4: resultaat — de flag

Het script vond drie TCP-verbindingen in het ontsleutelde verkeer:

| Verbinding | Protocol | Inhoud |
|---|---|---|
| `192.168.50.23:49152 ↔ 192.168.50.1:80` | **HTTP (plain text)** | Hier zat de flag |
| `192.168.50.23:51544 ↔ 203.0.113.10:443` | TLS | Afleider — extra encryptielaag, onleesbaar |
| `192.168.50.23:52022 ↔ 203.0.113.22:22` | SSH | Afleider — extra encryptielaag, onleesbaar |

### Het HTTP-request

```http
GET /portal HTTP/1.1
Host: portal.cns.local
User-Agent: wget/1.21.4
Accept: */*
Connection: close
```

### De HTTP-response

```http
HTTP/1.1 200 OK
Content-Type: text/plain
Content-Length: 37
Connection: close

FLAG=cns{0ffl1n3_h4ndsh4k3_cr4ck3d}
```

### De flag

```text
cns{0ffl1n3_h4ndsh4k3_cr4ck3d}
```

---

## Waarom dit werkt: samengevat

1. **WPA2-PSK beveiligt het Wi-Fi-kanaal, niet de inhoud van het verkeer zelf.** Zodra je de passphrase kraakt, kun je al het Wi-Fi-verkeer ontsleutelen.
2. **De vierwegshandshake is het zwakke punt bij een offline aanval.** De MIC in M2 is verifieerbaar met alleen publiek zichtbare gegevens (nonces, MAC-adressen) plus een kandidaat-passphrase — vandaar dat een wordlist-aanval mogelijk is.
3. **Verkeer dat zelf óók versleuteld is (TLS, SSH) blijft beschermd**, zelfs nadat de Wi-Fi-laag gekraakt is. Dat is precies waarom "alleen WPA2" niet voldoende is voor gevoelige diensten — vandaar de TLS- en SSH-verbindingen als afleiders in deze challenge.
4. **Synthetische/gegenereerde pcaps volgen niet altijd de standaard tot in de puntjes.** Wanneer standaardtools (Wireshark, aircrack-ng/airdecap-ng) falen op het decryptie-gedeelte terwijl de MIC wél matcht, is dat een signaal dat de generator een net iets andere (maar nog steeds valide AES-CCM) constructie gebruikt — en dat je zelf moet gaan debuggen op basis van de ruwe bytes.

### Real-world parallel

- Een zwak of voorspelbaar Wi-Fi-wachtwoord maakt de hele vierwegshandshake aanvalbaar via offline dictionary/brute-force-aanvallen, zonder dat de aanvaller ooit actief hoeft te zijn op het netwerk (geen deauth nodig als je de handshake al hebt).
- Dit is precies waarom WPA3 (met SAE / Dragonfly) dit probleem adresseert: daar is de handshake zelf niet meer offline te kraken.
- "Defense in depth": zelfs met een gekraakt Wi-Fi-wachtwoord blijft TLS-verkeer (HTTPS, SSH) alsnog beschermd — dat is de reden dat gevoelige diensten nooit mogen vertrouwen op alleen laag-2-beveiliging.

---

## Bijlage: alle commando's om te kopiëren

**1. Dependency installeren**

```bash
pip install cryptography --break-system-packages
```

**2. (Optioneel) Eerst proberen met aircrack-ng**

```bash
brew install aircrack-ng
```

```bash
aircrack-ng -w wordlist.txt -b 02:dd:8f:db:ec:c7 handshake.pcap
```

**3. (Optioneel) airdecap-ng proberen (faalt op deze pcap, ter illustratie)**

```bash
airdecap-ng -p handshake2026 -e cns-lab handshake.pcap
```

**4. Het decryptiescript uitvoeren**

```bash
python3 decrypt_handshake.py handshake.pcap wordlist.txt
```

**5. Flag**

```text
cns{0ffl1n3_h4ndsh4k3_cr4ck3d}
```
