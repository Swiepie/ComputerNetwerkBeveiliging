# 🎒 Wat pak ik in mijn examenmap — Hacking Session 3

Je mag tijdens de sessie: voorbereide code, opgeslagen webpagina's, theorie-slides, cheatsheets,
en **elk pip-package installeren in een venv**. Je mag NIET: internet (geen zoekmachine,
geen factordb, geen LLM) en geen communicatie.

Alles hieronder moet dus **vóór** de sessie gedownload en getest zijn. Test elk ding één keer
offline (wifi uit) zodat je zeker weet dat het zonder internet werkt.

---

## 0. Als allereerste: zet je venv klaar en test hem offline

```bash
python3 -m venv examvenv
source examvenv/bin/activate        # Windows: examvenv\Scripts\activate
pip install pycryptodome sympy scapy pwntools gmpy2 hlextend randcrack requests
```

- Doe dit thuis MET internet, dan staan de packages in de venv.
- Omdat je in de sessie ook pip mag gebruiken: je kunt deze regel gewoon opnieuw draaien
  als je iets vergeten bent — zolang er een lokale pip-cache of een offline wheelhouse is.
- **Veiligste**: maak ook een offline wheelhouse zodat pip zonder internet werkt:
  ```bash
  pip download pycryptodome sympy scapy pwntools gmpy2 hlextend randcrack requests -d wheelhouse/
  # in de sessie, zonder internet:
  pip install --no-index --find-links wheelhouse/ <pakket>
  ```
- **Test**: zet wifi uit, open een nieuwe shell, `source examvenv/bin/activate`,
  en draai `python -c "import Crypto, sympy, scapy; print('ok')"`.

| Package | Waarvoor | Werkt offline? |
|---|---|---|
| pycryptodome | AES/DES/RSA/hashes/HMAC — je belangrijkste crypto-lib | ✅ ja |
| sympy | factoring, discrete log, modulaire wiskunde, priemgetallen | ✅ ja |
| scapy | pcap's lezen, pakketten ontleden (Wi-Fi, TLS, IPsec) | ✅ ja |
| gmpy2 | snelle grote-getal-wiskunde (iroot, invert) voor RSA | ✅ ja |
| hlextend | hash length-extension aanval (MD5/SHA1/SHA256) | ✅ ja |
| randcrack | Mersenne Twister / Python `random` voorspellen | ✅ ja |
| pwntools | handig voor CTF (xor, b64, packing), remote niet nodig | ✅ ja |
| requests | alleen als een oefening een lokale server aanspreekt | ✅ lokaal |

---

## 1. Mijn eigen spullen (deze map)

- [ ] **`hacking-session-3-cheatsheet.html`** — open in je browser (dubbelklik, werkt offline,
      één bestand). Tabs + zoekbalk. Dit is je hoofdreferentie.
- [ ] **`exam-toolkit/`** (deze map) — alle 9 solver-scripts + README.
- [ ] **De slides** (de 5–6 PowerPoints / PDF's van de cursus).
- [ ] **Je oude cheatsheets** (de .md's die je al had).

---

## 2. Executables / programma's (download + test offline)

| Tool | Waarvoor | Hoe offline krijgen | Werkt zonder internet? |
|---|---|---|---|
| **CyberChef** | alle encodings, XOR, hashes, base64/hex/… — sleep-en-klik | Download de **"CyberChef_vX.html"** release van GitHub (releases pagina → het losse .html bestand). Dubbelklik = werkt volledig offline. | ✅ volledig |
| **RsaCtfTool** | automatische RSA-aanvallen (Wiener, Fermat, common modulus, …) | `git clone` thuis + `pip install -r requirements.txt` in je venv | ⚠️ meeste aanvallen ja; factordb-lookup NIET (heeft internet). Gebruik `--attack` zonder de factordb-aanval, of mijn `rsa_solver.py`. |
| **Wireshark** (+ `tshark`) | pcap's visueel bekijken, Wi-Fi/TLS/IPsec volgen | installeer de desktop-app thuis | ✅ volledig offline |
| **aircrack-ng** | WPA2 handshake kraken met wordlist | installeer thuis (`apt`/brew/installer) | ✅ offline (wordlist lokaal) |
| **hashcat** | hashes/WPA2 kraken op GPU, veel sneller | download thuis + test één run | ✅ offline |
| **john** (John the Ripper) | hashes kraken, `*2john` converters | installeer thuis | ✅ offline |
| **gpg** (GnuPG) | PGP/OpenPGP: handtekeningen checken, Web of Trust, S/MIME | zit meestal al op Linux/mac; anders Gpg4win/installer | ✅ offline |
| **openssl** CLI | certificaten lezen, RSA/AES, hashes, s_client | zit al op Linux/mac | ✅ offline (geen `s_client` naar internet nodig) |

> **Belangrijk over factordb**: veel RSA-tools proberen je modulus online op factordb.org op te
> zoeken. Dat werkt NIET in de sessie. Mijn `rsa_solver.py` doet het puur lokaal (Fermat,
> Pollard p-1, Pollard rho, sympy.factorint). Voor kleine/zwakke moduli is dat genoeg.

---

## 3. Offline naslag (webpagina's / documenten)

- [ ] **Wikipedia-pagina's** die je al hebt (bewaar ze als "Volledige pagina" / single-file HTML):
      RSA, AES, DES, Diffie-Hellman, ElGamal, DSA/ECDSA, HMAC, Kerberos, WPA2/4-way handshake,
      IPsec, TLS handshake, SQL injection, XSS. (Opslaan via Ctrl+S → "Webpagina, compleet".)
- [ ] **pycryptodome documentatie** — download de HTML-docs (ReadTheDocs "Download → HTML")
      zodat je de API-namen offline kunt opzoeken.
- [ ] **sympy docs** (optioneel, zelfde manier).
- [ ] Een **ASCII / hex / base64 tabel** — zit al in de cheatsheet-tab "Encodings & conversies",
      dus dit heb je dubbel.

---

## 4. Eerlijk: wat werkt NIET offline (en wat doe je in plaats daarvan)

| Wil je... | Werkt offline? | Alternatief in de map |
|---|---|---|
| factordb-lookup van een grote modulus | ❌ nee (internet) | `rsa_solver.py` → lokaal factoren; werkt voor zwakke/kleine n |
| hash opzoeken in online rainbow-table (crackstation e.d.) | ❌ nee | `john`/`hashcat` + een **lokale wordlist** (download rockyou.txt thuis!) |
| een online JWT/crypto "decoder" site | ❌ nee | `jwt_mac_toolkit.py` + CyberChef (offline .html) |
| iets Googlen tijdens de sessie | ❌ nee | cheatsheet-zoekbalk + opgeslagen Wikipedia + slides |

- [ ] **Download `rockyou.txt`** (of een andere wordlist) thuis — zonder lokale wordlist kun je
      WPA2/hashes niet kraken. Leg hem in je map.

---

## 5. Laatste check de avond ervoor (wifi UIT)

- [ ] venv activeert en `import Crypto, sympy, scapy` werkt
- [ ] CyberChef .html opent en doet een base64-decode
- [ ] cheatsheet .html opent, tabs + zoeken werken
- [ ] `python rsa_solver.py` draait zonder error (met de ingebouwde test-config)
- [ ] `python wpa2_cracker.py` kraakt de meegeleverde `handshake.pcap` (bewijs dat scapy werkt)
- [ ] Wireshark opent een pcap
- [ ] wordlist (rockyou.txt) staat in de map
