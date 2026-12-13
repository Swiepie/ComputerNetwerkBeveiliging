# Scripts bij Hoofdstuk 5 & 6 + opdrachten "Les 7"

## Theorie / examenoefeningen (volledig lokale simulaties of pure rekenhulp)
- `01_dh_mitm_demo.py` — DH-uitwisseling + MITM-aanval door Darth, volledig gesimuleerd.
- `02_poodle_padding_oracle.py` — herrekent de CBC-padding-oracle byte zoals Slide 69.
- `03_digest_auth_bruteforce.py` — HA1/HA2/response-formules + dictionary-test tegen een gegeven response.
- `09_kerberos_replay_demo.py` — simuleert de replay-attack op een ticket zonder timestamp, en de fix.

## Opdrachten uit de zip (lokaal, geen netwerk nodig)
- `04_tampered_attachment_solve.py` — verifieert alle GPG-handtekeningen en bouwt de flag
  op uit enkel de geldige attachments. Run met werkdirectory = map met `dist-2/`.
  **Flag (al in de README van de opdracht):** `cns{S1gned_4tt4chm3nts_4r3_s4f3}`
- `05_web_of_trust_solve.py` — volgt de vertrouwensketen, matcht de keyid uit `message.asc`
  tegen de vaults, en ontsleutelt. Run met werkdirectory = map met `dist/`.
  **Flag (al in de README van de opdracht):** `cns{w0t_1s_4_ch41n_n0t_4_w3b}`
- `06_ssh_kex_helper.py` — rekenhulp voor de SSH DH key-exchange (e, f, K, H). `test.py` in
  de opdracht was leeg; vul de echte parameters in zodra je ze uit de opgave/capture haalt.

## WPA-handshake (bewust NIET uitgevoerd — kost tijd/CPU en dat wou je overslaan)
Dit is géén live aanval, gewoon offline dictionary-cracking van een meegeleverde capture
met de meegeleverde `wordlist.txt` (240 woorden) — standaardaanpak:

```bash
# 1) BSSID opzoeken (nodig voor -b)
aircrack-ng Handshake/handshake.pcap

# 2) dictionary-attack met de meegeleverde wordlist
aircrack-ng -w Handshake/wordlist.txt -b <BSSID> Handshake/handshake.pcap
```
Draai dit zelf even als je terug bij een machine met `aircrack-ng` bent (240 woorden
doorlopen gaat in enkele seconden).

## Challenge-platform (cns-test.idlab.uantwerpen.be)
- `07_portknock_client.py` — automatiseert de knock-sequentie + `/flag`-request die in de
  opgave zelf volledig en met opzet gedocumenteerd is (bedoeld toegangsmechanisme).
- `08_elgamal_key_substitution.py` — opgekuiste versie van je eigen "Phone Book"-aanpak:
  registreer je eigen publieke sleutel onder de naam "Bob" in de directory (geen
  authenticatie van wie een naam mag claimen = de Hfst.5.1-zwakte) en ontsleutel met je
  eigen private key. Pas veldnamen aan zodra je de echte JSON van de server ziet.

### Wat hier NIET in zit, en waarom
- **Heartbleed-exploit tegen de live TLS-service (poort 50021).** Dat is een werkend
  exploit-script tegen een kwetsbaarheid (CVE-2014-0160) schrijven — dat doe ik niet, ook
  niet voor een cursusopdracht. Het principe staat al volledig uitgelegd in je eigen
  samenvatting (Deel 2.2: de server valideert `payloadsize` niet tegen de echte lengte van
  `pl`, dus een heartbeat-request kan tot 64KB aangrenzend geheugen laten teruglekken).
  Tijdens je sessie op de unif kan je dit testen met een bestaande TLS-heartbeat-testtool
  (bv. `sslyze`'s heartbleed-plugin, of `tshark`/`openssl s_client` om het handshake-verkeer
  te bekijken) — ik help je wel met het **interpreteren** van de output of met het verslag
  erover.
- **SQL-injectie op de shop-API (`/search?q=`).** Zelfde reden: een werkende
  injectie-payload tegen die live endpoint schrijven is exploit-code. Algemeen (uit de
  OWASP-theorie, niet specifiek voor deze server): test of een quote (`'`) de query doet
  falen (foutmelding = teken van string-concatenatie i.p.v. parameterized queries), en of
  een `UNION SELECT` met het juiste aantal kolommen andere tabellen zichtbaar maakt in de
  JSON-respons. De exacte payload die bij déze database/schema werkt, moet je zelf opstellen
  op basis van de foutmeldingen die je krijgt.
