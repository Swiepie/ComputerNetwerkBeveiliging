# Theorie: HTTPS met een zwakke RSA-serversleutel

## 1. Wat er in de pcap staat

Een volledige, kleine TLS-sessie:

| Richting | Bericht | Record type |
|---|---|---|
| C → S | ClientHello | Handshake (22) |
| S → C | ServerHello, Certificate, ServerHelloDone | Handshake (22) |
| C → S | ClientKeyExchange | Handshake (22) |
| C → S | ChangeCipherSpec + Finished | CCS (20) + Handshake (22) |
| S → C | ChangeCipherSpec + Finished | CCS (20) + Handshake (22) |
| C → S | `GET /flag ...` | Application Data (23) |
| S → C | HTTP-response met de flag | Application Data (23) |

Er is **geen** `ServerKeyExchange`-bericht. Dat is het eerste belangrijke
signaal: zonder dat bericht gebruikt de cipher suite geen
Diffie-Hellman, maar **statische RSA-sleuteluitwisseling**
(hier: `TLS_RSA_WITH_AES_128_CBC_SHA`, suite-ID `0x002F`). Bij dit type
suite versleutelt de client zelf een willekeurig gekozen "premaster
secret" met de *publieke* RSA-sleutel uit het servercertificaat, en
stuurt dat mee in `ClientKeyExchange`.

Het gevolg: als je de **private** RSA-sleutel van de server kunt
achterhalen, kun je die ene versleutelde premaster secret ontsleutelen
— en daarmee de hele sessie.

## 2. De kwetsbaarheid: een 511-bit RSA-sleutel

Het servercertificaat bevat een RSA-publieke sleutel van slechts
**511 bit**. Ter vergelijking: een "veilige" RSA-sleutel is tegenwoordig
minimaal 2048 bit. Het verschil is niet lineair maar exponentieel: elke
extra bit verdubbelt (ruwweg) de zoekruimte voor een brute-force- of
factorisatie-aanval.

RSA's veiligheid steunt volledig op de aanname dat het **factoriseren**
van de modulus `n = p · q` (het vinden van de twee geheime priemfactoren
`p` en `q`) computationeel onhaalbaar is zolang `n` groot genoeg is. Voor
een moderne 2048-bit modulus is dat met de beste bekende algoritmes
(het "general number field sieve") nog altijd buiten bereik van gewone
hardware. Voor een modulus van 511 bit is dat allang niet meer zo:
zulke sleutels zijn met consumentenhardware binnen seconden tot minuten
te kraken, en vaak nog sneller als de sleutel ook nog eens *slordig*
gegenereerd is.

En dat laatste is hier het geval: bij het factoriseren bleek
`|p - q| = 131072 = 2¹⁷` — de twee priemfactoren liggen **extreem dicht**
bij elkaar. Dat is een klassieke extra zwakte, bovenop de toch al te
korte sleutellengte.

## 3. Waarom "dichtbij elkaar liggende priemfactoren" rampzalig is

Dit is precies het scenario waarvoor **Fermat-factorisatie** gemaakt is.
Het idee: als `p` en `q` dicht bij elkaar liggen, dan ligt
`√n` ook dicht bij beide, en kun je `n` herschrijven als een verschil
van kwadraten:

```
n = p · q,  met  p = s - t,  q = s + t   (s = (p+q)/2,  t = (p-q)/2)
⟹  n = s² - t²
⟹  s² - n = t²
```

Je zoekt simpelweg het kleinste geheel getal `s ≥ √n` waarvoor `s² - n`
toevallig een perfect kwadraat is. Hoe dichter `p` en `q` bij elkaar
liggen, hoe kleiner `t` is, en hoe sneller je dat kwadraat vindt — vaak
al na een handvol pogingen, zelfs voor sleutels van duizenden bits.

In dit script wordt dit niet met de hand geïmplementeerd: `sympy`'s
`factorint()` combineert zelf al meerdere strategieën (proefdeling,
Pollard rho, Pollard p-1, en effectief ook Fermat-achtig gedrag wanneer
de factoren dicht bij elkaar liggen) en vindt de ontbinding hier in
**minder dan een seconde** — voor een "normale" 511-bit modulus met
willekeurige priemfactoren zou dat aanzienlijk langer duren, al blijft
zelfs dát binnen praktisch bereik.

Zodra je `p` en `q` hebt:

```
φ(n) = (p - 1)(q - 1)
d    = e⁻¹ mod φ(n)        (de private exponent)
```

## 4. Van premaster secret naar sessiesleutels

De encrypted premaster secret uit `ClientKeyExchange` is simpelweg
`c = premaster^e mod n`. Met `d` bekend:

```
premaster_padded = c^d mod n
```

Dat levert een **PKCS#1 v1.5**-gepaddete waarde op:

```
00 02 <willekeurige non-zero bytes> 00 <premaster secret (48 bytes)>
```

Na het stuk vóór de scheidings-`00` weg te knippen, blijven er exact 48
bytes over: de eerste 2 bytes zijn de TLS-versie zoals opgegeven in de
ClientHello (`03 01` = TLS 1.0) — een mooie controle dat de decryptie
geklopt heeft — gevolgd door 46 willekeurige bytes.

Vanaf hier is alles standaard TLS 1.0 key-derivation (RFC 2246 §5–6):

```
master_secret = PRF(premaster_secret, "master secret",
                     client_random || server_random)[0:48]

key_block     = PRF(master_secret, "key expansion",
                     server_random || client_random)[0:104]
```

De **PRF van TLS 1.0/1.1** is zelf ook bijzonder: om niet afhankelijk te
zijn van de veiligheid van één hash-functie, combineert hij er twee:

```
PRF(secret, label, seed) = P_MD5(S1, label||seed) XOR P_SHA1(S2, label||seed)
```

waarbij het geheim in twee (elkaar overlappende) helften `S1` en `S2`
wordt gesplitst, en `P_hash` een HMAC-gebaseerde keystream genereert:

```
A(0) = seed
A(i) = HMAC_hash(secret, A(i-1))
P_hash(secret, seed) = HMAC_hash(secret, A(1)||seed) ||
                        HMAC_hash(secret, A(2)||seed) || ...
```

Het resulterende `key_block` (104 bytes voor deze cipher suite) wordt
simpelweg in zes stukken geknipt:

```
client_write_MAC_key (20)  server_write_MAC_key (20)
client_write_key     (16)  server_write_key     (16)
client_write_IV      (16)  server_write_IV      (16)
```

## 5. AES-128-CBC en TLS 1.0's impliciete IV-chaining

Dit is de meest voorkomende valkuil bij het met de hand decrypten van
TLS 1.0: **er is géén expliciete per-record IV** zoals bij TLS 1.1 en
hoger. In plaats daarvan geldt, per richting, één doorlopende CBC-keten
over *alle* records van die connection state:

- Het **eerste** versleutelde record na `ChangeCipherSpec` (altijd het
  `Finished`-bericht) gebruikt de `write_IV` uit het key block.
- **Elk volgend record** gebruikt als IV simpelweg het **laatste
  ciphertext-blok** van het vorige record in diezelfde richting.

Vergeet je dit en gebruik je de `write_IV` ook voor het eerste
Application-Data-record (in plaats van het laatste blok van de
Finished-ciphertext), dan decrypt precies het eerste AES-blok (16 bytes)
van dat record tot onzin, terwijl de rest toch goed leesbaar blijft —
een heel herkenbaar symptoom dat er ergens een blok "IV-schuld" ontbreekt.

Na de CBC-decryptie van een record volgt nog: de laatste byte is de
*padding length* `N`; strip die byte plus de `N` paddingbytes, en van wat
overblijft zijn de laatste 20 bytes de HMAC-SHA1-MAC — de rest is de
echte inhoud (hier: de ruwe HTTP-request/response).

## 6. De kernles

Twee onafhankelijke zwaktes stapelden hier op elkaar:

1. **Te korte sleutel** (511 bit i.p.v. 2048+): factoriseerbaar binnen
   het bereik van gewone algoritmes zoals Pollard rho.
2. **Structureel zwakke sleutelgeneratie** (`p` en `q` bijna gelijk):
   maakt zelfs het veel eenvoudigere Fermat-factorisatie meteen
   effectief, nog los van de sleutellengte.

Bij statische RSA-sleuteluitwisseling (zoals hier) geldt bovendien: als
je **ooit** de private sleutel van de server in handen krijgt — vandaag,
of jaren later via een kwetsbaarheid of gewoon door hem te kraken — kun
je **elke eerder opgenomen sessie** met die server alsnog ontsleutelen.
Dit is precies de reden waarom moderne TLS-configuraties verplicht
(EC)DHE gebruiken in plaats van statische RSA: bij Diffie-Hellman-
gebaseerde suites verdwijnt het sessiegeheim met de ephemeral sleutels
zelf, en biedt het compromitteren van de langetermijn-sleutel geen
toegang tot eerder afgeluisterd verkeer (*forward secrecy*).
