# Theorie: SSH met een zwakke ephemeral DH-exponent

## 1. Waarom SSH2 sowieso een sleuteluitwisseling nodig heeft

SSH2 is opgebouwd uit drie lagen:

1. **Transport layer** (RFC 4253) — onderhandelt algoritmes en zet via
   Diffie-Hellman een gedeelde sessiesleutel op.
2. **User authentication layer** (RFC 4252) — logt de gebruiker in
   (wachtwoord, public key, ...), *over* het al versleutelde kanaal.
3. **Connection layer** (RFC 4254) — multiplext "channels" (shell,
   exec, port-forwarding, ...) over die ene versleutelde verbinding.

Alles ná de sleuteluitwisseling — dus ook de authenticatie en de
`exec`-opdracht met zijn output — zit in versleutelde pakketten. Om de
inhoud te lezen moet je dus eerst de sessiesleutels reconstrueren.

## 2. De onversleutelde handshake

Direct na de TCP-handshake wisselen beide partijen eerst platte tekst
uit, en dat is precies wat je in een pcap kunt teruglezen:

| Stap | Bericht | Inhoud |
|---|---|---|
| 1 | Version string | `SSH-2.0-...\r\n`, ongewijzigd ASCII |
| 2 | `SSH_MSG_KEXINIT` (20) | lijst van ondersteunde algoritmes per kant (KEX, host-key, cipher, MAC, compressie) |
| 3 | `SSH_MSG_KEXDH_INIT` (30) | client stuurt zijn DH-publieke waarde `e` |
| 4 | `SSH_MSG_KEXDH_REPLY` (31) | server stuurt host-key, zijn DH-publieke waarde `f`, en een signature over de exchange hash |
| 5 | `SSH_MSG_NEWKEYS` (21) | beide kanten schakelen vanaf hier versleuteling in |

Elk SSH-binair-pakket heeft dezelfde vorm, ook vóór encryptie:

```
uint32  packet_length
byte    padding_length
byte[]  payload         (packet_length - padding_length - 1 bytes)
byte[]  random padding
```

Dat is waarom elk los bericht met vijf bytes begint die je zonder sleutel
al kunt lezen (`packet_length`, `padding_length`) om de grenzen te
vinden.

## 3. Diffie-Hellman binnen SSH (`diffie-hellman-group14-sha256`)

Dit KEX-algoritme gebruikt een **vaste, publieke** 2048-bit MODP-prime
`p` uit **RFC 3526, Group 14**, met generator `g = 2`. Die prime is geen
geheim — hij staat letterlijk in de RFC en is identiek voor iedere
server die dit algoritme ondersteunt.

De uitwisseling:

- Client kiest geheime exponent `x`, stuurt `e = g^x mod p`.
- Server kiest geheime exponent `y`, stuurt `f = g^y mod p`.
- Beide kanten berekenen hetzelfde gedeelde geheim:
  `K = f^x mod p = e^y mod p = g^(xy) mod p`.

Normaal gesproken is `x` en `y` een willekeurig getal met (bijna) dezelfde
bitbreedte als `p`, dus ~2048 bit. Het kraken van zo'n discrete logaritme
is dan computationeel onhaalbaar (dat is exact de aanname waarop
Diffie-Hellman zijn veiligheid baseert).

## 4. De kwetsbaarheid: een 32-bit ephemeral exponent

In deze opdracht is de SSH-daemon op een "stripped-down firmware image"
gebouwd waarvan de RNG niet goed geseed is. Het gevolg: de geheime
exponent (hier die van de **server**, gebruikt om `f` te berekenen) komt
altijd uit een ruimte van slechts **2³² mogelijke waarden**, in plaats
van de volledige ~2²⁰⁴⁸ ruimte.

`e` en `f` zélf blijven volwaardige ~2048-bit getallen (ze zijn
`g^x mod p` resp. `g^y mod p`, en modulo een 2048-bit prime levert dat
bijna altijd een getal van vergelijkbare grootte op). Het is dus niet zo
dat `f` "klein" is — het is de **exponent** die klein is. Dat is precies
wat een discrete-log-aanval plots haalbaar maakt: je zoekt niet meer in
een ruimte van 2²⁰⁴⁸, maar in een ruimte van 2³².

## 5. Baby-Step/Giant-Step (BSGS)

Brute-force (`y = 0, 1, 2, ...` proberen) zou gemiddeld 2³¹ stappen
kosten — nog steeds te veel om comfortabel te doen. BSGS maakt daar
`O(√2³²) = O(2¹⁶) ≈ 65 536` stappen van, door ruimte tegen tijd te
ruilen.

Het idee: schrijf de onbekende exponent als

```
y = i·m + j,    met  0 ≤ i, j < m   en   m = 2¹⁶
```

zodat

```
f = g^y = g^(i·m + j) = (g^m)^i · g^j   (mod p)
```

**Baby steps:** bouw een opzoektabel van alle `g^j mod p` voor
`j = 0, ..., m-1` (65 536 vermenigvuldigingen).

**Giant steps:** herschrijf de vergelijking als

```
f · (g^m)^(-i) ≡ g^j   (mod p)
```

en loop `i = 0, 1, 2, ...` af, telkens vermenigvuldigend met de vooraf
berekende modulaire inverse `(g^m)^(-1) mod p`. Zodra het resultaat in de
baby-step-tabel staat, ken je zowel `i` als `j`, en dus `y = i·m + j`.

Dit kost in totaal `2m ≈ 131 072` modulaire vermenigvuldigingen met een
2048-bit modulus — in Python een kwestie van milliseconden tot een paar
honderd milliseconden, in plaats van eeuwen.

Controle achteraf: `g^y mod p == f`.

## 6. Van gedeeld geheim naar sessiesleutels (RFC 4253 §7.2)

Zodra `y` bekend is, berekent de aanvaller hetzelfde gedeelde geheim als
beide partijen: `K = e^y mod p`.

Daarna wordt een **exchange hash** `H` berekend (hier met SHA-256, omdat
het KEX-algoritme op `-sha256` eindigt):

```
H = HASH( V_C || V_S || I_C || I_S || K_S || e || f || K )
```

met:
- `V_C`, `V_S` — de version strings (zonder CRLF), als SSH-string,
- `I_C`, `I_S` — de volledige payload van elks `KEXINIT`-bericht, als SSH-string,
- `K_S` — de host-key-blob uit `KEXDH_REPLY`, als SSH-string,
- `e`, `f` — exact zoals ze als `mpint` over de lijn gingen,
- `K` — het gedeelde geheim, zelf ook als `mpint` gecodeerd.

Bij de eerste sleuteluitwisseling geldt `session_id = H`.

Vervolgens levert dezelfde `H` en `K` zes afgeleide sleutels, telkens met
een andere ASCII-letter als "domein-separator":

```
IV_client_to_server      = HASH(K || H || "A" || session_id)
IV_server_to_client      = HASH(K || H || "B" || session_id)
Enc_key_client_to_server = HASH(K || H || "C" || session_id)
Enc_key_server_to_client = HASH(K || H || "D" || session_id)
Integrity_key_c2s        = HASH(K || H || "E" || session_id)
Integrity_key_s2c        = HASH(K || H || "F" || session_id)
```

Voor `aes128-ctr` zijn de eerste 16 bytes van elke afgeleide hash
voldoende (sleutel én initiële counter zijn allebei 16 bytes); bij een
langere sleutel dan de hash-output wordt de afleiding herhaald volgens
een vaste uitbreidingsregel uit dezelfde RFC.

## 7. AES-CTR en waarom je de MAC er eerst "af moet knippen"

`aes128-ctr` is een **stream cipher**: een AES-blokcipher wordt gebruikt
om een keystream te genereren (door een oplopende teller te versleutelen
met de sessiesleutel), en die keystream wordt ge-XOR'd met de
plaintext/ciphertext. Belangrijk:

- De teller loopt **continu door** over de hele richting van de sessie
  heen — niet per pakket gereset. Je moet de ciphertext van alle
  pakketten in de juiste volgorde na elkaar plakken en in één stuk
  decrypten, anders loop je de teller mis.
- Bij het onderhandelde `hmac-sha2-256` (geen "encrypt-then-mac"-variant)
  wordt elk logisch SSH-pakket *na* versleuteling nog gevolgd door een
  32-byte HMAC over het plaintext-pakket. Die MAC is zelf nooit
  versleuteld en hoort dus **niet** bij de keystream-telling: je moet
  hem van elk segment afknippen vóórdat je de overgebleven ciphertext
  aan de CTR-decryptie voedt.

Zodra dat gebeurd is, lever je gewoon weer een aaneengesloten stroom van
`packet_length | padding_length | payload | padding`-structuren op, exact
zoals in de onversleutelde fase — alleen nu voor de
authenticatie-, channel-open-, channel-request- en channel-data-berichten
die de `cat /flag.txt`-output bevatten.

## 8. De kernles

Diffie-Hellman is alleen veilig zolang de geheime exponent uit een
ruimte komt die te groot is om te doorzoeken. Een brede modulus
(2048-bit prime) beschermt je niet als de *exponent* zelf kunstmatig
klein wordt gehouden door een kapotte RNG — de veiligheid van DH wordt
bepaald door de kleinste van de twee onbekenden in `g^x mod p`, niet
door de grootte van `p` alleen.
