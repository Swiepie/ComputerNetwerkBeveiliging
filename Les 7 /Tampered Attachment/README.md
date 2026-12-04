# Tampered Attachment

## Stappenplan

Voer de commando's uit vanuit de projectmap. Gebruik een tijdelijke GPG-sleutelring, zodat de challenge de sleutels in je gewone GPG-configuratie niet wijzigt.

```bash
cd "Les 7 /Tampered Attachment/dist-2"
export GNUPGHOME="$(mktemp -d)"
chmod 700 "$GNUPGHOME"
```

### 1. Importeer de publieke sleutel van de ondertekenaar

```bash
gpg --import archivist.asc
```

Deze sleutel gebruik je om te controleren of de bestanden sinds het ondertekenen zijn gewijzigd. Een geldige handtekening bewijst dat de data overeenkomt met wat met de bijbehorende geheime sleutel is ondertekend; op zichzelf bewijst ze niet dat de opgegeven identiteit echt is.

### 2. Controleer de handtekening van het bericht

```bash
gpg --verify message.txt.sig message.txt
```

Deze signature is geldig. Let erop dat dit alleen `message.txt` beschermt. De handtekening dekt de bijlagen niet automatisch.

### 3. Controleer elke bijlage afzonderlijk

```bash
gpg --verify attachments/part1.txt.sig attachments/part1.txt
gpg --verify attachments/part2.txt.sig attachments/part2.txt
gpg --verify attachments/part3.txt.sig attachments/part3.txt
```

Een geldige handtekening geeft `Good signature`; een gewijzigde bijlage geeft `BAD signature`. In deze challenge:

| Bestand | Resultaat |
|---|---|
| `part1.txt` | Geldig |
| `part2.txt` | Geldig |
| `part3.txt` | Ongeldig — niet gebruiken |

Controleer steeds het resultaat van elk commando. Een `BAD signature` voor één bijlage betekent niet dat de handtekening van het bericht of de andere bijlagen ook ongeldig is.

### 4. Stel de flag samen uit alleen geldige bijlagen

Lees de `FLAG_PARTn`-waarde uit iedere bijlage waarvan de handtekening geldig is. Sorteer op het nummer `n` en plak de waarden direct achter elkaar, zonder extra tekens. `part1.txt` levert `cns{S1gned_` op en `part2.txt` levert `4tt4chm3nts_4r3_s4f3}`. `part3.txt` is aangepast en telt dus niet mee.

De flag is:

```text
cns{S1gned_4tt4chm3nts_4r3_s4f3}
```

## Waarom dit werkt

Een digitale handtekening is gekoppeld aan de exacte inhoud van een specifiek bestand. De geldige handtekening van de notice beschermt dus alleen de notice. Omdat elk attachment een eigen detached signature heeft, moet je ook elk attachment met zijn eigen `.sig`-bestand controleren. Alleen de onderdelen met een geldige signature mogen bijdragen aan de flag.
