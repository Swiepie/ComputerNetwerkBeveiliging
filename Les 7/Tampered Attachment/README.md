# Tampered Attachment

## Opdracht in het kort

Je krijgt een pakket met een ondertekend bericht en drie ondertekende bijlagen. De flag is verdeeld over de bijlagen, maar één bijlage is na het ondertekenen aangepast. Je moet dus elke handtekening controleren en alleen de geldige bijlagen gebruiken.

| Bestand | Rol |
|---|---|
| `archivist.asc` | De **publieke sleutel** van de ondertekenaar |
| `message.txt` + `message.txt.sig` | Het bericht en zijn handtekening |
| `attachments/part1.txt` + `.sig` | Bijlage 1 en zijn handtekening |
| `attachments/part2.txt` + `.sig` | Bijlage 2 en zijn handtekening |
| `attachments/part3.txt` + `.sig` | Bijlage 3 en zijn handtekening |

**Wat is een detached signature?** Een `.sig`-bestand staat los van het bestand dat het beschermt. Het bevat een cryptografische vingerafdruk (hash) van de inhoud, ondertekend met de geheime sleutel van de ondertekenaar. Verander je ook maar één teken in het originele bestand, dan klopt de hash niet meer.

---

## Stap 0: Voorbereiding

```bash
cd "Les 7/Tampered Attachment/dist-2"
```
```bash
export GNUPGHOME="$(mktemp -d)"
chmod 700 "$GNUPGHOME"
```

1. `mktemp -d` maakt een tijdelijke, lege map aan (bv. `/tmp/tmp.aB3xY9kQ`).
2. `$(...)` voert dat commando uit en geeft het pad terug.
3. `export GNUPGHOME=...` zegt tegen GPG: gebruik deze map als sleutelring in plaats van `~/.gnupg`.
4. `chmod 700` zorgt dat alleen jij de map mag openen. GPG klaagt anders over "unsafe permissions".

**Waarom?** Zo importeer je de sleutel van de challenge in een wegwerp-omgeving. Je eigen sleutels blijven onaangeroerd en na het sluiten van je terminal is alles weg.

Controle dat de sleutelring leeg is:

```bash
gpg --list-keys
```

Verwachte uitvoer: niets (of alleen een regel over het aanmaken van `trustdb.gpg`).

---

## Stap 1: Publieke sleutel importeren

```bash
gpg --import archivist.asc
```

Typische uitvoer (sleutel-ID en naam verschillen per challenge):

```text
gpg: keybox '/tmp/tmp.aB3xY9kQ/pubring.kbx' created
gpg: /tmp/tmp.aB3xY9kQ/trustdb.gpg: trustdb created
gpg: key 1A2B3C4D5E6F7890: public key "Archivist <archivist@example.org>" imported
gpg: Total number processed: 1
gpg:               imported: 1
```

**Waarom een publieke sleutel?** Handtekeningen maak je met een geheime sleutel, maar je controleert ze met de bijbehorende publieke sleutel. Die mag iedereen hebben.

**Belangrijke nuance:** een geldige handtekening bewijst alleen dat de data overeenkomt met wat met deze sleutel is ondertekend. Het bewijst niet dat de opgegeven identiteit echt is. Daarvoor heb je een vertrouwensmodel nodig (web of trust, certificeringsautoriteit, enz.).

---

## Stap 2: Het bericht controleren

```bash
gpg --verify message.txt.sig message.txt
```

Let op de volgorde: eerst het `.sig`-bestand, dan het gesigneerde bestand.

Typische uitvoer:

```text
gpg: Signature made Mon 01 Jan 2024 12:00:00 CET
gpg:                using RSA key 1A2B3C4D5E6F7890
gpg: Good signature from "Archivist <archivist@example.org>" [unknown]
gpg: WARNING: This key is not certified with a trusted signature!
gpg:          There is no indication that the signature belongs to the owner.
```

| Regel | Betekenis |
|---|---|
| `Good signature` | De inhoud van `message.txt` is ongewijzigd sinds het ondertekenen |
| `[unknown]` | Je hebt deze sleutel niet als vertrouwd gemarkeerd |
| `WARNING: not certified...` | Normaal bij een vers geïmporteerde sleutel, geen probleem voor deze challenge |

De exitcode controleren:

```bash
echo $?
```

`0` = geldig, `1` = ongeldige handtekening.

**Conclusie:** het bericht is authentiek, maar de handtekening gaat alleen over `message.txt`. De bijlagen worden er niet door gedekt. Een aanvaller kan dus een bijlage vervangen zonder dat deze check dat merkt.

Het bericht lezen:

```bash
cat message.txt
```

---

## Stap 3: Elke bijlage apart controleren

Dit is de kern van de challenge.

### Bijlage 1

```bash
gpg --verify attachments/part1.txt.sig attachments/part1.txt
```

```text
gpg: Good signature from "Archivist <archivist@example.org>" [unknown]
```

Geldig: `part1.txt` is niet aangepast.

### Bijlage 2

```bash
gpg --verify attachments/part2.txt.sig attachments/part2.txt
```

```text
gpg: Good signature from "Archivist <archivist@example.org>" [unknown]
```

Geldig.

### Bijlage 3

```bash
gpg --verify attachments/part3.txt.sig attachments/part3.txt
```

```text
gpg: BAD signature from "Archivist <archivist@example.org>" [unknown]
```

**BAD signature:** de inhoud van `part3.txt` komt niet overeen met wat ondertekend werd. Het bestand is na het ondertekenen gemanipuleerd en mag niet gebruikt worden.

### Samenvatting

| Bestand | Resultaat |
|---|---|
| `part1.txt` | Geldig |
| `part2.txt` | Geldig |
| `part3.txt` | Ongeldig, niet gebruiken |

### Waarom wordt part3 ongeldig?

```text
Ondertekenaar:   hash("originele inhoud")  --(geheime sleutel)-->  .sig
Jij controleert: hash("huidige inhoud")    vs.  hash uit .sig (via publieke sleutel)

Hash van huidige inhoud ≠ hash uit .sig   →   BAD signature
```

Zelfs het wijzigen van één letter, spatie of newline geeft een totaal andere hash (het *avalanche-effect*).

### Alle bijlagen in één keer controleren

```bash
for n in 1 2 3; do
  echo "=== part$n ==="
  gpg --verify attachments/part$n.txt.sig attachments/part$n.txt
  echo "exitcode: $?"
done
```

---

## Stap 4: De flag samenstellen

Alleen de bijlagen met een geldige handtekening mag je vertrouwen: part1 en part2.

```bash
cat attachments/part1.txt
cat attachments/part2.txt
```

Daarin staan regels zoals:

```text
FLAG_PART1=cns{S1gned_
FLAG_PART2=4tt4chm3nts_4r3_s4f3}
```

Gericht de waarden eruit halen:

```bash
grep FLAG_PART attachments/part1.txt
grep FLAG_PART attachments/part2.txt
```

Sorteer op nummer en plak ze direct achter elkaar, zonder spaties of extra tekens:

```text
part1:  cns{S1gned_
part2:  4tt4chm3nts_4r3_s4f3}
        ─────────────────────
flag:   cns{S1gned_4tt4chm3nts_4r3_s4f3}
```

Optioneel automatisch, waarbij alleen geldige bijlagen meetellen:

```bash
flag=""
for n in 1 2 3; do
  if gpg --verify attachments/part$n.txt.sig attachments/part$n.txt 2>/dev/null; then
    val=$(grep -oP 'FLAG_PART'"$n"'=\K.*' attachments/part$n.txt)
    flag="$flag$val"
  else
    echo "part$n overgeslagen (ongeldige handtekening)"
  fi
done
echo "$flag"
```

**Eindresultaat:**

```text
cns{S1gned_4tt4chm3nts_4r3_s4f3}
```

---

## Waarom dit werkt

1. **Een handtekening is gebonden aan exacte bytes.** Eén gewijzigd teken en de controle faalt.
2. **Eén handtekening beschermt één bestand.** De geldige handtekening op `message.txt` zegt niets over de bijlagen.
3. **Daarom controleer je elk onderdeel apart** met zijn eigen `.sig`-bestand.
4. **Een mislukte controle betekent: niet gebruiken.** Part3 mag niet bijdragen, ook al bevat het een geloofwaardig ogende flag-waarde.

### Voorbeelden uit de praktijk

- Een softwarerelease met een ondertekende `SHA256SUMS`-lijst, waarbij je ook echt de hash van je gedownloade bestand moet controleren.
- Een ondertekende e-mail met niet-ondertekende bijlagen.
- Een ondertekend manifest dat verwijst naar bestanden die niet gecontroleerd worden.

**Les:** controleer altijd dat de handtekening de data dekt waar je op vertrouwt.

---

## Bijlage: alle commando's om te kopiëren

Voer ze in deze volgorde uit.

**1. Naar de projectmap gaan**

```bash
cd "Les 7/Tampered Attachment/dist-2"
```

**2. Tijdelijke GPG-sleutelring aanmaken**

```bash
export GNUPGHOME="$(mktemp -d)"
```

**3. Rechten goed zetten**

```bash
chmod 700 "$GNUPGHOME"
```

**4. (Optioneel) controleren dat de sleutelring leeg is**

```bash
gpg --list-keys
```

**5. Publieke sleutel importeren**

```bash
gpg --import archivist.asc
```

**6. Het bericht controleren**

```bash
gpg --verify message.txt.sig message.txt
```

**7. (Optioneel) exitcode bekijken**

```bash
echo $?
```

**8. (Optioneel) het bericht lezen**

```bash
cat message.txt
```

**9. Bijlage 1 controleren**

```bash
gpg --verify attachments/part1.txt.sig attachments/part1.txt
```

**10. Bijlage 2 controleren**

```bash
gpg --verify attachments/part2.txt.sig attachments/part2.txt
```

**11. Bijlage 3 controleren (geeft BAD signature)**

```bash
gpg --verify attachments/part3.txt.sig attachments/part3.txt
```

**12. (Optioneel) alle bijlagen in één keer controleren**

```bash
for n in 1 2 3; do
  echo "=== part$n ==="
  gpg --verify attachments/part$n.txt.sig attachments/part$n.txt
  echo "exitcode: $?"
done
```

**13. Inhoud van de geldige bijlagen bekijken**

```bash
cat attachments/part1.txt
cat attachments/part2.txt
```

**14. Flag-delen eruit halen**

```bash
grep FLAG_PART attachments/part1.txt
grep FLAG_PART attachments/part2.txt
```

**15. (Optioneel) flag automatisch samenstellen uit alleen geldige bijlagen**

```bash
flag=""
for n in 1 2 3; do
  if gpg --verify attachments/part$n.txt.sig attachments/part$n.txt 2>/dev/null; then
    val=$(grep -oP 'FLAG_PART'"$n"'=\K.*' attachments/part$n.txt)
    flag="$flag$val"
  else
    echo "part$n overgeslagen (ongeldige handtekening)"
  fi
done
echo "$flag"
```

**16. Flag**

```text
cns{S1gned_4tt4chm3nts_4r3_s4f3}
```