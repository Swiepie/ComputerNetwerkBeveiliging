 # Web of Trust

## Stappenplan

Voer deze commando's uit vanuit de projectmap. Ze gebruiken een **tijdelijke, aparte GPG-sleutelring**, zodat je gewone sleutelring niet verandert.

```bash
cd "Les 7 /Web of Trust/dist"
export GNUPGHOME="$(mktemp -d)"
chmod 700 "$GNUPGHOME"
```

### 1. Importeer de vertrouwde root en de publieke sleutels

```bash
gpg --import root.asc keys/*.asc
```

Controleer daarna de vingerafdrukken:

```bash
gpg --with-colons --fingerprint
```

Zoek de root op en controleer dat de fingerprint exact overeenkomt met de opgegeven waarde:

```text
777794A596D47B7CD021CEA3CD8F65DEE2610F1E
```

Die fingerprint is het startpunt van de vertrouwensketen. Namen zoals “Level 1” of “Reviewer” zijn geen bewijs van vertrouwen.

### 2. Controleer de handtekeningen en volg de keten

```bash
gpg --check-sigs
```

Zoek in de uitvoer naar `sig!`: dat betekent dat GPG de handtekening cryptografisch heeft gecontroleerd. De naam naast een handtekening vertelt welke sleutel tekende. Vertrouw een sleutel alleen wanneer de ondertekenaar zelf al in de keten zit.

In deze challenge is de keten:

```text
root → Level 1 Reviewer → Level 2 Reviewer → Level 3 Reviewer
```

De root tekent de Level 1-sleutel, Level 1 tekent Level 2, en Level 2 tekent Level 3. Andere geldige handtekeningen kunnen ook voorkomen, maar tellen niet mee voor deze keten als hun ondertekenaar niet al vertrouwd is.

### 3. Zoek uit welke sleutel het bericht nodig heeft

```bash
gpg --list-packets message.asc
```

Zoek naar de regel met `keyid`. In deze challenge is dat:

```text
A30A677CFFFC707D
```

Dit is de sleutel-ID van de ontvanger. Die kan bij een **subsleutel** horen, dus vergelijk niet alleen de fingerprints van de hoofdsleutels.

### 4. Vind de bijbehorende vault

Bekijk de hoofd- en subsleutel-fingerprints van een vault:

```bash
gpg --with-colons --with-fingerprint --with-subkey-fingerprint \
  --show-keys secrets/vault-03.asc
```

Een sleutel-ID komt overeen met de laatste 16 hextekens van de fingerprint. De Level 3-subsleutel-fingerprint eindigt op `A30A677CFFFC707D`; die sleutel staat in `vault-03.asc`. Controleer desgewenst ook de andere vaults om de match zelf vast te stellen.

### 5. Importeer de gevonden geheime sleutel en ontsleutel

```bash
gpg --import secrets/vault-03.asc
gpg --decrypt message.asc
```

De ontsleutelde tekst bevat de flag:

```text
cns{w0t_1s_4_ch41n_n0t_4_w3b}
```

## Samenvatting

1. Verifieer de root-fingerprint.
2. Volg vanaf de root alleen cryptografisch geldige handtekeningen.
3. Bekijk de ontvanger-ID van het versleutelde bericht.
4. Vergelijk die ID met de fingerprints van hoofd- en subsleutels in de vaults.
5. Importeer de passende geheime sleutel en ontsleutel het bericht.
