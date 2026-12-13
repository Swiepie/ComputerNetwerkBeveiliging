"""
Opdracht "Web of Trust" - geautomatiseerde doorloop van het stappenplan.

Volledig lokaal (geen netwerk): importeert root + alle publieke sleutels,
controleert de vertrouwensketen (root -> level1 -> level2 -> level3),
zoekt welke keyid het bericht vereist, matcht die tegen de subkey-fingerprints
in secrets/vault-*.asc, importeert de juiste geheime sleutel en ontsleutelt.

Vereist: gpg (GnuPG) geinstalleerd en beschikbaar in PATH.
"""

import re
import subprocess
import tempfile
from pathlib import Path

EXPECTED_ROOT_FP = "777794A596D47B7CD021CEA3CD8F65DEE2610F1"  # pas aan indien anders in je opgave


def run_gpg(gnupghome: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["gpg", "--batch", "--yes", "--homedir", gnupghome, *args],
        capture_output=True, text=True,
    )


def solve(dist_dir: Path) -> str:
    keys_dir = dist_dir / "keys"
    secrets_dir = dist_dir / "secrets"

    with tempfile.TemporaryDirectory() as gnupghome:
        # 1. root + publieke sleutels importeren
        all_keys = [str(dist_dir / "root.asc")] + [str(p) for p in keys_dir.glob("*.asc")]
        run_gpg(gnupghome, "--import", *all_keys)

        # 2. root-fingerprint controleren
        fp_res = run_gpg(gnupghome, "--with-colons", "--fingerprint")
        if EXPECTED_ROOT_FP not in fp_res.stdout.replace(" ", ""):
            print("WAARSCHUWING: root-fingerprint niet teruggevonden, controleer manueel!")

        # 3. vertrouwensketen controleren (informatief, toont sig!/sig- regels)
        sigs_res = run_gpg(gnupghome, "--check-sigs")
        print(sigs_res.stdout)

        # 4. welke keyid heeft het bericht nodig?
        pkt_res = run_gpg(gnupghome, "--list-packets", str(dist_dir / "message.asc"))
        m = re.search(r"keyid\s+([0-9A-Fa-f]+)", pkt_res.stdout)
        if not m:
            raise RuntimeError("Kon keyid niet uit message.asc halen; bekijk --list-packets output manueel.")
        needed_keyid = m.group(1).upper()
        print("Bericht vereist keyid:", needed_keyid)

        # 5. welke vault bevat de bijpassende (sub)sleutel?
        matching_vault = None
        for vault_file in sorted(secrets_dir.glob("vault-*.asc")):
            show_res = run_gpg(
                gnupghome, "--with-colons", "--with-fingerprint",
                "--with-subkey-fingerprint", "--show-keys", str(vault_file),
            )
            if needed_keyid in show_res.stdout.replace(" ", ""):
                matching_vault = vault_file
                break
        if matching_vault is None:
            raise RuntimeError("Geen vault gevonden met matchende fingerprint/keyid.")
        print("Match gevonden in:", matching_vault.name)

        # 6. geheime sleutel importeren en bericht ontsleutelen
        run_gpg(gnupghome, "--import", str(matching_vault))
        decrypt_res = run_gpg(gnupghome, "--decrypt", str(dist_dir / "message.asc"))
        return decrypt_res.stdout.strip()


if __name__ == "__main__":
    dist = Path("dist")  # pas aan naar je eigen pad
    plaintext = solve(dist)
    print("\nOntsleutelde inhoud (bevat de flag):")
    print(plaintext)
