"""
Opdracht "Tampered Attachment" - volledig automatisch oplossen.

Werkt volledig lokaal met de bestanden uit dist-2/ (geen netwerk nodig):
- importeert de publieke sleutel van de ondertekenaar in een tijdelijke,
  wegwerp GNUPGHOME,
- verifieert message.txt en elk van de 3 attachments,
- bouwt de flag op uit enkel de attachments met een GOEDE handtekening.

Vereist: gpg (GnuPG) geinstalleerd en beschikbaar in PATH.
Run dit script met als werkdirectory de map met archivist.asc, message.txt(.sig)
en attachments/.
"""

import re
import subprocess
import tempfile
from pathlib import Path


def run_gpg(gnupghome: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["gpg", "--batch", "--yes", "--homedir", gnupghome, *args],
        capture_output=True, text=True,
    )


def verify(gnupghome: str, sig_path: Path, data_path: Path) -> bool:
    res = run_gpg(gnupghome, "--verify", str(sig_path), str(data_path))
    return res.returncode == 0


def solve(dist_dir: Path) -> str:
    with tempfile.TemporaryDirectory() as gnupghome:
        # 1. publieke sleutel importeren
        import_res = run_gpg(gnupghome, "--import", str(dist_dir / "archivist.asc"))
        print(import_res.stderr)

        # 2. message.txt controleren (puur informatief)
        msg_ok = verify(gnupghome, dist_dir / "message.txt.sig", dist_dir / "message.txt")
        print(f"message.txt: {'GOED' if msg_ok else 'FOUT'} ondertekend")

        # 3. elk attachment los controleren en enkel geldige gebruiken
        flag_parts: dict[int, str] = {}
        att_dir = dist_dir / "attachments"
        for part_file in sorted(att_dir.glob("part*.txt")):
            n = int(re.search(r"part(\d+)\.txt", part_file.name).group(1))
            sig_file = part_file.with_suffix(part_file.suffix + ".sig")
            ok = verify(gnupghome, sig_file, part_file)
            print(f"part{n}.txt: {'GOED' if ok else 'FOUT (genegeerd)'}")
            if ok:
                text = part_file.read_text()
                m = re.search(rf"FLAG_PART{n}=(.*)", text)
                if m:
                    flag_parts[n] = m.group(1).strip()

        flag = "".join(flag_parts[n] for n in sorted(flag_parts))
        return flag


if __name__ == "__main__":
    dist = Path("dist-2")  # pas aan naar je eigen pad
    flag = solve(dist)
    print("\nFLAG:", flag)
