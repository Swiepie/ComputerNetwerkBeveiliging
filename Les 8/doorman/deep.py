#!/usr/bin/env python3
"""Doorman-knock: loop over poorten, check + knock + /flag, stop bij eerste flag."""
import re, socket, sys, requests

HOST         = "cns-test.idlab.uantwerpen.be"
DEFAULT_PORT = 50023
SEQUENCE     = [9001, 9002, 9003]
FLAG_RE      = re.compile(r"cns\{[^}]*\}")


def port_open(port, timeout=1.0) -> bool:
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex((HOST, port)) == 0
    finally:
        s.close()


def knock(port: int) -> str | None:
    base = f"http://{HOST}:{port}"
    s = requests.Session()
    try:
        for p in SEQUENCE:
            s.get(f"{base}/knock/{p}", timeout=5)
        return s.get(f"{base}/flag", timeout=5).text
    except requests.RequestException:
        return None


def try_port(port: int) -> str | None:
    """Return flag-string bij succes, anders None."""
    if not port_open(port):
        return None
    text = knock(port)
    if text and (m := FLAG_RE.search(text)):
        return m.group(0)
    return None


def parse_ports() -> list[int]:
    """CLI: [poort] | [start eind] | niets = default."""
    if len(sys.argv) == 1:
        return [DEFAULT_PORT]
    if len(sys.argv) == 2:
        return [int(sys.argv[1])]
    if len(sys.argv) == 3:
        return list(range(int(sys.argv[1]), int(sys.argv[2]) + 1))
    print("Gebruik: doorman.py [poort] | [start eind]")
    sys.exit(1)


def main():
    ports = parse_ports()
    for port in ports:
        if flag := try_port(port):
            print(f"[+] poort {port}: {flag}")
            sys.exit(0)
    print(f"[-] Geen flag op {len(ports)} poort(en)")
    sys.exit(1)


if __name__ == "__main__":
    main()