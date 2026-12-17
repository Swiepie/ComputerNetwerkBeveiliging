CNS Hacking Session 3 — Solver toolkit
======================================
Each script is self-contained. At the top of each is a CONFIG block: paste the
challenge values there and run `python3 <script>.py`. Most need only the Python
stdlib; a few want pip packages (noted per file). You said you can pip-install
inside a venv during the session, so set one up first:

    python3 -m venv venv && source venv/bin/activate
    pip install pycryptodome sympy gmpy2 scapy pwntools randcrack hlextend requests

Scripts
-------
rsa_solver.py        Tries cube-root / shared-prime gcd / Fermat / Pollard p-1 /
                     Pollard rho / sympy factor / common-modulus / Wiener /
                     Hastad, in order. Paste n,e,c (+ optional extras). OFFLINE
                     (no factordb). Fallback for hard n: RsaCtfTool offline.
xor_stream_toolkit.py two-time pad, keystream recovery, bit-flip forge, single-
                     byte XOR brute, repeating-key XOR, crib dragging. stdlib.
block_toolkit.py     ECB detection, meet-in-the-middle (double encryption),
                     CBC bit-flip, CBC padding-oracle decryptor (you supply the
                     oracle() that calls the server). pip: pycryptodome.
hash_toolkit.py      hash-id by length, birthday collision on TRUNCATED hashes,
                     length-extension (pip: hlextend), hash-chain next. stdlib+.
jwt_mac_toolkit.py   JWT decode, alg:none forge, HS256 secret crack (wordlist),
                     HS256 sign. stdlib.
dlog_elgamal_dsa.py  BSGS discrete log, sympy discrete_log, ElGamal decrypt &
                     nonce-reuse, DSA/ECDSA repeated-k -> private key. pip: sympy
                     (optional; BSGS fallback included).
encoding_peeler.py   Auto-detects & peels base64/hex/base32/ascii85/rot13/
                     reverse layers recursively; XOR brute; int->flag. stdlib.
                     Run: python3 encoding_peeler.py "<blob>"
rotor_solver.py      Custom rotor/"Enigma" machine template. Write encrypt() to
                     match the task, VERIFY it on the task's example, then
                     decrypt(). Includes crib_brute() to try common conventions.
                     stdlib. (No universal auto-solver — conventions vary.)
wpa2_cracker.py      WPA2-PSK handshake crack from pcap+wordlist, then CCMP
                     decrypt of the data traffic. pip: scapy pycryptodome.
                     Tested: recovers 'handshake2026' + the flag from the lab pcap.

OFFLINE NOTE: nothing here calls the internet. factordb/live lookups are NOT
used. Anything that needs the challenge server (padding-oracle, JWT endpoints,
SQLi) has you point it at the server during the session.
