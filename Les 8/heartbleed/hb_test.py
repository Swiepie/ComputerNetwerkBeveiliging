import socket, ssl, re

HOST = "cns-test.idlab.uantwerpen.be"
PORT = 50021

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

with socket.create_connection((HOST, PORT), timeout=5) as sock:
    with ctx.wrap_socket(sock, server_hostname=HOST) as ssock:
        # Lees alle data die de server stuurt na de handshake
        ssock.settimeout(2.0)
        data = b""
        while True:
            try:
                chunk = ssock.recv(4096)
                if not chunk:
                    break
                data += chunk
            except socket.timeout:
                break
        print(f"Totaal ontvangen: {len(data)} bytes")

        m = re.search(rb"cns\{[^}]+\}", data)
        if m:
            print("🚩 FLAG in TLS-stream:", m.group(0).decode())

        # Print alle printable strings
        strings = re.findall(rb"[ -~]{6,}", data)
        for s in strings:
            print("  stream-string:", s.decode())