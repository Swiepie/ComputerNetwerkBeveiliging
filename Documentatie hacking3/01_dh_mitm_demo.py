"""
Hoofdstuk 5 - Diffie-Hellman + Man-in-the-Middle (Darth) demo.

Dit is een volledig LOKALE simulatie (Alice, Bob en Darth draaien alle drie
in dit ene script) om de formules en de aanval zelf te kunnen narekenen voor
examenoefeningen. Er wordt geen enkele echte server benaderd.

Gebruik: pas q, alpha, X_A, X_B (en evt. X_D1/X_D2) aan naar de waarden uit
je oefening, en laat het script de publieke keys / gedeelde sleutels berekenen.
"""

import random


def dh_keypair(alpha: int, q: int, x: int | None = None) -> tuple[int, int]:
    """Bereken (private, public) = (x, alpha^x mod q). Geef x mee of laat random kiezen."""
    if x is None:
        x = random.randrange(2, q - 2)
    y = pow(alpha, x, q)
    return x, y


def shared_key(their_public: int, my_private: int, q: int) -> int:
    return pow(their_public, my_private, q)


def normal_exchange(alpha: int, q: int, x_a: int, x_b: int) -> None:
    _, y_a = dh_keypair(alpha, q, x_a)
    _, y_b = dh_keypair(alpha, q, x_b)

    k_alice = shared_key(y_b, x_a, q)
    k_bob = shared_key(y_a, x_b, q)

    print("=== Normale DH-uitwisseling ===")
    print(f"Y_A = {y_a}")
    print(f"Y_B = {y_b}")
    print(f"K (Alice) = {k_alice}")
    print(f"K (Bob)   = {k_bob}")
    assert k_alice == k_bob, "Er klopt iets niet: sleutels zijn niet gelijk!"
    print("-> gelijk, zoals verwacht.\n")


def mitm_attack(alpha: int, q: int, x_a: int, x_b: int,
                 x_d1: int | None = None, x_d2: int | None = None) -> None:
    """Simuleert Darth die zich tussen Alice en Bob plaatst."""
    _, y_a = dh_keypair(alpha, q, x_a)
    _, y_b = dh_keypair(alpha, q, x_b)
    x_d1, y_d1 = dh_keypair(alpha, q, x_d1)
    x_d2, y_d2 = dh_keypair(alpha, q, x_d2)

    # Alice <-> Darth
    k2_alice = shared_key(y_d2, x_a, q)
    k2_darth = shared_key(y_a, x_d2, q)

    # Darth <-> Bob
    k1_bob = shared_key(y_d1, x_b, q)
    k1_darth = shared_key(y_b, x_d1, q)

    print("=== MITM-aanval door Darth ===")
    print(f"Y_A={y_a}  Y_B={y_b}  Y_D1={y_d1}  Y_D2={y_d2}")
    print(f"K1 (Darth<->Bob)   Bob berekent: {k1_bob}  Darth berekent: {k1_darth}")
    print(f"K2 (Alice<->Darth) Alice berekent: {k2_alice}  Darth berekent: {k2_darth}")
    assert k1_bob == k1_darth and k2_alice == k2_darth
    print("-> Darth kent beide sleutels K1 en K2, Alice en Bob delen GEEN gemeenschappelijke sleutel.")
    print("   Darth kan nu berichten van Alice ontcijferen (met K2), aanpassen, en opnieuw")
    print("   versleutelen naar Bob (met K1) zonder dat één van beiden het merkt.\n")


if __name__ == "__main__":
    # Voorbeeldwaarden - VERVANG door de waarden uit je oefening/slide
    q = 353        # klein priemgetal, enkel voor demo (examen geeft dit)
    alpha = 3       # primitieve wortel mod q

    X_A = 97
    X_B = 233

    normal_exchange(alpha, q, X_A, X_B)
    mitm_attack(alpha, q, X_A, X_B)
