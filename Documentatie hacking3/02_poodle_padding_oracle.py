"""
Hoofdstuk 6 - POODLE / CBC padding-oracle rekenhulp.

Lost het type examenvraag op zoals Slide 69/Passage 138 in je samenvatting:
gegeven C1[L], en een C1' waarvoor het oracle "geldige padding" meldt
(oracle test altijd met paddinglengte 1 byte, dus laatste plaintext-byte = 0x01),
bereken de originele plaintext-byte P2[L].

Dit is een ZUIVER wiskundige (XOR-)herberekening, zoals in je cursus
uitgewerkt - geen netwerkcode, geen aanval op een live service.
"""


def recover_last_byte(c1_byte: int, c1_prime_byte: int, guessed_pad: int = 0x01) -> int:
    """
    CBC: P2[L] = I2[L] xor C1[L],  met I2[L] = C1'[L] xor P2'[L]
    Bij een geldig-paddingoracle met 1 byte padding is P2'[L] = 0x01 (PKCS-stijl).
    """
    i2_byte = c1_prime_byte ^ guessed_pad
    p2_byte = c1_byte ^ i2_byte
    return p2_byte


def recover_full_byte_sequence(c1: bytes, oracle_valid_c1_prime: list[int]) -> bytes:
    """
    Voor meerdere blokken/bytes: geef per positie de C1'-byte die het oracle als
    geldig accepteerde (telkens voor paddinglengte 1), en krijg de plaintext terug.
    """
    return bytes(recover_last_byte(c, cp) for c, cp in zip(c1, oracle_valid_c1_prime))


if __name__ == "__main__":
    # Voorbeeld uit je samenvatting (Slide 69): C1[L]=0x24, C1'[L]=0x94
    c1_byte = 0x24
    c1_prime_byte = 0x94

    p2_byte = recover_last_byte(c1_byte, c1_prime_byte)
    print(f"I2[L] = C1'[L] xor 0x01 = {c1_prime_byte ^ 0x01:#04x}")
    print(f"P2[L] = C1[L] xor I2[L] = {p2_byte:#04x}")
    assert p2_byte == 0xB1, "Komt niet overeen met het uitgewerkte voorbeeld!"
    print("-> klopt met het uitgewerkte voorbeeld (0xB1).")
