#!/usr/bin/env python3
"""
block_toolkit.py -- block-cipher helpers.
 - detect_ecb(ct)                 : repeated 16-byte blocks?
 - mitm_double(P,C,keyspace,mk)   : meet-in-the-middle on double encryption
 - cbc_bitflip(ct, blk, pos, old, new)
 - padding_oracle(oracle, iv, ct) : CBC padding-oracle decryptor (you supply oracle())
pip install pycryptodome
"""
from Crypto.Cipher import AES

def detect_ecb(ct, bs=16):
    blocks=[ct[i:i+bs] for i in range(0,len(ct),bs)]
    return len(blocks)!=len(set(blocks))

def mitm_double(P, C, keyspace, make_key, cipher=AES):
    """P,C: known 16-byte plaintext/ciphertext block. keyspace: iterable of small ints.
    make_key(small)->16-byte key. Finds (k1,k2) with C=E_k2(E_k1(P))."""
    tab={}
    for a in keyspace:
        tab[cipher.new(make_key(a),cipher.MODE_ECB).encrypt(P)]=a
    for b in keyspace:
        mid=cipher.new(make_key(b),cipher.MODE_ECB).decrypt(C)
        if mid in tab: return tab[mid], b
    return None

def cbc_bitflip(ct, block_index, pos, old_char, new_char, bs=16):
    """Flip so plaintext of block `block_index` at `pos` goes old->new.
    Modifies the PREVIOUS block (or IV if block_index==0 and ct includes IV)."""
    ct=bytearray(ct)
    ct[(block_index-1)*bs + pos]^= (old_char^new_char)
    return bytes(ct)

def padding_oracle_decrypt(oracle, prev_block, target_block, bs=16):
    """oracle(prev_bytes, target_bytes)->True if padding valid.
    Returns plaintext of target_block (CBC)."""
    inter=bytearray(bs); pt=bytearray(bs)
    for pad in range(1,bs+1):
        posn=bs-pad; fake=bytearray(bs)
        for i in range(posn+1,bs): fake[i]=inter[i]^pad
        for g in range(256):
            fake[posn]=g
            if oracle(bytes(fake), target_block):
                inter[posn]=g^pad; pt[posn]=inter[posn]^prev_block[posn]; break
    return bytes(pt)

if __name__=="__main__":
    # ECB detection demo
    key=b"\x00"*16
    pt=b"YELLOW SUBMARINE"*4
    ct=AES.new(key,AES.MODE_ECB).encrypt(pt)
    print("detect_ecb (repeated blocks):", detect_ecb(ct))
    # MITM demo (two 8-bit subkeys)
    mk=lambda s: bytes([s])+b"\x00"*15
    P=b"A"*16
    import os
    k1,k2=0x11,0x7e
    C=AES.new(mk(k2),AES.MODE_ECB).encrypt(AES.new(mk(k1),AES.MODE_ECB).encrypt(P))
    print("mitm_double found:", mitm_double(P,C,range(256),mk))
