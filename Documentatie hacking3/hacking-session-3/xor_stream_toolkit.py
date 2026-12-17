#!/usr/bin/env python3
"""
xor_stream_toolkit.py -- stream-cipher / XOR attacks.
Functions: two-time pad, keystream recovery, bit-flip forge, single-byte XOR
brute, repeating-key XOR (Vigenere-style), crib dragging.
No pip deps (pure Python). Edit the CONFIG/examples at the bottom or import the
functions. Hex helpers included.
"""
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def h(s): return bytes.fromhex(s)            # hex-string -> bytes

def two_time_pad(c_known, m_known, c_secret):
    """c_known & c_secret share the SAME keystream; m_known is its plaintext.
    Returns the secret plaintext (only as long as m_known)."""
    ks = xor(c_known, m_known)
    return xor(c_secret, ks)

def forge_stream(c_known, pt_known, pt_new):
    """Malleability: given (ciphertext, its plaintext) under a keystream,
    produce ciphertext for pt_new (same length)."""
    ks = xor(c_known, pt_known)
    return xor(pt_new, ks)

def bitflip(ct, pt_old, pt_new, offset=0):
    """Flip bytes of a stream/CTR ciphertext so plaintext changes at offset."""
    ct=bytearray(ct)
    for i in range(len(pt_new)):
        ct[offset+i]^= pt_old[i]^pt_new[i]
    return bytes(ct)

def single_byte_xor(data, needle=b"cns{"):
    out=[]
    for k in range(256):
        d=bytes(b^k for b in data)
        if needle in d or all(32<=x<127 for x in d): out.append((k,d))
    return out

def crib_drag(c1, c2, crib):
    """c1,c2 share a keystream; slide crib through c1^c2 to reveal the other msg."""
    x=xor(c1,c2); res=[]
    for i in range(len(x)-len(crib)+1):
        g=xor(x[i:i+len(crib)],crib)
        if all(32<=b<127 for b in g): res.append((i,g))
    return res

def repeating_key_xor_keylen(data, maxlen=40):
    """Guess key length via normalized Hamming distance (Vigenere-style XOR)."""
    def ham(a,b): return sum(bin(x^y).count("1") for x,y in zip(a,b))
    best=[]
    for L in range(2,maxlen+1):
        blocks=[data[i*L:(i+1)*L] for i in range(4)]
        if len(blocks[-1])<L: break
        d=sum(ham(blocks[i],blocks[j]) for i in range(4) for j in range(i+1,4))/(6*L)
        best.append((d,L))
    return sorted(best)[:3]   # smallest distances = likely key lengths

def solve_repeating_key(data, keylen):
    key=bytearray()
    for col in range(keylen):
        chunk=data[col::keylen]
        best=max(range(256), key=lambda k: sum(1 for b in chunk if chr(b^k).isalpha() or b^k==32))
        key.append(best)
    return bytes(key), xor(data, (bytes(key)*(len(data)//keylen+1)))

if __name__=="__main__":
    # ---- example: two-time pad ----
    ks=bytes(range(10))
    ck=xor(b"STATUS OK ",ks); cs=xor(b"cns{xor_fn}",ks[:10]+b"\x00")
    print("two_time_pad demo:", two_time_pad(ck,b"STATUS OK ",cs))
    print("single-byte xor demo:", single_byte_xor(bytes(b^0x42 for b in b"cns{hi}")))
