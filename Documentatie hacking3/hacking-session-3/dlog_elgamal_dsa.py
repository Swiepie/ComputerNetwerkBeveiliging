#!/usr/bin/env python3
"""
dlog_elgamal_dsa.py -- discrete-log, ElGamal and DSA/ECDSA attacks.
 - bsgs(g,y,p,N)                 : baby-step giant-step discrete log (x<N)
 - dlog(g,y,p)                   : sympy discrete_log (Pohlig-Hellman) if installed
 - elgamal_decrypt(c1,c2,x,p)
 - elgamal_nonce_reuse(...)      : same c1 -> recover other message
 - dsa_repeated_k(...)           : two sigs same r -> recover private key x
Edit CONFIG or import. pip install sympy  (for dlog on smooth/large p)
"""
from math import isqrt
def inv(a,m): return pow(a,-1,m)
def l2b(m): return m.to_bytes((m.bit_length()+7)//8,"big")

def bsgs(g,y,p,N):
    m=isqrt(N)+1; tab={}; cur=1
    for j in range(m): tab.setdefault(cur,j); cur=cur*g%p
    factor=pow(pow(g,m,p),p-2,p); gamma=y
    for i in range(m+1):
        if gamma in tab: return i*m+tab[gamma]
        gamma=gamma*factor%p
    return None

def dlog(g,y,p):
    try:
        from sympy.ntheory.residue_ntheory import discrete_log
        return discrete_log(p,y,g)
    except ImportError:
        return bsgs(g,y,p,p)   # fallback (slow for large p)

def elgamal_decrypt(c1,c2,x,p):
    m=c2*pow(c1,-x,p)%p; return m

def elgamal_nonce_reuse(c1, c2_known, m_known, c2_flag, p):
    """Same c1 (same k) for both. m_known is plaintext of c2_known."""
    return c2_flag*m_known*inv(c2_known,p)%p

def dsa_repeated_k(r, s1, s2, h1, h2, q, p=None, g=None):
    """Two signatures (r,s1),(r,s2) with the SAME r => same k. Recover k and x."""
    k=(h1-h2)*inv((s1-s2)%q,q)%q
    x=(s1*k-h1)*inv(r,q)%q
    ok = (pow(g,x,p)% q == r%q) if (p and g) else None
    return k,x,ok

# ===================== CONFIG (example: fill & run) =====================
if __name__=="__main__":
    # tiny ElGamal demo
    p=467; g=2; x=127; y=pow(g,x,p)
    k=100; m=42; c1=pow(g,k,p); c2=m*pow(y,k,p)%p
    print("elgamal_decrypt ->", elgamal_decrypt(c1,c2,x,p), "(expect 42)")
    print("bsgs recover x  ->", bsgs(g,y,p,p), "(expect 127)")
    # DSA repeated-k demo
    q=0x8CF83642A709A097B447997640129DA299B1A47D1EB3750B  # example 160-bit-ish? use small
    q=1019; p2=2039; g2=2
    import random
    xpriv=123; k=777
    r=pow(g2,k,p2)%q
    h1,h2=111,222
    s1=inv(k,q)*(h1+xpriv*r)%q
    s2=inv(k,q)*(h2+xpriv*r)%q
    kk,xx,ok=dsa_repeated_k(r,s1,s2,h1,h2,q,p2,g2)
    print(f"dsa_repeated_k -> k={kk} x={xx} (expect x=123)")
