#!/usr/bin/env python3
"""
rsa_solver.py  --  Swiss-army RSA solver for CTF/hacking-session tasks.

HOW TO USE
----------
1. (optional) pip install sympy gmpy2            # speeds up factoring; pure-Python fallback included
2. Paste your challenge values in the CONFIG block below.
3. Run:  python3 rsa_solver.py
It tries, in order: cube-root (small e), shared-prime gcd, Fermat (p~q),
Pollard p-1, Pollard rho, sympy.factorint, common-modulus, Wiener,
Hastad broadcast. Prints the flag (long_to_bytes) for whatever works.

OFFLINE NOTE: no factordb/network lookups. If you have RsaCtfTool offline,
that is a good fallback for cases this script can't crack.
"""
from math import gcd, isqrt

# ===================== CONFIG — paste your values =====================
n = None            # modulus (int)        e.g. 0x... or 12345...
e = 65537           # public exponent
c = None            # ciphertext (int)
# --- optional extras for specific attacks (leave None/[] if unused) ---
d = None            # if private exponent is known
phi = None          # if phi(n) is known
p = None            # if one prime is known
# common modulus (same n, two e, same m):
cm_n = None; cm_e1 = None; cm_e2 = None; cm_c1 = None; cm_c2 = None
# Hastad broadcast (same m, small e, different n) -> lists of equal length:
hastad_e = 3; hastad_n = []; hastad_c = []
# shared-prime: paste several moduli to gcd against each other:
moduli = []
# =====================================================================

def l2b(m): return m.to_bytes((m.bit_length()+7)//8, "big") if m else b""
def inv(a,m): return pow(a,-1,m)
def egcd(a,b):
    if b==0: return a,1,0
    g,x,y=egcd(b,a%b); return g,y,x-(a//b)*y
def iroot(x,k):
    if x<0: return 0
    lo,hi=0,1<<((x.bit_length()//k)+2)
    while lo<hi:
        mid=(lo+hi)//2
        if mid**k<x: lo=mid+1
        else: hi=mid
    return lo if lo**k==x else lo-1
def show(m, tag):
    b=l2b(m)
    print(f"[+] {tag}: m={m}")
    try: print("    FLAG:", b.decode()); return True
    except: print("    bytes:", b); return True

def fermat(n):
    a=isqrt(n)+1
    for _ in range(1_000_000):
        b2=a*a-n; b=isqrt(b2)
        if b*b==b2: return a-b,a+b
        a+=1
    return None
def rho(n,c=1):
    if n%2==0: return 2
    x=y=2;d=1
    while d==1:
        x=(x*x+c)%n; y=(y*y+c)%n; y=(y*y+c)%n; d=gcd(abs(x-y),n)
    return None if d==n else d
def pm1(n,B=100000):
    a=2
    for j in range(2,B):
        a=pow(a,j,n); g=gcd(a-1,n)
        if 1<g<n: return g
    return None
def decrypt_with_pq(p,q):
    d=inv(e,(p-1)*(q-1)); return pow(c,d,n)

def wiener():
    def cf(a,b):
        q=[]
        while b: q.append(a//b); a,b=b,a%b
        return q
    def convs(q):
        h0,h1,k0,k1=0,1,1,0
        for a in q: h0,h1=h1,a*h1+h0; k0,k1=k1,a*k1+k0; yield h1,k1
    for k,dd in convs(cf(e,n)):
        if k==0 or (e*dd-1)%k: continue
        ph=(e*dd-1)//k; s=n-ph+1; disc=s*s-4*n
        if disc>=0 and isqrt(disc)**2==disc: return dd
    return None

def main():
    # Common modulus
    if cm_n and cm_c1 and cm_c2:
        g,a,b=egcd(cm_e1,cm_e2)
        if g==1:
            pw=lambda cc,x: pow(cc,x,cm_n) if x>=0 else pow(inv(cc,cm_n),-x,cm_n)
            m=pw(cm_c1,a)*pw(cm_c2,b)%cm_n; show(m,"common modulus"); return
    # Hastad
    if hastad_n and len(hastad_n)>=hastad_e:
        N=1
        for x in hastad_n: N*=x
        x=sum(cc*(N//nn)*inv(N//nn,nn) for cc,nn in zip(hastad_c,hastad_n))%N
        m=iroot(x,hastad_e)
        if m**hastad_e==x: show(m,"Hastad broadcast"); return
    # shared prime among moduli
    if len(moduli)>=2:
        for i in range(len(moduli)):
            for j in range(i+1,len(moduli)):
                g=gcd(moduli[i],moduli[j])
                if 1<g<moduli[i]: print(f"[+] shared prime between modulus {i},{j}: {g}")
    if n is None or c is None:
        print("[-] set n and c in CONFIG"); return
    # d or phi known
    if d is not None: show(pow(c,d,n),"given d"); return
    if phi is not None:
        dd=inv(e,phi); show(pow(c,dd,n),"given phi"); return
    if p is not None and n%p==0:
        q=n//p; show(decrypt_with_pq(p,q),"given p"); return
    # small e cube root
    m=iroot(c,e)
    if m**e==c: show(m,"small-e cube root"); return
    for k in range(1,20000):
        m=iroot(c+k*n,e)
        if m**e==c+k*n: show(m,"small-e cube root (+k*n)"); return
    # factoring attempts
    print("[*] trying to factor n ...")
    for name,fn in [("Fermat (p~q)",lambda:fermat(n)),
                    ("Pollard p-1",lambda:pm1(n)),
                    ("Pollard rho",lambda:rho(n))]:
        try:
            r=fn()
            if r:
                p1=r if isinstance(r,int) else r[0]
                q1=n//p1
                if p1*q1==n: show(decrypt_with_pq(p1,q1),name); return
        except Exception as ex: pass
    try:
        from sympy import factorint
        f=list(factorint(n))
        if len(f)==2 and f[0]*f[1]==n: show(decrypt_with_pq(f[0],f[1]),"sympy.factorint"); return
        if len(f)>=2:
            p1=f[0]; q1=n//p1
            if p1*q1==n: show(decrypt_with_pq(p1,q1),"sympy.factorint"); return
    except ImportError: print("[*] (install sympy for more factoring power)")
    # Wiener
    dd=wiener()
    if dd: show(pow(c,dd,n),"Wiener (small d)"); return
    print("[-] none of the built-in attacks worked. Try RsaCtfTool offline, or check for")
    print("    Coppersmith/partial-key cases (Sage), or a non-standard encoding of m.")

if __name__=="__main__": main()
