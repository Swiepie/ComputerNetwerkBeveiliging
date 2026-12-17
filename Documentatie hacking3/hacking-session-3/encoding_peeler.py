#!/usr/bin/env python3
"""
encoding_peeler.py -- auto-detect & peel encoding layers; int<->bytes.
Pure Python. Run with a string arg, or edit BLOB below.
  python3 encoding_peeler.py "NzM2ZTcz..."
"""
import sys, base64, codecs
BLOB = "NzM2ZTczN2I2ZTY1NzM3NDY1NjQ3ZA=="   # <-- or pass as argv[1]

def printable(b): return isinstance(b,bytes) and all(9<=x<127 for x in b)
def tries(s):
    out={}
    def add(name,fn):
        try: out[name]=fn(s)
        except Exception: pass
    if isinstance(s,str):
        add("base64",    lambda x: base64.b64decode(x+"="*(-len(x)%4)))
        add("base64url", lambda x: base64.urlsafe_b64decode(x+"="*(-len(x)%4)))
        add("hex",       lambda x: bytes.fromhex(x.strip()))
        add("base32",    lambda x: base64.b32decode(x))
        add("ascii85",   lambda x: base64.a85decode(x))
        add("rot13",     lambda x: codecs.decode(x,"rot13").encode())
        add("reverse",   lambda x: x[::-1].encode())
    return out

def peel(s, depth=0, maxdepth=6):
    pad="  "*depth
    for name,res in tries(s).items():
        flag = b"cns{" in res or b"CTF{" in res
        mark = "  <<< FLAG?" if flag else ("  (printable)" if printable(res) else "")
        print(f"{pad}{name:9} -> {res[:60]!r}{mark}")
        if flag: return res
        if printable(res) and depth<maxdepth and res!=s.encode() if isinstance(s,str) else True:
            try:
                r=peel(res.decode(), depth+1, maxdepth)
                if r: return r
            except Exception: pass
    return None

def xor_brute(data, needle=b"cns{"):
    for k in range(256):
        d=bytes(b^k for b in data)
        if needle in d: print("single-byte XOR key",k,"->",d)

def int_to_flag(m):
    b=m.to_bytes((m.bit_length()+7)//8,"big")
    print("bytes:",b)
    try: print("text:",b.decode())
    except: pass

if __name__=="__main__":
    s=sys.argv[1] if len(sys.argv)>1 else BLOB
    print("Peeling:",s[:60],"...\n")
    peel(s)
    print("\n(If nothing readable: try xor_brute(bytes.fromhex(...)) or int_to_flag(bignum).)")
