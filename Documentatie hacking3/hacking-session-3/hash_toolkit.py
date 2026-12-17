#!/usr/bin/env python3
"""
hash_toolkit.py -- hashing attacks.
 - identify(hash)              : guess algorithm by length
 - birthday_collision(...)     : find 2 records with same TRUNCATED hash
 - length_extension(...)       : needs `pip install hlextend` (pure-python)
 - hash_chain(...)             : predict next code (RAW bytes!)
 - reverse_custom: see the cheatsheet 'Better Hash' pattern.
"""
import hashlib, itertools, json

def identify(hexhash):
    m={32:"MD5",40:"SHA-1",56:"SHA-224",64:"SHA-256",96:"SHA-384",128:"SHA-512"}
    return m.get(len(hexhash.strip()), "unknown / bcrypt-argon2 if it has $")

def birthday_collision(make_record, hash_fn, trunc_bytes=4, max_tries=5_000_000):
    """make_record(i)->dict ; hash_fn(bytes)->bytes ; find two i with same truncated hash."""
    seen={}
    for i in range(max_tries):
        rec=make_record(i)
        raw=json.dumps(rec,sort_keys=True,separators=(",",":")).encode()
        fp=hash_fn(raw)[:trunc_bytes]
        if fp in seen and seen[fp]!=rec: return seen[fp], rec
        seen[fp]=rec
    return None

def length_extension(orig_hex, orig_msg, append, keylen, algo="sha256"):
    """Returns (new_message, new_hash). pip install hlextend"""
    import hlextend
    sha=hlextend.new(algo)
    newmsg=sha.extend(append, orig_msg, keylen, orig_hex)
    return newmsg, sha.hexdigest()

def hash_chain_next(code_hex, algo="sha256", raw=True):
    data=bytes.fromhex(code_hex) if raw else code_hex.encode()
    return hashlib.new(algo, data).hexdigest()

if __name__=="__main__":
    print("identify 5f4dcc3b5aa765d61d8327deb882cf99 ->", identify("5f4dcc3b5aa765d61d8327deb882cf99"))
    base={"amount":10,"currency":"EUR","from_account":"SIM-A","to_account":"SIM-B","timestamp":"2026-12-17T00:00:00Z"}
    col=birthday_collision(lambda i: dict(base,reference=f"r{i}"),
                           lambda b: hashlib.sha256(b).digest(), trunc_bytes=2, max_tries=200000)
    print("birthday (2-byte) collision found:", bool(col))
    print("hash_chain_next demo:", hash_chain_next("63")[:16],"...")
