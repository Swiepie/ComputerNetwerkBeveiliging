#!/usr/bin/env python3
"""
rotor_solver.py -- framework for custom rotor/"Enigma"-style machines.

WHY A FRAMEWORK AND NOT A ONE-CLICK SOLVER:
These tasks describe a MACHINE IN WORDS, and small wording differences (which
way rotors turn, when the next rotor steps, whether '-'/'{' advance the rotors,
start positions, substitution direction) change the result completely. The only
safe method is the one the lecturer hints at:
   1) Write encrypt() EXACTLY as the task describes.
   2) TEST it on the small example the task gives (plaintext->ciphertext).
   3) Only once encrypt() reproduces that example, decrypt the real ciphertext
      (decrypt = run the pipeline in reverse, replacing rotor[index] by .index()).

This file gives you a clean encrypt()/decrypt() pair you tweak in ONE place,
plus a self-test that refuses to trust decrypt() until encrypt() matches the
example. There is also an optional brute that tries common conventions against
a crib (e.g. "CNS{") -- handy, but DON'T rely on it: verify with the example.

Pure Python, no deps.
"""
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# ===================== CONFIG — from the task =====================
ROTORS = [
    "MACHINEBDFGJKLOPQRSTUVWXYZ",   # rotor 1 (fastest)
    "ORBITACDEFGHJKLMNPQSUVWXYZ",   # rotor 2
    "CIPHERABDFGJKLMNOQSTUVWXYZ",   # rotor 3
]
START            = [0, 0, 0]   # start positions per rotor
STEP_EVERY       = 26          # rotor i+1 steps after rotor i made this many steps
NONLETTERS_ADV   = False       # do '-','{',' ' advance the rotors? (read the task!)
ROTATE_RIGHT     = False       # rotor turns right instead of left?
SUBST_FORWARD    = True        # encrypt uses rotor[ALPHA.index(x)] (True) or ALPHA[rotor.index(x)] (False)
PIPELINE_ORDER   = [0, 1, 2]   # order signal passes rotors during ENCRYPT

# The task's own worked example (USE IT to validate encrypt()):
EXAMPLE_PT = ""   # e.g. "ACHINE..." if the task shows one; leave "" to skip the check
EXAMPLE_CT = ""

# The real thing to crack:
CIPHERTEXT = "HKV{BSBU-B-SJYZNNB-DNFW-IXH-YTA-RPL-RTXOLWFQ}"
# ==================================================================

def _rot(s, k):
    k %= 26
    return (s[-k:] + s[:-k]) if ROTATE_RIGHT else (s[k:] + s[:k])

def _states(step):
    return [_rot(ROTORS[i], START[i] + step // (STEP_EVERY ** i)) for i in range(len(ROTORS))]

def encrypt(text):
    out = []; step = 0
    for ch in text:
        if ch not in ALPHA:
            out.append(ch); step += (1 if NONLETTERS_ADV else 0); continue
        st = _states(step); x = ch
        for i in PIPELINE_ORDER:
            r = st[i]
            x = r[ALPHA.index(x)] if SUBST_FORWARD else ALPHA[r.index(x)]
        out.append(x); step += 1
    return "".join(out)

def decrypt(text):
    out = []; step = 0
    for ch in text:
        if ch not in ALPHA:
            out.append(ch); step += (1 if NONLETTERS_ADV else 0); continue
        st = _states(step); x = ch
        for i in reversed(PIPELINE_ORDER):
            r = st[i]
            x = ALPHA[r.index(x)] if SUBST_FORWARD else r[ALPHA.index(x)]
        out.append(x); step += 1
    return "".join(out)

def self_test():
    if EXAMPLE_PT and EXAMPLE_CT:
        got = encrypt(EXAMPLE_PT)
        if got == EXAMPLE_CT:
            print("[+] encrypt() reproduces the example. decrypt() is trustworthy."); return True
        print("[-] encrypt() does NOT match the example yet — tweak the CONFIG flags.")
        print("    expected:", EXAMPLE_CT); print("    got     :", got); return False
    print("[!] No example set. Set EXAMPLE_PT/EXAMPLE_CT to verify before trusting output.")
    return True

def crib_brute(ct, crib="CNS{"):
    """Try common conventions; print any that put `crib` in the output.
    NOTE: not exhaustive — a non-standard machine may need manual encrypt()."""
    import itertools
    global ROTATE_RIGHT, SUBST_FORWARD, PIPELINE_ORDER, START, NONLETTERS_ADV
    saved=(ROTATE_RIGHT,SUBST_FORWARD,list(PIPELINE_ORDER),list(START),NONLETTERS_ADV)
    n=len(ROTORS); found=0
    for ROTATE_RIGHT in (False,True):
     for SUBST_FORWARD in (True,False):
      for NONLETTERS_ADV in (False,True):
       for PIPELINE_ORDER in itertools.permutations(range(n)):
        PIPELINE_ORDER=list(PIPELINE_ORDER)
        for s0 in range(26):
          START=[s0]+[0]*(n-1)
          d=decrypt(ct)
          if crib in d:
            print(f"[hit] right={ROTATE_RIGHT} fwd={SUBST_FORWARD} nonadv={NONLETTERS_ADV} order={PIPELINE_ORDER} start0={s0}\n      {d}")
            found+=1
    (ROTATE_RIGHT,SUBST_FORWARD,PIPELINE_ORDER,START,NONLETTERS_ADV)=saved
    if not found: print("[-] no convention in the brute space produced the crib — write encrypt() by hand from the task.")

if __name__ == "__main__":
    ok = self_test()
    print("\nDecrypt (current CONFIG):")
    print(decrypt(CIPHERTEXT))
    print("\n(If that's wrong: set EXAMPLE_PT/CT and flip CONFIG flags until self_test passes,")
    print(" or run crib_brute(CIPHERTEXT, 'CNS{') to search common conventions.)")
