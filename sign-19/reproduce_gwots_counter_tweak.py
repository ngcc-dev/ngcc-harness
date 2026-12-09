#!/usr/bin/env python3
"""sign-19-10: Theorem 7.1's single-tweak SM-TCR term does not cover GWOTS+C.

GWOTS+C (Algorithms 2 and 3) compresses the signed n-byte message with
F(PK.seed, cAddr(ctr), M), and the verifier accepts whatever counter the
signature carries.  Take an ideal tweakable hash F0 and change it only at
COMPRESS_GWOTS addresses with counter 2:

    F(P, cAddr(2), M) = F0(P, cAddr(1), M xor 1).

For every fixed tweak, F is F0 with its message relabelled by a bijection, so
F is SM-TCR, SM-DSPR and PRF-secure whenever F0 is.  Yet any GWOTS+C signature
whose honest counter is 1 is also valid for (counter 2, M xor 1), with no hash
work.  The script runs that forgery on the Phoenix-128f profile of Table 3 with
SHAKE256 as F0; F0 itself rejects the forgery (control).
"""
import hashlib
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
os.chdir(os.environ.get("NGCC_ROOT", os.path.join(here, "..")))

REF = "sign-19/Implementations and Test_Vectors/Implementations/Reference_Implementation"
CITED = [
    ("sign.c", "uint32_t gwots_counter = get_gwots_counter(sig);"),
    ("sign.c", "gwots_pk_from_sig(gwots_pk, sig, root, &ctx, gwots_addr, gwots_counter);"),
    ("gwots.c", "ull_to_bytes(((unsigned char *)(gwots_pk_addr)) + (SPX_OFFSET_COUNTER), COUNTER_SIZE, counter);"),
    ("gwots.c", "if ((csum < GWOTS_SUM_BASE) ||"),
]
for inst in ("Phoenix-SHAKE-128f", "Phoenix-SM3-128f"):
    for name, line in CITED:
        try:
            with open(os.path.join(REF, inst, name), encoding="utf-8", errors="replace") as f:
                ok = line in f.read()
        except OSError:
            ok = False
        if not ok:
            print(f"NOT CONFIRMED sign-19-10: cited line changed in {inst}/{name}")
            sys.exit(1)

# Phoenix-128f GWOTS+C profile (spec Table 3, physical p. 40): S = 20x3 + 17x4, T = 1x4, [L, U] = [189, 204].
N = 16
S = [3] * 20 + [4] * 17
T = [4]
L, U = 189, 204
WIDTHS = [1 << s for s in S] + [1 << t for t in T]
PRF, CHAIN, PKADDR, COMPRESS = 4, 0, 1, 7          # address types; COMPRESS_GWOTS = 7


def adr(typ, kp, chain=0, hsh=0, ctr=0):
    return (bytes(12) + typ.to_bytes(4, "big") + kp.to_bytes(4, "big")
            + chain.to_bytes(4, "big") + hsh.to_bytes(4, "big") + ctr.to_bytes(4, "big"))


def F0(p, a, m):
    return hashlib.shake_256(b"F" + p + a + m).digest(N)


def F(p, a, m):
    """F0 except at COMPRESS_GWOTS addresses with counter 2."""
    if int.from_bytes(a[12:16], "big") == COMPRESS and int.from_bytes(a[28:32], "big") == 2:
        return F0(p, a[:28] + (1).to_bytes(4, "big"), m[:-1] + bytes([m[-1] ^ 1]))
    return F0(p, a, m)


def T_l(p, a, vals):
    return hashlib.shake_256(b"T" + p + a + b"".join(vals)).digest(N)


def prf(p, sk, a):
    return hashlib.shake_256(b"P" + p + sk + a).digest(N)


def parse(md):
    bits = int.from_bytes(md, "big")
    out, pos = [], 8 * N
    for s in S:
        pos -= s
        out.append((bits >> pos) & ((1 << s) - 1))
    return out


def steps_of(h, p, kp, ctr, m):
    a = parse(h(p, adr(COMPRESS, kp, ctr=ctr), m))
    c = sum((1 << s) - 1 - x for s, x in zip(S, a))
    if not L <= c <= U:
        return None
    return a + [c - L]


def chain(h, p, kp, i, x, start, stop):
    for k in range(start, stop):
        x = h(p, adr(CHAIN, kp, i, k), x)
    return x


def keygen(h, p, sk, kp):
    tops = [chain(h, p, kp, i, prf(p, sk, adr(PRF, kp, i)), 0, w - 1) for i, w in enumerate(WIDTHS)]
    return T_l(p, adr(PKADDR, kp), tops)


def sign(h, p, sk, kp, m):
    ctr = 0
    while True:
        ctr += 1
        st = steps_of(h, p, kp, ctr, m)
        if st is not None:
            break
    return ctr, [chain(h, p, kp, i, prf(p, sk, adr(PRF, kp, i)), 0, st[i]) for i in range(len(WIDTHS))]


def verify(h, p, pk, kp, m, ctr, sig):
    st = steps_of(h, p, kp, ctr, m)
    if st is None:
        return False
    tops = [chain(h, p, kp, i, sig[i], st[i], w - 1) for i, w in enumerate(WIDTHS)]
    return T_l(p, adr(PKADDR, kp), tops) == pk


def det(label, i):
    return hashlib.sha256(f"{label}-{i}".encode()).digest()[:N]


# F at the counter-2 tweak equals F0 at the counter-1 tweak after M -> M xor 1 (a bijection),
# so collisions of F under one tweak are collisions of F0 under one tweak.
p0 = det("pkseed", 0)
for j in range(256):
    m = det("relabel", j)
    if F(p0, adr(COMPRESS, 5, ctr=2), m) != F0(p0, adr(COMPRESS, 5, ctr=1), m[:-1] + bytes([m[-1] ^ 1])):
        print("NOT CONFIRMED sign-19-10: relabelling check failed")
        sys.exit(1)

first, trials, forged = 0, 2000, 0
for j in range(trials):
    p, sk, m, kp = det("pkseed", j), det("skseed", j), det("msg", j), j % 16
    if steps_of(F, p, kp, 1, m) is not None:
        first += 1
print(f"honest counter is 1 for {first}/{trials} messages ({100.0 * first / trials:.1f}%)")

for j in range(trials):
    p, sk, m, kp = det("pkseed", j), det("skseed", j), det("msg", j), j % 16
    pk = keygen(F, p, sk, kp)
    ctr, sig = sign(F, p, sk, kp, m)
    if ctr != 1:
        continue
    m2 = m[:-1] + bytes([m[-1] ^ 1])
    honest_ok = verify(F, p, pk, kp, m, ctr, sig) and verify(F0, p, keygen(F0, p, sk, kp), kp, m, ctr, sig)
    forged_ok = verify(F, p, pk, kp, m2, 2, sig)
    control = verify(F0, p, keygen(F0, p, sk, kp), kp, m2, 2, sig)
    print(f"message {j}: honest ctr=1 verifies={honest_ok}; (ctr=2, M xor 1) under F verifies={forged_ok}; under F0={control}")
    if honest_ok and forged_ok and not control:
        forged += 1
    else:
        print("NOT CONFIRMED sign-19-10: forgery or control did not behave as expected")
        sys.exit(1)
    if forged == 3:
        break

if forged == 3:
    print("ATTACK sign-19-10 Phoenix-128f-profile CONFIRMED: an SM-TCR-preserving change of F "
          "makes three honest GWOTS+C signatures valid on new messages with no hash work")
    sys.exit(0)
print("NOT CONFIRMED sign-19-10: too few counter-1 signatures")
sys.exit(1)
