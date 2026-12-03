#!/usr/bin/env python3
"""CHAMP: short random inputs, and short unknown windows inside known messages, are recovered from
the digest in linear time.

The digest is the four inverted entries of a product of A = [[-2,1],[4,-3]] (bit 0) and
B = [[-5,2],[-6,2]] (bit 1) modulo p. While no entry of the integer product reaches p/2, the
centred lift of the decoded matrix is that integer product; its determinant 2^m gives the length
and the generators are peeled from the left by the slope of the first column. With a known prefix
and suffix, M(prefix)^-1 T M(suffix)^-1 isolates the unknown window and the same decoder applies.

Builds the unmodified CHAMP-512 and CHAMP-1024 reference sources into a temporary directory; every
digest comes from the submitted CryptHash. Standard library only. Run from the repository root as
`python3 -B hash-04/reproduce_lift_window.py`. About ten seconds.
"""
import ctypes
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT", HERE.parent))
REF = ROOT / "hash-04/CHAMP/Implementations and Test_Vectors/API_CryptHash/Implementations/Reference_Implementation"
A, B, I = (-2, 1, 4, -3), (-5, 2, -6, 2), (1, 0, 0, 1)
P = {512: (1 << 128) - 15449, 1024: (1 << 256) - 36113}
LINES = ["A = [[-2, 1], [4, -3]]", "B = [[-5, 2], [-6, 2]]", "for (b = 7; b >= 0; b--) {",
         "mat2x2_mul(tmp.m, acc.m, bit ? GEN_B : GEN_A);", "else invmod(&u1, &state[0]);",
         "else invmod(&u4, &state[3]);"]


def mul(x, y, m=None):
    a, b, c, d = x
    e, f, g, h = y
    r = (a * e + b * g, a * f + b * h, c * e + d * g, c * f + d * h)
    return tuple(v % m for v in r) if m else r


def adj(x):
    a, b, c, d = x
    return (d, -b, -c, a)


def inv(x, m):
    a, b, c, d = x
    s = pow((a * d - b * c) % m, -1, m)
    return tuple(v * s % m for v in adj(x))


def prod(bits, m=None):
    x = I
    for bit in bits:
        x = mul(x, B if bit else A, m)
    return x


class Champ:
    def __init__(self, n, lib):
        self.n, self.p = n, P[n]
        self.f = ctypes.CDLL(str(lib)).CryptHash
        self.f.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p)

    def digest(self, bits):
        pad = bits + [0] * (-len(bits) % 8)
        data = bytes(int("".join(map(str, pad[i:i + 8])), 2) for i in range(0, len(pad), 8)) or b"\0"
        buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        out = (ctypes.c_ubyte * (self.n // 8))()
        assert self.f(self.n, buf, len(bits), out) == 0
        return bytes(out)

    def matrix(self, dg):
        """Public finalization undone: four little-endian inverses, column-major."""
        s = self.n // 32
        e = [int.from_bytes(dg[o:o + s], "little") for o in range(0, len(dg), s)]
        v = [pow(x, -1, self.p) if x else 0 for x in e]
        return (v[0], v[2], v[1], v[3])


def lift(x, p):
    return tuple(v - p if v > p // 2 else v for v in x)


def peel(x, n):
    """Left-peel n generators from the integer matrix x by the first-column slope."""
    out = []
    for _ in range(n):
        a, c = x[0], x[2]
        g, bit = (B, 1) if a != 0 and 1.05 < c / a <= 1.6 else (A, 0)
        y = mul(adj(g), x)
        if any(v % 2 for v in y):
            return None
        x = tuple(v // 2 for v in y)
        out.append(bit)
    return out if x == I else None


def recover(ch, dg):
    """From a digest alone: lift, read the length from the determinant, peel."""
    x = lift(ch.matrix(dg), ch.p)
    det = x[0] * x[3] - x[1] * x[2]
    if det <= 0 or det & (det - 1):
        return None
    return peel(x, det.bit_length() - 1)


def main():
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("SKIP hash-04-3: no C compiler")
        return 77
    for n in P:
        text = (REF / f"CHAMP-{n}" / "CryptHash_AlgorithmInstance.c").read_text(errors="replace")
        missing = [s for s in LINES if s not in text]
        if missing:
            print(f"NOT CONFIRMED hash-04-3: CHAMP-{n} source differs: {missing}")
            return 1
    rng = random.Random(20261203)
    ok = True
    with tempfile.TemporaryDirectory(prefix="champ-lift-") as tmp:
        for n in P:
            lib = Path(tmp) / f"champ{n}.so"
            src = REF / f"CHAMP-{n}"
            subprocess.run([cc, "-O2", "-w", "-fPIC", "-shared", f"-I{src}", "-o", str(lib),
                            str(src / "CryptHash_AlgorithmInstance.c")], check=True)
            ch, p = Champ(n, lib), P[n]
            probe = [rng.getrandbits(1) for _ in range(77)]
            model = ch.matrix(ch.digest(probe)) == prod(probe, p)
            # worst case: the all-zeros input (A^m) leaves the regime first
            x, zeros = I, 0
            while max(map(abs, x)) < p // 2:
                x, zeros = mul(x, A), zeros + 1
            short = 80 if n == 512 else 160
            lengths = (short - 20, short, short + 20, short + 40)
            rows = []
            for m in lengths:
                good = 0
                for _ in range(100):
                    bits = [rng.getrandbits(1) for _ in range(m)]
                    good += recover(ch, ch.digest(bits)) == bits
                rows.append(good)
            # unknown window inside a known 1000-1999-bit message
            win_ok = 0
            for _ in range(20):
                total = 1000 + rng.randrange(1000)
                pos = rng.randrange(total - short)
                msg = [rng.getrandbits(1) for _ in range(total)]
                pre, win, suf = msg[:pos], msg[pos:pos + short], msg[pos + short:]
                t = ch.matrix(ch.digest(msg))
                w = mul(mul(inv(prod(pre, p), p), t, p), inv(prod(suf, p), p), p)
                win_ok += peel(lift(w, p), short) == win
            # controls: a changed bit changes the digest; zeros input past its limit is not recovered
            flip = probe[:]
            flip[30] ^= 1
            changed = ch.digest(flip) != ch.digest(probe)
            past = recover(ch, ch.digest([0] * (zeros + 2))) != [0] * (zeros + 2)
            print(f"CHAMP-{n}: library digest equals the model product: {model}; all-zeros input leaves the "
                  f"regime at {zeros} bits; random inputs recovered from the digest alone (of 100): "
                  + ", ".join(f"{m} bits {g}" for m, g in zip(lengths, rows))
                  + f"; {short}-bit unknown window in a known 1000-1999-bit message: {win_ok}/20; "
                  f"changed-bit control differs: {changed}; all-zeros at {zeros + 2} bits not recovered: {past}")
            good = model and changed and past and rows[1] == 100 and win_ok == 20
            ok &= good
            if good:
                print(f"ATTACK hash-04-3 CHAMP-{n} CONFIRMED: random {short}-bit inputs and {short}-bit unknown "
                      f"windows recovered from the digest in linear time")
    if not ok:
        print("NOT CONFIRMED hash-04-3: recovery or controls failed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
