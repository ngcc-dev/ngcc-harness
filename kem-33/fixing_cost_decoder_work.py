#!/usr/bin/env python3
"""kem-33-10: work of optimized QUBE-256, -384 and -512 encapsulation and
decapsulation with the submitted concatenated codes and with the Table 2 codes.

Costing aid for kem-33/fixing_cost.md. It reads the submitted optimized
parameter files and Reed-Solomon sources, checks their syndrome and generator
tables, counts operations per call from the loop structure of the submitted C
code, and prints sizes, counts and ratios of repaired to submitted work. It
does not implement QUBE, the repaired code or an attack, and it measures
nothing.

Cost model. One operation is one C-level arithmetic, logic, shift, rotate,
compare, conversion, shuffle or carry-less-multiply operation or intrinsic.
Loads, stores, copies, loop control and calls are not counted, on either side.
Two weightings:
  ops   : every operation counts 1, whatever its width;
  words : 64-bit word operations; a 128-bit operation counts 2, a 256-bit one
          4, a 64x64 carry-less multiply 1, a scalar operation 1.
Two code-generation variants bracket the decoder:
  lo : the compiler vectorizes the error-location loops of
       compute_error_values and hoists the loop-invariant inversion in fft_rec;
  hi : both run as written (scalar loops, one inversion per loop iteration).

Repaired: the submitted optimized code with the Table 2 code (n1, n2) of the
specification (physical p. 11), PARAM_FFT 6 as in the reference parameter
files, and ceil(2*delta/16) syndrome and ceil((2*delta+1)/16) generator vectors.

Run from the repository root:  python3 -B kem-33/fixing_cost_decoder_work.py
"""
import math
import os
import re

ROOT = os.path.join("kem-33", "Implementations", "Optimized_Implementation", "src", "x86")
# name, tree, Table 2 (n1, n2, L) (physical p. 11), Table 5 |c| (p. 12), Table 11 encaps, decaps Mcycles (p. 25)
SETS = [
    ("QUBE-256", "qube-3", (108, 384, 41472), 10423, (0.762, 1.144)),
    ("QUBE-384", "qube-4", (128, 640, 81920), 20633, (1.910, 3.152)),
    ("QUBE-512", "qube-5", (150, 896, 134400), 33846, (3.532, 5.720)),
]
RATE = 136               # SHAKE-256 and SHA3-256 rate in bytes
KECCAK_F = 3720          # 24 rounds x 155 operations, lib/fips202/fips202.c:65
SALT, SEED = 16, 32      # SALT_BYTES, SEED_BYTES in qube-N/parameters.h:63-64


def param(path, key):
    for line in open(path):
        m = re.match(r"#define\s+%s\s+(\S+)" % key, line)
        if m:
            return int(m.group(1))
    raise KeyError(key)


def cdiv(a, b):
    return -(-a // b)


class W:
    """Operation tally: scalar, 128-bit, 256-bit, carry-less multiplies."""

    def __init__(self, s=0, v128=0, v256=0, clmul=0):
        self.s, self.v128, self.v256, self.clmul = s, v128, v256, clmul

    def __add__(self, o):
        return W(self.s + o.s, self.v128 + o.v128, self.v256 + o.v256, self.clmul + o.clmul)

    def __mul__(self, k):
        return W(self.s * k, self.v128 * k, self.v256 * k, self.clmul * k)

    __rmul__ = __mul__

    def ops(self):
        return self.s + self.v128 + self.v256 + self.clmul

    def words(self):
        return self.s + 2 * self.v128 + 4 * self.v256 + self.clmul


def total(parts):
    t = W()
    for w in parts.values():
        t = t + w
    return t


# ---- GF(2^8), src/x86/gf.c ----------------------------------------------------
GF_REDUCE = W(s=18)                     # :75-98, 2 x (shr, and, xor, 3 x (shl, xor))
GF_MUL = W(s=3, clmul=1) + GF_REDUCE    # :104-111, 22
GF_SQUARE = W(s=22) + GF_REDUCE         # :166-175, 40
GF_INV = 5 * GF_MUL + 6 * GF_SQUARE     # :183-198, 350
GF_MUL_VECT = W(v128=30, v256=37, clmul=8)  # :120-160, 75 operations, 216 words


# ---- Reed-Solomon, src/x86/qube-N/reed_solomon.c ------------------------------
def rs_syndromes(n1, nvec):            # compute_syndromes: set1, gf_mul_vect, xor
    return (n1 - 1) * nvec * (W(v256=2) + GF_MUL_VECT) + nvec * W(v256=1)


def rs_elp(d):                          # compute_elp
    sum_m = sum(min(mu + 1, d) for mu in range(2 * d))
    per_iter = GF_INV + GF_MUL + W(s=12 + 3 * d)
    return 2 * d * per_iter + (2 * sum_m - d) * (GF_MUL + W(s=1))


def rs_z(d):                            # compute_z_poly
    return W(s=4 * d + 1 + 5 * (d - 1)) + (d * (d - 1) // 2) * (GF_MUL + W(s=2))


def rs_locations(n1, d, vectorized):    # compute_error_values, first and third loops
    if not vectorized:
        return W(s=18 * n1 * d + 6 * n1)
    return n1 * 2 * (W(v256=10 * cdiv(d, 16) + 5) + W(s=3))


def rs_values(d):                       # compute_error_values, second loop
    return d * (2 * GF_INV + (4 * d - 1) * GF_MUL + W(s=d + 4 * (d - 1) + 3))


def fft_count(F, f_coeffs, hoist):      # src/common/fft.c, PARAM_M = 8
    def radix(m_f):
        small = {1: 0, 2: 2, 3: 8, 4: 26}
        if m_f in small:
            return W(s=small[m_f])
        return W(s=2 << (m_f - 2)) + 2 * radix(m_f - 1)

    def rec(m, m_f, fc):
        if m_f == 1:
            return m * GF_MUL + W(s=(1 << m) - 1)
        t = (2 * ((1 << m_f) - 1)) * GF_MUL + radix(m_f)
        if hoist:
            t = t + GF_INV + (m - 1) * (GF_MUL + GF_SQUARE + W(s=1))
        else:
            t = t + (m - 1) * (GF_INV + GF_MUL + GF_SQUARE + W(s=1))
        t = t + W(s=(1 << (m - 1)) - 1) + rec(m - 1, m_f - 1, (fc + 1) // 2)
        if fc > 3:
            t = t + rec(m - 1, m_f - 1, fc // 2)
        return t + ((1 << (m - 1)) - 1) * (GF_MUL + W(s=2)) + W(s=1)

    t = W(s=134) + radix(F) + 7 * (GF_SQUARE + W(s=1))
    t = t + rec(7, F - 1, (f_coeffs + 1) // 2) + rec(7, F - 1, f_coeffs // 2)
    t = t + 127 * (GF_MUL + W(s=2)) + W(s=1)
    return t + W(s=7 + 127 + 8 + 1270)  # fft_retrieve_error_poly


def rs_encode(n1, k, gvec):             # reed_solomon_encode
    return k * (W(s=1, v256=1) + gvec * GF_MUL_VECT + W(s=n1 - k - 1))


# ---- duplicated Reed-Muller, src/x86/qube-N/reed_muller.c --------------------
def rm_decode(n1, n2):
    mult = cdiv(n2, 128)
    it = (64 * mult - 1).bit_length()   # binary-search steps of find_peaks
    return n1 * W(v256=8 * (5 * mult - 1) + 112 + 69 + 3 * it, s=225 + 5 * it)


def rm_encode(n1):
    return W(s=40 * n1)


# ---- ring multiplication, src/x86/qube-N/gf2x.c ------------------------------
def karat(levels):                      # karat_mult_1 .. karat_mult_2^levels
    if levels == 0:
        return W(v128=37, clmul=9)
    return 3 * karat(levels - 1) + W(v256=7 * (1 << levels) // 2)


def ring_mul(r, n_mult):
    T = n_mult // 3 // 256
    if T in (64, 128):
        inner = karat(T.bit_length() - 1)
    else:                               # T = 192: karat_mult3, six karat_mult_64
        inner = 6 * karat(6) + W(v256=20 * 64)
    tc3 = W(v256=34 * T + 9, s=16 * T - 2)
    red = W(v256=4 * len(range(r >> 6, (r >> 5) - 4, 4)), s=17)
    return 5 * inner + tc3 + red


# ---- sampling, src/x86/vector.c ----------------------------------------------
def support1(w):
    return W(s=11 * w + w * (w - 1))


def support2(w):
    return W(s=8 * w + 5 * w * (w - 1) // 2)


def write_support(w, loop):
    return W(s=3 * w, v256=6 * w + loop * (3 * w + 3))


# ---- hashing -----------------------------------------------------------------
def sm3_compress_ops():                 # lib/api_pkc/auxfunc.c:50-120
    return 16 * 6 + 52 * 10 + 64 + 16 * 24 + 48 * 28 + 8


SM3 = sm3_compress_ops()


def sm3_calls(nbytes):
    blocks, rem = divmod(8 * nbytes, 512)
    return blocks + (2 if rem > 447 else 1)


def pseudohash_calls(bits, n):          # auxfunc.c:187-444
    base = sm3_calls(n + 66) + sm3_calls(n + 2) + 4
    return base if bits == 512 else base + 6


def squeeze_perms(calls):               # xof_get_bytes, common/symmetric.c:77-88
    return cdiv(sum(n - n % 8 + (8 if n % 8 else 0) for n in calls), RATE)


# ---- whole operations --------------------------------------------------------
def operations(tree, code, variant):
    p = os.path.join(ROOT, tree, "parameters.h")
    r, k, n_mult = param(p, "PARAM_N"), param(p, "PARAM_SECURITY_BYTES"), param(p, "PARAM_N_MULT")
    wy, we = param(p, "PARAM_OMEGA_Y1"), param(p, "PARAM_OMEGA_E")
    wr1, wr21, wr22 = param(p, "PARAM_OMEGA_R11"), param(p, "PARAM_OMEGA_R21"), param(p, "PARAM_OMEGA_R22")
    n1, n2, F, svec, gvec = code
    d = (n1 - k) // 2
    lo = variant == "lo"
    nb = cdiv(r, 8)
    pk = 2 * nb + SEED
    ct = nb + cdiv(n1 * n2, 8) + SALT
    loop = cdiv(r, 256)
    n256 = n_mult // 256
    rm = ring_mul(r, n_mult)
    ss = 32 if k == 32 else 64          # CRYPTO_BYTES, qube-N/api.h:14
    pseudo = pseudohash_calls(8 * (ss + SEED), k + 32 + SALT)
    rej = k + 32 + ct
    kbar = sm3_calls(rej) if ss == 32 else pseudohash_calls(8 * ss, rej)
    theta = squeeze_perms([4 * wr21, 4 * wr22, 3 * we, 4 * wr1])
    ek = squeeze_perms([nb, nb])
    sampling = (support2(wr21) + support2(wr22) + support1(we) + support2(wr1)
                + write_support(wr21, loop) + write_support(wr22, loop)
                + write_support(we, loop) + write_support(wr1, loop))
    adds = W(s=16 * n256 + cdiv(n1 * n2, 64) + cdiv(r, 64))
    common = {
        "ring multiplications": 4 * rm,
        "sampling": sampling,
        "RS encode": rs_encode(n1, k, gvec),
        "RM encode": rm_encode(n1),
        "vector additions": adds,
    }
    enc = dict(common)
    enc["Keccak"] = W(s=KECCAK_F * (theta + ek + cdiv(pk + 1, RATE) + cdiv(SEED + k + SALT + 1, 72) + 1))
    enc["SM3"] = W(s=SM3 * (sm3_calls(pk) + pseudo))
    dec = dict(common)
    dec["ring multiplications"] = 5 * rm
    dec["sampling"] = sampling + support1(wy) + write_support(wy, loop)
    dec["Keccak"] = W(s=KECCAK_F * (theta + ek + squeeze_perms([3 * wy])))
    dec["SM3"] = W(s=SM3 * (sm3_calls(pk) + kbar + pseudo))
    dec["vector additions"] = adds + W(s=cdiv(n1 * n2, 64), v256=n256 // 4)
    dec["RM decode"] = rm_decode(n1, n2)
    dec["RS syndromes"] = rs_syndromes(n1, svec)
    dec["RS Berlekamp-Massey"] = rs_elp(d)
    dec["RS FFT roots"] = fft_count(F, d + 1, hoist=lo)
    dec["RS z polynomial"] = rs_z(d)
    dec["RS error locations"] = rs_locations(n1, d, vectorized=lo)
    dec["RS error values"] = rs_values(d)
    dec["RS correction"] = W(s=n1)
    return enc, dec, ct


def submitted(tree):
    p = os.path.join(ROOT, tree, "parameters.h")
    src = open(os.path.join(ROOT, tree, "reed_solomon.c")).read()
    svec = len(set(re.findall(r"static const __m256i (alpha_ij256_\d+)\[", src)))
    gvec = int(re.search(r"static const __m256i param256\[(\d+)\]", src).group(1))
    return (param(p, "PARAM_N1"), param(p, "PARAM_N2"), param(p, "PARAM_FFT"), svec, gvec)


def repaired(n1, n2, k):
    d = (n1 - k) // 2
    return (n1, n2, 6, cdiv(2 * d, 16), cdiv(2 * d + 1, 16))


# ---- table check (submitted sources) -----------------------------------------
def gf_tables():
    exp, log, x = [0] * 255, [0] * 256, 1
    for i in range(255):
        exp[i], log[x] = x, i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    return exp, log


def check_tables(tree, k):
    exp, log = gf_tables()

    def mul(a, b):
        return 0 if 0 in (a, b) else exp[(log[a] + log[b]) % 255]

    src = open(os.path.join(ROOT, tree, "reed_solomon.c")).read()
    tabs = {}
    for m in re.finditer(r"static const __m256i (\w+)\[(\d+)\]\s*=\s*\{(.*?)\};", src, re.S):
        rows = [[int(t, 0) for t in row.split(",") if t.strip()] + [0] * 4
                for row in re.findall(r"\{([^{}]*)\}", m.group(3))]
        tabs[m.group(1)] = [[(w >> (16 * j)) & 0xFFFF for w in row[:4] for j in range(4)] for row in rows]
    alphas = sorted(t for t in tabs if t.startswith("alpha_ij256_"))
    ok = all(lanes[l] == exp[((i + 1) * (16 * s + l + 1)) % 255]
             for s, t in enumerate(alphas) for i, lanes in enumerate(tabs[t]) for l in range(16))
    n1 = param(os.path.join(ROOT, tree, "parameters.h"), "PARAM_N1")
    d = (n1 - k) // 2
    g = [1]
    for i in range(1, 2 * d + 1):
        g = [mul(c, exp[i]) ^ (g[j - 1] if j else 0) for j, c in enumerate(g + [0])]
        g[-1] = 1
    gen = [v for row in tabs["param256"] for v in row]
    return len(alphas), len(tabs[alphas[0]]), ok, gen[:len(g)] == g and not any(gen[len(g):])


def main():
    print("Sizes (bytes); Table 5 (physical p. 12): |c| = ceil(r/8) + (L + lambda)/8")
    for name, tree, (n1, n2, L), c5, _ in SETS:
        p = os.path.join(ROOT, tree, "parameters.h")
        r, k = param(p, "PARAM_N"), param(p, "PARAM_SECURITY_BYTES")
        s = submitted(tree)
        assert n1 * n2 == L and param(p, "PARAM_N1N2") == s[0] * s[1]
        print(f"  {name}: r {r}; built n1 {s[0]}, n2 {s[1]}, n1*n2 {s[0] * s[1]} (r + {s[0] * s[1] - r}); "
              f"Table 2 n1 {n1}, n2 {n2}, L {L} (r - {r - L}); ciphertext built {cdiv(r, 8) + cdiv(s[0] * s[1], 8) + SALT}, "
              f"Table 2 code with the built salt {cdiv(r, 8) + L // 8 + SALT}, stated {c5}")
    print()
    print("Submitted tables: syndrome vectors x rows, alpha^((i+1)j) check, packed generator = g(x) of built delta")
    for name, tree, (n1, n2, L), _, _ in SETS:
        k = param(os.path.join(ROOT, tree, "parameters.h"), "PARAM_SECURITY_BYTES")
        nv, rows, ok, gok = check_tables(tree, k)
        d = (n1 - k) // 2
        print(f"  {tree}: {nv} x {rows}, {ok}, {gok}; Table 2 code needs {cdiv(2 * d, 16)} x {n1 - 1} syndrome "
              f"and {cdiv(2 * d + 1, 16)} generator vectors ({2 * d + 1} coefficients, delta {d})")
    print()
    rows = {}
    for variant in ("lo", "hi"):
        for name, tree, (n1, n2, L), _, t11 in SETS:
            k = param(os.path.join(ROOT, tree, "parameters.h"), "PARAM_SECURITY_BYTES")
            e0, d0, c0 = operations(tree, submitted(tree), variant)
            e1, d1, c1 = operations(tree, repaired(n1, n2, k), variant)
            rows[(variant, name)] = (e0, d0, e1, d1, t11, c1)
    for name, tree, (n1, n2, L), _, t11 in SETS:
        s = submitted(tree)
        k = param(os.path.join(ROOT, tree, "parameters.h"), "PARAM_SECURITY_BYTES")
        rp = repaired(n1, n2, k)
        print(f"{name}: submitted n1 {s[0]}, n2 {s[1]}, delta {(s[0] - k) // 2}, PARAM_FFT {s[2]}, vectors {s[3]}/{s[4]}; "
              f"repaired n1 {rp[0]}, n2 {rp[1]}, delta {(rp[0] - k) // 2}, PARAM_FFT {rp[2]}, vectors {rp[3]}/{rp[4]}")
        for variant in ("lo", "hi"):
            e0, d0, e1, d1, t11, _ = rows[(variant, name)]
            for op, a, b, cyc in (("encapsulation", e0, e1, t11[0]), ("decapsulation", d0, d1, t11[1])):
                ta, tb = total(a), total(b)
                print(f"  {variant} {op}: ops {ta.ops():,} -> {tb.ops():,} ({100 * (tb.ops() / ta.ops() - 1):+.1f}%), "
                      f"words {ta.words():,} -> {tb.words():,} ({100 * (tb.words() / ta.words() - 1):+.1f}%); "
                      f"Table 11 {cyc} Mcycles: {ta.ops() / cyc / 1e6:.2f} ops, {ta.words() / cyc / 1e6:.2f} words per cycle")
        print()
    print("QUBE-256 decapsulation by component (ops, variant lo / hi):")
    for comp in rows[("lo", "QUBE-256")][1]:
        a = [rows[(v, "QUBE-256")][1][comp].ops() for v in ("lo", "hi")]
        b = [rows[(v, "QUBE-256")][3][comp].ops() for v in ("lo", "hi")]
        rng = lambda x: f"{x[0]:,}" if x[0] == x[1] else f"{x[0]:,} / {x[1]:,}"
        print(f"  {comp:22s} {rng(a):>18s} -> {rng(b):>18s}")
    print()
    print("With kem-33-4 (vect_compare over all of u and v, one xor and one or per byte):")
    for name, tree, (n1, n2, L), _, _ in SETS:
        p = os.path.join(ROOT, tree, "parameters.h")
        r = param(p, "PARAM_N")
        s = submitted(tree)
        base_cmp = (cdiv(param(p, "PARAM_N_MULT"), 256) << 2) + (cdiv(s[0] * s[1], 256) << 2)
        full_cmp = cdiv(r, 8) + L // 8
        added = 2 * (full_cmp - base_cmp)
        out = []
        for variant in ("lo", "hi"):
            e0, d0, e1, d1, _, _ = rows[(variant, name)]
            ta, tb = total(d0), total(d1)
            out.append(f"{variant} ops {100 * ((tb.ops() + added) / ta.ops() - 1):+.1f}%, "
                       f"words {100 * ((tb.words() + added) / ta.words() - 1):+.1f}%")
        print(f"  {name}: {full_cmp - base_cmp:,} more bytes compared ({added:,} operations); decapsulation "
              + "; ".join(out))


if __name__ == "__main__":
    main()
