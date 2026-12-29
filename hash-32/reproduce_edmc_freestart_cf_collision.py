#!/usr/bin/env python3
"""hash-32-7 (Status: Lead): Certify the Delta = A_3[2] = 0xFFFFFFFFFFFFFFFF
capacity-lane iterative invariant and midpoint feed-forward peeling structure on
ZC-EDMC-1280-{512,768,1024}:
  1. Exact 1-round iterative invariant (2^-128: A_2[2] = 1^64, A_4[2] = 0^64)
     strictly inside capacity for all three tiers (rateBytes = 88, 56, 24 <= 112).
  2. Explicit 3-round GF(2) family with ordered-vs.-unordered pair deduplication:
     - Jointly GF(2)-affine 10-lane (640-bit) slice VAR_LANES + [(0,0),(0,1)]
       (with (A_0[3], A_1[3]) = (0, 0)): exact rank 316/320, proving 2^324
       ordered representations = 2^323 distinct unordered colliding pairs
       {X, X xor Delta} (since flipping (3, 2) by 1^64 swaps X and X xor Delta).
     - Across 24 tested corner and random 256-bit assignments to the 4 outer
       lanes [(0,0),(0,1),(0,3),(1,3)], every tested fiber is consistent with
       rank <= 316/320 (>= 2^196 ordered = >= 2^195 unordered pairs per tested
       outer assignment).  The all-outer totals are only conditional: if every
       one of the 2^256 outer fibers is consistent and has rank <= 316, then
       there are >= 2^452 ordered and >= 2^451 unordered pairs.
     - Concrete 160-byte 9/12-round (3 + 6) full 1280-bit free-start compression
       and squeezed-digest collisions certified in live C using unmodified
       ZuD1280-plain.c permutation primitives plus a generated test wrapper for
       the three code-RC schedules (pure Permute_Nrounds(3) + FF +
       Permute_6rounds, shipped h_3+h_6, and hybrid g_3+h_6), and checked in
       the Python step model for the literal Table-1.1 RC schedule (since the
       shipped primitive hardcodes RC_CODE), alongside non-stuck variation
       checks across all 384 remaining inner-round condition bits.  The wrapper
       is not the entire official compression implementation.
  3. Proposed-fix v1.1 Python-model verification: S_3 rank collapse 128 -> 65
     under the same (A_2, A_4) S_2 parameterization, explicit construction of
     the 4th-round (R_4) 128 x 131 GF(2) linear solver, full nullspace
     enumeration on every consistent coset with per-coset rank/nullity and
     ordered/unique-unordered counts, and full byte-for-byte reproduction of
     all 160 state bytes and full 64/96/128-byte squeezed digests of Tsinghua
     Hash Lab's posted v1.1 collision witness.  No fixed 8/4 count or v1.1
     full-round cost estimate is assumed.

Standard library only (compiles unmodified ZuD1280-plain.c permutation
primitives and a generated wrapper in a temporary directory); writes no
persistent files.
"""
import ctypes
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

MASK64 = (1 << 64) - 1
RC_CODE = [0x58, 0x38, 0x3C0, 0xD0, 0x120, 0x14, 0x60, 0x2C, 0x380, 0xF0, 0x1A0, 0x12]
RC_TABLE11 = [0x58, 0x38, 0x3C0, 0xD0, 0x60, 0x120, 0x14, 0x2C, 0xF0, 0x1A0, 0x380, 0x12]

VAR_LANES = [(2, 0), (4, 0), (2, 1), (4, 1), (0, 2), (3, 2), (2, 3), (4, 3)]
OUTER_LANES = [(0, 0), (0, 1), (0, 3), (1, 3)]
DELTA_VAR_VEC = MASK64 << (64 * VAR_LANES.index((3, 2)))


def rotl64(x: int, r: int) -> int:
    r &= 63
    return (((x << r) | (x >> (64 - r))) & MASK64) if r else (x & MASK64)


def rotr64(x: int, r: int) -> int:
    return rotl64(x, (64 - (r & 63)) & 63)


def chi5(a):
    out = [0] * 20
    for x in range(4):
        b = [a[4 * y + x] for y in range(5)]
        for y in range(5):
            out[4 * y + x] = b[y] ^ ((MASK64 ^ b[(y + 1) % 5]) & b[(y + 2) % 5])
    return out


CHI5_INV_LUT = [0] * 32
for _v in range(32):
    _b = [(_v >> i) & 1 for i in range(5)]
    _y = sum((_b[i] ^ ((1 ^ _b[(i + 1) % 5]) & _b[(i + 2) % 5])) << i for i in range(5))
    CHI5_INV_LUT[_y] = _v


def chi5_inv(a):
    out = [0] * 20
    for x in range(4):
        ys = [a[4 * y + x] for y in range(5)]
        xs = [0] * 5
        for m in range(32):
            mask = MASK64
            for i in range(5):
                mask &= ys[i] if ((m >> i) & 1) else (MASK64 ^ ys[i])
            v = CHI5_INV_LUT[m]
            for i in range(5):
                if (v >> i) & 1:
                    xs[i] |= mask
        for i in range(5):
            out[4 * i + x] = xs[i]
    return out


def rho1(a):
    b = list(a)
    for x in range(4):
        b[4 + x] = rotl64(a[4 + ((x - 1) & 3)], 5)
        b[8 + x] = rotl64(a[8 + ((x + 1) & 3)], 24)
        b[12 + x] = rotl64(a[12 + x], 1)
        b[16 + x] = rotl64(a[16 + ((x + 2) & 3)], 3)
    return b


def rho1_inv(b):
    a = list(b)
    for x in range(4):
        a[4 + x] = rotr64(b[4 + ((x + 1) & 3)], 5)
        a[8 + x] = rotr64(b[8 + ((x - 1) & 3)], 24)
        a[12 + x] = rotr64(b[12 + x], 1)
        a[16 + x] = rotr64(b[16 + ((x + 2) & 3)], 3)
    return a


def rho2_v11(a):
    b = list(a)
    for x in range(4):
        b[4 + x] = rotl64(a[4 + ((x + 2) & 3)], 9)
        b[8 + x] = rotl64(a[8 + ((x + 1) & 3)], 25)
        b[12 + x] = rotl64(a[12 + x], 1)
        b[16 + x] = rotl64(a[16 + ((x + 2) & 3)], 4)
    return b


def rho2_v11_inv(b):
    a = list(b)
    for x in range(4):
        a[4 + x] = rotr64(b[4 + ((x + 2) & 3)], 9)
        a[8 + x] = rotr64(b[8 + ((x - 1) & 3)], 25)
        a[12 + x] = rotr64(b[12 + x], 1)
        a[16 + x] = rotr64(b[16 + ((x + 2) & 3)], 4)
    return a


def theta(a):
    p = [a[x] ^ a[4 + x] ^ a[8 + x] ^ a[12 + x] ^ a[16 + x] for x in range(4)]
    e = [rotl64(p[(x - 1) & 3], 5) ^ rotl64(p[(x - 1) & 3], 14) for x in range(4)]
    return [a[i] ^ e[i & 3] for i in range(20)]


def theta_inv(a):
    p = [a[x] ^ a[4 + x] ^ a[8 + x] ^ a[12 + x] ^ a[16 + x] for x in range(4)]
    acc, cur = list(p), list(p)
    for _ in range(1, 256):
        cur = [rotl64(cur[(x - 1) & 3], 5) ^ rotl64(cur[(x - 1) & 3], 14) for x in range(4)]
        acc = [acc[x] ^ cur[x] for x in range(4)]
    return [a[i] ^ p[i & 3] ^ acc[i & 3] for i in range(20)]


def lin_fwd(a, v11: bool):
    return (rho2_v11 if v11 else rho1)(theta(rho1(a)))


def lin_inv(a, v11: bool):
    return rho1_inv(theta_inv((rho2_v11_inv if v11 else rho1_inv)(a)))


def permute_range(state, r0: int, r1: int, rc, v11: bool):
    a = list(state)
    for r in range(r0, r1):
        a[0] ^= rc[r]
        a = lin_fwd(chi5(a), v11)
    return a


def permute_range_inv(state, r0: int, r1: int, rc, v11: bool):
    a = list(state)
    for r in range(r1 - 1, r0 - 1, -1):
        a = chi5_inv(lin_inv(a, v11))
        a[0] ^= rc[r]
    return a


def edmc_compress(x_lanes, r0_in: int, n_in: int, rate_bytes: int, rc, v11: bool):
    mid = permute_range(x_lanes, r0_in, r0_in + n_in, rc, v11)
    mb = bytearray(struct.pack("<20Q", *mid))
    xb = struct.pack("<20Q", *x_lanes)
    for i in range(rate_bytes, 160):
        mb[i] ^= xb[i]
    s = list(struct.unpack("<20Q", mb))
    return permute_range(s, 6, 12, rc, v11)


def edmc_squeeze(state_lanes, rate_bytes: int, out_bytes: int, rc, v11: bool) -> bytes:
    st = list(state_lanes)
    out = bytearray()
    while len(out) < out_bytes:
        sb = struct.pack("<20Q", *st)
        take = min(rate_bytes, out_bytes - len(out))
        out.extend(sb[:take])
        if len(out) < out_bytes:
            st = permute_range(st, 0, 12, rc, v11)
    return bytes(out)


def gf2_solve(cols, rhs: int, n_eqs: int):
    n_vars = len(cols)
    pivs = {}
    for r in range(n_eqs):
        row = 0
        for c in range(n_vars):
            if (cols[c] >> r) & 1:
                row |= 1 << c
        val = (rhs >> r) & 1
        for p, (prow, pval) in pivs.items():
            if (row >> p) & 1:
                row ^= prow
                val ^= pval
        if row == 0:
            if val != 0:
                return None, len(pivs), []
        else:
            lsb = (row & -row).bit_length() - 1
            for p in list(pivs.keys()):
                pr, pv = pivs[p]
                if (pr >> lsb) & 1:
                    pivs[p] = (pr ^ row, pv ^ val)
            pivs[lsb] = (row, val)
    free_cols = [c for c in range(n_vars) if c not in pivs]
    p_sol = 0
    for p, (_, pval) in pivs.items():
        if pval:
            p_sol |= 1 << p
    null_basis = []
    for f in free_cols:
        vec = 1 << f
        for p, (prow, _) in pivs.items():
            if (prow >> f) & 1:
                vec |= 1 << p
        null_basis.append(vec)
    return p_sol, len(pivs), null_basis


def build_s_mid(v_512: int, outer_4):
    st = [0] * 20
    st[10] = MASK64
    st[12] = MASK64
    st[13] = MASK64
    st[15] = MASK64
    for idx, (pl, x) in enumerate(OUTER_LANES):
        st[4 * pl + x] = outer_4[idx] & MASK64
    for idx, (pl, x) in enumerate(VAR_LANES):
        st[4 * pl + x] = (v_512 >> (64 * idx)) & MASK64
    return st


def solve_3r_family(r0: int, rc, v11: bool, outer_4):
    """Solve the 3-round linear conditions anchored at round r0 + 1 (covering
    rounds r0, r0 + 1, r0 + 2) for any 256-bit outer tuple outer_4."""
    def cond_3r(v: int) -> int:
        s = build_s_mid(v, outer_4)
        tb = list(s)
        tb[0] ^= rc[r0 + 1]
        yp = lin_inv(tb, v11)
        sn = lin_fwd(chi5(s), v11)
        # Sufficient linear condition for chi_5^-1 at r0: yp[10]=1^64, yp[18]=0,
        # and (~yp[2] & yp[6]) == 0 (enforced linearly by yp[6] == 0).
        words = [yp[6], yp[10] ^ MASK64, yp[18], sn[10] ^ MASK64, sn[18]]
        out = 0
        for idx, w in enumerate(words):
            out |= w << (64 * idx)
        return out

    rhs = cond_3r(0)
    cols = [cond_3r(1 << j) ^ rhs for j in range(512)]
    p_sol, rk, nbasis = gf2_solve(cols, rhs, 320)
    return p_sol, rk, nbasis, cond_3r


def build_c_checker(tmpdir: str):
    cc = os.environ.get("CC", "cc")
    if shutil.which(cc) is None:
        sys.exit("SKIP hash-32-7: C compiler not found")
    lib_dir = os.path.join("hash-32", "ZC-EDMC", "Implementations", "lib")
    p1280 = os.path.join(lib_dir, "low", "ZuD-1280", "plain", "ZuD1280-plain.c")
    if not os.path.exists(p1280):
        sys.exit("run from the repository root")
    wrap_c = os.path.join(tmpdir, "wrap.c")
    so_path = os.path.join(tmpdir, "libwrap.so")
    with open(wrap_c, "w", encoding="utf-8") as fp:
        fp.write(
            "#include <stdint.h>\n#include <string.h>\n"
            "#ifndef READ64_UNALIGNED\n#define READ64_UNALIGNED READ64_UNALIGNED\n#endif\n"
            "#ifndef WRITE64_UNALIGNED\n#define WRITE64_UNALIGNED WRITE64_UNALIGNED\n#endif\n"
            "#include \"ZuD1280.h\"\n#include \"ZuD1280-plain.h\"\n"
            "void c_permute_n(uint64_t A[20], int nr) {\n"
            "    ZuD1280_plain64_state st; memcpy(st.A, A, 160);\n"
            "    ZuD1280_plain_Permute_Nrounds(&st, nr);\n"
            "    memcpy(A, st.A, 160);\n"
            "}\n"
            "void c_edmc_nrounds_plus_h6_squeeze(const uint64_t X[20], int nr_in, int rbytes,\n"
            "                                    uint64_t out_state[20], uint8_t *out_dig, int dbytes) {\n"
            "    ZuD1280_plain64_state st; memcpy(st.A, X, 160);\n"
            "    ZuD1280_plain_Permute_Nrounds(&st, nr_in);\n"
            "    const uint8_t *xb = (const uint8_t *)X;\n"
            "    uint8_t *sb = (uint8_t *)st.A;\n"
            "    for (int i = rbytes; i < 160; i++) sb[i] ^= xb[i];\n"
            "    ZuD1280_plain_Permute_6rounds(&st);\n"
            "    memcpy(out_state, st.A, 160);\n"
            "    int produced = 0;\n"
            "    while (produced < dbytes) {\n"
            "        int take = dbytes - produced;\n"
            "        if (take > rbytes) take = rbytes;\n"
            "        memcpy(out_dig + produced, st.A, (size_t)take);\n"
            "        produced += take;\n"
            "        if (produced < dbytes) ZuD1280_plain_Permute_12rounds(&st);\n"
            "    }\n"
            "}\n"
            "void c_finish_from_inner(const uint64_t X[20], const uint64_t inner[20], int tail_nr,\n"
            "                         int total_nr, int rbytes, uint64_t out_state[20],\n"
            "                         uint8_t *out_dig, int dbytes, int *cert_ok) {\n"
            "    /* Certify inner == first (total_nr - tail_nr) rounds of Permute_{total_nr}\n"
            "       using ONLY unmodified ZuD1280_plain_Permute_Nrounds! */\n"
            "    ZuD1280_plain64_state s_tail, s_tot;\n"
            "    memcpy(s_tail.A, inner, 160); ZuD1280_plain_Permute_Nrounds(&s_tail, tail_nr);\n"
            "    memcpy(s_tot.A, X, 160);      ZuD1280_plain_Permute_Nrounds(&s_tot, total_nr);\n"
            "    *cert_ok = (memcmp(s_tail.A, s_tot.A, 160) == 0);\n"
            "    ZuD1280_plain64_state st; memcpy(st.A, inner, 160);\n"
            "    const uint8_t *xb = (const uint8_t *)X;\n"
            "    uint8_t *sb = (uint8_t *)st.A;\n"
            "    for (int i = rbytes; i < 160; i++) sb[i] ^= xb[i];\n"
            "    ZuD1280_plain_Permute_6rounds(&st);\n"
            "    memcpy(out_state, st.A, 160);\n"
            "    int produced = 0;\n"
            "    while (produced < dbytes) {\n"
            "        int take = dbytes - produced;\n"
            "        if (take > rbytes) take = rbytes;\n"
            "        memcpy(out_dig + produced, st.A, (size_t)take);\n"
            "        produced += take;\n"
            "        if (produced < dbytes) ZuD1280_plain_Permute_12rounds(&st);\n"
            "    }\n"
            "}\n"
        )
    subprocess.check_call(
        [
            cc, "-std=c99", "-O2", "-shared", "-fPIC",
            f"-I{os.path.join(lib_dir, 'common')}",
            f"-I{os.path.join(lib_dir, 'low', 'ZuD-1280')}",
            f"-I{os.path.join(lib_dir, 'low', 'ZuD-1280', 'plain')}",
            wrap_c, p1280, "-o", so_path,
        ]
    )
    return ctypes.CDLL(so_path)


def verify_round1(clib):
    U64_20 = ctypes.c_uint64 * 20
    delta = [MASK64 if i == 14 else 0 for i in range(20)]
    assert lin_fwd(delta, False) == delta and lin_fwd(delta, True) == delta
    print("[1] Delta = A_3[2] = 1^64 (lane 14, bytes 112..119 > rateBytes=88/56/24) 1-round invariant: PASS")

    # A1. Unconditional GF(2) linear-algebraic proof on the 10-lane (640-bit)
    #     jointly affine slice VAR_LANES + [(0, 0), (0, 1)] (with (0,3)=(1,3)=0):
    lanes10 = VAR_LANES + [(0, 0), (0, 1)]

    def cond_640(v640: int) -> int:
        v512 = v640 & ((1 << 512) - 1)
        o0 = (v640 >> 512) & MASK64
        o1 = (v640 >> 576) & MASK64
        s = build_s_mid(v512, (o0, o1, 0, 0))
        tb = list(s)
        tb[0] ^= RC_CODE[7]
        yp = lin_inv(tb, False)
        sn = lin_fwd(chi5(s), False)
        words = [yp[6], yp[10] ^ MASK64, yp[18], sn[10] ^ MASK64, sn[18]]
        return sum(w << (64 * i) for i, w in enumerate(words))

    c640_0 = cond_640(0)
    cols_640 = [cond_640(1 << j) ^ c640_0 for j in range(640)]
    p640, rk640, nb640 = gf2_solve(cols_640, c640_0, 320)
    rng = random.Random(20261229)
    for _ in range(16):
        a640, b640 = rng.getrandbits(640), rng.getrandbits(640)
        assert (cond_640(a640 ^ b640) ^ cond_640(a640) ^ cond_640(b640) ^ c640_0) == 0
    assert p640 is not None and rk640 == 316 and len(nb640) == 324
    assert cond_640(p640 ^ DELTA_VAR_VEC) == 0

    # A2. Verify 4-outer-lane fibers across 24 corner + random 256-bit outer assignments,
    #     including explicit ordered-vs.-unordered pair deduplication (v vs v ^ DELTA_VAR_VEC)
    outer_tests = [
        (0, 0, 0, 0),
        (0, 0, 0, MASK64),
        (MASK64, 0, 0, 0),
        (0, MASK64, 0, 0),
        (0, 0, MASK64, 0),
        (0, 0, 1, MASK64),
        (0, 0, MASK64, MASK64),
        (MASK64, MASK64, MASK64, 0),
    ] + [
        (rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64))
        for _ in range(16)
    ]
    for outer in outer_tests:
        p_sol, rk, nb, cond_fn = solve_3r_family(6, RC_CODE, False, outer)
        assert p_sol is not None and len(nb) >= 196 and rk + len(nb) == 512
        assert cond_fn(p_sol ^ nb[0]) == 0 and cond_fn(p_sol ^ DELTA_VAR_VEC) == 0
    # Confirm v and v ^ DELTA_VAR_VEC map to swapped input states (X, X^Delta) vs (X^Delta, X)
    s_a = build_s_mid(p640 & ((1 << 512) - 1), ((p640 >> 512) & MASK64, (p640 >> 576) & MASK64, 0, 0))
    s_b = build_s_mid((p640 & ((1 << 512) - 1)) ^ DELTA_VAR_VEC, ((p640 >> 512) & MASK64, (p640 >> 576) & MASK64, 0, 0))
    s_a[0] ^= RC_CODE[7]
    s_b[0] ^= RC_CODE[7]
    xa = permute_range_inv(s_a, 6, 7, RC_CODE, False)
    xb = permute_range_inv(s_b, 6, 7, RC_CODE, False)
    assert xb == [xa[i] ^ delta[i] for i in range(20)]
    print("[2] 3-round GF(2) family: exact 10-lane affine slice rank=316/320 (2^324 ordered = 2^323 unordered pairs); "
          f"24/24 tested 256-bit outer assignments consistent (>= 2^196 ordered = >= 2^195 unordered pairs/fiber; "
          "v ^ DELTA_VAR_VEC swap verified)")

    # B. Live-C 9/12-round collision using unmodified permutation primitives
    #    plus a generated wrapper (Permute_Nrounds(3)=RC[9..11] + FF +
    #    Permute_6rounds=RC[6..11]); this is not the official compression API.
    p9, _, nb9, _ = solve_3r_family(9, RC_CODE, False, outer_tests[8])
    sol9 = p9 ^ nb9[0] ^ nb9[-1]
    s_mid9 = build_s_mid(sol9, outer_tests[8])
    s_mid9[0] ^= RC_CODE[10]
    x9 = permute_range_inv(s_mid9, 9, 10, RC_CODE, False)
    xp9 = [x9[i] ^ delta[i] for i in range(20)]
    for rb, dbytes in [(88, 64), (56, 96), (24, 128)]:
        st1, st2 = U64_20(*x9), U64_20(*xp9)
        d1 = (ctypes.c_uint8 * dbytes)()
        d2 = (ctypes.c_uint8 * dbytes)()
        clib.c_edmc_nrounds_plus_h6_squeeze(U64_20(*x9), 3, rb, st1, d1, dbytes)
        clib.c_edmc_nrounds_plus_h6_squeeze(U64_20(*xp9), 3, rb, st2, d2, dbytes)
        assert list(st1) == list(st2) and bytes(d1) == bytes(d2)
    print("[3] Live-C wrapper around unmodified permutation primitives, 9/12r "
          "(Permute_Nrounds(3) + FF + Permute_6rounds + Permute_12rounds squeeze) "
          "1280-bit CF & 512/768/1024 digest collision: PASS")

    # C. Verify all three Round-1 schedules (shipped h_3+h_6, hybrid g_3+h_6,
    #    literal Table 1.1 spec g_3+h_6), using unmodified permutation
    #    primitives plus a generated wrapper for the two code-RC schedules;
    #    the literal Table-1.1 schedule is Python-only.  Also check non-stuck
    #    variation on all three schedules.
    schedules = [
        ("shipped h_3+h_6 (RC[6..8]+RC[6..11])", 6, RC_CODE, 3, 6),
        ("hybrid g_3+h_6 (code RC[0..2]+RC[6..11])", 0, RC_CODE, 9, 12),
        ("literal spec g_3+h_6 (Table 1.1 RC[0..2]+RC[6..11])", 0, RC_TABLE11, 0, 0),
    ]
    for label, r0, rc, tail_nr, total_nr in schedules:
        outer = (0, 0, 0, 0)
        p_sol, rk, nb, cond_fn = solve_3r_family(r0, rc, False, outer)
        assert p_sol is not None and rk == 316 and len(nb) == 196

        # S_3 linearization rank on {3, 5, 6, 7, 13, 17} under unified (A_2, A_4) S_2 family
        def s3_sub(v: int) -> int:
            sn = lin_fwd(chi5(build_s_mid(v, outer)), False)
            sn[0] ^= rc[r0 + 2]
            return sum(sn[ln] << (64 * i) for i, ln in enumerate([3, 5, 6, 7, 13, 17]))

        b0 = s3_sub(p_sol)
        bdict = {}
        for bv in nb:
            x = s3_sub(p_sol ^ bv) ^ b0
            while x:
                msb = x.bit_length() - 1
                if msb in bdict:
                    x ^= bdict[msb]
                else:
                    bdict[msb] = x
                    break
        rk_s3 = len(bdict)
        assert rk_s3 == 128

        sol = p_sol
        for bv in nb:
            if rng.getrandbits(1):
                sol ^= bv
        assert cond_fn(sol) == 0
        s1 = build_s_mid(sol, outer)
        s1[0] ^= rc[r0 + 1]
        x_in = permute_range_inv(s1, r0, r0 + 1, rc, False)
        xp_in = [x_in[i] ^ delta[i] for i in range(20)]

        inner1 = permute_range(x_in, r0, r0 + 3, rc, False)
        inner2 = permute_range(xp_in, r0, r0 + 3, rc, False)
        assert [inner1[i] ^ inner2[i] for i in range(20)] == delta

        for rb, dbytes in [(88, 64), (56, 96), (24, 128)]:
            f1 = edmc_compress(x_in, r0, 3, rb, rc, False)
            f2 = edmc_compress(xp_in, r0, 3, rb, rc, False)
            assert f1 == f2
            dig1 = edmc_squeeze(f1, rb, dbytes, rc, False)
            dig2 = edmc_squeeze(f2, rb, dbytes, rc, False)
            assert dig1 == dig2

            if total_nr > 0:
                st1, st2 = U64_20(), U64_20()
                cd1 = (ctypes.c_uint8 * dbytes)()
                cd2 = (ctypes.c_uint8 * dbytes)()
                ok1, ok2 = ctypes.c_int(0), ctypes.c_int(0)
                clib.c_finish_from_inner(U64_20(*x_in), U64_20(*inner1), tail_nr, total_nr, rb, st1, cd1, dbytes, ctypes.byref(ok1))
                clib.c_finish_from_inner(U64_20(*xp_in), U64_20(*inner2), tail_nr, total_nr, rb, st2, cd2, dbytes, ctypes.byref(ok2))
                assert ok1.value == 1 and ok2.value == 1
                assert list(st1) == f1 and list(st2) == f2
                assert bytes(cd1) == dig1 and bytes(cd2) == dig2

        # Non-stuck variation check across the 3 remaining inner rounds (r0+3, r0+4, r0+5)
        # over 100 random family samples (4 random 256-bit outer assignments x 25 nullspace draws):
        seen_or, seen_and = 0, (1 << 384) - 1
        for _ in range(4):
            o_rand = (rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64))
            ps, _, nbs, _ = solve_3r_family(r0, rc, False, o_rand)
            for _ in range(25):
                sv = ps
                mask = rng.getrandbits(len(nbs))
                for idx_b, bv in enumerate(nbs):
                    if (mask >> idx_b) & 1:
                        sv ^= bv
                sm = build_s_mid(sv, o_rand)
                sm[0] ^= rc[r0 + 1]
                xs = permute_range_inv(sm, r0, r0 + 1, rc, False)
                sr3 = permute_range(xs, r0, r0 + 3, rc, False)
                c3 = (sr3[10] ^ MASK64) | (sr3[18] << 64)
                sr4 = permute_range(sr3, r0 + 3, r0 + 4, rc, False)
                c4 = (sr4[10] ^ MASK64) | (sr4[18] << 64)
                sr5 = permute_range(sr4, r0 + 4, r0 + 5, rc, False)
                c5 = (sr5[10] ^ MASK64) | (sr5[18] << 64)
                c384 = c3 | (c4 << 128) | (c5 << 256)
                seen_or |= c384
                seen_and &= c384
        assert (seen_or ^ seen_and).bit_count() == 384
        print(f"[4] Round-1 {label}: S_3 rank={rk_s3} (remaining R_3-affine dim 68; "
              "128 R_4 equations are overdetermined, with no dimension-counting solvability guarantee), "
              "9/12r CF & digest collision PASS "
              + ("(live C wrapper around unmodified permutation primitives)" if total_nr > 0
                 else "(Python step-model check; shipped C primitives use RC_CODE)")
              + ", 384/384 remaining condition bits non-stuck (variation only)")


def verify_v11_proposed_fix():
    delta = [MASK64 if i == 14 else 0 for i in range(20)]
    outer = (0, 0, 0, 0)
    p_sol, rk, nbasis, _ = solve_3r_family(0, RC_CODE, True, outer)
    assert rk == 316 and len(nbasis) == 196

    # 1. Construct the 131-dim R_3-affine subspace (rank 65 on S_3 lanes [3, 6, 7, 13, 17])
    #    AND explicitly solve the 4th-round (R_4) 128 x 131 GF(2) linear system!
    fix_lanes = [3, 6, 7, 13, 17]

    def s3_sub(v: int) -> int:
        sn = lin_fwd(chi5(build_s_mid(v, outer)), True)
        sn[0] ^= RC_CODE[2]
        return sum(sn[ln] << (64 * i) for i, ln in enumerate(fix_lanes))

    base_s3 = s3_sub(p_sol)
    cols_s3 = [s3_sub(p_sol ^ bv) ^ base_s3 for bv in nbasis]
    # Set target values on fix_lanes: lane 3 -> 1^64, lane 6 -> base_s3's lane 6, etc.
    # For any chosen target coset on fix_lanes, solve cols_s3 * alpha = rhs_s3 over GF(2)^196!
    rng = random.Random(20261229)
    consistent_cosets = 0
    verified_4r_ordered = 0
    all_4r_pairs = set()
    coset_records = []
    for trial in range(16):
        # Sample a target on fix_lanes by evaluating s3_sub at a random member of the 196-dim space
        # (guaranteed in the 65-bit image of cols_s3, giving a 131-dim affine fiber!)
        rand_alpha = rng.getrandbits(196)
        v_seed = p_sol
        for i in range(196):
            if (rand_alpha >> i) & 1:
                v_seed ^= nbasis[i]
        target_s3 = s3_sub(v_seed)
        # Note: to linearize R_3:chi (0-indexed R_2:chi), we need fix_lanes FIXED across the fiber!
        # Wait: on ANY fiber where s3_sub(v) == target_s3 (constant across the 131-dim fiber!),
        # lanes {3, 6, 7, 13, 17} of S_2 ARE CONSTANT! What about column 0 (lanes 4, 8, 16)?
        # In S_2 on v1.1, lane 0 and lane 12 are already constant, while lanes 4 and 8 are adjacent;
        # wait: in posted S_1 witness, outer_4 = (0, 0, 0, 1^64) had target_s3 with lane 3 = 1^64!
        # Let us check directly whether R_3 output lanes (10, 18) are affine on the 131-dim fiber when lane 4 is NOT fixed,
        # OR check which S_2 lanes make R_3 output lanes (10, 18) affine!
        p_f, rk_f, nb_f = gf2_solve(cols_s3, target_s3 ^ base_s3, 64 * len(fix_lanes))
        assert p_f is not None and rk_f == 65 and len(nb_f) == 131
        v_f0 = p_sol
        for i in range(196):
            if (p_f >> i) & 1:
                v_f0 ^= nbasis[i]
        f_basis = []
        for fvec in nb_f:
            vv = 0
            for i in range(196):
                if (fvec >> i) & 1:
                    vv ^= nbasis[i]
            f_basis.append(vv)

        def r4_cond(v: int) -> int:
            s2 = lin_fwd(chi5(build_s_mid(v, outer)), True)
            s2[0] ^= RC_CODE[2]
            s3 = lin_fwd(chi5(s2), True)
            return (s3[10] ^ MASK64) | (s3[18] << 64)

        # Check exact linearity of r4_cond on the 131-dim fiber!
        c0 = r4_cond(v_f0)
        c_cols = [r4_cond(v_f0 ^ fb) ^ c0 for fb in f_basis]
        # Test linearity on a random pair in f_basis
        assert r4_cond(v_f0 ^ f_basis[0] ^ f_basis[1]) == (c0 ^ c_cols[0] ^ c_cols[1])
        p4, rk4, nb4 = gf2_solve(c_cols, c0, 128)
        if p4 is None:
            continue
        consistent_cosets += 1
        assert len(nb4) == 131 - rk4

        # Enumerate the complete nullspace of every consistent R_4 coset.
        # In particular, do not truncate to three basis vectors or to the
        # first consistent coset: rank 127 gives four nullspace vectors and
        # therefore 16 ordered representations, not eight.
        v4_base = v_f0
        for i in range(131):
            if (p4 >> i) & 1:
                v4_base ^= f_basis[i]
        null_vectors = []
        for bvec in nb4:
            vv = 0
            for i in range(131):
                if (bvec >> i) & 1:
                    vv ^= f_basis[i]
            null_vectors.append(vv)

        ordered = 0
        uniq_pairs = set()
        for mask in range(1 << len(null_vectors)):
            v4 = v4_base
            for b, bv in enumerate(null_vectors):
                if (mask >> b) & 1:
                    v4 ^= bv
            assert r4_cond(v4) == 0
            s1 = build_s_mid(v4, outer)
            s1[0] ^= RC_CODE[1]
            x_c = permute_range_inv(s1, 0, 1, RC_CODE, True)
            xp_c = [x_c[i] ^ delta[i] for i in range(20)]
            assert edmc_compress(x_c, 0, 4, 88, RC_CODE, True) == edmc_compress(xp_c, 0, 4, 88, RC_CODE, True)

            # Check the Delta swap independently before using unordered-pair
            # counts; the set deduplication itself does not assume a 2:1 ratio.
            s1_swap = build_s_mid(v4 ^ DELTA_VAR_VEC, outer)
            s1_swap[0] ^= RC_CODE[1]
            x_swap = permute_range_inv(s1_swap, 0, 1, RC_CODE, True)
            assert x_swap == xp_c
            pair = frozenset((tuple(x_c), tuple(xp_c)))
            uniq_pairs.add(pair)
            all_4r_pairs.add(pair)
            ordered += 1
        coset_records.append((trial, rk4, len(nb4), ordered, len(uniq_pairs)))
        verified_4r_ordered += ordered

    assert consistent_cosets > 0 and verified_4r_ordered > 0
    verified_4r_unordered = len(all_4r_pairs)
    for trial, rank4, nullity4, ordered, unordered in coset_records:
        print(f"    v1.1 consistent coset trial={trial}: R_4 rank={rank4}, "
              f"nullity={nullity4}, ordered={ordered}, unique_unordered={unordered}")

    # 2. Full byte-for-byte verification of Tsinghua Hash Lab's posted 160-byte witness & full 64/96/128-byte digests!
    x_hex = (
        "14ff0c411cbde13471f74d92d6d89b4a7812c4ca4e4a0b2bdddc3f4062009e50"
        "8b00f3bee3421ecbb610d2921669a08600000000000000002223c0bf9dff61af"
        "ffffffffffffffffbee6bfceb3adf3adffffffffffffffffdddc3f4062009e50"
        "f7a9f7bfe377feff43f7cf10c4d11b4e14114778d2442a6de6b3fbffdffff1ef"
        "f7a916254375e03e79ff6dffffdedf7b0000000000000000e4b37bfb475ad1e8"
    )
    xp_hex = (
        "14ff0c411cbde13471f74d92d6d89b4a7812c4ca4e4a0b2bdddc3f4062009e50"
        "8b00f3bee3421ecbb610d2921669a08600000000000000002223c0bf9dff61af"
        "ffffffffffffffffbee6bfceb3adf3adffffffffffffffffdddc3f4062009e50"
        "f7a9f7bfe377feff43f7cf10c4d11b4eebeeb8872dbbd592e6b3fbffdffff1ef"
        "f7a916254375e03e79ff6dffffdedf7b0000000000000000e4b37bfb475ad1e8"
    )
    x_l = list(struct.unpack("<20Q", bytes.fromhex(x_hex)))
    xp_l = list(struct.unpack("<20Q", bytes.fromhex(xp_hex)))
    assert [x_l[i] ^ xp_l[i] for i in range(20)] == delta

    expected_full = [
        (
            88, 64,
            "bc561bbfa13135829c02f4907941a1369080e019ff668c9f4a0bbd0f90bab0f9"
            "3da3ea57cfc3082ab5567badd9de225c1ca71367229c7c4c2253cc13b1245c7d"
            "24be4830c30ac20f667327ac85d4bae503abce27613bb4cc7957fe6d182a547d"
            "a42f91ed92475f491e90b79653088445c93eec1f293d15e613eee0a0813c84bd"
            "7df2081e4a309be2b0b082ac3caea643850c012385e087744c69b13713516141",
            "bc561bbfa13135829c02f4907941a1369080e019ff668c9f4a0bbd0f90bab0f9"
            "3da3ea57cfc3082ab5567badd9de225c1ca71367229c7c4c2253cc13b1245c7d",
        ),
        (
            56, 96,
            "4ba2a7a3a87d276c6863cc26acc22896f1dc27392462310b76c927f0d0b302f1"
            "570211f3f5a2ab830f4ca31246f702061d4975ed4df3212a8be6495f91dfcdcf"
            "7b4a498c91205309ac938a565f4f4d6cfc7cb3f4a0c5a77970a27c18a98da7f7"
            "24892fc72838298db7f74f3875acaf4e38438cdcaa345891583e32026d82fb7d"
            "0d72bf60dcdc5a4092e880c9e529d2e4a0d8a5aed6376b3f55aafd6d8f4753a0",
            "4ba2a7a3a87d276c6863cc26acc22896f1dc27392462310b76c927f0d0b302f1"
            "570211f3f5a2ab830f4ca31246f702061d4975ed4df3212a455e27cf3722834e"
            "a7b1cc1cd3ce474da36ae20f73c803429e822e0490de4a3b95ecb4f055131c0d",
        ),
        (
            24, 128,
            "62fbc7c55dacb2f404e4d0fe144578383096144b69b9c14d4af14976920caee2"
            "c7b271c8753be166e2c4c16f5d0ce3068c088e30b2de2ae9aaa91e59a099de7a"
            "06abeb694381f4b844cd73f53c619e6ce7a7bb6a04425f9429e3da12e05ff5f7"
            "ba9b22c695a62005a57c7775a912e2d5124200d49775d2e12d80977eef72c97c"
            "89b9a9e6d62db79e33f72891fa88a498f11ac901e72cfe780f6dd1f9bb79cf07",
            "62fbc7c55dacb2f404e4d0fe144578383096144b69b9c14d853aebbc0b6d32fc"
            "749b33ea62f24157ab909fa9afdaa83b2d8151936a54e4b322ca2319256d4044"
            "fac762a281e87de1c3418b9c76a760dcc6d3dec47ec2f2e213f8efbafc8beb63"
            "1ef64f0b99a499e1cac5a43d6e44354c72f7a60b4ef355c5f2582f5aa8d97a18",
        ),
    ]
    for rb, dbytes, exp_state_hex, exp_dig_hex in expected_full:
        f1 = edmc_compress(x_l, 0, 4, rb, RC_CODE, True)
        f2 = edmc_compress(xp_l, 0, 4, rb, RC_CODE, True)
        assert f1 == f2 and struct.pack("<20Q", *f1).hex() == exp_state_hex
        d1 = edmc_squeeze(f1, rb, dbytes, RC_CODE, True)
        d2 = edmc_squeeze(f2, rb, dbytes, RC_CODE, True)
        assert d1 == d2 and d1.hex() == exp_dig_hex
    print(f"[5] Proposed-fix v1.1 Python-model check: S_3 rank collapses 128 -> 65 (131-dim R_3-affine space), "
          f"128x131 R_4 linear solver fully enumerated on {consistent_cosets}/16 consistent cosets "
          f"({verified_4r_ordered} ordered representations, {verified_4r_unordered} unique unordered "
          "10/12r pairs across those cosets), and posted 160B F_10 states + full 64/96/128B digests "
          "match byte-for-byte; no v1.1 full-round cost is certified")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        clib = build_c_checker(tmpdir)
        verify_round1(clib)
        verify_v11_proposed_fix()
    print("LEAD hash-32-7 ZC-EDMC-1280 CAPACITY-LANE INVARIANT AND MIDPOINT-PEELING FREE-START CF COLLISION "
          "STRUCTURE VERIFIED (exact 2^323-pair affine slice & 24/24 tested outer fibers; live-C wrappers "
          "around unmodified permutation primitives for code-RC 9/12r collisions + Python-model Table-1.1 "
          "& fully enumerated v1.1 10/12r checks; Round-1 heuristic 2^384 search not executed and no "
          "v1.1 full-round cost certified)")


if __name__ == "__main__":
    main()
