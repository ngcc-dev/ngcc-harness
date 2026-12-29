#!/bin/sh
# hash-01-5 (Status: Lead): Verify the exact 1600-bit GF(2) linear-algebraic
# structure and evaluate explicitly conditional complexity arithmetic for
# Tsinghua Hash Lab's full 12/12-round (g_6 + h_6) 6-round Rebound
# Limited-Birthday Distinguisher on AFS-TrEDM-512's g_6 half-permutation and
# h_6^-1(F_12) core.  A deterministic full-support vector is emitted, but
# universal full support, Phase-2 compatibility, and the complete DDT/MITM
# search are not certified.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

ID="hash-01-5"
SRC="hash-01/AFS-TrEDM/Implementations/Reference_Implementation/AFS-TrEDM-512"

CC="${CC:-cc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "SKIP $ID: C compiler '$CC' not found"
    exit 77
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "SKIP $ID: python3 not found"
    exit 77
fi

[ -f "$SRC/afs_lmds1600_s6.c" ] || { echo "FAIL $ID: missing $SRC/afs_lmds1600_s6.c"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/dump_l.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "afs_lmds1600_s6.h"

int main(int argc, char **argv) {
    FILE *fp = fopen(argv[1], "wb");
    if (!fp) return 1;
    for (unsigned r = 0; r < 6; r++) {
        for (unsigned col = 0; col < 1600; col++) {
            uint64_t A[25];
            memset(A, 0, sizeof(A));
            A[col / 64] = 1ULL << (col % 64);
            afs_lmds1600_s6(A, r);
            if (fwrite(A, sizeof(uint64_t), 25, fp) != 25) return 1;
        }
    }
    fclose(fp);
    return 0;
}
EOF

"$CC" -std=c99 -O2 -I"$SRC" "$tmp/dump_l.c" "$SRC/afs_lmds1600_s6.c" -o "$tmp/dump_l"
"$tmp/dump_l" "$tmp/L6.bin"

python3 -B - "$tmp/L6.bin" <<'PY'
import hashlib
import math
import random
import struct
import sys

data = open(sys.argv[1], "rb").read()
assert len(data) == 6 * 1600 * 200
L = []
off = 0
for _ in range(6):
    rows = [0] * 1600
    for col in range(1600):
        lanes = struct.unpack_from("<25Q", data, off)
        off += 200
        cbit = 1 << col
        for l in range(25):
            w = lanes[l]
            while w:
                lsb = w & -w
                rows[l * 64 + (lsb.bit_length() - 1)] |= cbit
                w ^= lsb
    L.append(rows)


def mat_inv(rows, n=1600):
    aug = [(rows[i], 1 << i) for i in range(n)]
    for col in range(n):
        mask = 1 << col
        piv = next((r for r in range(col, n) if aug[r][0] & mask), -1)
        assert piv != -1
        if piv != col:
            aug[col], aug[piv] = aug[piv], aug[col]
        p0, p1 = aug[col]
        for r in range(n):
            if r != col and (aug[r][0] & mask):
                aug[r] = (aug[r][0] ^ p0, aug[r][1] ^ p1)
    return [aug[i][1] for i in range(n)]


def mat_vec(rows, v_int):
    out = 0
    for i, r in enumerate(rows):
        if (r & v_int).bit_count() & 1:
            out |= 1 << i
    return out


def gf2_rank(row_ints):
    basis = {}
    for x in row_ints:
        while x:
            msb = x.bit_length() - 1
            if msb in basis:
                x ^= basis[msb]
            else:
                basis[msb] = x
                break
    return len(basis)


def gf2_nullspace(eq_rows, var_indices):
    pivots = {}
    for eq in eq_rows:
        c = 0
        for j, v in enumerate(var_indices):
            if (eq >> v) & 1:
                c |= 1 << j
        for pcol, prow in pivots.items():
            if (c >> pcol) & 1:
                c ^= prow
        if c:
            lsb = (c & -c).bit_length() - 1
            for pcol in list(pivots.keys()):
                if (pivots[pcol] >> lsb) & 1:
                    pivots[pcol] ^= c
            pivots[lsb] = c
    free_vars = [j for j in range(len(var_indices)) if j not in pivots]
    out = []
    for f in free_vars:
        vm = 1 << f
        for pcol, prow in pivots.items():
            if (prow >> f) & 1:
                vm |= 1 << pcol
        v1600 = 0
        for j, v in enumerate(var_indices):
            if (vm >> j) & 1:
                v1600 |= 1 << v
        out.append(v1600)
    return out


def lane_supp(rows, src_lanes):
    mask = 0
    for l in src_lanes:
        mask |= ((1 << 64) - 1) << (64 * l)
    return [dl for dl in range(25) if any(rows[dl * 64 + b] & mask for b in range(64))]


Linv = [mat_inv(L[r]) for r in range(6)]
print("[1] Extracted and inverted all 6 exact 1600x1600 matrices L_0..L_5 from unmodified afs_lmds1600_s6.c (all rank 1600)")

p = 1.0 - math.exp(-0.5)
log2_p = math.log2(p)

specs = [
    ("Variant 1 (g_6)", [20, 22], [13, 18], 13, 768, 6, 13, 15, 14, 704, 192, 768, 192, 352.0, 109.89),
    ("Variant 2 (h_6^-1(F_12))", [20, 23], [17, 18], 16, 576, 5, 14, 14, 14, 384, 256, 704, 192, 192.0, 109.33),
]

for (label, m1, m4, exp_w0, exp_u, exp_cap, exp_w2, exp_w3, exp_w5,
     exp_v, exp_din, exp_vrk, exp_def, exp_qgen, exp_g6) in specs:
    supp_a0 = lane_supp(Linv[0], m1)
    supp_a2 = lane_supp(L[1], m1)
    supp_b3 = lane_supp(Linv[3], m4)
    supp_b5 = lane_supp(L[4], m4)
    cap_act = [l for l in supp_a0 if l >= 16]
    u = (25 - len(supp_a0)) * 64

    inact_a3 = [l for l in range(25) if l not in supp_b3]
    vars_db2 = [l * 64 + b for l in supp_a2 for b in range(64)]
    eqs_da3 = [L[2][l * 64 + b] for l in inact_a3 for b in range(64)]
    din_basis = gf2_nullspace(eqs_da3, vars_db2)
    dout_basis = [mat_vec(L[2], v) for v in din_basis]

    s2_rks = [gf2_rank([(v >> (64 * l)) & ((1 << 64) - 1) for v in din_basis]) for l in supp_a2]
    s3_rks = [gf2_rank([(v >> (64 * l)) & ((1 << 64) - 1) for v in dout_basis]) for l in supp_b3]
    assert all(r == 64 for r in s2_rks) and all(r == 64 for r in s3_rks)

    # Select and emit one deterministic full-support vector.  Projection
    # rank 64 proves surjectivity, not that every nonzero vector has full
    # support; the random-sample count is therefore not used as a proof.
    rng = random.Random(20261229)
    selected = None
    for sample_idx in range(100):
        c = 0
        for bv in din_basis:
            if rng.getrandbits(1):
                c ^= bv
        if c == 0:
            c = din_basis[0]
        oc = mat_vec(L[2], c)
        s_in = [l for l in range(25) if (c >> (64 * l)) & ((1 << 64) - 1)]
        s_out = [l for l in range(25) if (oc >> (64 * l)) & ((1 << 64) - 1)]
        if len(s_in) == len(supp_a2) and len(s_out) == len(supp_b3):
            selected = (sample_idx, c, oc, s_in, s_out)
            break
    assert selected is not None
    sample_idx, c, oc, s_in, s_out = selected
    assert s_in == supp_a2 and s_out == supp_b3
    c_lanes = [(c >> (64 * l)) & ((1 << 64) - 1) for l in range(25)]
    oc_lanes = [(oc >> (64 * l)) & ((1 << 64) - 1) for l in range(25)]
    fingerprint = hashlib.sha256(
        struct.pack("<25Q", *c_lanes) + struct.pack("<25Q", *oc_lanes)
    ).hexdigest()
    print(f"[2] {label}: deterministic full-support Delta_B2 sample={sample_idx}, "
          f"sha256(Delta_B2||Delta_A3)={fingerprint}")
    print("    S2-output/L2-input lane differences: "
          + ", ".join(f"{l}=0x{c_lanes[l]:016x}" for l in supp_a2))
    print("    S3-input/L2-output lane differences (L2(Delta_B2)=Delta_A3): "
          + ", ".join(f"{l}=0x{oc_lanes[l]:016x}" for l in supp_b3))
    print("    fixed-vector Phase-2 boundary compatibility and the complete rebound search: NOT CERTIFIED")

    inact_b2 = [l for l in range(25) if l not in supp_a2]
    vars_ib2 = [l * 64 + b for l in inact_b2 for b in range(64)]
    sub_rows = []
    for l in supp_b3:
        for b in range(64):
            row = L[2][l * 64 + b]
            c = 0
            for j, v in enumerate(vars_ib2):
                if (row >> v) & 1:
                    c |= 1 << j
            sub_rows.append(c)
    vrk = gf2_rank(sub_rows)
    deficit = len(supp_b3) * 64 - vrk

    if "Variant 1" in label:
        v_eff = (25 - len(supp_b5)) * 64
    else:
        sum_vecs = []
        for l in supp_b5:
            for b in range(64):
                col_idx = l * 64 + b
                vcol = 0
                for ri in range(1600):
                    if (L[5][ri] >> col_idx) & 1:
                        vcol |= 1 << ri
                sum_vecs.append(vcol)
        for l in cap_act:
            for b in range(64):
                sum_vecs.append(1 << (l * 64 + b))
        v_eff = 1600 - gf2_rank(sum_vecs)

    qgen = max(min(u, v_eff) / 2.0, float(u + v_eff - 1600))
    t_a = 96.0 - len(supp_a2) * log2_p
    t_b = 96.0 - len(supp_b3) * log2_p
    lookups = (2 ** t_a) * ((1.0 - p ** len(supp_a2)) / (1.0 - p)) + (2 ** t_b) * ((1.0 - p ** len(supp_b3)) / (1.0 - p))
    g6_eq = math.log2(lookups) - math.log2(150.0)

    tf_g6 = math.log2(lookups) + 64.0 - math.log2(150.0)
    phase1_log2_calls = math.log2(28.0) + 64.0
    phase1_g6 = phase1_log2_calls - math.log2(150.0)
    assert (len(supp_a0), u, len(cap_act), len(supp_a2), len(supp_b3), len(supp_b5),
            v_eff, len(din_basis), vrk, deficit, qgen) == (
        exp_w0, exp_u, exp_cap, exp_w2, exp_w3, exp_w5,
        exp_v, exp_din, exp_vrk, exp_def, exp_qgen
    )
    assert abs(g6_eq - exp_g6) <= 0.02
    print(f"[3] {label}: u={u}, v={v_eff} (Q_gen=2^{qgen:.0f}), w_2={len(supp_a2)}, w_3={len(supp_b3)}, "
          f"dim(D_in)={len(din_basis)} (projection rank 64 on every active lane; full support is vector-specific), "
          f"val_rank={vrk} -> deficit={deficit} bits | conditional heuristic formula: "
          f"2^{math.log2(lookups):.6f} lookups (2^{g6_eq:.6f} g_6-equiv, "
          f"2^{tf_g6:.6f} table-free), M=2^96; Phase-1 28*2^64 calls="
          f"2^{phase1_log2_calls:.6f}=2^{phase1_g6:.6f} g_6-equiv; "
          "Phase-2 compatibility and DDT/MITM search NOT CERTIFIED")
PY

echo "LEAD $ID AFS-TrEDM-512 REBOUND LBD LINEAR SUBSPACES VERIFIED; CONDITIONAL HEURISTIC FORMULAS EVALUATED (2^109.885345 / 2^109.332002 g_6-equiv, ~2^173.885345 / ~2^173.332002 table-free; fixed-vector Phase-2 compatibility and DDT/MITM search not certified)"
exit 0
