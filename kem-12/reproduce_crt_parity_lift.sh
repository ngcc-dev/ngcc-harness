#!/bin/sh
# kem-12-7: CTL's mod-2 CRT parity lift in ctl_decrypt_{257,769,3329} uses
# bitwise `&` instead of `+` (without parenthesizing the offset), evaluating
# the wrong-parity adjustment to 0 (x > 0) or 514/1026/4610 (x <= 0) instead
# of -q / +q. This halves the c' decoding radius from (-q, q] to [-(q-1)/2,
# (q-1)/2] in CTL-257-512 and CTL-769-1024 (Reference, Optimized, and byte-
# identical 中文资料 copies), collapsing honest DFR to ~2^-29.6 and ~2^-30.0
# on shipped keys (and 2^-44.50 / 2^-72.09 even under Table 1's idealized
# sigma_f). CTL-3329-2048 bypasses the faulty lift in normal execution via
# ctl_decrypt_3329_exact (while its OOM NTT fallback fails even when patched).
# Needs gcc, python3, AVX2, GMP and libquadmath; takes ~15 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-12-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

REF="kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Reference_Implementation/crypto_kem/Implementations"
OPT="kem-12/Implementations and Test_Vectors/KEM-CTL-x86-Optimized_Implementation/crypto_kem/Implementations"
CN_REF="kem-12/中文资料/密钥封装-CTL-x86-参考实现版/算法源代码/Implementations"
CN_OPT="kem-12/中文资料/密钥封装-CTL-x86-优化实现版/算法源代码/Implementations"

# 1. Source verification across Reference, Optimized, and 中文资料 copies
check_lift() {
    f=$1 q=$2 expect_line=$3
    [ -f "$f" ] || bad "$f missing"
    tr -d '\r' <"$f" | awk -v q="$q" -v el="$expect_line" '
        NR == el     && $0 ~ ("x \\+= -\\(uint32_t\\)\\(\\(x \\^ cp2\\) & 1u\\)") { ok1 = 1 }
        NR == el + 1 && $0 ~ ("& -\\(uint32_t\\)" q "$") { ok2 = 1 }
        NR == el + 2 && $0 ~ ("& \\(\\(\\(x - 1\\) >> 16\\) & \\(2 \\* " q "\\)\\);$") { ok3 = 1 }
        END { exit (ok1 && ok2 && ok3) ? 0 : 1 }
    ' || bad "$f:$expect_line faulty lift lines not found"
}

check_lift "$REF/CTL-257-512/kem257.c" 257 333
check_lift "$OPT/CTL-257-512/kem257.c" 257 345
check_lift "$REF/CTL-769-1024/kem769.c" 769 354
check_lift "$OPT/CTL-769-1024/kem769.c" 769 366
check_lift "$REF/CTL-3329-2048/kem3329.c" 3329 739
check_lift "$OPT/CTL-3329-2048/kem3329.c" 3329 897

tr -d '\r' <"$REF/CTL-3329-2048/kem3329.c" | awk 'NR==514 && /if \(ctl_decrypt_3329_exact\(/{ok=1} END{exit ok?0:1}' ||
    bad "Ref kem3329.c:514 ctl_decrypt_3329_exact bypass missing"
tr -d '\r' <"$OPT/CTL-3329-2048/kem3329.c" | awk 'NR==672 && /if \(ctl_decrypt_3329_exact\(/{ok=1} END{exit ok?0:1}' ||
    bad "Opt kem3329.c:672 ctl_decrypt_3329_exact bypass missing"

cn_note=""
if [ -d "$CN_REF" ] && [ -d "$CN_OPT" ]; then
    for pair in "CTL-257-512:kem257.c" "CTL-769-1024:kem769.c" "CTL-3329-2048:kem3329.c"; do
        s=${pair%:*} fn=${pair#*:}
        cmp -s "$REF/$s/$fn" "$CN_REF/$s/$fn" || bad "中文资料 Ref $s/$fn differs"
        cmp -s "$OPT/$s/$fn" "$CN_OPT/$s/$fn" || bad "中文资料 Opt $s/$fn differs"
    done
    cn_note=" (and byte-identical 中文资料 copies)"
fi
echo "source: verified faulty '&' lift at kem257.c:333-335/:345-347, kem769.c:354-356/:366-368, kem3329.c:739-741/:897-899, and ctl_decrypt_3329_exact bypass at :514/:672$cn_note"

# 2. Algebraic delta & Table 1 idealized sigma_f DFR verification
PYTHONDONTWRITEBYTECODE=1 python3 -B - <<'PY' || bad "algebraic/Table-1 check failed"
import math

expected_nonpos = {257: 514, 769: 1026, 3329: 4610}
for q, exp_add in expected_nonpos.items():
    half = (q - 1) // 2
    for x in range(-half, half + 1):
        u = x & 0xFFFFFFFF
        for cp2 in (0, 1):
            wrong = (u ^ cp2) & 1
            m1 = (-wrong) & 0xFFFFFFFF
            m2 = (-q) & 0xFFFFFFFF
            m3 = (((u - 1) & 0xFFFFFFFF) >> 16) & (2 * q)
            bug_add = m1 & m2 & m3
            fix_add = m1 & ((m2 + m3) & 0xFFFFFFFF)
            if not wrong:
                assert bug_add == 0 and fix_add == 0
            elif x > 0:
                assert bug_add == 0 and fix_add == ((-q) & 0xFFFFFFFF)
            else:
                assert bug_add == exp_add and fix_add == q

# Table 1 idealized Gaussian sigma_f (Fig. 2 / §6.3) with halved threshold (q-1)/2
for name, n, k, q, sf, exp_log2 in [
    ("CTL-257-512", 512, 2, 257, 0.48, -44.50),
    ("CTL-769-1024", 1024, 4, 769, 0.47, -72.09),
]:
    g2 = (k * k - 1) / 3.0
    std_cp = math.sqrt(n * sf * sf * (g2 + 1.0))
    half = (q - 1) // 2
    p_ideal_bug = n * math.erfc(half / (math.sqrt(2.0) * std_cp))
    p_ideal_fix = 2 * n * math.erfc(q / (math.sqrt(2.0) * std_cp))
    l2_bug = math.log2(p_ideal_bug)
    l2_fix = math.log2(p_ideal_fix)
    assert abs(l2_bug - exp_log2) < 0.02, f"{name}: got {l2_bug:.2f}"
    assert l2_bug > -80.0, f"{name}: idealized buggy DFR not > 2^-80"
    print(f"algebra/table1 {name}: delta(x>0)=0 delta(x<=0)={expected_nonpos[q]}; Table-1 sigma_f={sf} DFR=2^{l2_bug:.2f} (>2^-80) vs Table-1 2^{l2_fix:.2f}")
print(f"algebra CTL-3329-2048: delta(x>0)=0 delta(x<=0)=4610 (bypassed normally by ctl_decrypt_3329_exact)")
PY

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

printf '#include <gmp.h>\n#include <quadmath.h>\nint main(void){mpz_t a; mpz_init(a); return 0;}\n' >"$tmp/t.c"
gcc "$tmp/t.c" -o "$tmp/t" -lquadmath -lgmp >/dev/null 2>&1 || { echo "SKIP $ID: GMP or libquadmath unavailable"; exit 77; }

# 3. Write C driver (boundary sweep + exact 1D integer convolution DP + 3329 OOM check)
cat <<'EOF' >"$tmp/drv.c"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ctl.h"
#include "inner.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

#ifdef WRAP_OOM
static int g_fail_malloc = 0;
void *__real_malloc(size_t sz);
void *__wrap_malloc(size_t sz)
{
    if (g_fail_malloc) {
        return NULL;
    }
    return __real_malloc(sz);
}
#endif

#if QVAL == 257
#define SK_T ctl_257_512_private_key
#define KG ctl_257_512_keygen
#define TMPN CTL_257_512_TMP_KEYGEN
#define ENC ctl_encrypt_257
#define DEC ctl_decrypt_257
#define CT_T int8_t
#define N 512
#define LOGN 9
#define KVAL 2
#define HALF 128
#elif QVAL == 769
#define SK_T ctl_769_1024_private_key
#define KG ctl_769_1024_keygen
#define TMPN CTL_769_1024_TMP_KEYGEN
#define ENC ctl_encrypt_769
#define DEC ctl_decrypt_769
#define CT_T int8_t
#define N 1024
#define LOGN 10
#define KVAL 4
#define HALF 384
#elif QVAL == 3329
#define SK_T ctl_3329_2048_private_key
#define KG ctl_3329_2048_keygen
#define TMPN CTL_3329_2048_TMP_KEYGEN
#define ENC ctl_encrypt_3329
#define DEC ctl_decrypt_3329
#define CT_T int16_t
#define N 2048
#define LOGN 11
#define KVAL 8
#define HALF 1664
#endif

static void init_seed(unsigned char tag)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) {
        seed[i] = (unsigned char)(tag + i);
    }
    init_random_number(&drng_algorithm, seed, 48);
}

static void compute_exact_cp_range(const SK_T *sk, const uint8_t *sbuf, const CT_T *c,
                                   int *out_min, int *out_max)
{
    int32_t hs[N];
    int32_t e2[N], s2[N];
    memset(hs, 0, sizeof hs);
    for (int i = 0; i < N; i++) {
        int si = (sbuf[i >> 3] >> (i & 7)) & 1;
        s2[i] = 2 * si - 1;
        if (!si) {
            continue;
        }
        int j = 0;
        for (; i + j < N; j++) {
            hs[i + j] += sk->h[j];
        }
        for (; j < N; j++) {
            hs[i + j - N] -= sk->h[j];
        }
    }
    for (int i = 0; i < N; i++) {
        int32_t y = hs[i] % QVAL;
        if (y < 0) {
            y += QVAL;
        }
        if (y > HALF) {
            y -= QVAL;
        }
        int32_t e = KVAL * (int32_t)c[i] - y;
        e2[i] = 2 * e - 1;
    }
    int mn = 1000000, mx = -1000000;
    for (int u = 0; u < N; u++) {
        int32_t acc = 0;
        for (int j = 0; j <= u; j++) {
            acc += (int32_t)sk->f[j] * e2[u - j] + (int32_t)sk->g[j] * s2[u - j];
        }
        for (int j = u + 1; j < N; j++) {
            acc -= (int32_t)sk->f[j] * e2[u - j + N] + (int32_t)sk->g[j] * s2[u - j + N];
        }
        if (acc < mn) {
            mn = acc;
        }
        if (acc > mx) {
            mx = acc;
        }
    }
    *out_min = mn;
    *out_max = mx;
}

#if QVAL != 3329
static void exact_dp_key(const int8_t *f, const int8_t *g, double *out_bug_n, double *out_fix_n)
{
    int sum_f = 0, sum_g = 0;
    for (int i = 0; i < N; i++) {
        sum_f += abs((int)f[i]);
        sum_g += abs((int)g[i]);
    }
    int max_s = (KVAL - 1) * sum_f + sum_g;
    int len = 2 * max_s + 1;
    double *cur = calloc((size_t)len, sizeof(double));
    double *nxt = calloc((size_t)len, sizeof(double));
    if (!cur || !nxt) {
        exit(2);
    }
    cur[max_s] = 1.0;
    int lo = max_s, hi = max_s;
    double invk = 1.0 / (double)KVAL;

    for (int j = 0; j < N; j++) {
        int ax = abs((int)f[j]);
        if (ax == 0) {
            continue;
        }
        int step = (KVAL - 1) * ax;
        int nlo = lo - step, nhi = hi + step;
        memset(nxt + nlo, 0, (size_t)(nhi - nlo + 1) * sizeof(double));
        for (int v = -(KVAL - 1); v <= (KVAL - 1); v += 2) {
            int sh = v * ax;
            for (int i = lo; i <= hi; i++) {
                nxt[i + sh] += cur[i] * invk;
            }
        }
        double *t = cur;
        cur = nxt;
        nxt = t;
        lo = nlo;
        hi = nhi;
    }
    for (int j = 0; j < N; j++) {
        int ax = abs((int)g[j]);
        if (ax == 0) {
            continue;
        }
        int nlo = lo - ax, nhi = hi + ax;
        memset(nxt + nlo, 0, (size_t)(nhi - nlo + 1) * sizeof(double));
        for (int i = lo; i <= hi; i++) {
            double h = cur[i] * 0.5;
            nxt[i - ax] += h;
            nxt[i + ax] += h;
        }
        double *t = cur;
        cur = nxt;
        nxt = t;
        lo = nlo;
        hi = nhi;
    }
    double p_bug_1 = 0.0, p_fix_1 = 0.0;
    for (int i = lo; i <= hi; i++) {
        int v = i - max_s;
        if (v < -HALF || v > HALF) {
            p_bug_1 += cur[i];
        }
        if (v <= -QVAL || v > QVAL) {
            p_fix_1 += cur[i];
        }
    }
    *out_bug_n = -expm1((double)N * log1p(-p_bug_1));
    *out_fix_n = (double)N * p_fix_1;
    free(cur);
    free(nxt);
}
#endif

int main(int argc, char **argv)
{
    int do_dp = (argc > 1 && strcmp(argv[1], "dp") == 0);
    int do_oom = (argc > 1 && strcmp(argv[1], "oom") == 0);
    init_seed(0x21);

    uint8_t *tmp = malloc(TMPN + 64);
    uint8_t *tmp_a = (uint8_t *)(((uintptr_t)tmp + 31u) & ~(uintptr_t)31u);
    SK_T sk;
    if (KG(&sk, tmp_a, TMPN) != 0) {
        return 2;
    }

    if (do_oom) {
#if QVAL == 3329 && defined(WRAP_OOM)
        int ok_cnt = 0, tot = 20;
        uint32_t rng = 0x55AA1234u;
        for (int t = 0; t < tot; t++) {
            uint8_t sbuf[N / 8], sout[N / 8];
            for (int i = 0; i < N / 8; i++) {
                rng = rng * 1664525u + 1013904223u;
                sbuf[i] = (uint8_t)(rng >> 24);
            }
            CT_T c[N];
            if (!ENC(c, sbuf, sk.h, LOGN, (uint32_t *)tmp_a)) {
                t--;
                continue;
            }
            g_fail_malloc = 1;
            DEC(sout, c, sk.f, sk.g, sk.F, sk.G, sk.w, LOGN, (uint32_t *)tmp_a);
            g_fail_malloc = 0;
            if (memcmp(sbuf, sout, sizeof sbuf) == 0) {
                ok_cnt++;
            }
        }
        printf("OOM3329: ok=%d tot=%d\n", ok_cnt, tot);
        free(tmp);
        return 0;
#else
        free(tmp);
        return 2;
#endif
    }

    int trials = (QVAL == 3329) ? 60 : 200;
    int in_tot = 0, in_ok = 0, out_tot = 0, out_ok = 0;
    int min_out = 999999, max_out = 0;
    uint32_t rng = 0x12345678u;

    for (int t = 0; t < trials; t++) {
        uint8_t sbuf[N / 8], sout[N / 8];
        memset(sbuf, 0, sizeof sbuf);
        double p_align = (QVAL == 3329) ? ((t < 30) ? 0.0 : 1.0) : ((double)t / (double)trials);
        for (int j = 0; j < N; j++) {
            int gcoeff = (j == 0) ? (int)sk.g[0] : -(int)sk.g[N - j];
            rng = rng * 1664525u + 1013904223u;
            double u = (double)(rng >> 8) / 16777216.0;
            int bit;
            if (gcoeff != 0 && u < p_align) {
                bit = (gcoeff > 0) ? 1 : 0;
            } else {
                rng = rng * 1664525u + 1013904223u;
                bit = (int)((rng >> 31) & 1);
            }
            if (bit) {
                sbuf[j >> 3] |= (uint8_t)(1u << (j & 7));
            }
        }
        CT_T c[N];
        if (!ENC(c, sbuf, sk.h, LOGN, (uint32_t *)tmp_a)) {
            continue;
        }
#if QVAL == 3329
        /* For CTL-3329-2048 t >= 30, nudge a few c[j] by +/-1 aligned with f so
         * max |c'| lands cleanly in (1664, 3000] while c'' stays tiny. */
        if (t >= 30) {
            int bumps = 0;
            int target_bumps = 8 + (t - 30) / 3;
            for (int j = 0; j < N && bumps < target_bumps; j++) {
                int fcoeff = (j == 0) ? (int)sk.f[0] : -(int)sk.f[N - j];
                if (fcoeff >= 2 || fcoeff <= -2) {
                    c[j] = (int16_t)(c[j] + (fcoeff > 0 ? 1 : -1));
                    bumps++;
                }
            }
        }
#endif
        int cmin = 0, cmax = 0;
        compute_exact_cp_range(&sk, sbuf, c, &cmin, &cmax);
        int absmax = (-cmin > cmax) ? -cmin : cmax;
        DEC(sout, c, sk.f, sk.g, sk.F, sk.G, sk.w, LOGN, (uint32_t *)tmp_a);
        int match = (memcmp(sbuf, sout, sizeof sbuf) == 0);
        if (absmax <= HALF) {
            in_tot++;
            in_ok += match;
        } else if (cmin > -QVAL && cmax <= QVAL) {
            out_tot++;
            out_ok += match;
            if (absmax < min_out) {
                min_out = absmax;
            }
            if (absmax > max_out) {
                max_out = absmax;
            }
        }
    }
    printf("SWEEP Q=%d: in=%d/%d out=%d/%d out_range=%d..%d\n",
           QVAL, in_ok, in_tot, out_ok, out_tot, min_out, max_out);

#if QVAL != 3329
    if (do_dp) {
        int nkeys = 20;
        double sum_bug = 0.0, worst_bug = 0.0, sum_fix = 0.0;
        init_seed(0x61);
        for (int k = 0; k < nkeys; k++) {
            if (KG(&sk, tmp_a, TMPN) != 0) {
                return 2;
            }
            double pb = 0.0, pf = 0.0;
            exact_dp_key(sk.f, sk.g, &pb, &pf);
            sum_bug += pb;
            if (pb > worst_bug) {
                worst_bug = pb;
            }
            sum_fix += pf;
        }
        double mean_bug = sum_bug / (double)nkeys;
        double mean_fix = sum_fix / (double)nkeys;
        printf("DP Q=%d keys=%d: mean_bug_log2=%.2f worst_bug_log2=%.2f mean_fix_log2=%.2f\n",
               QVAL, nkeys, log2(mean_bug), log2(worst_bug), log2(mean_fix));
    }
#else
    (void)do_dp;
#endif
    free(tmp);
    return 0;
}
EOF

# 4. Prepare patched kem257.c / kem769.c / kem3329.c copies inside $tmp
patch_kem() {
    src=$1 dst=$2 q=$3
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$src" "$dst" "$q" <<'PY' || bad "patch $src failed"
import sys
src, dst, q = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(src, "r", encoding="utf-8", newline="").read()
old_crlf = f"& -(uint32_t){q}\r\n\t\t\t& (((x - 1) >> 16) & (2 * {q}));"
old_lf = f"& -(uint32_t){q}\n\t\t\t& (((x - 1) >> 16) & (2 * {q}));"
new = f"& (-(uint32_t){q} + (((x - 1) >> 16) & (2 * {q})));"
if old_crlf in s:
    out = s.replace(old_crlf, new, 1)
elif old_lf in s:
    out = s.replace(old_lf, new, 1)
else:
    raise SystemExit("pattern not found")
assert out != s
open(dst, "w", encoding="utf-8", newline="").write(out)
PY
}

patch_kem "$REF/CTL-257-512/kem257.c" "$tmp/ref_kem257_fix.c" 257
patch_kem "$OPT/CTL-257-512/kem257.c" "$tmp/opt_kem257_fix.c" 257
patch_kem "$REF/CTL-769-1024/kem769.c" "$tmp/ref_kem769_fix.c" 769
patch_kem "$OPT/CTL-769-1024/kem769.c" "$tmp/opt_kem769_fix.c" 769
patch_kem "$REF/CTL-3329-2048/kem3329.c" "$tmp/ref_kem3329_fix.c" 3329

# 5. Build all targets in parallel inside $tmp
COMMON_SRCS="codec.c fft.c fnr.c ntru_utils.c ng_fxp.c ng_mp31.c ng_ntru.c ng_poly.c ng_zint31.c sha3.c modqp.c prng.c auxfunc.c drng.c ntru_solver.c keygen.c"
REF_FLAGS="-D_GNU_SOURCE -std=c99 -O2 -w -DNTRUGEN_PREFIX=ctlng -I."
OPT_FLAGS="-D_GNU_SOURCE -O3 -march=x86-64 -mavx2 -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1 -DNTRUGEN_PREFIX=ctlng -I."

build_pair() {
    dir=$1 q=$2 api_c=$3 kem_c=$4 fix_c=$5 flags=$6 extra_src=$7 tag=$8
    mkdir -p "$tmp/obj_$tag"
    (
        cd "$dir" || exit 1
        # Compile common objects once, then link bug + fix binaries
        objs=""
        for f in $api_c $COMMON_SRCS $extra_src; do
            case "$f" in
                "$kem_c") continue ;;
            esac
            o="$tmp/obj_$tag/$(basename "$f").o"
            # shellcheck disable=SC2086
            gcc $flags -c "$f" -o "$o" || exit 1
            objs="$objs $o"
        done
        for other in kem257.c kem769.c kem3329.c; do
            [ "$other" = "$kem_c" ] && continue
            o="$tmp/obj_$tag/$other.o"
            # shellcheck disable=SC2086
            gcc $flags -c "$other" -o "$o" || exit 1
            objs="$objs $o"
        done
        # shellcheck disable=SC2086
        gcc $flags -DQVAL="$q" -c "$tmp/drv.c" -o "$tmp/obj_$tag/drv.o" || exit 1
        # shellcheck disable=SC2086
        gcc $flags -c "$kem_c" -o "$tmp/obj_$tag/kem_bug.o" || exit 1
        # shellcheck disable=SC2086
        gcc $flags -c "$fix_c" -o "$tmp/obj_$tag/kem_fix.o" || exit 1
        # shellcheck disable=SC2086
        gcc $flags -o "$tmp/${tag}_bug" "$tmp/obj_$tag/drv.o" "$tmp/obj_$tag/kem_bug.o" $objs -lquadmath -lgmp -lm || exit 1
        # shellcheck disable=SC2086
        gcc $flags -o "$tmp/${tag}_fix" "$tmp/obj_$tag/drv.o" "$tmp/obj_$tag/kem_fix.o" $objs -lquadmath -lgmp -lm || exit 1
    ) >"$tmp/cc_$tag.log" 2>&1
}

build_pair "$REF/CTL-257-512" 257 api_257_512.c kem257.c "$tmp/ref_kem257_fix.c" "$REF_FLAGS" "" ref257 &
build_pair "$OPT/CTL-257-512" 257 api_257_512.c kem257.c "$tmp/opt_kem257_fix.c" "$OPT_FLAGS" "modq_asm.S" opt257 &
build_pair "$REF/CTL-769-1024" 769 api_769_1024.c kem769.c "$tmp/ref_kem769_fix.c" "$REF_FLAGS" "" ref769 &
build_pair "$OPT/CTL-769-1024" 769 api_769_1024.c kem769.c "$tmp/opt_kem769_fix.c" "$OPT_FLAGS" "modq_asm.S" opt769 &
build_pair "$REF/CTL-3329-2048" 3329 api_3329_2048.c kem3329.c "$tmp/ref_kem3329_fix.c" "$REF_FLAGS -DWRAP_OOM -Wl,--wrap=malloc" "" ref3329 &
wait

for tag in ref257 opt257 ref769 opt769 ref3329; do
    [ -x "$tmp/${tag}_bug" ] && [ -x "$tmp/${tag}_fix" ] || { cat "$tmp/cc_$tag.log"; bad "$tag build failed"; }
done

# 6. Run boundary sweeps, exact 1D convolution DP, and CTL-3329-2048 OOM fallback check in parallel
: >"$tmp/run.out"
for item in "ref257:dp" "opt257:" "ref769:dp" "opt769:" "ref3329:"; do
    tag=${item%:*} arg=${item#*:}
    (
        if [ -n "$arg" ]; then
            "$tmp/${tag}_bug" "$arg" >"$tmp/r_${tag}_bug" 2>&1 || exit 1
        else
            "$tmp/${tag}_bug" >"$tmp/r_${tag}_bug" 2>&1 || exit 1
        fi
    ) &
    ("$tmp/${tag}_fix" >"$tmp/r_${tag}_fix" 2>&1 || exit 1) &
done
("$tmp/ref3329_bug" oom >"$tmp/r_oom_bug" 2>&1 || exit 1) &
("$tmp/ref3329_fix" oom >"$tmp/r_oom_fix" 2>&1 || exit 1) &
wait

for tag in ref257 opt257 ref769 opt769 ref3329; do
    [ -s "$tmp/r_${tag}_bug" ] || bad "${tag}_bug run failed"
    [ -s "$tmp/r_${tag}_fix" ] || bad "${tag}_fix run failed"
    sed "s/^/${tag}_bug: /" "$tmp/r_${tag}_bug" | tee -a "$tmp/run.out"
    sed "s/^/${tag}_fix: /" "$tmp/r_${tag}_fix" | tee -a "$tmp/run.out"
done
[ -s "$tmp/r_oom_bug" ] || bad "ref3329_bug oom failed"
[ -s "$tmp/r_oom_fix" ] || bad "ref3329_fix oom failed"
sed "s/^/ref3329_bug: /" "$tmp/r_oom_bug" | tee -a "$tmp/run.out"
sed "s/^/ref3329_fix: /" "$tmp/r_oom_fix" | tee -a "$tmp/run.out"

# 7. Validate all assertions strictly
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/run.out" <<'PY' || bad "runtime assertions failed"
import re, sys

text = open(sys.argv[1]).read()
sweeps = {}
dps = {}
ooms = {}
for line in text.splitlines():
    m = re.match(r"^(\w+): SWEEP Q=(\d+): in=(\d+)/(\d+) out=(\d+)/(\d+)", line)
    if m:
        sweeps[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
    m = re.match(r"^(\w+): DP Q=(\d+) keys=(\d+): mean_bug_log2=([-\d.]+) worst_bug_log2=([-\d.]+) mean_fix_log2=([-\d.]+)", line)
    if m:
        dps[int(m.group(2))] = (float(m.group(4)), float(m.group(5)), float(m.group(6)))
    m = re.match(r"^(\w+): OOM3329: ok=(\d+) tot=(\d+)", line)
    if m:
        ooms[m.group(1)] = (int(m.group(2)), int(m.group(3)))

for tag in ("ref257", "opt257", "ref769", "opt769"):
    q, iok, itot, ook, otot = sweeps[f"{tag}_bug"]
    assert itot >= 30 and iok == itot, f"{tag}_bug in={iok}/{itot}"
    assert otot >= 20 and ook == 0, f"{tag}_bug out={ook}/{otot} expected 0"
    q2, iok2, itot2, ook2, otot2 = sweeps[f"{tag}_fix"]
    assert itot2 >= 30 and iok2 == itot2, f"{tag}_fix in={iok2}/{itot2}"
    assert otot2 >= 20 and ook2 == otot2, f"{tag}_fix out={ook2}/{otot2} expected 100%"

# CTL-3329-2048 bypasses the faulty lift via ctl_decrypt_3329_exact
q, iok, itot, ook, otot = sweeps["ref3329_bug"]
assert itot >= 20 and iok == itot, f"ref3329_bug in={iok}/{itot}"
assert otot >= 20 and ook == otot, f"ref3329_bug out={ook}/{otot} expected 100% via exact"
# OOM NTT fallback fails 0/20 both unmodified and patched
assert ooms["ref3329_bug"] == (0, 20), f"ref3329_bug oom={ooms['ref3329_bug']}"
assert ooms["ref3329_fix"] == (0, 20), f"ref3329_fix oom={ooms['ref3329_fix']}"

# Exact 1D integer convolution DP on real shipped keys
for q in (257, 769):
    mb, wb, mf = dps[q]
    assert mb > -35.0, f"Q={q} mean_bug 2^{mb:.2f} not > 2^-35"
    assert mf < -130.0, f"Q={q} mean_fix 2^{mf:.2f} not < 2^-130"
PY

echo "ATTACK $ID CTL CRT parity lift PROOF GAP CONFIRMED: bitwise '&' halves c' radius (0% pass in ((q-1)/2, q] unmodified vs 100% patched on Ref+Opt CTL-257-512 & CTL-769-1024; exact-DP DFR > 2^-35 vs < 2^-130 patched, Table-1 idealized 2^-44.50 / 2^-72.09; CTL-3329-2048 bypasses via ctl_decrypt_3329_exact while OOM NTT fallback fails 0/20 both ways)"
exit 0
