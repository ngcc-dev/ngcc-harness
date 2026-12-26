#!/bin/sh
# sign-06-13 standalone witness:
# In COMPASS-SIG-384 and COMPASS-SIG-512 (all 4 Ref and Opt trees), poly_uniform_eta()
# calls shake256_squeezeblocks(buf, 1, &state) twice per secret polynomial (11x per
# sig_keygen at 384, 14x at 512). The 2nd call invokes fill_squeeze(state, 272) ->
# candidate-owned realloc(state->squeeze_buf, 288) (symmetric-shake.c:21). When that
# fixed-size realloc fails, fill_squeeze returns -1 while leaving the 160-byte
# squeeze_buf intact at squeeze_pos = 136; shake256_squeeze (:206-207) ignores -1 and
# executes memcpy(out, state->squeeze_buf + 136, 136) — a 112-byte heap-buffer-overflow
# read — and sig_keygen returns 0 with a working key pair whose tail secret coefficients
# are sampled from out-of-bounds heap bytes.
#
# 1. Source audit across all 8 per-level Reference and Optimized trees.
# 2. Unsanitized shipped -O3 runs on all 4 COMPASS-SIG-384/512 Ref & Opt trees
#    (all-hits and single-shot realloc(non-NULL, 288) failures, zero auxfunc.c faults)
#    plus COMPASS-SIG-128 Ref negative control (0 hits).
# 3. Controlled out-of-bounds heap-paint dataflow test (0x00 / 0x55 / 0xAA past the
#    160-byte squeeze_buf) proving tail s1[490..511] coefficients are sampled directly
#    from OOB heap bytes while sig_keygen returns 0 with working keys.
# 4. AddressSanitizer confirmation of the 136-byte read (112 bytes OOB) at
#    symmetric-shake.c:207 on COMPASS-SIG-384 and COMPASS-SIG-512, with clean control.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-06-13"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: no python3"; exit 77; }

IMPL="$ROOT/sign-06/Implementations"
[ -d "$IMPL/Reference_Implementation" ] && [ -d "$IMPL/Optimized_Implementation" ] || {
    echo "NOT CONFIRMED $ID: Implementations missing under $ROOT/sign-06"; exit 1;
}

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/repro_sign06_13.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# ---------------------------------------------------------------------------
# Step 1: Source audit across all 8 per-level trees
# ---------------------------------------------------------------------------
python3 -B - "$IMPL" <<'PYEOF'
import pathlib, sys

impl = pathlib.Path(sys.argv[1])
count = 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in (128, 256, 384, 512):
        d = impl / fam / f"COMPASS-SIG-{lvl}"
        s = (d / "symmetric-shake.c").read_text(encoding="utf-8", errors="replace")
        assert "uint8_t *nb = realloc(state->squeeze_buf, want);" in s, f"{d}: missing realloc"
        assert "if (!nb) return -1;" in s, f"{d}: missing return -1"
        assert "fill_squeeze(state, state->squeeze_pos + outlen);\n  memcpy(out, state->squeeze_buf + state->squeeze_pos, outlen);" in s, f"{d}: missing ignored fill_squeeze"
        p = (d / "poly.c").read_text(encoding="utf-8", errors="replace")
        assert "shake256_squeezeblocks(buf, 1, &state);" in p, f"{d}: missing poly_uniform_eta squeezeblocks"
        count += 1
assert count == 8
print("source: verified ignored fill_squeeze() == -1 and 2nd-call realloc(non-NULL, 288) path in all 8 Ref/Opt trees")
PYEOF

# ---------------------------------------------------------------------------
# Step 2: Unsanitized unmodified-heap test (all-hits and single-shot)
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/unmod_heap.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "packing.h"
#include "params.h"

DRNG_ctx drng_algorithm;

extern void* __real_realloc(void* ptr, size_t sz);
static int g_mode = 0; /* 0=off, 1=fail all (ptr!=NULL && sz==288), 2=fail 1st only */
static int g_hits = 0;

void* __wrap_realloc(void* ptr, size_t sz) {
    if (g_mode != 0 && ptr != NULL && sz == 288) {
        g_hits++;
        if (g_mode == 1 || g_hits == 1) {
            return NULL;
        }
    }
    return __real_realloc(ptr, sz);
}

static void reseed(void) {
    unsigned char seed[55];
    for (int i = 0; i < 55; ++i) seed[i] = (unsigned char)(i * 5 + 7);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
}

int main(void) {
    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    unsigned char *pk_ok = malloc(pklen), *sk_ok = malloc(sklen);
    unsigned char *pk_f = malloc(pklen), *sk_f = malloc(sklen);
    unsigned char *pk_s = malloc(pklen), *sk_s = malloc(sklen);
    unsigned char *sig_ok = malloc(snlen), *sig_f = malloc(snlen), *sig_s = malloc(snlen);
    unsigned char msg[] = "compass fill_squeeze oob test message";

    /* Control: honest keygen */
    g_mode = 0; g_hits = 0;
    reseed();
    unsigned long long pl = pklen, sl = sklen, snl = snlen;
    int rc_ok = sig_keygen(pk_ok, &pl, sk_ok, &sl);
    int s_ok = sig_sign(sk_ok, sklen, msg, sizeof(msg) - 1, sig_ok, &snl);
    int v_ok = sig_verify(pk_ok, pklen, sig_ok, snl, msg, sizeof(msg) - 1);

    /* Fault all 2nd-call realloc(non-NULL, 288) during keygen */
    g_mode = 1; g_hits = 0;
    reseed();
    pl = pklen; sl = sklen;
    int rc_f = sig_keygen(pk_f, &pl, sk_f, &sl);
    int hits_all = g_hits;
    g_mode = 0;
    unsigned long long snl_f = snlen;
    int s_f = sig_sign(sk_f, sklen, msg, sizeof(msg) - 1, sig_f, &snl_f);
    int v_f = sig_verify(pk_f, pklen, sig_f, snl_f, msg, sizeof(msg) - 1);
    int x_v = sig_verify(pk_ok, pklen, sig_f, snl_f, msg, sizeof(msg) - 1);

    /* Fault single-shot (1st hit only) */
    g_mode = 2; g_hits = 0;
    reseed();
    pl = pklen; sl = sklen;
    int rc_s = sig_keygen(pk_s, &pl, sk_s, &sl);
    int hits_single = g_hits;
    g_mode = 0;
    unsigned long long snl_s = snlen;
    int s_s = sig_sign(sk_s, sklen, msg, sizeof(msg) - 1, sig_s, &snl_s);
    int v_s = sig_verify(pk_s, pklen, sig_s, snl_s, msg, sizeof(msg) - 1);

    /* Unpack s1 and s2 to count coefficient differences */
    uint8_t rho1[SEEDBYTES], tr1[TRBYTES], key1[SEEDBYTES];
    uint8_t rho2[SEEDBYTES], tr2[TRBYTES], key2[SEEDBYTES];
    polyvecl s1_ok, s1_f;
    polyveck s2_ok, s2_f, t0_ok, t0_f;
    unpack_sk(rho1, tr1, key1, &s1_ok, &s2_ok, &t0_ok, sk_ok);
    unpack_sk(rho2, tr2, key2, &s1_f, &s2_f, &t0_f, sk_f);

    int s1_diffs = 0, s2_diffs = 0, first_diff = -1;
    for (int i = 0; i < L; ++i)
        for (int j = 0; j < N; ++j)
            if (s1_ok.vec[i].coeffs[j] != s1_f.vec[i].coeffs[j]) {
                s1_diffs++;
                if (i == 0 && first_diff < 0) first_diff = j;
            }
    for (int i = 0; i < K; ++i)
        for (int j = 0; j < N; ++j)
            if (s2_ok.vec[i].coeffs[j] != s2_f.vec[i].coeffs[j])
                s2_diffs++;

    int pk_same = (memcmp(pk_ok, pk_f, pklen) == 0);
    int sk_same = (memcmp(sk_ok, sk_f, sklen) == 0);
    int single_pk_diff = (memcmp(pk_ok, pk_s, pklen) != 0);

    printf("ctrl=(kg=%d,s=%d,v=%d) all_fault=(kg=%d,hits=%d,pk_same=%d,sk_same=%d,s=%d,v=%d,xver=%d,s1_diffs=%d,s2_diffs=%d,first_s1_0=%d) single=(kg=%d,hits=%d,pk_diff=%d,s=%d,v=%d)\n",
           rc_ok, s_ok, v_ok, rc_f, hits_all, pk_same, sk_same, s_f, v_f, x_v,
           s1_diffs, s2_diffs, first_diff, rc_s, hits_single, single_pk_diff, s_s, v_s);

    free(pk_ok); free(sk_ok); free(pk_f); free(sk_f); free(pk_s); free(sk_s);
    free(sig_ok); free(sig_f); free(sig_s);

    if (rc_ok != 0 || s_ok != 0 || v_ok != 0) return 1;
#if COMPASS_SIG_MODE == 128
    if (hits_all != 0 || !pk_same || !sk_same) return 1;
#elif COMPASS_SIG_MODE == 384
    if (rc_f != 0 || hits_all != 11 || pk_same || sk_same || s_f != 0 || v_f != 0 || x_v != -1 || s1_diffs == 0 || s2_diffs == 0) return 1;
    if (rc_s != 0 || !single_pk_diff || s_s != 0 || v_s != 0) return 1;
#elif COMPASS_SIG_MODE == 512
    if (rc_f != 0 || hits_all != 14 || pk_same || sk_same || s_f != 0 || v_f != 0 || x_v != -1 || s1_diffs == 0 || s2_diffs == 0) return 1;
    if (rc_s != 0 || !single_pk_diff || s_s != 0 || v_s != 0) return 1;
#endif
    return 0;
}
CEOF

# ---------------------------------------------------------------------------
# Step 3: Controlled OOB heap-paint dataflow driver
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/paint_oob.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "packing.h"
#include "params.h"

DRNG_ctx drng_algorithm;

extern void* __real_realloc(void* ptr, size_t sz);
static int g_fail288 = 0;
static uint8_t g_paint = 0x00;

void* __wrap_realloc(void* ptr, size_t sz) {
    if (g_fail288 && ptr == NULL && sz == 160) {
        /* Over-allocate safely so painting [160..319] tests deterministic OOB read without UB crash */
        uint8_t* p = __real_realloc(NULL, 320);
        if (p) memset(p + 160, g_paint, 160);
        return p;
    }
    if (g_fail288 && ptr != NULL && sz == 288) {
        return NULL;
    }
    return __real_realloc(ptr, sz);
}

static uint64_t fnv1a(const uint8_t* p, size_t n) {
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= UINT64_C(1099511628211); }
    return h;
}

static void run_case(const char* label, int fail288, uint8_t paint, uint64_t* out_fnv, int* out_neg, int* out_zero, int* out_pos) {
    unsigned char seed[55];
    for (int i = 0; i < 55; ++i) seed[i] = (unsigned char)(i * 5 + 7);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pklen), *sk = malloc(sklen), *sig = malloc(snlen);
    unsigned char msg[] = "oob dataflow check";

    g_fail288 = fail288;
    g_paint = paint;
    unsigned long long pl = pklen, sl = sklen;
    int rc_kg = sig_keygen(pk, &pl, sk, &sl);
    g_fail288 = 0;
    unsigned long long snl = snlen;
    int rc_s = sig_sign(sk, sklen, msg, sizeof(msg) - 1, sig, &snl);
    int rc_v = sig_verify(pk, pklen, sig, snl, msg, sizeof(msg) - 1);

    uint8_t rho[SEEDBYTES], tr[TRBYTES], key[SEEDBYTES];
    polyvecl s1; polyveck s2, t0;
    unpack_sk(rho, tr, key, &s1, &s2, &t0, sk);
    int cn = 0, cz = 0, cp = 0;
    for (int i = 0; i < L; ++i) {
        for (int j = 490; j < N; ++j) {
            int32_t c = s1.vec[i].coeffs[j];
            if (c == -1) cn++;
            else if (c == 0) cz++;
            else if (c == 1) cp++;
        }
    }
    *out_fnv = fnv1a(pk, pklen);
    *out_neg = cn; *out_zero = cz; *out_pos = cp;
    printf("  %s: kg=%d sign=%d ver=%d pk_fnv=%016llx s1[490..511](-1/0/+1)=%d/%d/%d\n",
           label, rc_kg, rc_s, rc_v, (unsigned long long)*out_fnv, cn, cz, cp);
    free(pk); free(sk); free(sig);
    if (rc_kg != 0 || rc_s != 0 || rc_v != 0) exit(1);
}

int main(void) {
    uint64_t f_ctrl, f_00, f_55, f_aa;
    int n0, z0, p0, n1, z1, p1, n2, z2, p2, n3, z3, p3;
    run_case("ctrl", 0, 0x00, &f_ctrl, &n0, &z0, &p0);
    run_case("oob_0x00", 1, 0x00, &f_00, &n1, &z1, &p1);
    run_case("oob_0x55", 1, 0x55, &f_55, &n2, &z2, &p2);
    run_case("oob_0xAA", 1, 0xAA, &f_aa, &n3, &z3, &p3);
    if (f_ctrl == f_00 || f_00 == f_55 || f_55 == f_aa || f_00 == f_aa) return 1;
    if (!(n1 > 100 && z2 > 100 && p3 > 100)) return 1;
    return 0;
}
CEOF

# ---------------------------------------------------------------------------
# Step 4: AddressSanitizer confirmation driver (no __wrap_realloc conflict with ASan)
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/asan_oob.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int g_ngcc_fail_288 = 0;

void* ngcc_fault_realloc(void* ptr, size_t sz) {
    if (g_ngcc_fail_288 && ptr != NULL && sz == 288) {
        return NULL;
    }
    return realloc(ptr, sz);
}

int main(int argc, char** argv) {
    g_ngcc_fail_288 = (argc > 1) ? atoi(argv[1]) : 0;
    unsigned char seed[55];
    for (int i = 0; i < 55; ++i) seed[i] = (unsigned char)(i * 5 + 7);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned char *pk = malloc(pklen), *sk = malloc(sklen);
    int rc = sig_keygen(pk, &pklen, sk, &sklen);
    printf("asan_run fail=%d rc=%d\n", g_ngcc_fail_288, rc);
    free(pk); free(sk);
    return rc;
}
CEOF

SRCS="SIG_AlgorithmInstance.c sign.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c symmetric-shake.c drng.c auxfunc.c"

run_unmod() {
    fam=$1; lvl=$2
    d="$IMPL/$fam/COMPASS-SIG-$lvl"
    tag="${fam}_$lvl"
    files=""; for f in $SRCS; do files="$files $d/$f"; done
    # shellcheck disable=SC2086
    "$CC" -O3 -fomit-frame-pointer -std=c99 -w -I"$d" -DCOMPASS_SIG_MODE="$lvl" \
        -Wl,--wrap=realloc -o "$WORK/unmod_$tag" "$WORK/unmod_heap.c" $files
    out="$("$WORK/unmod_$tag")"
    echo "unsanitized -O3 $fam COMPASS-SIG-$lvl: $out"
}

run_unmod Reference_Implementation 128
run_unmod Reference_Implementation 384
run_unmod Optimized_Implementation 384
run_unmod Reference_Implementation 512
run_unmod Optimized_Implementation 512

for lvl in 384 512; do
    d="$IMPL/Reference_Implementation/COMPASS-SIG-$lvl"
    files=""; for f in $SRCS; do files="$files $d/$f"; done
    # shellcheck disable=SC2086
    "$CC" -O3 -fomit-frame-pointer -std=c99 -w -I"$d" -DCOMPASS_SIG_MODE="$lvl" \
        -Wl,--wrap=realloc -o "$WORK/paint_$lvl" "$WORK/paint_oob.c" $files
    echo "OOB heap-paint dataflow Ref COMPASS-SIG-$lvl (-O3):"
    "$WORK/paint_$lvl"
done

for lvl in 384 512; do
    d="$IMPL/Reference_Implementation/COMPASS-SIG-$lvl"
    ad="$WORK/asan_$lvl"
    cp -R "$d" "$ad"
    python3 -B - "$ad/symmetric-shake.c" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
t = p.read_text()
decl = "#include <stddef.h>\nextern void* ngcc_fault_realloc(void* ptr, size_t sz);\n"
old = "uint8_t *nb = realloc(state->squeeze_buf, want);"
new = "uint8_t *nb = ngcc_fault_realloc(state->squeeze_buf, want);"
assert old in t
p.write_text(decl + t.replace(old, new, 1))
PYEOF
    files=""; for f in $SRCS; do files="$files $ad/$f"; done
    # shellcheck disable=SC2086
    "$CC" -O1 -g -fsanitize=address -fno-omit-frame-pointer -std=c99 -w -I"$ad" \
        -DCOMPASS_SIG_MODE="$lvl" -o "$WORK/asan_bin_$lvl" "$WORK/asan_oob.c" $files
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$WORK/asan_bin_$lvl" 0 > "$WORK/asan_ctrl_$lvl.log" 2>&1
    set +e
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$WORK/asan_bin_$lvl" 1 > "$WORK/asan_fault_$lvl.log" 2>&1
    arc=$?
    set -e
    if [ "$arc" -eq 0 ] || ! grep -q "AddressSanitizer: heap-buffer-overflow" "$WORK/asan_fault_$lvl.log" || \
       ! grep -q "READ of size 136" "$WORK/asan_fault_$lvl.log" || \
       ! grep -q "shake256_squeeze" "$WORK/asan_fault_$lvl.log" || \
       ! grep -q "0 bytes after 160-byte region" "$WORK/asan_fault_$lvl.log"; then
        cat "$WORK/asan_fault_$lvl.log"
        echo "NOT CONFIRMED $ID: ASan did not report expected 136-byte OOB read at COMPASS-SIG-$lvl"
        exit 1
    fi
    echo "ASan Ref COMPASS-SIG-$lvl: ctrl=rc0 (0 OOB), fault=heap-buffer-overflow READ of size 136 in shake256_squeeze (0 bytes after 160-byte region)"
done

echo "CONFIRMED $ID: ignored fill_squeeze() == -1 on 2nd-call realloc(non-NULL, 288) performs 112-byte heap-buffer-overflow read and returns rc=0 with working OOB-sampled keys across all 4 COMPASS-SIG-384/512 Ref/Opt trees"
exit 0
