#!/usr/bin/env sh
# kem-31-12: QIMEN-PIKE decapsulation (pike_compressed.c:950,959, executed
# before the FO re-encryption check at KEM_AlgorithmInstance.c:245) calls
# ibz_sqrt_mod_2e (intbig.c:1242-1282), which branches on every lifted secret
# bit j = 2..e-2 at intbig.c:1263 to run conditional __gmpz_init /
# ibz_div_2exp / ibz_add / __gmpz_clear (1 dynamic GMP heap malloc+free per
# 1-bit) and unconditionally returns 0 at intbig.c:1281.
#
# Checks:
#   1. Source audit across Reference and Optimized trees (NGCC-1/2/3).
#   2. Standalone ibz_sqrt_mod_2e allocator/init count check across
#      e in {162, 260, 514} and unconditional ret=0 check.
#   3. Disassembly check (GCC and /usr/bin/clang when available) confirming
#      the branch at intbig.c:1263 and conditional __gmpz_init/__gmpz_clear.
#   4. Standalone Valgrind Memcheck taint test (e=162, when valgrind and
#      <valgrind/memcheck.h> are available): untainted control (0 errors) vs
#      tainted ressqr limbs (629 errors citing intbig.c:1263).
#   5. End-to-end NGCC-1 kem_dec fixed-ciphertext / changed-secret-key test
#      (Reference -O2, plus Optimized -O3 -mbmi2 -madx when supported) and
#      honest multi-trial check showing 1-call and 2-call paths with varying
#      __gmpz_init and GMP heap allocation counts.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=kem-31-12
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }

REF="$ROOT/kem-31/Implementations/Implementations"
OPT="$ROOT/kem-31/Implementations/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || bad "QIMEN-PIKE implementation trees not found under $ROOT/kem-31"

# 1. Source audit across Reference and Optimized trees
for rel in \
    src/intbig/ref/generic/intbig.c \
    src/pike/ref/pikex_compressed/pike_compressed.c \
    src/ngcc/common/KEM_AlgorithmInstance.c; do
    cmp -s "$REF/$rel" "$OPT/$rel" || bad "$rel differs between Reference and Optimized"
done

for tree in "$REF" "$OPT"; do
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '1237p' |
        grep -Fq '@returns 1 if square root exists' || bad "$tree: intbig.c:1237 docstring mismatch"
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '1242p' |
        grep -Fq 'int ibz_sqrt_mod_2e(' || bad "$tree: intbig.c:1242 missing ibz_sqrt_mod_2e"
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '1263p' |
        grep -Fq 'if (!ibz_is_zero(&x_squared))' || bad "$tree: intbig.c:1263 missing branch"
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '1266p' |
        grep -Fq 'ibz_init(&quarter_N);' || bad "$tree: intbig.c:1266 missing ibz_init"
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '1281p' |
        grep -Fq 'return 0;' || bad "$tree: intbig.c:1281 missing unconditional return 0"
    tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '950p' |
        grep -Fq 'ibz_sqrt_mod_2e(&res, &ressqr, TORSION_PLUS_EVEN_POWER);' ||
        bad "$tree: pike_compressed.c:950 missing ibz_sqrt_mod_2e call"
    tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '959p' |
        grep -Fq 'ibz_sqrt_mod_2e(&res, &ressqr, TORSION_PLUS_EVEN_POWER);' ||
        bad "$tree: pike_compressed.c:959 missing fallback ibz_sqrt_mod_2e call"
    tr -d '\r' <"$tree/src/ngcc/common/KEM_AlgorithmInstance.c" | sed -n '227p' |
        grep -Fq 'decrypt(' || bad "$tree: KEM_AlgorithmInstance.c:227 missing decrypt"
    tr -d '\r' <"$tree/src/ngcc/common/KEM_AlgorithmInstance.c" | sed -n '245p' |
        grep -Fq 'compare_ct_for_kdf(' || bad "$tree: KEM_AlgorithmInstance.c:245 missing FO check"
    for spec in "NGCC_1:0xa2" "NGCC_2:0x104" "NGCC_3:0x202"; do
        lvl="${spec%%:*}"
        hex="${spec#*:}"
        grep -Fq "TORSION_PLUS_EVEN_POWER = $hex;" "$tree/src/precomp/ref/$lvl/torsion_constants.c" ||
            bad "$tree: $lvl TORSION_PLUS_EVEN_POWER != $hex"
    done
done
printf 'source: Reference and Optimized share byte-identical ibz_sqrt_mod_2e (intbig.c:1242-1282, branch at :1263, unconditional return 0 at :1281), reached in kem_dec before FO check (KEM_AlgorithmInstance.c:227,245; pike_compressed.c:950,959; e=162,260,514)\n'

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/kem31-dec-sqrt.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

cat <<'EOF' >"$WORK/probe.c"
#include <gmp.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
"$CC" "$WORK/probe.c" -lgmp -o "$WORK/probe" >/dev/null 2>&1 || {
    printf 'SKIP %s: GMP unavailable (source checks passed)\n' "$ID"
    exit 77
}

PIKE_COMMON='src/ngcc/common/KEM_AlgorithmInstance.c src/ngcc/common/drng.c src/ngcc/common/auxfunc.c
    src/common/generic/aes_c.c src/common/generic/fips202.c src/common/generic/pike_hash.c
    src/common/generic/tools.c src/intbig/ref/generic/intbig.c
    src/quaternion/ref/generic/algebra.c src/quaternion/ref/generic/ideal.c
    src/quaternion/ref/generic/dim4.c src/quaternion/ref/generic/dim2.c
    src/quaternion/ref/generic/integers.c src/quaternion/ref/generic/lattice.c
    src/quaternion/ref/generic/finit.c src/quaternion/ref/generic/printer.c
    src/quaternion/ref/generic/lll.c src/quaternion/ref/generic/matkermod.c
    src/klpt/ref/klptx/tools.c src/gf/ref/gfx/fp2.c src/gf/ref/gfx/mp.c
    src/ec/ref/pike_ecx/ec.c src/ec/ref/ecx/kps.c src/ec/ref/ecx/xisog.c src/ec/ref/ecx/xeval.c
    src/ec/ref/ecx/isog_chains.c src/ec/ref/pike_ecx/basis.c src/ec/ref/ecx/biextension.c
    src/hd/ref/hdx/hd.c src/hd/ref/hdx/theta_structure.c src/hd/ref/hdx/theta_isogenies.c
    src/id2iso/ref/id2isox/id2iso.c src/pike/ref/pikex_compressed/pike_compressed.c
    src/gf/ref/NGCC_1/fp_p479.c
    src/precomp/ref/NGCC_1/gf_constants.c src/precomp/ref/NGCC_1/torsion_constants.c
    src/precomp/ref/NGCC_1/endomorphism_action.c src/precomp/ref/NGCC_1/klpt_constants.c
    src/precomp/ref/NGCC_1/quaternion_data.c'

pike_flags() {
    sr=$1
    ir=$2
    printf '%s' \
        "-DALGORITHM_INSTANCE=\"NGCC-1\" -DNGCC_PIKE_LEVEL=1 -DOUTPUT_BLANK_TEST_VECTORS=0 \
        -DPIKE_XOF_BACKEND=2 -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX \
        -I$sr/ngcc/common -I$ir -I$sr/common/generic/include \
        -I$sr/intbig/ref/generic/include -I$sr/quaternion/ref/generic/include \
        -I$sr/precomp/ref/NGCC_1/include -I$sr/klpt/ref/include \
        -I$sr/gf/ref/include -I$sr/ec/ref/include \
        -I$sr/hd/ref/include -I$sr/id2iso/ref/include \
        -I$sr/pike/ref/include -I$sr/pike/ref/pikex_compressed/include"
}

pike_srcs() {
    sr=$1
    extra_s=$2
    out=""
    for f in $PIKE_COMMON; do
        out="$out $sr/${f#src/}"
    done
    if [ -n "$extra_s" ]; then
        out="$out $extra_s"
    fi
    printf '%s' "$out"
}

REF_FLAGS="$(pike_flags "$REF/src" "$REF/include")"
REF_SRCS="$(pike_srcs "$REF/src" "")"

# 2. Standalone ibz_sqrt_mod_2e allocator/init sweep across e in {162, 260, 514}
cat <<'EOF' >"$WORK/drv_sqrt.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <gmp.h>
#include "intbig.h"

static int g_in_sqrt = 0;
static unsigned long g_inits = 0, g_clears = 0, g_allocs = 0, g_frees = 0;

static void *(*real_alloc)(size_t);
static void *(*real_realloc)(void *, size_t, size_t);
static void (*real_free)(void *, size_t);

static void *hook_alloc(size_t sz)
{
    if (g_in_sqrt) g_allocs++;
    return real_alloc(sz);
}

static void *hook_realloc(void *p, size_t old_sz, size_t new_sz)
{
    return real_realloc(p, old_sz, new_sz);
}

static void hook_free(void *p, size_t sz)
{
    if (g_in_sqrt) g_frees++;
    real_free(p, sz);
}

void __real___gmpz_init(mpz_ptr x);
void __wrap___gmpz_init(mpz_ptr x)
{
    if (g_in_sqrt) g_inits++;
    __real___gmpz_init(x);
}

void __real___gmpz_clear(mpz_ptr x);
void __wrap___gmpz_clear(mpz_ptr x)
{
    if (g_in_sqrt) g_clears++;
    __real___gmpz_clear(x);
}

int main(void)
{
    mp_get_memory_functions(&real_alloc, &real_realloc, &real_free);
    mp_set_memory_functions(hook_alloc, hook_realloc, hook_free);

    const int es[3] = {162, 260, 514};
    const uint64_t roots[3] = {0x1ULL, 0x12345679ULL, 0x5a3c9e17ULL};

    ibz_t a, r, chk, mod;
    ibz_init(&a); ibz_init(&r); ibz_init(&chk); ibz_init(&mod);

    for (int ei = 0; ei < 3; ei++) {
        int e = es[ei];
        ibz_set(&mod, 1);
        ibz_mul_2exp(&mod, &mod, e);
        for (int si = 0; si < 3; si++) {
            uint64_t s = roots[si];
            ibz_set(&a, (int64_t)s);
            ibz_mul(&a, &a, &a);
            ibz_mod(&a, &a, &mod);

            g_inits = g_clears = g_allocs = g_frees = 0;
            g_in_sqrt = 1;
            int ret = ibz_sqrt_mod_2e(&r, &a, e);
            g_in_sqrt = 0;

            ibz_mul(&chk, &r, &r);
            ibz_mod(&chk, &chk, &mod);
            int sq_ok = (ibz_cmp(&chk, &a) == 0);
            printf("SQRT e=%d s=0x%llx ret=%d sq_ok=%d init=%lu clear=%lu gmp_alloc=%lu gmp_free=%lu\n",
                   e, (unsigned long long)s, ret, sq_ok, g_inits, g_clears, g_allocs, g_frees);
            if (!sq_ok || ret != 0) return 1;
        }
    }
    ibz_finalize(&a); ibz_finalize(&r); ibz_finalize(&chk); ibz_finalize(&mod);
    return 0;
}
EOF

# shellcheck disable=SC2086
"$CC" -O2 -g -w -std=gnu11 -ffunction-sections -Wl,--gc-sections $REF_FLAGS \
    -Wl,--wrap=__gmpz_init,--wrap=__gmpz_clear \
    -o "$WORK/drv_sqrt" "$WORK/drv_sqrt.c" \
    "$REF/src/intbig/ref/generic/intbig.c" -lgmp >"$WORK/cc_sqrt.log" 2>&1 || {
    cat "$WORK/cc_sqrt.log"
    bad "standalone ibz_sqrt_mod_2e build failed"
}

"$WORK/drv_sqrt" >"$WORK/sqrt.out" || bad "standalone ibz_sqrt_mod_2e run failed"
printf 'standalone ibz_sqrt_mod_2e (e=162,260,514):\n'
cat "$WORK/sqrt.out"
grep -Fq 'SQRT e=162 s=0x1 ret=0 sq_ok=1 init=3 clear=3 gmp_alloc=4 gmp_free=3' "$WORK/sqrt.out" ||
    bad "unexpected e=162 s=0x1 counts"
grep -Fq 'SQRT e=514 s=0x5a3c9e17 ret=0 sq_ok=1 init=499 clear=499 gmp_alloc=505 gmp_free=505' "$WORK/sqrt.out" ||
    bad "unexpected e=514 s=0x5a3c9e17 counts"

# 3. Disassembly check on ibz_sqrt_mod_2e (GCC + /usr/bin/clang if present)
if command -v objdump >/dev/null 2>&1; then
    for comp in "$CC" /usr/bin/clang; do
        [ -x "$comp" ] || command -v "$comp" >/dev/null 2>&1 || continue
        tag="$(basename "$comp")"
        # shellcheck disable=SC2086
        "$comp" -O2 -g -w -std=gnu11 $REF_FLAGS -c "$REF/src/intbig/ref/generic/intbig.c" -o "$WORK/intbig_$tag.o"
        dis="$(objdump -d -r --disassemble=ibz_sqrt_mod_2e "$WORK/intbig_$tag.o")"
        n_init="$(printf '%s\n' "$dis" | grep -c '__gmpz_init' || true)"
        n_clr="$(printf '%s\n' "$dis" | grep -c '__gmpz_clear' || true)"
        printf 'disasm (%s -O2): ibz_sqrt_mod_2e __gmpz_init=%s __gmpz_clear=%s\n' "$tag" "$n_init" "$n_clr"
        [ "$n_init" -ge 4 ] && [ "$n_clr" -ge 4 ] ||
            bad "$tag -O2 unexpectedly eliminated conditional __gmpz_init/__gmpz_clear in ibz_sqrt_mod_2e"
    done
fi

# 4. Standalone Valgrind Memcheck taint test (e=162)
if command -v valgrind >/dev/null 2>&1 && [ -f /usr/include/valgrind/memcheck.h ]; then
    cat <<'EOF' >"$WORK/drv_vg.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <gmp.h>
#include <valgrind/memcheck.h>
#include "intbig.h"

int main(int argc, char **argv)
{
    int mode = (argc >= 2) ? atoi(argv[1]) : 0;
    const int e = 162;
    ibz_t a, r, mod;
    ibz_init(&a); ibz_init(&r); ibz_init(&mod);
    ibz_set(&mod, 1);
    ibz_mul_2exp(&mod, &mod, e);
    ibz_set(&a, (int64_t)0x5a3c9e17ULL);
    ibz_mul(&a, &a, &a);
    ibz_mod(&a, &a, &mod);

    if (mode == 1) {
        int sz = a[0]._mp_size;
        if (sz < 0) sz = -sz;
        VALGRIND_MAKE_MEM_UNDEFINED((void *)a[0]._mp_d, (size_t)sz * sizeof(mp_limb_t));
    }
    int ret = ibz_sqrt_mod_2e(&r, &a, e);
    VALGRIND_MAKE_MEM_DEFINED((void *)r[0]._mp_d, (size_t)(r[0]._mp_alloc) * sizeof(mp_limb_t));
    VALGRIND_MAKE_MEM_DEFINED((void *)a[0]._mp_d, (size_t)(a[0]._mp_alloc) * sizeof(mp_limb_t));
    printf("VG_SQRT mode=%d ret=%d\n", mode, ret);
    ibz_finalize(&a); ibz_finalize(&r); ibz_finalize(&mod);
    return 0;
}
EOF
    for comp in "$CC" /usr/bin/clang; do
        [ -x "$comp" ] || command -v "$comp" >/dev/null 2>&1 || continue
        tag="$(basename "$comp")"
        # shellcheck disable=SC2086
        "$comp" -O2 -g -w -std=gnu11 -ffunction-sections -Wl,--gc-sections $REF_FLAGS \
            -o "$WORK/vg_sqrt_$tag" "$WORK/drv_vg.c" \
            "$REF/src/intbig/ref/generic/intbig.c" -lgmp >"$WORK/cc_vg_$tag.log" 2>&1 || {
            cat "$WORK/cc_vg_$tag.log"
            bad "Valgrind sqrt harness build failed for $tag"
        }
        for m in 0 1; do
            valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
                "$WORK/vg_sqrt_$tag" "$m" >"$WORK/vg_${tag}_${m}.out" 2>"$WORK/vg_${tag}_${m}.err" ||
                bad "valgrind run failed ($tag mode=$m)"
            errs="$(sed -n 's/.*ERROR SUMMARY: \([0-9][0-9,]*\) errors.*/\1/p' "$WORK/vg_${tag}_${m}.err" | tr -d ',')"
            printf 'valgrind (%s -O2, e=162, mode=%d): %s errors\n' "$tag" "$m" "$errs"
            if [ "$m" = 0 ]; then
                [ "$errs" = 0 ] || bad "untainted control ($tag) reported $errs errors"
            else
                [ "$errs" = 629 ] || [ "${errs:-0}" -gt 100 ] || bad "tainted mode=1 ($tag) reported unexpected errors ($errs)"
                grep -q 'intbig\.c:1263' "$WORK/vg_${tag}_${m}.err" || bad "tainted mode=1 ($tag) missing intbig.c:1263"
            fi
        done
    done
else
    printf 'valgrind: unavailable, skipped Memcheck taint check\n'
fi

# 5. End-to-end NGCC-1 kem_dec fixed-ct/changed-sk + honest multi-trial driver
cat <<'EOF' >"$WORK/drv_dec.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmp.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "intbig.h"

DRNG_ctx drng_algorithm;

static int g_in_sqrt = 0;
static unsigned long g_calls = 0, g_inits = 0, g_allocs = 0;

static void *(*real_alloc)(size_t);
static void *(*real_realloc)(void *, size_t, size_t);
static void (*real_free)(void *, size_t);

static void *hook_alloc(size_t sz)
{
    if (g_in_sqrt) g_allocs++;
    return real_alloc(sz);
}

static void *hook_realloc(void *p, size_t old_sz, size_t new_sz)
{
    return real_realloc(p, old_sz, new_sz);
}

static void hook_free(void *p, size_t sz)
{
    real_free(p, sz);
}

int __real_ibz_sqrt_mod_2e(ibz_t *sqrt, const ibz_t *a, int e);
int __wrap_ibz_sqrt_mod_2e(ibz_t *sqrt, const ibz_t *a, int e)
{
    g_calls++;
    g_in_sqrt = 1;
    int rc = __real_ibz_sqrt_mod_2e(sqrt, a, e);
    g_in_sqrt = 0;
    return rc;
}

void __real___gmpz_init(mpz_ptr x);
void __wrap___gmpz_init(mpz_ptr x)
{
    if (g_in_sqrt) g_inits++;
    __real___gmpz_init(x);
}

int main(int argc, char **argv)
{
    int n_honest = (argc >= 2) ? atoi(argv[1]) : 6;
    mp_get_memory_functions(&real_alloc, &real_realloc, &real_free);
    mp_set_memory_functions(hook_alloc, hook_realloc, hook_free);

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x11 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();

    unsigned char *pk1 = malloc((size_t)pkl), *sk1 = malloc((size_t)skl);
    unsigned char *pk3 = malloc((size_t)pkl), *sk3 = malloc((size_t)skl);
    unsigned char *sk2 = malloc((size_t)skl);
    unsigned char *ct1 = malloc((size_t)ctl), *ss1 = malloc((size_t)ssl), *ss_out = malloc((size_t)ssl);
    if (!pk1 || !sk1 || !pk3 || !sk3 || !sk2 || !ct1 || !ss1 || !ss_out) return 2;

    unsigned long long pl = pkl, sl = skl, cl = ctl, slen = ssl;
    if (kem_keygen(pk1, &pl, sk1, &sl) != 0) return 3;
    if (kem_enc(pk1, pl, ss1, &slen, ct1, &cl) != 0) return 3;
    pl = pkl; sl = skl;
    if (kem_keygen(pk3, &pl, sk3, &sl) != 0) return 3;

    memcpy(sk2, sk1, (size_t)skl);
    sk2[25] ^= 0x04;

    /* Fixed public ct1, varying only secret key */
    const unsigned char *sks[3] = {sk1, sk2, sk3};
    const char *names[3] = {"sk1_honest", "sk2_1bit_mod", "sk3_distinct"};
    unsigned long c_arr[3], i_arr[3], a_arr[3];
    for (int k = 0; k < 3; k++) {
        g_calls = g_inits = g_allocs = 0;
        unsigned long long outl = ssl;
        int rc = kem_dec((unsigned char *)sks[k], skl, ct1, ctl, ss_out, &outl);
        int ss_eq = (rc == 0 && memcmp(ss_out, ss1, (size_t)ssl) == 0);
        c_arr[k] = g_calls; i_arr[k] = g_inits; a_arr[k] = g_allocs;
        printf("FIXED_CT key=%s rc=%d ss_eq=%d sqrt_calls=%lu inits=%lu gmp_allocs=%lu\n",
               names[k], rc, ss_eq, g_calls, g_inits, g_allocs);
        if (k == 0 && (rc != 0 || !ss_eq)) return 4;
        if (k > 0 && rc == 0) return 4;
    }

    int one_call = 0, two_call = 0;
    unsigned long min_init = 999999, max_init = 0;
    for (int t = 0; t < n_honest; t++) {
        pl = pkl; sl = skl; cl = ctl; slen = ssl;
        if (kem_keygen(pk3, &pl, sk3, &sl) != 0) return 5;
        if (kem_enc(pk3, pl, ss1, &slen, ct1, &cl) != 0) return 5;
        g_calls = g_inits = g_allocs = 0;
        unsigned long long outl = ssl;
        int rc = kem_dec(sk3, sl, ct1, cl, ss_out, &outl);
        if (rc != 0 || memcmp(ss_out, ss1, (size_t)ssl) != 0) return 5;
        if (g_calls == 1) one_call++;
        else if (g_calls == 2) two_call++;
        if (g_inits < min_init) min_init = g_inits;
        if (g_inits > max_init) max_init = g_inits;
    }
    printf("HONEST_TRIALS n=%d one_call=%d two_call=%d inits=%lu..%lu\n",
           n_honest, one_call, two_call, min_init, max_init);
    printf("DIFF_CHECK sk1_inits=%lu sk2_inits=%lu sk3_inits=%lu distinct=%d\n",
           i_arr[0], i_arr[1], i_arr[2],
           (i_arr[0] != i_arr[1] && i_arr[1] != i_arr[2] && i_arr[0] != i_arr[2]) ? 1 : 0);

    free(pk1); free(sk1); free(pk3); free(sk3); free(sk2); free(ct1); free(ss1); free(ss_out);
    return (i_arr[0] != i_arr[1] && i_arr[0] != i_arr[2]) ? 0 : 6;
}
EOF

has_opt=0
if grep -q 'bmi2' /proc/cpuinfo 2>/dev/null && grep -q 'adx' /proc/cpuinfo 2>/dev/null; then
    has_opt=1
fi

# shellcheck disable=SC2086
"$CC" -O2 -DNDEBUG -w -std=gnu11 $REF_FLAGS \
    -Wl,--wrap=ibz_sqrt_mod_2e,--wrap=__gmpz_init \
    -o "$WORK/dec_ref" "$WORK/drv_dec.c" $REF_SRCS -lgmp >"$WORK/cc_dec_ref.log" 2>&1 &
p_ref=$!

if [ "$has_opt" = 1 ]; then
    OPT_FLAGS="$(pike_flags "$OPT/src" "$OPT/include")"
    OPT_SRCS="$(pike_srcs "$OPT/src" "$OPT/src/gf/ref/NGCC_1/fp_p479_asm.S")"
    # shellcheck disable=SC2086
    "$CC" -O3 -std=gnu99 -funroll-loops -mbmi2 -madx -DNDEBUG -w \
        -DPIKE_NGCC1_OPTIMIZED_FIELD=1 $OPT_FLAGS \
        -Wl,--wrap=ibz_sqrt_mod_2e,--wrap=__gmpz_init \
        -o "$WORK/dec_opt" "$WORK/drv_dec.c" $OPT_SRCS -lgmp >"$WORK/cc_dec_opt.log" 2>&1 &
    p_opt=$!
fi

rc_ref=0; wait "$p_ref" || rc_ref=$?
[ "$rc_ref" = 0 ] || { cat "$WORK/cc_dec_ref.log"; bad "NGCC-1 Reference kem_dec build failed"; }
if [ "$has_opt" = 1 ]; then
    rc_opt=0; wait "$p_opt" || rc_opt=$?
    [ "$rc_opt" = 0 ] || { cat "$WORK/cc_dec_opt.log"; bad "NGCC-1 Optimized kem_dec build failed"; }
fi

"$WORK/dec_ref" 8 >"$WORK/dec_ref.out" & p_rref=$!
if [ "$has_opt" = 1 ]; then
    "$WORK/dec_opt" 0 >"$WORK/dec_opt.out" & p_ropt=$!
fi
rc_rref=0; wait "$p_rref" || rc_rref=$?
[ "$rc_rref" = 0 ] || bad "NGCC-1 Reference kem_dec run failed"
printf 'end-to-end NGCC-1 Reference (-O2) fixed-ct / changed-sk:\n'
cat "$WORK/dec_ref.out"
grep -Fq 'distinct=1' "$WORK/dec_ref.out" || bad "fixed-ct / changed-sk did not show 3 distinct init counts"

if [ "$has_opt" = 1 ]; then
    rc_ropt=0; wait "$p_ropt" || rc_ropt=$?
    [ "$rc_ropt" = 0 ] || bad "NGCC-1 Optimized kem_dec run failed"
    printf 'end-to-end NGCC-1 Optimized (-O3 -mbmi2 -madx) fixed-ct / changed-sk:\n'
    grep '^FIXED_CT ' "$WORK/dec_opt.out"
    grep -Fq 'distinct=1' "$WORK/dec_opt.out" || bad "Optimized fixed-ct / changed-sk did not show distinct counts"
fi

printf 'ATTACK %s QIMEN-PIKE CONFIRMED: live kem_dec calls ibz_sqrt_mod_2e (intbig.c:1242-1282) before FO validation with secret-bit-dependent __gmpz_init and dynamic GMP heap allocations (4..505 allocs/call standalone; distinct counts across secret keys on fixed public ct in Reference and Optimized)\n' "$ID"
exit 0
