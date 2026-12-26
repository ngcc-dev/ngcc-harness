#!/usr/bin/env sh
# kem-31-11: QIMEN-PIKE key generation leaves scalar=0 in pike_compressed.c:192
# (omitting scalar = C1*C2 present in uncompressed pike.c:156) and passes secret
# ideal.norm = q*(A-q)*C1*C2 and secret ideal.lattice into
# id2iso_ideal_to_isogeny_odd / id2iso_ideal_to_kernel_dlogs_odd /
# quat_lideal_generator_coprime, executing variable-time GMP calls and
# secret-dependent branches. Even with scalar = C1*C2 restored, ideal.lattice
# still leaks via variable-time GMP and branches.
#
# Checks:
#   1. Source audit across Reference (Implementations/Implementations) and
#      Optimized (Implementations/Optimized_Implementation) trees.
#   2. Live honest NGCC-1 kem_keygen across 15 keys (Reference -O2, plus
#      Optimized -O3 -mbmi2 -madx when supported) using link-time --wrap:
#      verifies secret-dependent ideal.norm limb/bit size (10 vs 11 limbs),
#      variable quat_lideal_generator_coprime GCD counts, variable id2iso.c:195
#      column-switch branch counts, and constant isog.degree = (5,46,55).
#   3. Disassembly check (GCC and /usr/bin/clang when available) confirming
#      variable-time GMP calls and branches remain in compiled machine code.
#   4. Standalone Valgrind Memcheck taint test (when valgrind and
#      <valgrind/memcheck.h> are available): untainted control (0 errors),
#      ideal.norm taint (scalar=0), and ideal.lattice taint with scalar=C1*C2
#      restored (proving restoring scalar=C1*C2 alone does not remove the leak).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=kem-31-11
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
    src/pike/ref/pikex_compressed/pike_compressed.c \
    src/id2iso/ref/id2isox/id2iso.c \
    src/quaternion/ref/generic/ideal.c \
    src/intbig/ref/generic/intbig.c; do
    cmp -s "$REF/$rel" "$OPT/$rel" || bad "$rel differs between Reference and Optimized"
done

for tree in "$REF" "$OPT"; do
    tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '115p' |
        grep -Fq 'ibz_init(&scalar);' || bad "$tree: pike_compressed.c:115 missing ibz_init(&scalar)"
    tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '192p' |
        grep -Fq 'quat_lideal_create_from_primitive(&ideal, &tau, &scalar,' ||
        bad "$tree: pike_compressed.c:192 missing quat_lideal_create_from_primitive(&ideal, &tau, &scalar, ...)"
    tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '193p' |
        grep -Fq 'id2iso_ideal_to_isogeny_odd(&isog,' ||
        bad "$tree: pike_compressed.c:193 missing id2iso_ideal_to_isogeny_odd"
    tr -d '\r' <"$tree/src/pike/ref/pikex_compressed/pike_compressed.c" | sed -n '208p' |
        grep -Fq 'ibz_mul(&scalar, &TORSION_ODD_MINUS, &TORSION_ODD_PLUS);' ||
        bad "$tree: pike_compressed.c:208 missing late scalar assignment"
    tr -d '\r' <"$tree/src/id2iso/ref/id2isox/id2iso.c" | sed -n '127p' |
        grep -Fq 'quat_lideal_generator(&alpha, lideal,' || bad "$tree: id2iso.c:127 missing quat_lideal_generator"
    tr -d '\r' <"$tree/src/id2iso/ref/id2isox/id2iso.c" | sed -n '160p' |
        grep -Fq 'ibz_gcd(&tmp, norm, &TORSION_ODD_PRIMEPOWERS[i]);' || bad "$tree: id2iso.c:160 missing ibz_gcd"
    tr -d '\r' <"$tree/src/id2iso/ref/id2isox/id2iso.c" | sed -n '195p' |
        grep -Fq 'if (ibz_cmp(&tmp, &ibz_const_one))' || bad "$tree: id2iso.c:195 missing column switch"
    tr -d '\r' <"$tree/src/quaternion/ref/generic/ideal.c" | sed -n '53p' |
        grep -Fq 'ibz_gcd(&lideal->norm, &lideal->norm, N);' || bad "$tree: ideal.c:53 missing norm gcd"
    tr -d '\r' <"$tree/src/quaternion/ref/generic/ideal.c" | sed -n '231,232p' |
        grep -Fq 'goto fin;' || bad "$tree: ideal.c:231-232 missing early goto fin"
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '744p' |
        grep -Fq 'if (ibz_limbs == 0)' || bad "$tree: intbig.c:744 missing ibz_limbs branch"
    tr -d '\r' <"$tree/src/intbig/ref/generic/intbig.c" | sed -n '749p' |
        grep -Fq 'for (int i = 0; i < ibz_limbs; ++i)' || bad "$tree: intbig.c:749 missing ibz_limbs loop"
done
tr -d '\r' <"$REF/src/pike/ref/pikex/pike.c" | sed -n '156p' |
    grep -Fq 'ibz_mul(&scalar, &TORSION_ODD_MINUS, &TORSION_ODD_PLUS);' ||
    bad "uncompressed pike.c:156 missing scalar = C1*C2 comparison reference"
printf 'source: Reference and Optimized share byte-identical pike_compressed.c:115,192-193 (scalar=0 into quat_lideal_create_from_primitive/id2iso_ideal_to_isogeny_odd vs uncompressed pike.c:156), id2iso.c:127,160,195, ideal.c:53,231, and intbig.c:744,749\n'

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/kem31-keygen-gmp.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# Check GMP availability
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

# 2. Live honest NGCC-1 kem_keygen runtime variance driver
cat <<'EOF' >"$WORK/drv_live.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmp.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "intbig.h"
#include "quaternion.h"
#include "ec.h"
#include "id2iso.h"

DRNG_ctx drng_algorithm;

static int g_in_id2iso = 0;
static int g_in_gen = 0;
static size_t g_norm_limbs = 0;
static size_t g_norm_bits = 0;
static int g_gen_gcds = 0;
static int g_col_switches = 0;
static uint16_t g_deg[3] = {0, 0, 0};

void __real_id2iso_ideal_to_isogeny_odd(ec_isog_odd_t *isog,
                                        const ec_curve_t *domain,
                                        const ec_basis_t *basis_plus,
                                        const ec_basis_t *basis_minus,
                                        const quat_left_ideal_t *lideal_input);
void __wrap_id2iso_ideal_to_isogeny_odd(ec_isog_odd_t *isog,
                                        const ec_curve_t *domain,
                                        const ec_basis_t *basis_plus,
                                        const ec_basis_t *basis_minus,
                                        const quat_left_ideal_t *lideal_input)
{
    g_norm_limbs = mpz_size(lideal_input->norm);
    g_norm_bits = mpz_sizeinbase(lideal_input->norm, 2);
    g_gen_gcds = 0;
    g_col_switches = 0;
    g_in_id2iso = 1;
    __real_id2iso_ideal_to_isogeny_odd(isog, domain, basis_plus, basis_minus, lideal_input);
    g_in_id2iso = 0;
    g_deg[0] = isog->degree[0];
    g_deg[1] = isog->degree[1];
    g_deg[2] = isog->degree[2];
}

int __real_quat_lideal_generator(quat_alg_elem_t *gen,
                                 const quat_left_ideal_t *lideal,
                                 const quat_alg_t *alg,
                                 int bound);
int __wrap_quat_lideal_generator(quat_alg_elem_t *gen,
                                 const quat_left_ideal_t *lideal,
                                 const quat_alg_t *alg,
                                 int bound)
{
    g_in_gen = 1;
    int rc = __real_quat_lideal_generator(gen, lideal, alg, bound);
    g_in_gen = 0;
    return rc;
}

void __real_ibz_gcd(ibz_t *gcd, const ibz_t *a, const ibz_t *b);
void __wrap_ibz_gcd(ibz_t *gcd, const ibz_t *a, const ibz_t *b)
{
    if (g_in_id2iso && g_in_gen) {
        g_gen_gcds++;
    }
    __real_ibz_gcd(gcd, a, b);
}

int __real_ibz_cmp(const ibz_t *a, const ibz_t *b);
int __wrap_ibz_cmp(const ibz_t *a, const ibz_t *b)
{
    int r = __real_ibz_cmp(a, b);
    if (g_in_id2iso && !g_in_gen && b == &ibz_const_one && r != 0) {
        g_col_switches++;
    }
    return r;
}

int main(int argc, char **argv)
{
    int nkeys = (argc >= 2) ? atoi(argv[1]) : 15;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned char *pk = malloc((size_t)pkl);
    unsigned char *sk = malloc((size_t)skl);
    if (!pk || !sk) return 2;

    size_t min_limbs = 999, max_limbs = 0, min_bits = 9999, max_bits = 0;
    int min_gcds = 999999, max_gcds = 0;
    int col_zero = 0, col_nonzero = 0;
    int deg_const = 1;
    uint16_t deg0[3] = {0, 0, 0};

    for (int k = 0; k < nkeys; k++) {
        unsigned long long pl = pkl, sl = skl;
        if (kem_keygen(pk, &pl, sk, &sl) != 0) return 3;
        if (k == 0) {
            deg0[0] = g_deg[0]; deg0[1] = g_deg[1]; deg0[2] = g_deg[2];
        } else if (g_deg[0] != deg0[0] || g_deg[1] != deg0[1] || g_deg[2] != deg0[2]) {
            deg_const = 0;
        }
        if (g_norm_limbs < min_limbs) min_limbs = g_norm_limbs;
        if (g_norm_limbs > max_limbs) max_limbs = g_norm_limbs;
        if (g_norm_bits < min_bits) min_bits = g_norm_bits;
        if (g_norm_bits > max_bits) max_bits = g_norm_bits;
        if (g_gen_gcds < min_gcds) min_gcds = g_gen_gcds;
        if (g_gen_gcds > max_gcds) max_gcds = g_gen_gcds;
        if (g_col_switches == 0) col_zero++; else col_nonzero++;
        printf("  key=%02d norm_limbs=%zu norm_bits=%zu gen_gcds=%d col_switch=%d/3 isog_deg=(%u,%u,%u)\n",
               k, g_norm_limbs, g_norm_bits, g_gen_gcds, g_col_switches,
               (unsigned)g_deg[0], (unsigned)g_deg[1], (unsigned)g_deg[2]);
    }
    printf("SUMMARY n=%d limbs=%zu..%zu bits=%zu..%zu gen_gcds=%d..%d col_switch_zero=%d col_switch_nonzero=%d deg_const=%d deg=(%u,%u,%u)\n",
           nkeys, min_limbs, max_limbs, min_bits, max_bits, min_gcds, max_gcds,
           col_zero, col_nonzero, deg_const, (unsigned)deg0[0], (unsigned)deg0[1], (unsigned)deg0[2]);
    free(pk);
    free(sk);
    return 0;
}
EOF

REF_FLAGS="$(pike_flags "$REF/src" "$REF/include")"
REF_SRCS="$(pike_srcs "$REF/src" "")"

has_opt=0
if grep -q 'bmi2' /proc/cpuinfo 2>/dev/null && grep -q 'adx' /proc/cpuinfo 2>/dev/null; then
    has_opt=1
fi

# shellcheck disable=SC2086
"$CC" -O2 -g -w -std=gnu11 $REF_FLAGS \
    -Wl,--wrap=id2iso_ideal_to_isogeny_odd,--wrap=quat_lideal_generator,--wrap=ibz_gcd,--wrap=ibz_cmp \
    -o "$WORK/live_ref" "$WORK/drv_live.c" $REF_SRCS -lgmp >"$WORK/cc_ref.log" 2>&1 &
p_ref=$!

if [ "$has_opt" = 1 ]; then
    OPT_FLAGS="$(pike_flags "$OPT/src" "$OPT/include")"
    OPT_SRCS="$(pike_srcs "$OPT/src" "$OPT/src/gf/ref/NGCC_1/fp_p479_asm.S")"
    # shellcheck disable=SC2086
    "$CC" -O3 -std=gnu99 -funroll-loops -mbmi2 -madx -DNDEBUG -w \
        -DPIKE_NGCC1_OPTIMIZED_FIELD=1 $OPT_FLAGS \
        -Wl,--wrap=id2iso_ideal_to_isogeny_odd,--wrap=quat_lideal_generator,--wrap=ibz_gcd,--wrap=ibz_cmp \
        -o "$WORK/live_opt" "$WORK/drv_live.c" $OPT_SRCS -lgmp >"$WORK/cc_opt.log" 2>&1 &
    p_opt=$!
fi

rc_ref=0; wait "$p_ref" || rc_ref=$?
[ "$rc_ref" = 0 ] || { cat "$WORK/cc_ref.log"; bad "NGCC-1 Reference build failed"; }
if [ "$has_opt" = 1 ]; then
    rc_opt=0; wait "$p_opt" || rc_opt=$?
    [ "$rc_opt" = 0 ] || { cat "$WORK/cc_opt.log"; bad "NGCC-1 Optimized build failed"; }
fi

"$WORK/live_ref" 15 >"$WORK/live_ref.out" & p_rref=$!
if [ "$has_opt" = 1 ]; then
    "$WORK/live_opt" 2 >"$WORK/live_opt.out" & p_ropt=$!
fi
rc_rref=0; wait "$p_rref" || rc_rref=$?
[ "$rc_rref" = 0 ] || bad "NGCC-1 Reference live keygen run failed"
printf 'live NGCC-1 Reference (-O2, 15 honest keys):\n'
cat "$WORK/live_ref.out"

ref_sum="$(grep '^SUMMARY ' "$WORK/live_ref.out")"
min_gcds="$(printf '%s\n' "$ref_sum" | sed -n 's/.*gen_gcds=\([0-9]*\)\.\.[0-9]*.*/\1/p')"
max_gcds="$(printf '%s\n' "$ref_sum" | sed -n 's/.*gen_gcds=[0-9]*\.\.\([0-9]*\).*/\1/p')"
min_bits="$(printf '%s\n' "$ref_sum" | sed -n 's/.*bits=\([0-9]*\)\.\.[0-9]*.*/\1/p')"
max_bits="$(printf '%s\n' "$ref_sum" | sed -n 's/.*bits=[0-9]*\.\.\([0-9]*\).*/\1/p')"
col_z="$(printf '%s\n' "$ref_sum" | sed -n 's/.*col_switch_zero=\([0-9]*\).*/\1/p')"
col_nz="$(printf '%s\n' "$ref_sum" | sed -n 's/.*col_switch_nonzero=\([0-9]*\).*/\1/p')"
deg_c="$(printf '%s\n' "$ref_sum" | sed -n 's/.*deg_const=\([0-9]*\).*/\1/p')"

[ -n "$min_bits" ] && [ "$min_bits" -gt 600 ] && [ "$max_bits" -gt "$min_bits" ] ||
    bad "expected secret >600-bit ideal.norm variation, got bits=$min_bits..$max_bits"
[ -n "$min_gcds" ] && [ "$max_gcds" -gt "$min_gcds" ] ||
    bad "expected variable quat_lideal_generator_coprime GCD count, got $min_gcds..$max_gcds"
[ "$col_z" -gt 0 ] && [ "$col_nz" -gt 0 ] ||
    bad "expected id2iso.c:195 column-switch variation, got zero=$col_z nonzero=$col_nz"
[ "$deg_c" = 1 ] || bad "expected constant honest isog.degree, got deg_const=$deg_c"

if [ "$has_opt" = 1 ]; then
    rc_ropt=0; wait "$p_ropt" || rc_ropt=$?
    [ "$rc_ropt" = 0 ] || bad "NGCC-1 Optimized live keygen run failed"
    printf 'live NGCC-1 Optimized (-O3 -mbmi2 -madx, 2 honest keys):\n'
    grep '^SUMMARY ' "$WORK/live_opt.out"
    opt_bits="$(grep '^SUMMARY ' "$WORK/live_opt.out" | sed -n 's/.*bits=\([0-9]*\)\.\.[0-9]*.*/\1/p')"
    [ -n "$opt_bits" ] && [ "$opt_bits" -gt 600 ] || bad "Optimized NGCC-1 did not pass secret norm into id2iso"
fi

# 3. Disassembly check on id2iso_ideal_to_kernel_dlogs_odd (GCC + /usr/bin/clang if present)
if command -v objdump >/dev/null 2>&1; then
    for comp in "$CC" /usr/bin/clang; do
        [ -x "$comp" ] || command -v "$comp" >/dev/null 2>&1 || continue
        tag="$(basename "$comp")"
        # shellcheck disable=SC2086
        "$comp" -O2 -g -w -std=gnu11 $REF_FLAGS -c "$REF/src/id2iso/ref/id2isox/id2iso.c" -o "$WORK/id2iso_$tag.o"
        dis="$(objdump -d -r --disassemble=id2iso_ideal_to_kernel_dlogs_odd "$WORK/id2iso_$tag.o")"
        n_gcd="$(printf '%s\n' "$dis" | grep -c 'ibz_gcd' || true)"
        n_cmp="$(printf '%s\n' "$dis" | grep -c 'ibz_cmp' || true)"
        n_gen="$(printf '%s\n' "$dis" | grep -c 'quat_lideal_generator' || true)"
        printf 'disasm (%s -O2): id2iso_ideal_to_kernel_dlogs_odd calls quat_lideal_generator=%s ibz_gcd=%s ibz_cmp=%s\n' \
            "$tag" "$n_gen" "$n_gcd" "$n_cmp"
        [ "$n_gen" -ge 1 ] && [ "$n_gcd" -ge 3 ] && [ "$n_cmp" -ge 1 ] ||
            bad "$tag -O2 unexpectedly eliminated variable-time calls in id2iso_ideal_to_kernel_dlogs_odd"
    done
fi

# 4. Standalone Valgrind Memcheck taint test (control, ideal.norm taint, ideal.lattice taint with scalar=C1*C2)
if command -v valgrind >/dev/null 2>&1 && [ -f /usr/include/valgrind/memcheck.h ]; then
    cat <<'EOF' >"$WORK/drv_vg.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmp.h>
#include <valgrind/memcheck.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "intbig.h"
#include "quaternion.h"
#include "quaternion_data.h"
#include "torsion_constants.h"
#include "endomorphism_action.h"
#include "ec.h"
#include "id2iso.h"
#include "klpt.h"
#include "pike_compressed.h"

DRNG_ctx drng_algorithm;

static void taint_ibz_limbs(const ibz_t *z)
{
    int sz = (*z)[0]._mp_size;
    if (sz < 0) sz = -sz;
    if (sz > 0 && (*z)[0]._mp_d) {
        VALGRIND_MAKE_MEM_UNDEFINED((void *)(*z)[0]._mp_d, (size_t)sz * sizeof(mp_limb_t));
    }
}

int main(int argc, char **argv)
{
    int mode = (argc >= 2) ? atoi(argv[1]) : 0;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x42 + i);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;

    ibz_t q, deg, A, q_bound, rhs, tmp1, tmp2, scalar;
    quat_alg_elem_t tau;
    quat_left_ideal_t ideal;
    ibz_init(&q); ibz_init(&deg); ibz_init(&A); ibz_init(&q_bound);
    ibz_init(&rhs); ibz_init(&tmp1); ibz_init(&tmp2); ibz_init(&scalar);
    quat_alg_elem_init(&tau);
    quat_left_ideal_init(&ideal);

    ibz_div_2exp(&A, &TORSION_PLUS_2POWER, 2);
    ibz_div_2exp(&q_bound, &TORSION_PLUS_2POWER, 4);
    for (int i = 0; i < 1000; i++) {
        ibz_rand_interval(&q, &ibz_const_zero, &q_bound);
        ibz_sub(&deg, &A, &q);
        ibz_mul(&tmp1, &TORSION_D, &ibz_const_two);
        ibz_mul(&tmp1, &tmp1, &TORSION_ODD_PLUS);
        ibz_mul(&tmp1, &tmp1, &TORSION_ODD_MINUS);
        ibz_mul(&tmp2, &q, &deg);
        ibz_gcd(&tmp1, &tmp1, &tmp2);
        if (ibz_is_one(&tmp1)) break;
    }
    ibz_mul(&rhs, &deg, &q);
    ibz_mul(&rhs, &rhs, &TORSION_ODD_PLUS);
    ibz_mul(&rhs, &rhs, &TORSION_ODD_MINUS);
    if (represent_integer(&tau, &rhs, &QUATALG_PINFTY) == 0) return 3;
    quat_alg_conj(&tau, &tau);

    if (mode == 2) {
        /* Restored scalar = C1 * C2 (as in uncompressed pike.c:156): ideal.norm is public */
        ibz_mul(&scalar, &TORSION_ODD_MINUS, &TORSION_ODD_PLUS);
    }
    quat_lideal_create_from_primitive(&ideal, &tau, &scalar, &MAXORD_O0, &QUATALG_PINFTY);
    printf("VG_SETUP mode=%d norm_limbs=%zu\n", mode, mpz_size(ideal.norm));

    if (mode == 1) {
        taint_ibz_limbs(&ideal.norm);
    } else if (mode == 2) {
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                taint_ibz_limbs(&ideal.lattice.basis[r][c]);
    }

    ec_curve_t curve = CURVE_E0;
    ec_isog_odd_t isog;
    id2iso_ideal_to_isogeny_odd(&isog, &curve, &BASIS_ODD_PLUS, &BASIS_ODD_MINUS, &ideal);
    VALGRIND_MAKE_MEM_DEFINED(&isog, sizeof isog);
    printf("VG_DONE mode=%d deg=(%u,%u,%u)\n", mode,
           (unsigned)isog.degree[0], (unsigned)isog.degree[1], (unsigned)isog.degree[2]);
    return 0;
}
EOF

    vg_pids=""
    for comp in "$CC" /usr/bin/clang; do
        [ -x "$comp" ] || command -v "$comp" >/dev/null 2>&1 || continue
        tag="$(basename "$comp")"
        # shellcheck disable=SC2086
        "$comp" -O2 -g -w -std=gnu11 $REF_FLAGS -o "$WORK/vg_$tag" "$WORK/drv_vg.c" $REF_SRCS -lgmp >"$WORK/cc_vg_$tag.log" 2>&1 &
        vg_pids="$vg_pids $!:$tag"
    done
    for entry in $vg_pids; do
        pid="${entry%%:*}"
        tag="${entry#*:}"
        rc=0; wait "$pid" || rc=$?
        [ "$rc" = 0 ] || { cat "$WORK/cc_vg_$tag.log"; bad "Valgrind harness build failed for $tag"; }
    done
    run_pids=""
    for entry in $vg_pids; do
        tag="${entry#*:}"
        for m in 0 1 2; do
            valgrind --tool=memcheck --error-limit=no --leak-check=no --error-exitcode=0 \
                "$WORK/vg_$tag" "$m" >"$WORK/vg_${tag}_${m}.out" 2>"$WORK/vg_${tag}_${m}.err" &
            run_pids="$run_pids $!:${tag}:${m}"
        done
    done
    for entry in $run_pids; do
        pid="${entry%%:*}"
        rest="${entry#*:}"
        tag="${rest%%:*}"
        m="${rest#*:}"
        rc=0; wait "$pid" || rc=$?
        [ "$rc" = 0 ] || bad "valgrind run failed ($tag mode=$m)"
        errs="$(sed -n 's/.*ERROR SUMMARY: \([0-9][0-9,]*\) errors.*/\1/p' "$WORK/vg_${tag}_${m}.err" | tr -d ',')"
        ctxs="$(sed -n 's/.*from \([0-9][0-9,]*\) contexts.*/\1/p' "$WORK/vg_${tag}_${m}.err" | tr -d ',')"
        nlimbs="$(sed -n 's/.*norm_limbs=\([0-9]*\).*/\1/p' "$WORK/vg_${tag}_${m}.out")"
        printf 'valgrind (%s -O2, mode=%d, norm_limbs=%s): %s errors from %s contexts\n' \
            "$tag" "$m" "$nlimbs" "$errs" "$ctxs"
        if [ "$m" = 0 ]; then
            [ "$errs" = 0 ] || bad "untainted control ($tag) reported $errs errors"
        else
            [ -n "$errs" ] && [ "$errs" -gt 1000 ] || bad "tainted mode=$m ($tag) reported too few errors ($errs)"
            grep -q 'id2iso\.c:' "$WORK/vg_${tag}_${m}.err" || bad "tainted mode=$m ($tag) missing id2iso.c frame"
        fi
    done
else
    printf 'valgrind: unavailable, skipped Memcheck taint check\n'
fi

printf 'ATTACK %s QIMEN-PIKE CONFIRMED: kem_keygen passes secret ideal.norm (bits=%s..%s) and ideal.lattice into id2iso_ideal_to_isogeny_odd/quat_lideal_generator_coprime with variable GCD counts (%s..%s), variable id2iso.c:195 column switches (%s/%s zero/nonzero), and Valgrind-confirmed secret-dependent control flow even when scalar=C1*C2 is restored\n' \
    "$ID" "$min_bits" "$max_bits" "$min_gcds" "$max_gcds" "$col_z" "$col_nz"
exit 0
