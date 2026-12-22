#!/bin/sh
# sign-27-12 (GitHub #346): SQIsignTriangle common/generic/fips202.c discards
# allocation and pseudoXOF failures, returning uninitialized-digest signatures,
# hanging, or crashing.
#
# Checks all 8 SQIsignTriangle trees in source, builds Reference
# SQIsignTriangle_lvl1 in a temporary directory with -lgmp -lm (no CMake/Makefile),
# and proves end-to-end via SIG_AlgorithmInstance:
#   - unfaulted control signs (0) and verifies (0) while wrong msg rejects (-1);
#   - sig_keygen makes 0 fips202 calls (unaffected);
#   - pseudoXOF OOM lets sig_sign return 0 with an uninitialized-heap-derived
#     signature rejected by unfaulted sig_verify (-1), and sig_verify rejects (-1);
#   - xs_squeeze malloc OOM and xs_new calloc OOM hang hash_to_challenge_prime_with_pk_j
#     indefinitely (terminated by 2 s alarm);
#   - xs_absorb realloc OOM on a 300-byte message crashes with SIGSEGV.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-12
CC=${CC:-gcc}

for t in "$CC" xargs grep; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
printf '#include <gmp.h>\nint main(void){return 0;}\n' | "$CC" -x c - -o /dev/null -lgmp >/dev/null 2>&1 \
    || { echo "SKIP $ID: GMP development files (-lgmp) not found"; exit 77; }

fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

I=sign-27/Implementations
F=sqisigntriangle/src/common/generic/fips202.c
C=sqisigntriangle/src/verification/ref/lvlx/common.c
SG=sqisigntriangle/src/signature/ref/lvlx/sign.c
VF=sqisigntriangle/src/verification/ref/lvlx/verify.c

# 1. Source verification across all 8 trees
for fam in Reference Optimized; do
    for l in 1 2 5 6; do
        d="$I/${fam}_Implementation/SQIsignTriangle_lvl$l"
        [ -d "$d" ] || fail "$d not found"
        grep -qF 'xof_state *p = (xof_state *)calloc(1, sizeof(xof_state));' "$d/$F" || fail "$d/$F:80 changed"
        grep -qF 'p->buf = (unsigned char *)realloc(p->buf, ncap);' "$d/$F" || fail "$d/$F:92 changed"
        grep -qF 'memcpy(p->buf + p->len, in, inlen);' "$d/$F" || fail "$d/$F:95 changed"
        grep -qF 'if (tmp == NULL)' "$d/$F" || fail "$d/$F:109 changed"
        grep -qF 'pseudoXOF((unsigned long long)total * 8,' "$d/$F" || fail "$d/$F:114 changed"
        grep -qF 'shake256_inc_squeeze(chl, digest_size, &ctx);' "$d/$C" || fail "$d/$C changed"
        grep -qF 'hash_to_challenge_prime_with_pk_j(&c1, &c2, &pk_j_inv, &E_com, m, l);' "$d/$SG" || fail "$d/$SG:77 changed"
        grep -qF 'hash_to_challenge_prime_with_pk_j(&c1, &c2, &pk_j_inv, &codomain.E1, m, l);' "$d/$VF" || fail "$d/$VF:66 changed"
        grep -qF 'hash_to_challenge_prime_with_pk_j(&c3, &c4, &pk_j_inv, &codomain.E2, m, l);' "$d/$VF" || fail "$d/$VF:73 changed"
    done
done
echo "  source: all 8 SQIsignTriangle trees share the identical unchecked fips202.c paths"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# 2. Write end-to-end SIG_AlgorithmInstance OOM driver
cat > "$tmp/sqi_oom.c" <<'EOF'
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

DRNG_ctx drng_algorithm;

static int fips_calls = 0;
static int in_inc_init = 0;
static int in_inc_absorb = 0;
static int in_inc_squeeze = 0;
static int in_pseudoxof = 0;
static int fail_mode = 0;
/* 0=off, 1=pseudoXOF malloc, 2=xs_squeeze malloc, 3=xs_new calloc, 4=xs_absorb realloc */
static int oom_hits = 0;

void __real_shake256_inc_init(void *state);
void __real_shake256_inc_absorb(void *state, const uint8_t *input, size_t inlen);
void __real_shake256_inc_squeeze(uint8_t *output, size_t outlen, void *state);
int __real_pseudoXOF(unsigned long long out_bits, const unsigned char *msg,
                     unsigned long long msg_bits, unsigned char *output);
void *__real_malloc(size_t sz);
void *__real_calloc(size_t nmemb, size_t sz);
void *__real_realloc(void *ptr, size_t sz);

void __wrap_shake256_inc_init(void *state) {
    fips_calls++;
    in_inc_init = 1;
    __real_shake256_inc_init(state);
    in_inc_init = 0;
}

void __wrap_shake256_inc_absorb(void *state, const uint8_t *input, size_t inlen) {
    fips_calls++;
    in_inc_absorb = 1;
    __real_shake256_inc_absorb(state, input, inlen);
    in_inc_absorb = 0;
}

void __wrap_shake256_inc_squeeze(uint8_t *output, size_t outlen, void *state) {
    fips_calls++;
    in_inc_squeeze = 1;
    __real_shake256_inc_squeeze(output, outlen, state);
    in_inc_squeeze = 0;
}

int __wrap_pseudoXOF(unsigned long long out_bits, const unsigned char *msg,
                     unsigned long long msg_bits, unsigned char *output) {
    int prev = in_pseudoxof;
    if (fail_mode == 1) in_pseudoxof = 1;
    int rc = __real_pseudoXOF(out_bits, msg, msg_bits, output);
    if (rc != 0) oom_hits++;
    in_pseudoxof = prev;
    return rc;
}

void *__wrap_malloc(size_t sz) {
    if (in_pseudoxof && fail_mode == 1) return NULL;
    if (in_inc_squeeze && !in_pseudoxof && fail_mode == 2) {
        oom_hits++;
        return NULL;
    }
    return __real_malloc(sz);
}

void *__wrap_calloc(size_t nmemb, size_t sz) {
    if (in_inc_init && fail_mode == 3) {
        oom_hits++;
        return NULL;
    }
    return __real_calloc(nmemb, sz);
}

void *__wrap_realloc(void *ptr, size_t sz) {
    if (in_inc_absorb && fail_mode == 4 && sz > 256) {
        oom_hits++;
        return NULL;
    }
    return __real_realloc(ptr, sz);
}

__attribute__((noinline))
static void clear_stack(void) {
    volatile unsigned char buf[8192];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0x02; /* even -> never prime */
}

static void seed_drng(unsigned char tag) {
    unsigned char seed[SEEDLEN];
    for (size_t i = 0; i < SEEDLEN; i++) seed[i] = (unsigned char)(tag + i * 9u);
    init_random_number(&drng_algorithm, seed, SEEDLEN);
}

static int run_child_sig(int mode, unsigned char *pk, unsigned long long pkl,
                         unsigned char *sk, unsigned long long skl,
                         unsigned char *sn_honest, unsigned long long snl_honest,
                         int use_verify, unsigned char *msg, unsigned long long mlen,
                         unsigned int timeout_sec) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (timeout_sec > 0) alarm(timeout_sec);
        fail_mode = mode;
        oom_hits = 0;
        clear_stack();
        if (use_verify) {
            (void)sig_verify(pk, pkl, sn_honest, snl_honest, msg, mlen);
        } else {
            unsigned long long sl = sig_get_sn_len_bytes();
            unsigned char *sn = (unsigned char *)calloc(1, sl);
            (void)sig_sign(sk, skl, msg, mlen, sn, &sl);
            free(sn);
        }
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return WEXITSTATUS(status);
}

int main(void) {
    unsigned long long pk_cap = sig_get_pk_len_bytes();
    unsigned long long sk_cap = sig_get_sk_len_bytes();
    unsigned long long sn_cap = sig_get_sn_len_bytes();
    unsigned char *pk = (unsigned char *)calloc(1, pk_cap);
    unsigned char *sk = (unsigned char *)calloc(1, sk_cap);
    unsigned char *sn_h = (unsigned char *)calloc(1, sn_cap);
    unsigned char *sn_px = (unsigned char *)calloc(1, sn_cap);
    unsigned char msg[] = "sign-27-12 SQIsignTriangle lvl1 test";
    unsigned char bad[] = "sign-27-12 SQIsignTriangle wrong msg";
    unsigned long long pkl = pk_cap, skl = sk_cap, snl = sn_cap;

    /* 1. sig_keygen: 0 fips202 calls */
    seed_drng(0x11);
    fail_mode = 0;
    fips_calls = 0;
    int rkg = sig_keygen(pk, &pkl, sk, &skl);
    int kg_fips = fips_calls;
    printf("  keygen: ret=%d fips202_calls=%d\n", rkg, kg_fips);
    if (rkg != 0 || kg_fips != 0) return 1;

    /* 2. Unfaulted control */
    int rsg = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn_h, &snl);
    int rv_ok = sig_verify(pk, pkl, sn_h, snl, msg, sizeof(msg) - 1);
    int rv_bad = sig_verify(pk, pkl, sn_h, snl, bad, sizeof(bad) - 1);
    printf("  control: rsg=%d rv_ok=%d rv_bad=%d\n", rsg, rv_ok, rv_bad);
    if (rsg != 0 || rv_ok != 0 || rv_bad != -1) return 1;

    /* 3. pseudoXOF OOM in sig_sign and sig_verify */
    unsigned long long snl_px = sn_cap;
    seed_drng(0x22);
    fail_mode = 1;
    oom_hits = 0;
    int rsg_px = sig_sign(sk, skl, msg, sizeof(msg) - 1, sn_px, &snl_px);
    int px_sign_hits = oom_hits;
    fail_mode = 0;
    int rv_px_sig = sig_verify(pk, pkl, sn_px, snl_px, msg, sizeof(msg) - 1);

    fail_mode = 1;
    oom_hits = 0;
    int rv_px_vfy = sig_verify(pk, pkl, sn_h, snl, msg, sizeof(msg) - 1);
    int px_vfy_hits = oom_hits;
    fail_mode = 0;
    printf("  pseudoXOF_oom: rsg=%d sign_oom_hits=%d unfaulted_verify=%d; vfy_oom_ret=%d vfy_oom_hits=%d\n",
           rsg_px, px_sign_hits, rv_px_sig, rv_px_vfy, px_vfy_hits);
    if (rsg_px != 0 || px_sign_hits <= 0 || rv_px_sig != -1 || rv_px_vfy != -1 || px_vfy_hits <= 0) return 1;

    /* 4. xs_squeeze malloc OOM -> hang (SIGALRM after 2 s) */
    int st_sq = run_child_sig(2, pk, pkl, sk, skl, sn_h, snl, 1, msg, sizeof(msg) - 1, 2);
    printf("  xs_squeeze_malloc_oom: child_status=%d (expected %d=SIGALRM)\n", st_sq, 128 + SIGALRM);
    if (st_sq != 128 + SIGALRM) return 1;

    /* 5. xs_new calloc OOM -> hang (SIGALRM after 2 s) */
    int st_new = run_child_sig(3, pk, pkl, sk, skl, sn_h, snl, 1, msg, sizeof(msg) - 1, 2);
    printf("  xs_new_calloc_oom: child_status=%d (expected %d=SIGALRM)\n", st_new, 128 + SIGALRM);
    if (st_new != 128 + SIGALRM) return 1;

    /* 6. xs_absorb realloc OOM on 300-byte message -> SIGSEGV */
    unsigned char msg300[300];
    memset(msg300, 'A', sizeof(msg300));
    int st_re = run_child_sig(4, pk, pkl, sk, skl, sn_h, snl, 1, msg300, sizeof(msg300), 5);
    printf("  xs_absorb_realloc_oom_300B: child_status=%d (expected %d=SIGSEGV)\n", st_re, 128 + SIGSEGV);
    if (st_re != 128 + SIGSEGV) return 1;

    free(pk); free(sk); free(sn_h); free(sn_px);
    return 0;
}
EOF

# 3. Build Reference SQIsignTriangle_lvl1 directly (no CMake/Makefile)
T0="$I/Reference_Implementation/SQIsignTriangle_lvl1"
S="$T0/sqisigntriangle/src"
L=lvl1
O="$tmp/obj"
mkdir -p "$O"

SRCS="$T0/SIG_AlgorithmInstance.c $T0/drng.c $T0/auxfunc.c $S/sqisign.c
 $S/common/generic/fips202.c $S/common/generic/mem.c $S/common/generic/tools.c
 $S/quaternion/ref/generic/intbig.c $S/quaternion/ref/generic/algebra.c $S/quaternion/ref/generic/ideal.c
 $S/quaternion/ref/generic/dim4.c $S/quaternion/ref/generic/dim2.c $S/quaternion/ref/generic/integers.c
 $S/quaternion/ref/generic/lattice.c $S/quaternion/ref/generic/lat_ball.c $S/quaternion/ref/generic/finit.c
 $S/quaternion/ref/generic/printer.c $S/quaternion/ref/generic/lll/l2.c
 $S/quaternion/ref/generic/lll/lll_verification.c $S/quaternion/ref/generic/lll/lll_applications.c
 $S/quaternion/ref/generic/rationals.c $S/quaternion/ref/generic/normeq.c $S/quaternion/ref/generic/qlapoti.c
 $S/quaternion/ref/generic/hnf/ibz_division.c $S/quaternion/ref/generic/hnf/hnf_internal.c
 $S/quaternion/ref/generic/hnf/hnf.c $S/quaternion/ref/generic/test/random_input_generation.c
 $S/mp/ref/generic/mp.c $S/gf/ref/lvlx/fp.c $S/gf/ref/lvlx/fp2.c $S/ec/ref/lvlx/ec.c $S/ec/ref/lvlx/ec_jac.c
 $S/ec/ref/lvlx/xisog.c $S/ec/ref/lvlx/xeval.c $S/ec/ref/lvlx/isog_chains.c $S/ec/ref/lvlx/basis.c
 $S/ec/ref/lvlx/biextension.c $S/hd/ref/lvlx/hd.c $S/hd/ref/lvlx/theta_structure.c
 $S/hd/ref/lvlx/theta_isogenies.c $S/verification/ref/lvlx/common.c
 $S/verification/ref/lvlx/encode_verification.c $S/verification/ref/lvlx/verify.c
 $S/id2iso/ref/lvlx/id2iso.c $S/id2iso/ref/lvlx/dim2id2iso.c $S/signature/ref/lvlx/encode_signature.c
 $S/signature/ref/lvlx/keygen.c $S/signature/ref/lvlx/sign.c $S/nistapi/$L/api.c $S/gf/ref/$L/fp_p5248_64.c
 $S/precomp/ref/$L/ec_params.c $S/precomp/ref/$L/e0_basis.c $S/precomp/ref/$L/hd_splitting_transforms.c
 $S/precomp/ref/$L/torsion_constants.c $S/precomp/ref/$L/quaternion_data.c
 $S/precomp/ref/$L/endomorphism_action.c"
INC="-I$T0 -I$T0/sqisigntriangle/include -I$S/nistapi/$L -I$S/common/generic/include -I$S/common/generic
 -I$S/quaternion/ref/generic/include -I$S/quaternion/ref/generic/internal_quaternion_headers
 -I$S/quaternion/ref/generic -I$S/mp/ref/generic/include -I$S/gf/ref/include -I$S/precomp/ref/$L/include
 -I$S/ec/ref/include -I$S/hd/ref/include -I$S/hd/ref/lvlx -I$S/id2iso/ref/include
 -I$S/verification/ref/include -I$S/signature/ref/include"
DEFS="-DSQISIGN_BUILD_TYPE_REF -DSQISIGN_GF_IMPL_REF -DENABLE_SIGN -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128
 -DTARGET_OS_UNIX -DSQISIGN_TEST_REPS=10 -DSQISIGN_VARIANT=$L"
CF="-O3 -DNDEBUG -std=gnu11 -funroll-loops -fno-strict-aliasing -D_GNU_SOURCE -w"
INC=$(echo $INC)
DEFS=$(echo $DEFS)
objs=""
for f in $SRCS; do
    o="$O/$(echo "$f" | tr '/' '_' | sed 's/\.c$/.o/')"
    objs="$objs $o"
    echo "$CC $CF $DEFS $INC -c $f -o $o"
done > "$O/cmds"
JOBS=${NGCC_JOBS:-$(nproc 2>/dev/null || echo 4)}
xargs -d '\n' -n1 -P"$JOBS" sh -c < "$O/cmds" >"$O/build.log" 2>&1 || { tail -20 "$O/build.log"; fail "lvl1 build failed"; }
"$CC" $CF $DEFS $INC -c "$tmp/sqi_oom.c" -o "$O/drv.o" >>"$O/build.log" 2>&1 || { tail -20 "$O/build.log"; fail "driver build failed"; }
"$CC" -o "$tmp/sqi_oom" "$O/drv.o" $objs \
    -Wl,--wrap=shake256_inc_init -Wl,--wrap=shake256_inc_absorb -Wl,--wrap=shake256_inc_squeeze \
    -Wl,--wrap=pseudoXOF -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc \
    -lgmp -lm >>"$O/build.log" 2>&1 || { tail -20 "$O/build.log"; fail "link failed"; }

# 4. Run tests (redirect noisy auxfunc.c stderr to log)
ulimit -c 0 2>/dev/null || true
"$tmp/sqi_oom" 2>"$tmp/run.err" || { tail -20 "$tmp/run.err"; fail "SQIsignTriangle fips202 OOM driver failed"; }

echo "ATTACK $ID SQIsignTriangle fips202.c OOM CONFIRMED: pseudoXOF OOM returns 0 with an uninitialized-heap-derived invalid signature rejected by unfaulted sig_verify (-1), xs_squeeze malloc and xs_new calloc OOM hang indefinitely, xs_absorb realloc OOM crashes with SIGSEGV, and sig_keygen makes 0 fips202 calls"
exit 0
