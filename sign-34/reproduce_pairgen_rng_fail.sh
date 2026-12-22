#!/usr/bin/env sh
# sign-34-9: YuanYang.DSA's fill_rand_doubles() in keygen/pairgen.c discards the
# int status of prng_get_bytes() inside yuanyang_pairgen()'s unbounded retry loop.
#
# Checks:
# 1. Source audit across all six submitted trees (byte-identical pairgen.c,
#    keygen.c status checks, Optimized Makefile default macro & OS-RNG prng.c).
# 2. Reference yuanyang-1024 (-DNGCC_KATS -Wl,--wrap=get_random_number),
#    unmodified vs patched:
#    - normal control (fa=-1): byte-identical pk/sk, rc=0
#    - initial failure (fa=0): unmodified hangs (SIGALRM 124) vs patched rc=-3
#    - mid-stream failure after refill #1 (fa=1, seed=3800): unmodified returns
#      rc=0 with working sign/verify and exact maximal-real-subfield symmetry
#      (f_sym=g_sym=h_sym=511/511, f[512]=g[512]=h[512]=0) vs patched rc=-3
#    - mid-stream failure after refill #3 (fa=3, 20 seeds 0..19): unmodified
#      returns 3/20 rc=0 (all with calls=4 reusing trial-1 phases) and hangs
#      17/20 vs patched 20/20 rc=-3
#    - sig_sign clean control (fa=0): unmodified returns rc=-3
# 3. Optimized yuanyang-512 in documented OS-RNG mode (without
#    -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS), unmodified vs patched, under an
#    LD_PRELOAD getrandom() EIO shim:
#    - prng_uses_system_randomness() == 1
#    - unmodified sig_keygen hangs (SIGALRM 124), unmodified sig_sign returns
#      rc=-3, patched sig_keygen returns rc=-3.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
S34="$ROOT/sign-34/Implementations"
REF="$S34/Reference_Implementation"
OPT="$S34/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"

fail() {
    printf 'NOT CONFIRMED sign-34-9: %s\n' "$1" >&2
    exit 1
}

command -v gcc >/dev/null 2>&1 || { echo "SKIP sign-34-9: gcc unavailable"; exit 77; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign34_pairgen_rng.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# --- 1. Source audit across all 6 trees ---
ref_pg="$REF/yuanyang-1024/keygen/pairgen.c"
[ -f "$ref_pg" ] || fail "missing $ref_pg"
checked_pg=0
for tree in "$REF" "$OPT"; do
    for d in 512 1024 2048; do
        pg="$tree/yuanyang-$d/keygen/pairgen.c"
        kg="$tree/yuanyang-$d/keygen/keygen.c"
        [ -f "$pg" ] && [ -f "$kg" ] || fail "missing pairgen.c/keygen.c in $tree/yuanyang-$d"
        cmp -s "$ref_pg" "$pg" || fail "$pg differs from $ref_pg"
        grep -Fq 'prng_status(&rng)' "$kg" || fail "$kg missing pre-loop prng_status check"
        checked_pg=$((checked_pg + 1))
    done
done
[ "$checked_pg" -eq 6 ] || fail "expected 6 trees, checked $checked_pg"

sed -n '21,30p' "$ref_pg" | grep -Fq 'fill_rand_doubles' || fail "pairgen.c:21-30 missing fill_rand_doubles"
sed -n '25p' "$ref_pg" | grep -Fq 'prng_get_bytes(rng, (uint8_t *) tmp_buff, len);' || fail "pairgen.c:25 changed"
sed -n '103p' "$ref_pg" | grep -Fq 'for (;;)' || fail "pairgen.c:103 unbounded loop changed"
sed -n '120p' "$ref_pg" | grep -Fq 'fill_rand_doubles(rng, rand_buff, tmp_buff, 4*YUANYANG_D/2);' || fail "pairgen.c:120 changed"

if [ -f "$OPT/Makefile" ]; then
    grep -Fq -- '-DYUANYANG_FORCE_SOFTWARE_RANDOMNESS' "$OPT/Makefile" || fail "Optimized Makefile missing default software-RNG macro"
fi
grep -Fq 'YUANYANG_FORCE_SOFTWARE_RANDOMNESS' "$OPT/yuanyang-512/prng.c" || fail "Optimized prng.c missing software-RNG override guard"
grep -Fq 'An OS RNG failure is fatal' "$OPT/yuanyang-512/prng.c" || fail "Optimized prng.c missing fail-closed OS RNG contract"

printf 'source: 6/6 trees share byte-identical keygen/pairgen.c (void fill_rand_doubles drops prng_get_bytes status at :25 inside unbounded loop :103/:120); Opt Makefile forces software DRNG while Opt prng.c documents fail-closed OS-RNG mode\n'

# Create patched copies of pairgen.c and keygen.c in $tmp
patch_files() {
    # $1=src_dir $2=out_prefix
    cp "$1/keygen/pairgen.c" "$tmp/${2}_pairgen.c"
    cp "$1/keygen/keygen.c"  "$tmp/${2}_keygen.c"
    python3 -B - "$tmp/${2}_pairgen.c" "$tmp/${2}_keygen.c" <<'PYEOF'
import sys
pg_path, kg_path = sys.argv[1], sys.argv[2]

with open(pg_path, "r", encoding="utf-8") as f:
    pg = f.read()
old_fn = (
    "static inline void\n"
    "fill_rand_doubles(prng * rng, double *buff, uint8_t *tmp_buff, size_t len)\n"
    "{\n"
    "\tconst double ptwo_m8 = 1.0/256;\n"
    "\tprng_get_bytes(rng, (uint8_t *) tmp_buff, len);\n"
    "\tfor (size_t i = 0; i < len; i++)\n"
    "\t{\n"
    "\t\tbuff[i] = ((double) tmp_buff[i]) * ptwo_m8;\n"
    "\t}\n"
    "}"
)
new_fn = (
    "static inline int\n"
    "fill_rand_doubles(prng * rng, double *buff, uint8_t *tmp_buff, size_t len)\n"
    "{\n"
    "\tconst double ptwo_m8 = 1.0/256;\n"
    "\tint rc = prng_get_bytes(rng, (uint8_t *) tmp_buff, len);\n"
    "\tif (rc != YUANYANG_SUCCESS) {\n"
    "\t\treturn rc;\n"
    "\t}\n"
    "\tfor (size_t i = 0; i < len; i++)\n"
    "\t{\n"
    "\t\tbuff[i] = ((double) tmp_buff[i]) * ptwo_m8;\n"
    "\t}\n"
    "\treturn YUANYANG_SUCCESS;\n"
    "}"
)
old_call = "\t\tfill_rand_doubles(rng, rand_buff, tmp_buff, 4*YUANYANG_D/2);"
new_call = (
    "\t\t{\n"
    "\t\t\tint rc = fill_rand_doubles(rng, rand_buff, tmp_buff, 4*YUANYANG_D/2);\n"
    "\t\t\tif (rc != YUANYANG_SUCCESS) {\n"
    "\t\t\t\treturn rc;\n"
    "\t\t\t}\n"
    "\t\t}"
)
pg_norm = pg.replace("\r\n", "\n")
assert old_fn in pg_norm, "fill_rand_doubles pattern not found"
assert old_call in pg_norm, "fill_rand_doubles call not found"
pg_patched = pg_norm.replace(old_fn, new_fn, 1).replace(old_call, new_call, 1)
with open(pg_path, "w", encoding="utf-8") as f:
    f.write(pg_patched)

with open(kg_path, "r", encoding="utf-8") as f:
    kg = f.read().replace("\r\n", "\n")
old_kg = (
    "\t\trc = yuanyang_pairgen(decoded.f, decoded.g, &rng);\n"
    "\t\tif (rc != YUANYANG_SUCCESS) {\n"
    "\t\t\treturn rc;\n"
    "\t\t}"
)
new_kg = (
    "\t\trc = yuanyang_pairgen(decoded.f, decoded.g, &rng);\n"
    "\t\tif (rc != YUANYANG_SUCCESS) {\n"
    "\t\t\treturn rc;\n"
    "\t\t}\n"
    "\t\tif (prng_status(&rng) != YUANYANG_SUCCESS) {\n"
    "\t\t\treturn prng_status(&rng);\n"
    "\t\t}"
)
assert old_kg in kg, "keygen pairgen call pattern not found"
with open(kg_path, "w", encoding="utf-8") as f:
    f.write(kg.replace(old_kg, new_kg, 1))
PYEOF
}

patch_files "$REF/yuanyang-1024" "ref1024"
patch_files "$OPT/yuanyang-512"  "opt512"

# --- Drivers ---
cat <<'EOF' >"$tmp/ref1024_drv.c"
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
#include "yuanyang_inner.h"

DRNG_ctx drng_algorithm;

int __real_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits);
static int g_calls = 0;
static int g_fail_after = -1;

int __wrap_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits) {
    int c = g_calls++;
    if (g_fail_after >= 0 && c >= g_fail_after) {
        return -1;
    }
    return __real_get_random_number(drng, buf, bits);
}

static void on_alrm(int sig) { (void)sig; _exit(124); }

static void seed_le64(uint32_t k) {
    unsigned char seed[64];
    memset(seed, 0, sizeof seed);
    seed[0] = (unsigned char)(k & 0xffu);
    seed[1] = (unsigned char)((k >> 8) & 0xffu);
    seed[2] = (unsigned char)((k >> 16) & 0xffu);
    seed[3] = (unsigned char)((k >> 24) & 0xffu);
    init_random_number(&drng_algorithm, seed, sizeof seed);
}

static void seed_fa1(uint32_t s) {
    unsigned char seed[64];
    for (int i = 0; i < 64; i++) {
        seed[i] = (unsigned char)((0x49u + 13u * (unsigned)i) & 0xffu);
    }
    seed[0] ^= (unsigned char)(s & 0xffu);
    seed[1] ^= (unsigned char)((s >> 8) & 0xffu);
    seed[2] ^= (unsigned char)((s >> 16) & 0xffu);
    seed[3] ^= (unsigned char)((s >> 24) & 0xffu);
    init_random_number(&drng_algorithm, seed, sizeof seed);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    unsigned char pk[YUANYANG_PK_BYTES], sk[YUANYANG_SK_BYTES], sn[YUANYANG_SIGNATURE_BYTES];
    unsigned long long pl = sizeof pk, sl = sizeof sk, nl = sizeof sn;
    unsigned char msg[16] = "sign-34-9 check";

    if (strcmp(mode, "normal") == 0) {
        const char *out_path = argv[2];
        seed_le64(0);
        g_calls = 0; g_fail_after = -1;
        int rc = sig_keygen(pk, &pl, sk, &sl);
        int s_rc = -99, v_rc = -99;
        if (rc == 0) {
            s_rc = sig_sign(sk, sl, msg, sizeof msg, sn, &nl);
            if (s_rc == 0) v_rc = sig_verify(pk, pl, sn, nl, msg, sizeof msg);
        }
        FILE *f = fopen(out_path, "wb");
        if (!f) return 2;
        fwrite(pk, 1, pl, f);
        fwrite(sk, 1, sl, f);
        fclose(f);
        printf("rc=%d calls=%d sign=%d verify=%d\n", rc, g_calls, s_rc, v_rc);
        return (rc == 0 && s_rc == 0 && v_rc == 0) ? 0 : 1;
    }

    if (strcmp(mode, "fa0") == 0) {
        signal(SIGALRM, on_alrm);
        alarm(2);
        seed_le64(0);
        g_calls = 0; g_fail_after = 0;
        int rc = sig_keygen(pk, &pl, sk, &sl);
        printf("rc=%d calls=%d\n", rc, g_calls);
        return 0;
    }

    if (strcmp(mode, "fa1_3800") == 0) {
        signal(SIGALRM, on_alrm);
        alarm(2);
        seed_fa1(3800);
        g_calls = 0; g_fail_after = 1;
        int rc = sig_keygen(pk, &pl, sk, &sl);
        int kg_calls = g_calls;
        if (rc != 0) {
            printf("rc=%d calls=%d\n", rc, kg_calls);
            return 0;
        }
        uint16_t h[YUANYANG_D];
        yuanyang_expanded_sk exp_sk;
        if (yuanyang_decode_public_key(h, pk, pl) != 0 ||
            yuanyang_decode_private_key(&exp_sk, sk, sl) != 0) {
            return 2;
        }
        int h_sym = 0, f_sym = 0, g_sym = 0;
        for (int k = 1; k < YUANYANG_D / 2; k++) {
            if (((unsigned)h[k] + (unsigned)h[YUANYANG_D - k]) % YUANYANG_Q == 0) h_sym++;
            if (exp_sk.compact.f[k] == -exp_sk.compact.f[YUANYANG_D - k]) f_sym++;
            if (exp_sk.compact.g[k] == -exp_sk.compact.g[YUANYANG_D - k]) g_sym++;
        }
        /* Restore RNG and confirm the subfield key signs and verifies cleanly */
        g_fail_after = -1;
        int s_rc = sig_sign(sk, sl, msg, sizeof msg, sn, &nl);
        int v_rc = (s_rc == 0) ? sig_verify(pk, pl, sn, nl, msg, sizeof msg) : -99;
        printf("rc=%d calls=%d h_sym=%d/511 h[512]=%u f_sym=%d/511 f[512]=%d g_sym=%d/511 g[512]=%d sign=%d verify=%d\n",
               rc, kg_calls, h_sym, (unsigned)h[512], f_sym, (int)exp_sk.compact.f[512],
               g_sym, (int)exp_sk.compact.g[512], s_rc, v_rc);
        return 0;
    }

    if (strcmp(mode, "fa3_batch") == 0) {
        pid_t pids[20];
        int pipes[20][2];
        for (int k = 0; k < 20; k++) {
            if (pipe(pipes[k]) != 0) return 2;
            pids[k] = fork();
            if (pids[k] == 0) {
                close(pipes[k][0]);
                signal(SIGALRM, on_alrm);
                alarm(2);
                seed_le64((uint32_t)k);
                g_calls = 0; g_fail_after = 3;
                pl = sizeof pk; sl = sizeof sk;
                int r = sig_keygen(pk, &pl, sk, &sl);
                int kg_calls = g_calls;
                int v_ok = 0;
                if (r == 0) {
                    g_fail_after = -1;
                    nl = sizeof sn;
                    if (sig_sign(sk, sl, msg, sizeof msg, sn, &nl) == 0 &&
                        sig_verify(pk, pl, sn, nl, msg, sizeof msg) == 0) {
                        v_ok = 1;
                    }
                }
                int res[3] = { r, kg_calls, v_ok };
                if (write(pipes[k][1], res, sizeof res) != (ssize_t)sizeof res) _exit(2);
                close(pipes[k][1]);
                _exit(0);
            }
            close(pipes[k][1]);
        }
        int pass_reused = 0, pass_pre = 0, err_neg3 = 0, hangs = 0, other = 0, verified = 0;
        for (int k = 0; k < 20; k++) {
            int st = 0;
            waitpid(pids[k], &st, 0);
            int res[3] = { -999, -1, 0 };
            ssize_t n = read(pipes[k][0], res, sizeof res);
            close(pipes[k][0]);
            if (WIFEXITED(st) && WEXITSTATUS(st) == 124) {
                hangs++;
            } else if (n == (ssize_t)sizeof res) {
                if (res[0] == 0) {
                    if (res[1] >= 4) pass_reused++;
                    else pass_pre++;
                    if (res[2]) verified++;
                } else if (res[0] == YUANYANG_BADARG) {
                    err_neg3++;
                } else {
                    other++;
                }
            } else {
                other++;
            }
        }
        printf("reused_rc0=%d/20 verified=%d pre_rc0=%d/20 rc_neg3=%d/20 hang=%d/20 other=%d\n",
               pass_reused, verified, pass_pre, err_neg3, hangs, other);
        return 0;
    }

    if (strcmp(mode, "sign_fa0") == 0) {
        seed_le64(0);
        g_calls = 0; g_fail_after = -1;
        if (sig_keygen(pk, &pl, sk, &sl) != 0) return 2;
        signal(SIGALRM, on_alrm);
        alarm(2);
        g_calls = 0; g_fail_after = 0;
        int rc = sig_sign(sk, sl, msg, sizeof msg, sn, &nl);
        printf("sign_rc=%d calls=%d\n", rc, g_calls);
        return 0;
    }
    return 2;
}
EOF

cat <<'EOF' >"$tmp/eio.c"
#include <errno.h>
#include <sys/types.h>
ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
    (void)buf; (void)buflen; (void)flags;
    errno = EIO;
    return -1;
}
EOF

cat <<'EOF' >"$tmp/opt512_drv.c"
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include "SIG_AlgorithmInstance.h"
#include "yuanyang_inner.h"
#include "prng.h"

int prng_uses_system_randomness(void);
static void on_alrm(int sig) { (void)sig; _exit(124); }

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    int os_rng = prng_uses_system_randomness();
    unsigned char pk[YUANYANG_PK_BYTES], sk[YUANYANG_SK_BYTES], sn[YUANYANG_SIGNATURE_BYTES];
    unsigned long long pl = sizeof pk, sl = sizeof sk, nl = sizeof sn;
    unsigned char msg[16] = "sign-34-9 opt";

    if (strcmp(mode, "gen_sk") == 0) {
        int rc = sig_keygen(pk, &pl, sk, &sl);
        printf("os_rng=%d rc=%d\n", os_rng, rc);
        if (rc != 0) return 2;
        FILE *f = fopen(argv[2], "wb");
        if (!f) return 2;
        fwrite(sk, 1, sl, f);
        fclose(f);
        return 0;
    }
    if (strcmp(mode, "keygen") == 0) {
        signal(SIGALRM, on_alrm);
        alarm(2);
        int rc = sig_keygen(pk, &pl, sk, &sl);
        printf("os_rng=%d rc=%d\n", os_rng, rc);
        return 0;
    }
    if (strcmp(mode, "sign") == 0) {
        FILE *f = fopen(argv[2], "rb");
        if (!f) return 2;
        sl = fread(sk, 1, sizeof sk, f);
        fclose(f);
        signal(SIGALRM, on_alrm);
        alarm(2);
        int rc = sig_sign(sk, sl, msg, sizeof msg, sn, &nl);
        printf("os_rng=%d sign_rc=%d\n", os_rng, rc);
        return 0;
    }
    return 2;
}
EOF

# Build all binaries in parallel
gcc -shared -fPIC -O2 "$tmp/eio.c" -o "$tmp/libeio.so" &
p_eio=$!

build_ref1024() {
    # $1=out_bin $2=pairgen_c $3=keygen_c
    (
        cd "$REF/yuanyang-1024"
        gcc -std=gnu99 -O2 -DNGCC_KATS -w -I. -Ikeygen -Ikeygen/ntrugen/src \
            -Wl,--wrap=get_random_number "$tmp/ref1024_drv.c" \
            common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
            SIG_AlgorithmInstance.c sign.c sign_ntt.c vrfy.c sampler.c \
            "$3" "$2" keygen/perturbation.c keygen/fft.c keygen/security_loss.c \
            keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c \
            keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c \
            keygen/ntrugen/src/twiddles10.c -o "$1" -lm
    )
}

build_opt512() {
    # $1=out_bin $2=pairgen_c $3=keygen_c
    (
        cd "$OPT"
        gcc -std=c99 -O2 -DYUANYANG_HAVE_AVX2_IMPL=0 -w \
            -I. -Iyuanyang-512 -Iyuanyang-512/keygen -Iyuanyang-512/keygen/ntrugen/src \
            "$tmp/opt512_drv.c" \
            yuanyang-512/SIG_AlgorithmInstance.c yuanyang-512/codec.c yuanyang-512/common.c \
            yuanyang-512/ntt.c yuanyang-512/poly_inv_ntt.c "$3" \
            yuanyang-512/sign.c yuanyang-512/sign_ntt.c yuanyang-512/vrfy.c \
            "$2" yuanyang-512/keygen/perturbation.c \
            yuanyang-512/sampler.c yuanyang-512/prng.c yuanyang-512/fpr.c yuanyang-512/fft.c \
            yuanyang-512/keygen/fft.c yuanyang-512/keygen/security_loss.c \
            yuanyang-512/auxfunc.c yuanyang-512/drng.c yuanyang-512/drng_algorithm.c \
            yuanyang-512/keygen/ntrugen/src/ntrugen.c yuanyang-512/keygen/ntrugen/src/bigint.c \
            yuanyang-512/keygen/ntrugen/src/bigintgcd.c yuanyang-512/keygen/ntrugen/src/cfft.c \
            yuanyang-512/keygen/ntrugen/src/complex.c yuanyang-512/keygen/ntrugen/src/fft.c \
            yuanyang-512/keygen/ntrugen/src/twiddles9.c sysrng.c cpu_features.c \
            -o "$1" -lm
    )
}

build_ref1024 "$tmp/ref1024_unmod" "keygen/pairgen.c" "$REF/yuanyang-1024/keygen/keygen.c" & p_r1=$!
build_ref1024 "$tmp/ref1024_patch" "$tmp/ref1024_pairgen.c" "$tmp/ref1024_keygen.c" & p_r2=$!
build_opt512  "$tmp/opt512_unmod"  "yuanyang-512/keygen/pairgen.c" "yuanyang-512/keygen/keygen.c" & p_o1=$!
build_opt512  "$tmp/opt512_patch"  "$tmp/opt512_pairgen.c" "$tmp/opt512_keygen.c" & p_o2=$!

wait "$p_eio" || fail "build libeio.so failed"
wait "$p_r1"  || fail "build ref1024_unmod failed"
wait "$p_r2"  || fail "build ref1024_patch failed"
wait "$p_o1"  || fail "build opt512_unmod failed"
wait "$p_o2"  || fail "build opt512_patch failed"

# --- 2. Reference yuanyang-1024 tests (run hang-bound tasks in parallel) ---
out_norm_u=$("$tmp/ref1024_unmod" normal "$tmp/norm_u.bin")
out_norm_p=$("$tmp/ref1024_patch" normal "$tmp/norm_p.bin")
cmp -s "$tmp/norm_u.bin" "$tmp/norm_p.bin" || fail "patched ref1024 altered normal keypair"
printf 'ref1024 normal control (fa=-1) : unmod=(%s) patch=(%s) keys_identical=1\n' "$out_norm_u" "$out_norm_p"

# Launch the three 2-second hang tests concurrently
( set +e; "$tmp/ref1024_unmod" fa0 >"$tmp/fa0_u.out"; printf '%d\n' "$?" >"$tmp/fa0_u.rc" ) & p_h1=$!
( "$tmp/ref1024_unmod" fa3_batch >"$tmp/fa3_u.out" ) & p_h2=$!
( set +e; LD_PRELOAD="$tmp/libeio.so" "$tmp/opt512_unmod" keygen >"$tmp/opt_u.out"; printf '%d\n' "$?" >"$tmp/opt_u.rc" ) & p_h3=$!

# Run fast checks while the 2s alarms tick
out_fa0_p=$("$tmp/ref1024_patch" fa0)
out_fa1_u=$("$tmp/ref1024_unmod" fa1_3800)
out_fa1_p=$("$tmp/ref1024_patch" fa1_3800)
out_fa3_p=$("$tmp/ref1024_patch" fa3_batch)
out_sgn_u=$("$tmp/ref1024_unmod" sign_fa0)

out_opt_gen=$("$tmp/opt512_unmod" gen_sk "$tmp/opt_sk.bin")
out_opt_sgn=$(LD_PRELOAD="$tmp/libeio.so" "$tmp/opt512_unmod" sign "$tmp/opt_sk.bin")
out_opt_p=$(LD_PRELOAD="$tmp/libeio.so" "$tmp/opt512_patch" keygen)

wait "$p_h1" || fail "ref1024 fa0 subshell failed"
wait "$p_h2" || fail "ref1024 fa3_batch failed"
wait "$p_h3" || fail "opt512 keygen subshell failed"

fa0_u_rc=$(cat "$tmp/fa0_u.rc")
out_fa3_u=$(cat "$tmp/fa3_u.out")
opt_u_rc=$(cat "$tmp/opt_u.rc")

# Assertions on Ref 1024
[ "$fa0_u_rc" -eq 124 ] || fail "ref1024 unmod fa=0 expected SIGALRM exit 124, got $fa0_u_rc"
printf '%s\n' "$out_fa0_p" | grep -Fq 'rc=-3 ' || fail "ref1024 patch fa=0 expected rc=-3, got: $out_fa0_p"
printf 'ref1024 initial fail (fa=0)    : unmod_exit=%s (SIGALRM hang) patch=(%s)\n' "$fa0_u_rc" "$out_fa0_p"

printf '%s\n' "$out_fa1_u" | grep -Fq 'rc=0 calls=2 h_sym=511/511 h[512]=0 f_sym=511/511 f[512]=0 g_sym=511/511 g[512]=0 sign=0 verify=0' || \
    fail "ref1024 unmod fa=1 seed=3800 unexpected: $out_fa1_u"
printf '%s\n' "$out_fa1_p" | grep -Fq 'rc=-3 ' || fail "ref1024 patch fa=1 seed=3800 expected rc=-3, got: $out_fa1_p"
printf 'ref1024 mid-stream (fa=1,3800) : unmod=(%s) patch=(%s)\n' "$out_fa1_u" "$out_fa1_p"

printf '%s\n' "$out_fa3_u" | grep -Fq 'reused_rc0=3/20 verified=3 pre_rc0=0/20 rc_neg3=0/20 hang=17/20 other=0' || \
    fail "ref1024 unmod fa=3 unexpected: $out_fa3_u"
printf '%s\n' "$out_fa3_p" | grep -Fq 'reused_rc0=0/20 verified=0 pre_rc0=0/20 rc_neg3=20/20 hang=0/20 other=0' || \
    fail "ref1024 patch fa=3 unexpected: $out_fa3_p"
printf 'ref1024 mid-stream (fa=3, 20x) : unmod=(%s) patch=(%s)\n' "$out_fa3_u" "$out_fa3_p"

printf '%s\n' "$out_sgn_u" | grep -Fq 'sign_rc=-3 ' || fail "ref1024 unmod sig_sign fa=0 expected sign_rc=-3, got: $out_sgn_u"
printf 'ref1024 sig_sign control (fa=0): unmod=(%s)\n' "$out_sgn_u"

# --- 3. Assertions on Optimized yuanyang-512 OS-RNG mode ---
printf '%s\n' "$out_opt_gen" | grep -Fq 'os_rng=1 rc=0' || fail "opt512 OS-RNG normal keygen failed: $out_opt_gen"
[ "$opt_u_rc" -eq 124 ] || fail "opt512 unmod OS-RNG EIO expected SIGALRM exit 124, got $opt_u_rc"
printf '%s\n' "$out_opt_sgn" | grep -Fq 'os_rng=1 sign_rc=-3' || fail "opt512 unmod OS-RNG EIO sig_sign expected -3, got: $out_opt_sgn"
printf '%s\n' "$out_opt_p"   | grep -Fq 'os_rng=1 rc=-3' || fail "opt512 patch OS-RNG EIO expected rc=-3, got: $out_opt_p"
printf 'opt512  OS-RNG normal control  : (%s)\n' "$out_opt_gen"
printf 'opt512  OS-RNG getrandom=EIO   : unmod_keygen_exit=%s (SIGALRM hang) unmod_sign=(%s) patch_keygen=(%s)\n' \
    "$opt_u_rc" "$out_opt_sgn" "$out_opt_p"

printf 'ATTACK sign-34-9 CONFIRMED: fill_rand_doubles ignores prng_get_bytes failure, causing sig_keygen to hang on initial failure (Ref+Opt OS-RNG) or return rc=0 with a subfield / phase-reused key on mid-stream failure; sig_sign and patched controls return YUANYANG_BADARG (-3)\n'
