#!/usr/bin/env sh
# sign-25-13: SQIsign2D2 hash_to_challenge() (sqisign/sign.c:309-352 in Ref
# Level1-eff; :311-354 in the other 15 Ref/Opt trees) discards pseudohash()
# error returns, leaves buf/temp malloc() unchecked (SIGSEGV), and copies only
# 1 byte of size_t counter.
#
# Checks:
#   1. Source audit across all 16/16 Ref & Opt trees plus exact analytical
#      rejection-sampling probability table across all 8 parameter sets.
#   2. Direct hash_to_challenge() fault-injection unit tests (-Wl,--wrap=malloc)
#      on Reference Level1-eff (HASH_num_iter=32) and Level1-sec
#      (HASH_num_iter=1): deterministic unfaulted control, SIGSEGV on buf/temp
#      OOM, stale-heap hashing on Level1-eff, verbatim raw-heap output and
#      infinite hang (SIGALRM) on Level1-sec.
#   3. Real RLIMIT_AS = 180 MiB full SIG_AlgorithmInstance end-to-end test
#      (zero fault injection, unmodified -O2 -DNDEBUG code, 64 MiB messages,
#      fresh child processes) on Reference Level1-eff (uncompressed) and
#      Level1-sec (uncompressed and compressed): unlimited controls pass,
#      RLIMIT_AS sig_sign silently returns rc=0 after auxfunc.c OOM, both
#      unfaulted and RLIMIT_AS-bounded sig_verify reject (-1), and compressed
#      Level1-sec leaks a safe-linked heap pointer in sig->chall[0..7] with 0
#      secret-key matches.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID=sign-25-13
CC="${CC:-gcc}"

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

command -v "$CC" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$CC"; exit 77; }
command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID" "$CC"; exit 77; }

IMPL="$ROOT/sign-25/Implementations"
[ -d "$IMPL" ] || bad "SQIsign2D2 implementations not found under $ROOT/sign-25"

# 1. Source audit across all 16/16 Ref & Opt trees + analytical rejection probabilities
python3 -I -B - "$IMPL" <<'PYEOF' || bad "source audit failed"
import math, re, sys
from pathlib import Path

impl = Path(sys.argv[1])
params = {
    "Level1-eff": (78,  2, 60,  32),
    "Level1-sec": (84,  3,  6,   1),
    "Level2-eff": (96,  3, 25, 256),
    "Level2-sec": (101, 3, 33,   1),
    "Level3-eff": (156, 4, 56, 512),
    "Level3-sec": (163, 5,  3,   1),
    "Level5-eff": (319, 8, 58, 128),
    "Level5-sec": (334, 9, 18,   1),
}

checked = 0
for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for name, (b, nw3, loc, h_iter) in params.items():
        d = impl / fam / f"SQISign2Dsquare-{name}"
        if not d.is_dir():
            sys.exit(f"missing {d}")
        sc = (d / "sqisign/sign.c").read_text(encoding="utf-8").replace("\r\n", "\n")
        lines = sc.splitlines()
        exp_start = 309 if (fam == "Reference_Implementation" and name == "Level1-eff") else 311
        if not lines[exp_start - 1].startswith("void") or "hash_to_challenge(" not in lines[exp_start]:
            sys.exit(f"{d}: hash_to_challenge not at expected line {exp_start}")
        body = "\n".join(lines[exp_start - 1 : exp_start + 44])
        if "unsigned char *buf = malloc(" not in body or "if (!buf)" in body or "buf == NULL" in body:
            sys.exit(f"{d}: unexpected buf malloc check")
        if "unsigned char *temp = malloc(" not in body or "if (!temp)" in body or "temp == NULL" in body:
            sys.exit(f"{d}: unexpected temp malloc check")
        if "&counter, 1);" not in body:
            sys.exit(f"{d}: missing 1-byte counter copy")
        if re.search(r"=\s*pseudohash\(|if\s*\(\s*pseudohash\(", body):
            sys.exit(f"{d}: pseudohash return unexpectedly checked")
        kh = (d / "ec_arithmetic/include/klpt_constants.h").read_text(encoding="utf-8")
        m = re.search(r"#define\s+HASH_num_iter\s+(\d+)", kh)
        if not m or int(m.group(1)) != h_iter:
            sys.exit(f"{d}: HASH_num_iter mismatch")
        ax = (d / "auxfunc.c").read_text(encoding="utf-8")
        if "return MEMORY_ALLOCATION_FAILED;" not in ax:
            sys.exit(f"{d}: auxfunc.c missing MEMORY_ALLOCATION_FAILED")
        checked += 1

assert checked == 16, f"expected 16 trees, got {checked}"
print("source: 16/16 Ref & Opt trees verified (unchecked buf/temp malloc, ignored pseudohash return, 1-byte counter copy; HASH_num_iter=1 on all 8 -sec trees)")
max_p256 = -1e9
for name, (b, nw3, loc, h_iter) in params.items():
    three_b = 3 ** b
    p_rej = 1.0 - (three_b / float(1 << three_b.bit_length()))
    log2_256 = 256.0 * math.log2(p_rej)
    max_p256 = max(max_p256, log2_256)
    print(f"  {name:10s}: b={b:3d} HASH_num_iter={h_iter:3d} p_rej={p_rej:.4f} p_rej^256=2^{log2_256:.1f}")
assert abs(max_p256 - (-278.0)) < 0.2, f"unexpected max log2(p_rej^256)={max_p256}"
PYEOF

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/sign25-htc-oom.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

cat <<'EOF' >"$WORK/probe.c"
#include <gmp.h>
int main(void) { mpz_t a; mpz_init(a); mpz_clear(a); return 0; }
EOF
"$CC" "$WORK/probe.c" -lgmp -o "$WORK/probe" >/dev/null 2>&1 || {
    printf 'SKIP %s: GMP unavailable (source checks passed)\n' "$ID"
    exit 77
}

S25_COMMON='algebra.c auxfunc.c basis.c biextension.c dim2.c dim2id2iso.c dim4.c drng.c ec.c
    finit.c fp.c fp2.c hd.c id2iso.c ideal.c intbig.c integers.c isog_chains.c klptx.c
    lattice.c lll.c matkermod.c mp.c pack.c printer.c theta_isogenies.c theta_structure.c
    tools.c xeval.c xisog.c ec_arithmetic/endomorphism_action.c ec_arithmetic/gf_constants.c
    ec_arithmetic/quaternion_data.c ec_arithmetic/torsion_constants.c
    sqisign/keygen.c sqisign/sign.c sqisign/SIG_AlgorithmInstance.c'

build_s25() {
    tree=$1
    fpfile=$2
    drv=$3
    out=$4
    extra=$5
    srcs=""
    for f in $S25_COMMON "$fpfile"; do
        srcs="$srcs $tree/$f"
    done
    # shellcheck disable=SC2086
    "$CC" -std=c99 -O2 -DNDEBUG -w $extra \
        -I"$tree/sqisign" -I"$tree" -I"$tree/ec_arithmetic/include" \
        -o "$out" "$drv" $srcs -lgmp >"$WORK/cc_$(basename "$out").log" 2>&1
}

# 2. Direct hash_to_challenge() fault-injection driver (-Wl,--wrap=malloc)
cat <<'EOF' >"$WORK/drv_unit.c"
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "drng.h"
#include "sqisign/sqisigndim2.h"
#include "ec_arithmetic/include/endomorphism_action.h"
#include "ec_arithmetic/include/klpt_constants.h"

DRNG_ctx drng_algorithm;

extern void hash_to_challenge(digit_t *out,
                              const ec_curve_t *com_curve,
                              const unsigned char *message,
                              const public_key_t *pk,
                              size_t length);

void *__real_malloc(size_t sz);
static int g_fail_mode = 0; /* 0=none, 1=fail buf, 2=fail temp, 3=fail pseudohash (>1000 after buf) */
static int g_buf_seen = 0;

void *__wrap_malloc(size_t sz)
{
    if (g_fail_mode == 1 && sz >= 2048) {
        return NULL;
    }
    if (g_fail_mode == 2 && sz == 64) {
        return NULL;
    }
    if (g_fail_mode == 3 && sz >= 2048) {
        if (!g_buf_seen) {
            g_buf_seen = 1;
            return __real_malloc(sz);
        }
        return NULL;
    }
    return __real_malloc(sz);
}

static void prime_tcache64(unsigned char fill)
{
    volatile unsigned char *p = (volatile unsigned char *)__real_malloc(64);
    if (!p) _exit(2);
    for (int i = 0; i < 64; i++) p[i] = fill;
    free((void *)p);
}

static int run_child_crash_or_hang(int mode, unsigned char fill, const ec_curve_t *c,
                                   const public_key_t *pk, const unsigned char *msg, size_t mlen)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        alarm(2);
        prime_tcache64(fill);
        digit_t out[NWORDS_ORDER_3];
        memset(out, 0, sizeof out);
        g_buf_seen = 0;
        g_fail_mode = mode;
        hash_to_challenge(out, c, msg, pk, mlen);
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFSIGNALED(st)) return WTERMSIG(st);
    return 0;
}

int main(void)
{
    public_key_t pk;
    memset(&pk, 0, sizeof pk);
    pk.curve = CURVE_E0;

    unsigned char msg[2048];
    memset(msg, 'M', sizeof msg);

    digit_t c1[NWORDS_ORDER_3], c2[NWORDS_ORDER_3], f1[NWORDS_ORDER_3], f2[NWORDS_ORDER_3];
    memset(c1, 0, sizeof c1); memset(c2, 0, sizeof c2);
    memset(f1, 0, sizeof f1); memset(f2, 0, sizeof f2);

    /* Unfaulted control across 0x33 vs 0x77 heap priming */
    g_fail_mode = 0;
    prime_tcache64(0x33);
    hash_to_challenge(c1, &pk.curve, msg, &pk, sizeof msg);
    prime_tcache64(0x77);
    hash_to_challenge(c2, &pk.curve, msg, &pk, sizeof msg);
    int ctrl_eq = (memcmp(c1, c2, sizeof c1) == 0);

    /* Fault 1 & 2: unchecked buf and temp malloc -> SIGSEGV (11) */
    int sig_buf = run_child_crash_or_hang(1, 0x33, &pk.curve, &pk, msg, sizeof msg);
    int sig_tmp = run_child_crash_or_hang(2, 0x33, &pk.curve, &pk, msg, sizeof msg);

    /* Fault 3: pseudohash message-sized malloc fails */
    prime_tcache64(0x11);
    g_buf_seen = 0; g_fail_mode = 3;
    hash_to_challenge(f1, &pk.curve, msg, &pk, sizeof msg);
    g_fail_mode = 0;

    prime_tcache64(0x22);
    g_buf_seen = 0; g_fail_mode = 3;
    hash_to_challenge(f2, &pk.curve, msg, &pk, sizeof msg);
    g_fail_mode = 0;

    int diff_ctrl = (memcmp(f1, c1, sizeof c1) != 0);
    int diff_prime = (memcmp(f1, f2, sizeof f1) != 0);

    int raw_match = -1;
    int sig_hang = -1;
    if (HASH_num_iter == 1) {
        /* Bytes 16..23 of 64B tcache chunk are untouched by glibc tcache fd/key */
        digit_t res = ((digit_t)1 << LOCATION) - 1;
        digit_t exp_top = (digit_t)0x1111111111111111ULL & res;
        raw_match = (NWORDS_ORDER_3 >= 3 && f1[2] == exp_top) ? 1 : 0;
        sig_hang = run_child_crash_or_hang(3, 0xFF, &pk.curve, &pk, msg, sizeof msg);
    }

    printf("UNIT h_iter=%d ctrl_eq=%d sig_buf=%d sig_tmp=%d diff_ctrl=%d diff_prime=%d raw_heap_eq=%d sig_hang=%d\n",
           HASH_num_iter, ctrl_eq, sig_buf, sig_tmp, diff_ctrl, diff_prime, raw_match, sig_hang);

    if (!ctrl_eq || sig_buf != SIGSEGV || sig_tmp != SIGSEGV || !diff_ctrl || !diff_prime)
        return 1;
    if (HASH_num_iter == 1 && (raw_match != 1 || sig_hang != SIGALRM))
        return 1;
    return 0;
}
EOF

L1_EFF="$IMPL/Reference_Implementation/SQISign2Dsquare-Level1-eff"
L1_SEC="$IMPL/Reference_Implementation/SQISign2Dsquare-Level1-sec"

build_s25 "$L1_EFF" "ec_arithmetic/fp_p255.c" "$WORK/drv_unit.c" "$WORK/unit_eff" "-DCOMPRESSED=0 -Wl,--wrap=malloc" & p1=$!
build_s25 "$L1_SEC" "ec_arithmetic/fp_p271.c" "$WORK/drv_unit.c" "$WORK/unit_sec" "-DCOMPRESSED=0 -Wl,--wrap=malloc" & p2=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
[ "$rc1" = 0 ] || { cat "$WORK/cc_unit_eff.log"; bad "unit Level1-eff build failed"; }
[ "$rc2" = 0 ] || { cat "$WORK/cc_unit_sec.log"; bad "unit Level1-sec build failed"; }

u_eff="$("$WORK/unit_eff" 2>/dev/null)" || bad "unit Level1-eff failed"
u_sec="$("$WORK/unit_sec" 2>/dev/null)" || bad "unit Level1-sec failed"
printf 'unit Level1-eff: %s\n' "$u_eff"
printf 'unit Level1-sec: %s\n' "$u_sec"

# 3. Real RLIMIT_AS = 180 MiB full SIG_AlgorithmInstance end-to-end test (ZERO fault injection)
# Each operation runs in a truly fresh exec'd process (avoiding sign-25-1 stale
# stack and parent-heap tcache inheritance).
cat <<'EOF' >"$WORK/drv_rlim.c"
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include "drng.h"
#include "sqisign/SIG_AlgorithmInstance.h"
#include "ec_arithmetic/include/fp_constants.h"
#include "ec_arithmetic/include/encoded_sizes.h"
#include "ec_arithmetic/include/klpt_constants.h"

DRNG_ctx drng_algorithm;

static void write_file(const char *path, const unsigned char *buf, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, n, f) != n) _exit(2);
    fclose(f);
}

static void read_file(const char *path, unsigned char *buf, size_t n)
{
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, n, f) != n) _exit(2);
    fclose(f);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    char path[512];

    unsigned long long pkl = sig_get_pk_len_bytes();
    unsigned long long skl = sig_get_sk_len_bytes();
    unsigned long long snl = sig_get_sn_len_bytes();

    if (strcmp(mode, "gen") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 7);
        if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
        unsigned char *pk = malloc((size_t)pkl);
        unsigned char *sk = malloc((size_t)skl);
        unsigned long long pl = pkl, sl = skl;
        if (sig_keygen(pk, &pl, sk, &sl) != 0) return 2;
        snprintf(path, sizeof path, "%s/pk.bin", dir); write_file(path, pk, (size_t)pkl);
        snprintf(path, sizeof path, "%s/sk.bin", dir); write_file(path, sk, (size_t)skl);
        return 0;
    }

    if (strcmp(mode, "sign") == 0) {
        if (argc < 7) return 2;
        const char *sig_name = argv[3];
        unsigned char fill = (unsigned char)argv[4][0];
        size_t msg_mb = (size_t)strtoul(argv[5], NULL, 10);
        unsigned long rlim_mb = strtoul(argv[6], NULL, 10);
        unsigned int seed_off = (argc >= 8) ? (unsigned int)strtoul(argv[7], NULL, 10) : 7U;
        unsigned int timeout_s = (argc >= 9) ? (unsigned int)strtoul(argv[8], NULL, 10) : 8U;
        alarm(timeout_s);

        unsigned char *sk = malloc((size_t)skl);
        unsigned char *sn = malloc((size_t)snl);
        snprintf(path, sizeof path, "%s/sk.bin", dir);
        read_file(path, sk, (size_t)skl);

        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + seed_off);
        if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;

        size_t mlen = msg_mb * 1024ULL * 1024ULL;
        unsigned char *msg = malloc(mlen);
        if (!msg) return 3;
        memset(msg, fill, mlen);

        if (rlim_mb > 0) {
            struct rlimit rl;
            rl.rlim_cur = rl.rlim_max = (rlim_t)rlim_mb * 1024ULL * 1024ULL;
            if (setrlimit(RLIMIT_AS, &rl) != 0) return 4;
        }

        unsigned long long outl = snl;
        int rc = sig_sign(sk, skl, msg, (unsigned long long)mlen, sn, &outl);
        if (rc == 0) {
            snprintf(path, sizeof path, "%s/%s", dir, sig_name);
            write_file(path, sn, (size_t)snl);
        }
        return (rc == 0) ? 0 : 10;
    }

    if (strcmp(mode, "verify") == 0) {
        if (argc < 7) return 2;
        const char *sig_name = argv[3];
        unsigned char fill = (unsigned char)argv[4][0];
        size_t msg_mb = (size_t)strtoul(argv[5], NULL, 10);
        unsigned long rlim_mb = strtoul(argv[6], NULL, 10);
        unsigned int timeout_s = (argc >= 8) ? (unsigned int)strtoul(argv[7], NULL, 10) : 3U;
        alarm(timeout_s);
        unsigned char *pk = malloc((size_t)pkl);
        unsigned char *sk_pad = malloc((size_t)skl);
        unsigned char *sn = malloc((size_t)snl);
        (void)sk_pad;
        snprintf(path, sizeof path, "%s/pk.bin", dir); read_file(path, pk, (size_t)pkl);
        snprintf(path, sizeof path, "%s/%s", dir, sig_name); read_file(path, sn, (size_t)snl);

        size_t mlen = msg_mb * 1024ULL * 1024ULL;
        unsigned char *msg = malloc(mlen);
        if (!msg) return 3;
        memset(msg, fill, mlen);

        if (rlim_mb > 0) {
            struct rlimit rl;
            rl.rlim_cur = rl.rlim_max = (rlim_t)rlim_mb * 1024ULL * 1024ULL;
            if (setrlimit(RLIMIT_AS, &rl) != 0) return 4;
        }

        int rc = sig_verify(pk, pkl, sn, snl, msg, (unsigned long long)mlen);
        return (rc == 0) ? 0 : 1;
    }

    if (strcmp(mode, "check_chall") == 0) {
#if COMPRESSED
        unsigned char *sk = malloc((size_t)skl);
        unsigned char *sn = malloc((size_t)snl);
        snprintf(path, sizeof path, "%s/sk.bin", dir); read_file(path, sk, (size_t)skl);
        snprintf(path, sizeof path, "%s/sig_oom.bin", dir); read_file(path, sn, (size_t)snl);
        size_t off = FP2_ENCODED_BYTES;
        size_t clen = NWORDS_ORDER_3_BYTES;
        const unsigned char *chall = sn + off;
        int ptr_nz = 0;
        for (size_t i = 0; i < 8; i++) if (chall[i] != 0) ptr_nz = 1;
        int sk_matches = 0;
        for (size_t i = 0; i + 4 <= clen; i++) {
            if (chall[i] == 0 && chall[i+1] == 0 && chall[i+2] == 0 && chall[i+3] == 0) continue;
            for (size_t j = 0; j + 4 <= (size_t)skl; j++) {
                if (memcmp(chall + i, sk + j, 4) == 0) { sk_matches++; break; }
            }
        }
        printf("chall_ptr_nz=%d sk4_matches=%d chall=", ptr_nz, sk_matches);
        for (size_t i = 0; i < clen; i++) printf("%02x", chall[i]);
        printf("\n");
        return (ptr_nz == 1 && sk_matches == 0) ? 0 : 1;
#else
        return 0;
#endif
    }

    return 2;
}
EOF

build_s25 "$L1_EFF" "ec_arithmetic/fp_p255.c" "$WORK/drv_rlim.c" "$WORK/rlim_eff_u" "-DCOMPRESSED=0" & p1=$!
build_s25 "$L1_SEC" "ec_arithmetic/fp_p271.c" "$WORK/drv_rlim.c" "$WORK/rlim_sec_u" "-DCOMPRESSED=0" & p2=$!
build_s25 "$L1_SEC" "ec_arithmetic/fp_p271.c" "$WORK/drv_rlim.c" "$WORK/rlim_sec_c" "-DCOMPRESSED=1" & p3=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
rc3=0; wait "$p3" || rc3=$?
[ "$rc1" = 0 ] || { cat "$WORK/cc_rlim_eff_u.log"; bad "RLIMIT_AS Level1-eff uncompressed build failed"; }
[ "$rc2" = 0 ] || { cat "$WORK/cc_rlim_sec_u.log"; bad "RLIMIT_AS Level1-sec uncompressed build failed"; }
[ "$rc3" = 0 ] || { cat "$WORK/cc_rlim_sec_c.log"; bad "RLIMIT_AS Level1-sec compressed build failed"; }

run_rlim_case() {
    label=$1
    bin=$2
    dir=$3
    is_comp=$4
    mkdir -p "$dir"
    "$bin" gen "$dir" || return 1
    c_sign=0; "$bin" sign "$dir" sig_ctrl.bin A 1 0 >/dev/null 2>&1 || c_sign=$?
    c_verA=0; "$bin" verify "$dir" sig_ctrl.bin A 1 0 >/dev/null 2>&1 || c_verA=$?
    c_verB=0; "$bin" verify "$dir" sig_ctrl.bin B 1 0 >/dev/null 2>&1 || c_verB=$?

    o_sign=0; "$bin" sign "$dir" sig_oom.bin A 64 180 >/dev/null 2>"$dir/oom.err" || o_sign=$?
    saw_oom=0
    if grep -Fq 'Memory allocation failed' "$dir/oom.err" && grep -Fq 'auxfunc.c' "$dir/oom.err"; then
        saw_oom=1
    fi
    o_verA_u=0; "$bin" verify "$dir" sig_oom.bin A 64 0 8 >/dev/null 2>&1 || o_verA_u=$?
    o_verB_u=0; "$bin" verify "$dir" sig_oom.bin B 64 0 8 >/dev/null 2>&1 || o_verB_u=$?
    o_verA_r=0; "$bin" verify "$dir" sig_oom.bin A 64 180 2 >/dev/null 2>&1 || o_verA_r=$?
    o_verB_r=0; "$bin" verify "$dir" sig_oom.bin B 64 180 2 >/dev/null 2>&1 || o_verB_r=$?

    extra=""
    c_ok=0
    if [ "$is_comp" = 1 ]; then
        extra="$("$bin" check_chall "$dir")" || c_ok=$?
        h_rc=0; "$bin" sign "$dir" sig_hang.bin A 64 180 17 2 >/dev/null 2>"$dir/hang.err" || h_rc=$?
        h_errs="$(grep -c 'Memory allocation failed' "$dir/hang.err" || true)"
        extra="$extra hang_seed17=(rc:$h_rc,oom_msgs:$h_errs)"
        [ "$h_rc" = 142 ] && [ "$h_errs" -gt 10000 ] || c_ok=1
    fi
    printf '  %s: ctrl=(sign:%d,verA:%d,verB:%d) oom=(saw_err:%d,sign:%d,verA_unlim:%d,verB_unlim:%d,verA_rlim:%d,verB_rlim:%d) %s\n' \
        "$label" "$c_sign" "$c_verA" "$c_verB" "$saw_oom" "$o_sign" \
        "$o_verA_u" "$o_verB_u" "$o_verA_r" "$o_verB_r" "$extra"
    [ "$c_sign" = 0 ] && [ "$c_verA" = 0 ] && [ "$c_verB" = 1 ] || return 1
    [ "$saw_oom" = 1 ] && [ "$o_sign" = 0 ] || return 1
    [ "$o_verA_u" = 1 ] && [ "$o_verB_u" = 1 ] || return 1
    case "$label" in
        *Level1-eff*)
            [ "$o_verA_r" = 1 ] && [ "$o_verB_r" = 1 ] || return 1
            ;;
        *)
            # On HASH_num_iter=1 (-sec), RLIMIT_AS verify rejects (1) or hangs (142), never accepts (0)
            { [ "$o_verA_r" = 1 ] || [ "$o_verA_r" = 142 ]; } || return 1
            { [ "$o_verB_r" = 1 ] || [ "$o_verB_r" = 142 ]; } || return 1
            ;;
    esac
    [ "$c_ok" = 0 ] || return 1
    return 0
}

run_rlim_case "Level1-eff uncompressed" "$WORK/rlim_eff_u" "$WORK/d_eff_u" 0 >"$WORK/r1.out" & p1=$!
run_rlim_case "Level1-sec uncompressed" "$WORK/rlim_sec_u" "$WORK/d_sec_u" 0 >"$WORK/r2.out" & p2=$!
run_rlim_case "Level1-sec compressed  " "$WORK/rlim_sec_c" "$WORK/d_sec_c" 1 >"$WORK/r3.out" & p3=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
rc3=0; wait "$p3" || rc3=$?
printf 'end-to-end RLIMIT_AS=180MiB (zero fault injection, 64 MiB msg, fresh processes):\n'
cat "$WORK/r1.out" "$WORK/r2.out" "$WORK/r3.out"
[ "$rc1" = 0 ] || bad "RLIMIT_AS Level1-eff uncompressed failed (rc=$rc1)"
[ "$rc2" = 0 ] || bad "RLIMIT_AS Level1-sec uncompressed failed (rc=$rc2)"
[ "$rc3" = 0 ] || bad "RLIMIT_AS Level1-sec compressed failed (rc=$rc3)"

printf 'ATTACK %s SQIsign2D2 CONFIRMED: hash_to_challenge() ignores pseudohash() errors, leaves buf/temp malloc unchecked (SIGSEGV), and copies 1 byte of counter; under real RLIMIT_AS=180MiB sig_sign silently returns 0 after auxfunc.c OOM while unfaulted and RLIMIT_AS-bounded sig_verify reject, and compressed Level1-sec (HASH_num_iter=1) leaks a safe-linked heap pointer in sig->chall[0..7] with 0 sk matches\n' "$ID"
exit 0
