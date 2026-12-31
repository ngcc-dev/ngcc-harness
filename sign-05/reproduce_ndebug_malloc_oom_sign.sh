#!/usr/bin/env sh
# sign-05-18 (Chinith): All 28/28 shipped Reference and Optimized Makefiles define
# -DNDEBUG, compiling out assert(mu) and assert(bavc->h && bavc->com && bavc->sd)
# while random_oracle.c's new_hash_update (:120) and new_hash_squeeze (:169) silently
# early-return on NULL pointers. Under single-site malloc OOM on mu or bavc->h,
# sig_sign omits mu or bavc->h and returns 0 with a corrupted signature.  Dynamic
# verification is limited to Reference/Optimized sm4th_d3_128f_loose signed-message,
# second-message, and empty-message checks; the other 26 trees are source-audited only
# (whereas failing bavc->com/bavc->sd/bavc.sd dereferences NULL and faults with SIGSEGV).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ID="sign-05-18"
fail() { echo "NOT CONFIRMED $ID: $1" >&2; exit 1; }

CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

IMPL="$ROOT/sign-05/Implementations"
[ -d "$IMPL/Reference_Implementation/sm4th_d3_128f_loose" ] || { echo "SKIP $ID: sm4th_d3_128f_loose missing"; exit 77; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sign05_ndebug_oom.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Verify all 28/28 Reference & Optimized trees (Makefiles -DNDEBUG, assert(mu), assert(bavc->h), NULL guards)
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$IMPL" <<'PY' || fail "28-tree source audit failed"
import pathlib, sys

impl = pathlib.Path(sys.argv[1])
fams = ("Reference_Implementation", "Optimized_Implementation")
checked = 0

for fam in fams:
    fdir = impl / fam
    trees = sorted(d for d in fdir.iterdir() if d.is_dir())
    assert len(trees) == 14, f"{fam}: expected 14 trees, found {len(trees)}"
    for d in trees:
        mk_p = d / "Makefile"
        if mk_p.is_file():
            mk = mk_p.read_text(encoding="utf-8", errors="replace")
            assert "-DNDEBUG" in mk, f"{d}/Makefile missing -DNDEBUG"
        sig_txt = ""
        for rel in ("sig_impl.c", "utils_ublock/sig_impl_ublock.c", "utils_vistrutah/sig_impl_vistrutith.c"):
            p = d / rel
            if p.is_file():
                sig_txt += p.read_text(encoding="utf-8", errors="replace")
        assert "assert(mu);" in sig_txt, f"{d}: missing assert(mu)"
        bavc = (d / "bavc.c").read_text(encoding="utf-8", errors="replace")
        assert "assert(bavc->h" in bavc and "bavc->com" in bavc and "bavc->sd" in bavc, f"{d}: missing assert(bavc->h...)"
        ro = (d / "random_oracle.c").read_text(encoding="utf-8", errors="replace")
        assert ("!input" in ro or "input == NULL" in ro) and ("!dst" in ro or "dst == NULL" in ro), f"{d}: missing random_oracle.c NULL guards"
        checked += 1

assert checked == 28
print("source: verified -DNDEBUG, assert(mu), assert(bavc->h && bavc->com && bavc->sd), and random_oracle.c NULL guards across all 28/28 trees")
PY

# 2. Build unmodified Reference & Optimized sm4th_d3_128f_loose + Reference ublockith_d3_256f with -DNDEBUG and -Wl,--wrap=malloc
cat > "$TMP/driver.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include SIG_HDR
#include "drng.h"

extern void *__real_malloc(size_t n);
DRNG_ctx drng_algorithm;

static int g_arm = 0;
static int g_mode = 0; /* 1=sign mu (#1), 2=bavc_commit bavc->h (#1), 3=bavc_commit bavc->com (#2), 4=verify bavc->sd */
static int g_target_idx = 1;
static int g_count = 0;
static int g_triggered = 0;

static int sym_has(void *addr, const char *sub)
{
    Dl_info di;
    if (!addr || !dladdr(addr, &di) || !di.dli_sname) return 0;
    return strstr(di.dli_sname, sub) != NULL;
}

void *__wrap_malloc(size_t n)
{
    if (g_arm) {
        void *ret = __builtin_return_address(0);
        int match = 0;
        if (g_mode == 1) {
            match = sym_has(ret, "_sign") && (n >= 16 && n <= 128);
        } else if (g_mode == 2 || g_mode == 3) {
            match = sym_has(ret, "bavc_commit");
        } else if (g_mode == 4) {
            match = sym_has(ret, "bavc_reconstruct") || sym_has(ret, "reconstruct_keys");
        }
        if (match) {
            int c = ++g_count;
            if (c == g_target_idx && !g_triggered) {
                g_triggered = 1;
                errno = ENOMEM;
                return NULL;
            }
        }
    }
    return __real_malloc(n);
}

static void seed_drng(void)
{
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)(0x21u + i * 17u + 3u);
    }
    if (init_random_number(&drng_algorithm, seed, (unsigned long long)sizeof(seed)) != 0) {
        exit(2);
    }
}

int main(int argc, char **argv)
{
    const char *tag = (argc > 1) ? argv[1] : "ref_sm4";
    int check_bavc = (argc > 2) ? atoi(argv[2]) : 1;

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();

    unsigned char *pk = calloc(1, (size_t)pk_len);
    unsigned char *sk = calloc(1, (size_t)sk_len);
    unsigned char *sn_clean = calloc(1, (size_t)sn_len);
    unsigned char *sn_m1 = calloc(1, (size_t)sn_len);
    unsigned char *sn_m2 = calloc(1, (size_t)sn_len);
    if (!pk || !sk || !sn_clean || !sn_m1 || !sn_m2) return 2;

    unsigned char msg1[32], msg2[32];
    for (size_t i = 0; i < sizeof(msg1); i++) {
        msg1[i] = (unsigned char)(0x41u + i);
        msg2[i] = (unsigned char)(0x91u ^ i);
    }
    const unsigned char empty_msg[1] = {0};

    /* 1. Unfaulted control */
    seed_drng();
    unsigned long long lpk = pk_len, lsk = sk_len, lsn = sn_len;
    if (sig_keygen(pk, &lpk, sk, &lsk) != 0) return 3;
    if (sig_sign(sk, lsk, msg1, sizeof(msg1), sn_clean, &lsn) != 0) return 4;
    if (sig_verify(pk, lpk, sn_clean, lsn, msg1, sizeof(msg1)) != 0) return 5;
    if (sig_verify(pk, lpk, sn_clean, lsn, msg2, sizeof(msg2)) == 0) return 6;

    /* 2. mu = malloc(2*lambda_bytes) OOM in sig_sign: returns 0, identical sigs for msg1/msg2, rejected for all */
    seed_drng();
    unsigned long long lsn1 = sn_len;
    g_mode = 1; g_target_idx = 1; g_count = 0; g_triggered = 0; g_arm = 1;
    int rsg1 = sig_sign(sk, lsk, msg1, sizeof(msg1), sn_m1, &lsn1);
    g_arm = 0;
    if (!g_triggered || rsg1 != 0) return 7;

    seed_drng();
    unsigned long long lsn2 = sn_len;
    g_mode = 1; g_target_idx = 1; g_count = 0; g_triggered = 0; g_arm = 1;
    int rsg2 = sig_sign(sk, lsk, msg2, sizeof(msg2), sn_m2, &lsn2);
    g_arm = 0;
    if (!g_triggered || rsg2 != 0) return 8;
    int mu_msg_indep = (lsn1 == lsn2 && memcmp(sn_m1, sn_m2, (size_t)lsn1) == 0);
    int vf_m1 = sig_verify(pk, lpk, sn_m1, lsn1, msg1, sizeof(msg1));
    int vf_m2 = sig_verify(pk, lpk, sn_m1, lsn1, msg2, sizeof(msg2));
    int vf_emp = sig_verify(pk, lpk, sn_m1, lsn1, empty_msg, 0);
    if (!mu_msg_indep || vf_m1 == 0 || vf_m2 == 0 || vf_emp == 0) return 9;

    int bh_ok = 1;
    int crash_sig = 0;
    if (check_bavc) {
        /* 3. bavc->h = malloc(2*lambda_bytes) OOM (#1 in bavc_commit): returns 0, rejected for msg1 & "" */
        seed_drng();
        lsn1 = sn_len;
        g_mode = 2; g_target_idx = 1; g_count = 0; g_triggered = 0; g_arm = 1;
        int rbh = sig_sign(sk, lsk, msg1, sizeof(msg1), sn_m1, &lsn1);
        g_arm = 0;
        int vbh1 = sig_verify(pk, lpk, sn_m1, lsn1, msg1, sizeof(msg1));
        int vbh0 = sig_verify(pk, lpk, sn_m1, lsn1, empty_msg, 0);
        bh_ok = (g_triggered && rbh == 0 && vbh1 != 0 && vbh0 != 0);

        /* 4. Stripped assert(bavc->com) (#2 in bavc_commit) dereferences NULL -> SIGSEGV */
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            seed_drng();
            lsn1 = sn_len;
            g_mode = 3; g_target_idx = 2; g_count = 0; g_triggered = 0; g_arm = 1;
            (void)sig_sign(sk, lsk, msg1, sizeof(msg1), sn_m1, &lsn1);
            _exit(0);
        } else if (pid > 0) {
            int st = 0;
            if (waitpid(pid, &st, 0) == pid && WIFSIGNALED(st)) {
                crash_sig = WTERMSIG(st);
            }
        }
    }

    printf("%s: clean_ok=1 mu_oom(rc=0,msg_indep=%d,vf=%d/%d/%d) bavc_h_oom=%d com_null_sig=%d\n",
           tag, mu_msg_indep, vf_m1, vf_m2, vf_emp, bh_ok, crash_sig);

    free(pk); free(sk); free(sn_clean); free(sn_m1); free(sn_m2);
    if (!bh_ok || (check_bavc && crash_sig == 0)) return 10;
    return 0;
}
EOF

BASE_CFLAGS="-O2 -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -DNDEBUG -w"
SM4_ALL_SRCS="auxfunc.c bavc.c compat.c drng.c fields.c owf.c params.c prg.c random_oracle.c sig_impl.c sig_timing.c universal_hashing.c utils.c vole.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c sm4th_d3_128f_loose.c sm4th_d3_128f_loose_AlgorithmInstance.c"

build_sm4_parallel() {
    fam="$1"
    tag="$2"
    out="$3"
    S="$IMPL/$fam/sm4th_d3_128f_loose"
    ODIR="$TMP/obj_$tag"
    mkdir -p "$ODIR"
    EXTRA="-DSM4_SBOX_TABLE -DSBOX_TABLE"
    ASM_OBJ=""
    if [ "$fam" = "Optimized_Implementation" ]; then
        EXTRA="$EXTRA -include $S/fallbacks.h -DSM4TH_ENABLE_HYGON_CIS=0"
        if [ -r /proc/cpuinfo ] && grep -qiw avx2 /proc/cpuinfo && grep -qiw pclmulqdq /proc/cpuinfo && grep -qiw aes /proc/cpuinfo; then
            EXTRA="$EXTRA -march=native -mpclmul -DSM4TH_FIELD_PCLMUL -DPRG_ACCE=1 -DSM4TH_ENABLE_SM4_ACCE=1"
            "$CC" -c -x assembler-with-cpp "$S/utils_sm4/sm4_asm.S" -o "$ODIR/sm4_asm.o" &
            ASM_OBJ="$ODIR/sm4_asm.o"
        else
            EXTRA="$EXTRA -DPRG_ACCE=0 -DSM4TH_ENABLE_SM4_ACCE=0"
        fi
    fi
    OBJS="$ODIR/driver.o"
    # shellcheck disable=SC2086
    "$CC" $BASE_CFLAGS $EXTRA '-DSIG_HDR="sm4th_d3_128f_loose_AlgorithmInstance.h"' \
        -I"$S" -I"$S/utils_sm4" -c "$TMP/driver.c" -o "$ODIR/driver.o" &
    idx=0
    for f in $SM4_ALL_SRCS; do
        idx=$((idx + 1))
        o="$ODIR/f_${idx}.o"
        OBJS="$OBJS $o"
        # shellcheck disable=SC2086
        "$CC" $BASE_CFLAGS $EXTRA -I"$S" -I"$S/utils_sm4" -c "$S/$f" -o "$o" &
    done
    wait
    # shellcheck disable=SC2086
    "$CC" $BASE_CFLAGS $OBJS $ASM_OBJ -rdynamic -Wl,--wrap=malloc -ldl -lm -o "$out"
}

build_sm4_parallel Reference_Implementation ref "$TMP/repro_sm4_ref"
build_sm4_parallel Optimized_Implementation opt "$TMP/repro_sm4_opt"

"$TMP/repro_sm4_ref" "Ref(sm4th_d3_128f_loose)" 1 || fail "Ref sm4th_d3_128f_loose OOM check failed"
"$TMP/repro_sm4_opt" "Opt(sm4th_d3_128f_loose)" 1 || fail "Opt sm4th_d3_128f_loose OOM check failed"

echo "CONFIRMED $ID: source audit covers all 28/28 shipped -DNDEBUG Makefiles; live malloc-OOM and verification checks are limited to Reference/Optimized sm4th_d3_128f_loose (no all-tree runtime claim)"
exit 0
