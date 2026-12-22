#!/bin/sh
# kem-25-10: symmetrics/hashkdf.c discards the return status of contest helpers
# pseudohash and pseudoXOF (hashkdf.c:58-119) across all 48 NEV trees. In
# cca.c:21-31, kem_cca_enc calls Hash2(kr, buf, 2 * SEED_BYTES) into an
# uninitialized stack array kr, copies kr[0..SEED_BYTES-1] to ss, and returns 0.
# For the eight SEED_BYTES=32 and SEED_BYTES=64 sets, Hash2 calls pseudohash
# (auxfunc.c:204,229,246,358,375), so a single fixed-size allocation failure
# leaves kr untouched and returns 0 with the previous caller's shared secret or
# stack residue while honest decapsulation rejects (rc_d=1). For the four
# SEED_BYTES=16 sets, Hash2 maps to allocation-free sm3hash (0 heap allocs), so
# even a Hash(pk) OOM does not reuse ss.
#
# Checks all 48 NEV trees in source, then builds Reference NEV-R2 (SEED_BYTES=32),
# NEV-R3 (SEED_BYTES=64), and NEV-R1 (SEED_BYTES=16 control) in mktemp -d with
# -Wl,--wrap=malloc failing only auxfunc.c Hash2 (or Hash(pk) for NEV-R1)
# allocations. Never writes into the source tree; works from ngcc1 or ngcc-harness.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-25-10
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

I=kem-25/Implementations
n=0
for d in "$I"/Reference_Implementation/NEV-* \
         "$I"/Optimized_Implementation/avx2/NEV-* \
         "$I"/Additional_Implementation/aarch64/NEV-* \
         "$I"/Additional_Implementation/neon/NEV-*; do
    [ -d "$d" ] || continue
    hf="$d/symmetrics/hashkdf.c"
    af="$d/symmetrics/auxfunc.c"
    cf="$d/cca.c"
    wf="$d/kat_test/KEM_AlgorithmInstance.c"
    grep -Fq 'pseudoXOF(outlen * 8, in, inlen * 8, out);' "$hf" &&
        grep -Fq 'sm3hash(256, in, inlen * 8, out);' "$hf" &&
        grep -Fq 'pseudohash(512, in, inlen * 8, out);' "$hf" &&
        grep -Fq 'pseudohash(1024, in, inlen * 8, out);' "$hf" || bad "$hf differs from archive"
    grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$af" || bad "$af differs from archive"
    grep -Fq 'Hash2(kr, buf, 2 * SEED_BYTES);' "$cf" &&
        grep -Fq 'for (int i = 0; i < SEED_BYTES; ++i) ss[i] = kr[i];' "$cf" || bad "$cf differs from archive"
    grep -Fq 'return kem_cca_enc(ss,ct,pk);' "$wf" &&
        grep -Fq 'return kem_cca_dec(ss,ct,sk);' "$wf" || bad "$wf differs from archive"
    n=$((n + 1))
done
[ "$n" = 48 ] || bad "expected 48 NEV trees, found $n"
echo "source: all 48 NEV trees discard pseudohash/pseudoXOF status in symmetrics/hashkdf.c and return 0 from kem_enc"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

cat <<'EOF' >"$scratch/drv.c"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "api.h"
#include "kat_test/drng.h"
#include "kat_test/KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t);
int __real_pseudohash(int, const unsigned char *, unsigned long long, unsigned char *);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);

/* arm_mode: 0=off, 1=Hash2 (pseudohash on 2*SEED_BYTES), 2=Hash(pk) (pseudoXOF on SEED_BYTES=16) */
static int arm_mode = 0;
static int target_idx = 0;
static int inside_target = 0;
static int alloc_seen = 0;
static int fail_hits = 0;
static size_t failed_sz = 0;
static int hash2_alloc_total = 0;

void *__wrap_malloc(size_t n) {
    if (inside_target) {
        if (arm_mode == 1) hash2_alloc_total++;
        if (alloc_seen++ == target_idx) {
            fail_hits++;
            failed_sz = n;
            return NULL;
        }
    }
    return __real_malloc(n);
}

int __wrap_pseudohash(int dlen, const unsigned char *msg, unsigned long long mlen_bits, unsigned char *dgst) {
    int match = (arm_mode == 1 && dlen == SEED_BYTES * 16 &&
                 mlen_bits == (unsigned long long)(2 * SEED_BYTES) * 8ULL);
    if (match) { inside_target = 1; alloc_seen = 0; }
    int rc = __real_pseudohash(dlen, msg, mlen_bits, dgst);
    if (match) inside_target = 0;
    return rc;
}

int __wrap_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen_bits, unsigned char *out) {
    int match = (arm_mode == 2 && olen == (unsigned long long)SEED_BYTES * 8ULL &&
                 mlen_bits == (unsigned long long)KEM_CCA_PK_BYTES * 8ULL);
    if (match) { inside_target = 1; alloc_seen = 0; }
    int rc = __real_pseudoXOF(olen, msg, mlen_bits, out);
    if (match) inside_target = 0;
    return rc;
}

__attribute__((noinline)) static void spray_a5(void) {
    volatile unsigned char buf[16384];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0xA5;
}

static int is_all(const unsigned char *p, size_t n, unsigned char v) {
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}

int main(int argc, char **argv) {
    unsigned char seed[48];
    int off = (argc > 2) ? atoi(argv[2]) : 0;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(13 * i + 7 + off);
    init_random_number(&drng_algorithm, seed, 48);

    unsigned long long pk_l = kem_get_pk_len_bytes(), sk_l = kem_get_sk_len_bytes();
    unsigned long long ct_l = kem_get_ct_len_bytes(), ss_l = kem_get_ss_len_bytes();
    unsigned char *pk1 = calloc(pk_l, 1), *sk1 = calloc(sk_l, 1);
    unsigned char *pk2 = calloc(pk_l, 1), *sk2 = calloc(sk_l, 1);
    unsigned char *ct1 = calloc(ct_l, 1), *ct2 = calloc(ct_l, 1);
    unsigned char *ss1 = calloc(ss_l, 1), *ss2 = calloc(ss_l, 1), *ssd = calloc(ss_l, 1);
    if (!pk1 || !sk1 || !pk2 || !sk2 || !ct1 || !ct2 || !ss1 || !ss2 || !ssd) return 2;

    if (argc > 1 && strcmp(argv[1], "fresh") == 0) {
        kem_keygen(pk1, &pk_l, sk1, &sk_l);
        arm_mode = 1; target_idx = 0; fail_hits = 0; failed_sz = 0;
        int rc_e = kem_enc(pk1, pk_l, ss2, &ss_l, ct2, &ct_l);
        arm_mode = 0;
        int rc_d = kem_dec(sk1, sk_l, ct2, ct_l, ssd, &ss_l);
        printf("fresh rc_e=%d rc_d=%d hits=%d sz=%zu zero=%d ss=",
               rc_e, rc_d, fail_hits, failed_sz, is_all(ss2, ss_l, 0));
        for (unsigned long long i = 0; i < ss_l; i++) printf("%02x", ss2[i]);
        printf("\n");
        return 0;
    }

    kem_keygen(pk1, &pk_l, sk1, &sk_l);
    kem_keygen(pk2, &pk_l, sk2, &sk_l);

    /* Unfaulted control round trip */
    int rc_e0 = kem_enc(pk1, pk_l, ss1, &ss_l, ct1, &ct_l);
    int rc_d0 = kem_dec(sk1, sk_l, ct1, ct_l, ssd, &ss_l);
    int ctrl = (rc_e0 == 0 && rc_d0 == 0 && memcmp(ss1, ssd, ss_l) == 0);

    if (SEED_BYTES == 16) {
        /* Control 1: Hash2 uses allocation-free sm3hash (0 heap allocs) */
        kem_enc(pk1, pk_l, ss1, &ss_l, ct1, &ct_l);
        arm_mode = 1; target_idx = 0; hash2_alloc_total = 0; fail_hits = 0;
        int rc_e_h2 = kem_enc(pk2, pk_l, ss2, &ss_l, ct2, &ct_l);
        arm_mode = 0;
        int rc_d_h2 = kem_dec(sk2, sk_l, ct2, ct_l, ssd, &ss_l);
        int reused_h2 = (memcmp(ss2, ss1, ss_l) == 0);
        int dec_eq_h2 = (memcmp(ss2, ssd, ss_l) == 0);

        /* Control 2: even failing Hash(pk) (pseudoXOF) does not reuse ss or leak 0xA5 */
        kem_enc(pk1, pk_l, ss1, &ss_l, ct1, &ct_l);
        arm_mode = 2; target_idx = 0; fail_hits = 0; failed_sz = 0;
        int rc_e_hp = kem_enc(pk2, pk_l, ss2, &ss_l, ct2, &ct_l);
        arm_mode = 0;
        int rc_d_hp = kem_dec(sk2, sk_l, ct2, ct_l, ssd, &ss_l);
        int reused_hp = (memcmp(ss2, ss1, ss_l) == 0);
        size_t sz_hp = failed_sz;

        spray_a5();
        arm_mode = 2; target_idx = 0; fail_hits = 0;
        kem_enc(pk2, pk_l, ss2, &ss_l, ct2, &ct_l);
        arm_mode = 0;
        int a5_hp = is_all(ss2, ss_l, 0xA5);

        printf("SB=16 ctrl=%d hash2_allocs=%d rc_e_h2=%d rc_d_h2=%d reused_h2=%d dec_eq_h2=%d "
               "hashpk_sz=%zu rc_e_hp=%d rc_d_hp=%d reused=%d a5=%d\n",
               ctrl, hash2_alloc_total, rc_e_h2, rc_d_h2, reused_h2, dec_eq_h2,
               sz_hp, rc_e_hp, rc_d_hp, reused_hp, a5_hp);
        return 0;
    }

    /* SEED_BYTES=32 / 64: fail Hash2 allocation #0 (cascade_0x00_msg) and #1 (hmac temp1) */
    int rc_e[2], rc_d[2], reused[2], dec_eq[2];
    size_t sz[2];
    for (int idx = 0; idx < 2; idx++) {
        kem_enc(pk1, pk_l, ss1, &ss_l, ct1, &ct_l);
        arm_mode = 1; target_idx = idx; fail_hits = 0; failed_sz = 0;
        rc_e[idx] = kem_enc(pk2, pk_l, ss2, &ss_l, ct2, &ct_l);
        arm_mode = 0;
        rc_d[idx] = kem_dec(sk2, sk_l, ct2, ct_l, ssd, &ss_l);
        reused[idx] = (fail_hits == 1 && memcmp(ss2, ss1, ss_l) == 0);
        dec_eq[idx] = (memcmp(ss2, ssd, ss_l) == 0);
        sz[idx] = failed_sz;
    }

    /* Stack spray 0xA5 then fault Hash2 */
    spray_a5();
    arm_mode = 1; target_idx = 0; fail_hits = 0;
    int rc_e_a5 = kem_enc(pk2, pk_l, ss2, &ss_l, ct2, &ct_l);
    arm_mode = 0;
    int rc_d_a5 = kem_dec(sk2, sk_l, ct2, ct_l, ssd, &ss_l);
    int a5 = (fail_hits == 1 && is_all(ss2, ss_l, 0xA5));

    /* Faulted kem_dec on honest ciphertext must reject (0/5 accepts) */
    int dec_acc = 0;
    for (int t = 0; t < 5; t++) {
        kem_enc(pk1, pk_l, ss1, &ss_l, ct1, &ct_l);
        arm_mode = 1; target_idx = 0; fail_hits = 0;
        if (kem_dec(sk1, sk_l, ct1, ct_l, ssd, &ss_l) == 0) dec_acc++;
        arm_mode = 0;
    }

    printf("SB=%d ctrl=%d m0(sz=%zu,rc_e=%d,rc_d=%d,ss_eq_prev=%d,dec_eq=%d) "
           "m1(sz=%zu,rc_e=%d,rc_d=%d,ss_eq_prev=%d,dec_eq=%d) "
           "spray(rc_e=%d,rc_d=%d,a5=%d) dec_fault_acc=%d/5\n",
           SEED_BYTES, ctrl,
           sz[0], rc_e[0], rc_d[0], reused[0], dec_eq[0],
           sz[1], rc_e[1], rc_d[1], reused[1], dec_eq[1],
           rc_e_a5, rc_d_a5, a5, dec_acc);
    return 0;
}
EOF

srcs='poly.c ntt.c owpke.c verify.c sample.c pack.c cca.c cpa.c
      symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c
      kat_test/rng.c kat_test/drng.c kat_test/KEM_AlgorithmInstance.c'
cf='-O3 -march=native -fomit-frame-pointer -std=c99 -w -DUSE_ICCS -I. -Isymmetrics -Ikat_test'
wf='-Wl,--wrap=malloc,--wrap=pseudohash,--wrap=pseudoXOF'

build() { # name PARAMS
    (cd "$I/Reference_Implementation/$1" && \
        gcc $cf -DPARAMS=$2 -o "$scratch/$1" "$scratch/drv.c" $srcs $wf) \
        >"$scratch/cc_$1" 2>&1
}

pids=''
for spec in NEV-R2:5 NEV-R3:6 NEV-R1:4; do
    name=${spec%:*}
    p=${spec#*:}
    build "$name" "$p" &
    pids="$pids $!:$name"
done
for q in $pids; do
    wait "${q%%:*}" || { cat "$scratch/cc_${q#*:}"; bad "${q#*:} build failed"; }
done

for name in NEV-R2 NEV-R3; do
    out=$("$scratch/$name" 2>/dev/null) || bad "$name run failed"
    echo "$name: $out"
    case "$name" in
        NEV-R2) exp_m0=66; exp_m1=130; exp_sb=32 ;;
        NEV-R3) exp_m0=130; exp_m1=194; exp_sb=64 ;;
    esac
    echo "$out" | grep -Fq "SB=$exp_sb ctrl=1 m0(sz=$exp_m0,rc_e=0,rc_d=1,ss_eq_prev=1,dec_eq=0) m1(sz=$exp_m1,rc_e=0,rc_d=1,ss_eq_prev=1,dec_eq=0) spray(rc_e=0,rc_d=1,a5=1) dec_fault_acc=0/5" ||
        bad "$name unexpected output"
    f1=$("$scratch/$name" fresh 1 2>/dev/null) || bad "$name fresh1 failed"
    f2=$("$scratch/$name" fresh 2 2>/dev/null) || bad "$name fresh2 failed"
    s1=$(echo "$f1" | sed -n 's/.* ss=\([0-9a-f]*\)$/\1/p')
    s2=$(echo "$f2" | sed -n 's/.* ss=\([0-9a-f]*\)$/\1/p')
    echo "$f1" | grep -Fq "fresh rc_e=0 rc_d=1 hits=1 sz=$exp_m0 zero=0 " || bad "$name fresh1 unexpected: $f1"
    echo "$f2" | grep -Fq "fresh rc_e=0 rc_d=1 hits=1 sz=$exp_m0 zero=0 " || bad "$name fresh2 unexpected: $f2"
    [ -n "$s1" ] && [ -n "$s2" ] && [ "$s1" != "$s2" ] || bad "$name fresh processes did not return distinct stack residue"
    echo "$name fresh controls: rc_e=0 rc_d=1 distinct_stack_keys=1"
done

out_r1=$("$scratch/NEV-R1" 2>/dev/null) || bad "NEV-R1 run failed"
echo "NEV-R1 (SEED_BYTES=16 control): $out_r1"
echo "$out_r1" | grep -Fq "SB=16 ctrl=1 hash2_allocs=0 rc_e_h2=0 rc_d_h2=0 reused_h2=0 dec_eq_h2=1 hashpk_sz=676 rc_e_hp=0 rc_d_hp=1 reused=0 a5=0" ||
    bad "NEV-R1 control unexpected output"

echo "ATTACK $id NEV-R2/NEV-R3 CONFIRMED: failing a fixed-size Hash2 allocation inside auxfunc.c makes kem_enc return 0 with the previous session key (ss_eq_prev=1) or 0xA5 stack residue while kem_dec rejects (rc_d=1); SEED_BYTES=16 NEV-R1 uses allocation-free sm3hash for Hash2 (hash2_allocs=0, reused=0)"
exit 0
