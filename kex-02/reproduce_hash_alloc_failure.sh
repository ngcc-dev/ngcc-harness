#!/bin/sh
# AFS-KEX: kyber_iccs_hash_g zeroes its output when the contest pseudohash
# fails (symmetric-iccs.c:31-35); crypto_kem_keypair_derand returns 0, and
# kex_init_a/kex_init_b discard kex_init_self's status and return 0
# (KEX_AlgorithmInstance.c:128-129, 137-138). At C256 and C512 the first
# allocation of kex_init_b is pseudohash's message buffer (auxfunc.c:229 /
# :358). The driver fails exactly that allocation once and checks: two
# faulted initialisations share pk_s and sk_s, with rho = 0; an attacker that
# runs one ordinary session with the faulted B and adds sk_e(seed_B) to that
# public sk_s answers an honest initiator as B, and both derive the same key.
# Controls: an unfaulted B, and C128 (hash_g is SM3; no fixed key).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-02-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_hash_alloc_failure.c
[ -f "$drv" ] || bad "driver $drv missing"
ref="kex-02/Implementations and Test_Vectors/Implementations/Reference_Implementation"

for L in 256 512; do
    d="$ref/AFS_KEX_C$L"; o=$((L / 4))
    [ -f "$d/symmetric-iccs.c" ] || bad "$d not found"
    [ $L = 256 ] && h='if(pseudohash(512, in, (unsigned long long)inlen * 8ULL, out) != 0)' \
                 || h='if(pseudohash(1024, in, (unsigned long long)inlen * 8ULL, out) != 0)'
    grep -Fq "$h" "$d/symmetric-iccs.c" || bad "$d hash_g differs"
    grep -Fq "kyber_zero_bytes(out, $o);" "$d/symmetric-iccs.c" || bad "$d zeroing differs"
    grep -Fq 'hash_g(buf, buf, KYBER_SYMBYTES+1);' "$d/indcpa.c" || bad "$d indcpa.c differs"
    grep -Fq 'if (crypto_kem_keypair_derand(pk_s, sk_s, coins) != 0)' "$d/KEX_AlgorithmInstance.c" || bad "$d wrapper differs"
    [ "$(grep -Fc 'kex_init_self(pk' "$d/KEX_AlgorithmInstance.c")" = 2 ] || bad "$d kex_init_a/b differ"
    grep -Fq 'polyvec_add(&csk_vec, &sk_s_vec, &sk_e_vec);' "$d/KEX_AlgorithmInstance.c" || bad "$d csk differs"
    grep -Fq 'seed_B[i] = sta[2*KYBER_SYMBYTES+i] ^ m2[KYBER_CIPHERTEXTBYTES+i];' "$d/KEX_AlgorithmInstance.c" || bad "$d pass 3 differs"
    grep -Fq 'malloc((msg_len_bits + 7) / 8 + 2);' "$d/auxfunc.c" || bad "$d auxfunc.c differs"
done
grep -Fq 'if(sm3hash(256, in, (unsigned long long)inlen * 8ULL, out) != 0)' "$ref/AFS_KEX_C128/symmetric-iccs.c" || bad "C128 hash_g differs"
echo "source: hash_g zeroes its output on a pseudohash error; kex_init_a and kex_init_b return 0 whatever kex_init_self reports"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for L in 128 256 512; do
    d="$ref/AFS_KEX_C$L"
    [ $L = 128 ] && defs="-DBWKEM128_INTERNAL_COMPAT -DBWKEM_C128_USE_ICCS_AUXFUNC" || defs="-DBWKEM_C${L}_USE_ICCS_AUXFUNC"
    (cd "$d" && gcc -std=c99 -O2 -w -I. $defs -Wl,--wrap=malloc -o "$scratch/k$L" "$drv" \
        BWcoding.c cbd.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes_api.c reduce.c \
        symmetric-iccs.c verify.c auxfunc.c drng.c KEX_AlgorithmInstance.c) >"$scratch/cc$L" 2>&1 &
done
wait
for L in 128 256 512; do
    [ -x "$scratch/k$L" ] || { cat "$scratch/cc$L"; bad "C$L build failed"; }
    out=$("$scratch/k$L" 2>"$scratch/err$L") || bad "C$L run failed"
    echo "$out" | sed "s/^/AFS_KEX_C$L: /"
    echo "AFS_KEX_C$L: helper messages: $(grep -o 'auxfunc.c, line [0-9]*' "$scratch/err$L" | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
    echo "$out" | grep -q '^init_b control: rc=0,0 failed=0 size=0 pk_s equal:0 sk_s equal:0 rho(pk_s)_zero:0 cpk equal:0$' || bad "C$L init control"
    echo "$out" | grep -q '^victim control: M->B session rc3=0 keys_equal:1 | M.s csk_B == B.s csk (except z):0 | A->M-as-B: A pass3 rc=-1 keys_equal:0$' || bad "C$L impersonation control"
    if [ $L = 128 ]; then
        echo "$out" | grep -q '^init_b fault  : rc=0,0 failed=2 size=[0-9]* pk_s equal:0 sk_s equal:0' || bad "C128 negative control"
        echo "C128 control: a failed first allocation does not give a fixed key (hash_g is SM3)"
    else
        sz=$((L / 8 + 3))
        echo "$out" | grep -q "^init_b fault  : rc=0,0 failed=2 size=$sz pk_s equal:1 sk_s equal:1 rho(pk_s)_zero:1 cpk equal:0\$" || bad "C$L fixed pair"
        echo "$out" | grep -q '^victim fault  : M->B session rc3=0 keys_equal:1 | M.s csk_B == B.s csk (except z):1 | A->M-as-B: A pass3 rc=0 keys_equal:1$' || bad "C$L impersonation"
        echo "ATTACK $id AFS_KEX_C$L CONFIRMED: one failed $sz-byte pseudohash allocation makes kex_init_b return 0 with a public long-term pair (pk_s, sk_s); after one ordinary session with B an attacker holds B's composite key and completes a session as B with an honest initiator"
    fi
done
exit 0
