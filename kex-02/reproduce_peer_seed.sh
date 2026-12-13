#!/bin/sh
# kex-02-1 follow-up: kex_init_self keeps one seed_e (KEX_AlgorithmInstance.c:72,
# :103), and every session discloses it to the peer under K_ENC (pass 2 and 3,
# :198, :228). An attacker that once ran a session with A and one with B holds
# both seeds; with only the static KEM secret keys (second halves of ska/skb)
# revealed afterwards, it rebuilds both composite keys and recovers a recorded
# A-B session key. Controls: the static keys alone fail; a second kex_init
# changes pk_s; a fresh seed in A's state makes B's pass 4 fail.
# Reference C128, C256 and C512; about 5 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-02-1
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_peer_seed.c
[ -f "$drv" ] || bad "driver $drv missing"
ref="kex-02/Implementations and Test_Vectors/Implementations/Reference_Implementation"
for L in 128 256 512; do
    f="$ref/AFS_KEX_C$L/KEX_AlgorithmInstance.c"
    [ -f "$f" ] || bad "$f not found"
    grep -Fq 'indcpa_keypair_ekeygen(pk_s, seed_e, pk_e, sk_e);' "$f" || bad "C$L kex_init_self differs"
    grep -Fq 'memcpy(st, seed_e, KYBER_SYMBYTES); // seed_X (seed_A or seed_B)' "$f" || bad "C$L stored seed differs"
    grep -Fq 'm2[KYBER_CIPHERTEXTBYTES+i] = stb[2*KYBER_SYMBYTES+i] ^ stb[i]; // c_seed^B = K_ENC^B ^ seed_B' "$f" || bad "C$L pass 2 differs"
    grep -Fq 'm3[i] = sta[3*KYBER_SYMBYTES+i] ^ sta[i]; // c_seed^A = K_ENC^A ^ seed_A' "$f" || bad "C$L pass 3 differs"
    grep -Fq 'memcpy(sk+KYBER_SECRETKEYBYTES, sk_s, KYBER_SECRETKEYBYTES); // sk = (csk,sk_s)' "$f" || bad "C$L key layout differs"
done
echo "source: one stored seed_e, sent to the peer as c_seed in every session (C128, C256, C512)"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for L in 128 256 512; do
    [ $L = 128 ] && defs="-DBWKEM128_INTERNAL_COMPAT -DBWKEM_C128_USE_ICCS_AUXFUNC" || defs="-DBWKEM_C${L}_USE_ICCS_AUXFUNC"
    (cd "$ref/AFS_KEX_C$L" && gcc -std=c99 -O2 -w -I. $defs -o "$scratch/k$L" "$drv" \
        BWcoding.c cbd.c indcpa.c kem.c ntt.c poly.c polyvec.c randombytes_api.c reduce.c \
        symmetric-iccs.c verify.c auxfunc.c drng.c KEX_AlgorithmInstance.c) >"$scratch/cc$L" 2>&1 \
        || { cat "$scratch/cc$L"; bad "C$L build failed"; }
done
fail=0
for L in 128 256 512; do
    out=$("$scratch/k$L"); rc=$?
    echo "$out" | sed "s/^/AFS_KEX_C$L: /"
    [ $rc = 0 ] || fail=1
done
exit $fail
