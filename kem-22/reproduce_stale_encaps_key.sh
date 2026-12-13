#!/bin/sh
# kem-22 (Mithril): kem_enc ignores the status of RRLWR_KEM_HASH_G, a void wrapper around the contest
# pseudoXOF, and returns the stale (K, seedSp) of its stack array K_seedSp. Checks the cited lines in the
# six SM3 trees (the Additional_Implementation trees map the hashes to SHAKE, which does not allocate), builds the three reference trees (Makefile sources, -DRRLWR_SECURITY_LEVEL=n -DNDEBUG,
# gcc -O2) with malloc wrapped so that the allocation inside the HASH_G call fails once. Alice
# encapsulates to Mallory, then to Bob with the failure: Mallory's own decapsulated key must equal the
# Alice-Bob key. Controls: no failure; the failure after the stack is overwritten. About 5 s.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-22-4
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-22/Implementations
for d in "$impl"/Reference_Implementation/Mithril-* "$impl"/Optimized_Implementation/Mithril-*; do
    grep -Fq 'static RRLWR_DOMAIN_UNUSED void RRLWR_KEM_HASH_G(uint8_t *out,' "$d/hash_domain.h" &&
    grep -Fq '  RRLWR_DOMAIN_HASH_RAW(out, outlen, input, inlen);' "$d/hash_domain.h" &&
    grep -Fq '          pseudoXOF(8ULL*(unsigned long long)(output_len), \' "$d/parameters.h" &&
    grep -Fq '  unsigned char K_seedSp[RRLWR_KEM_SS_LEN + RRLWR_SEED_S_LEN];    // (K, Sp)' "$d/kem.c" &&
    grep -Fq '  RRLWR_KEM_HASH_G(K_seedSp, RRLWR_KEM_SS_LEN + RRLWR_SEED_S_LEN, hpk, m);' "$d/kem.c" &&
    { grep -Fq '  memcpy(ss, K, RRLWR_KEM_SS_LEN);' "$d/kem.c" || grep -Fq '    ss[i] = K[i];' "$d/kem.c"; } || bad "$d differs from the archive"
done
for d in "$impl"/Additional_Implementation/Mithril-*; do
    grep -Fq '          shake256(output, output_len, input, input_len)' "$d/parameters.h" || bad "$d differs from the archive"
done
echo 'source: the six SM3 Mithril trees fill K_seedSp through a void pseudoXOF wrapper and copy K to ss; the three Additional trees use SHAKE'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for L in 128 256 512; do
    d=$impl/Reference_Implementation/Mithril-$L
    (cd "$d" && gcc -O2 -w -I. -Iutils -Iarith -DRRLWR_SECURITY_LEVEL=$L -DNDEBUG -Wl,--wrap=malloc,--wrap=pseudoXOF \
        -o "$scratch/w$L" "$here/reproduce_stale_encaps_key.c" arith/poly.c arith/ring.c arith/packing.c \
        arith/uniform.c pke.c kem.c utils/auxfunc.c utils/drng.c) 2>"$scratch/cc" || { cat "$scratch/cc"; bad "Mithril-$L build failed"; }
    out=$("$scratch/w$L" 2>/dev/null) || bad "Mithril-$L run failed"
    echo "Mithril-$L: $(echo "$out" | tr '\n' ' ')"
    for want in 'control: rc_enc=0,0 failed_allocs=0 mallory_key==AliceBob_key=0 bob_agrees=1' \
                'faulted: rc_enc=0,0 failed_allocs=1 mallory_key==AliceBob_key=1 bob_agrees=0' \
                'scrubbed: rc_enc=0,0 failed_allocs=1 mallory_key==AliceBob_key=0 bob_agrees=0'; do
        printf '%s\n' "$out" | grep -Fqx "$want" || bad "Mithril-$L: missing '$want'"
    done
    echo "ATTACK $id Mithril-$L CONFIRMED: with the HASH_G allocation failing, kem_enc returned 0 with the previous session's key, which Mallory decapsulated from her own ciphertext; not without the failure or with the stack overwritten"
done
exit 0
