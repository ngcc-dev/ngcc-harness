#!/bin/sh
# kex-03-17: the BiT signer embedded in CreTAKE drops the pseudoXOF status in
# its XOF helpers. One failed allocation while the responder signs pass 2
# returns a valid handshake signature made with a stale mask: from two such
# K2S messages the long-term s0 follows (mask-seed failure), or one gives a
# difference of two s0 polynomials (sampler failure). A failure in kex_init_b
# returns a working long-term key with two equal secret polynomials.
#
# Checks the void helpers in the six embedded BiT copies and the K2S signing
# call, then builds CreTAKE-K2S-PLAC128-BiT128 as the harness Makefile does
# (protocol, POLARLAC-128 and BiT-128 sources, -DBIT_USE_SHAKE=0
# -DRL_KEM_USE_CONJ_NTT_REJECTION=0, gcc -std=c99 -O2) with malloc wrapped and
# the failure armed only inside bit_sig_sign / bit_sig_keygen. An honest
# initiator runs kex_derive_ss_a on every faulted m2. Controls: the same
# sessions without failure give no public relation; unfaulted kex_init_b gives
# no equal secret polynomials.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kex-03-17: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kex-03-17: $1"; exit 1; }
impl=kex-03/Implementations
for d in "$impl"/Reference_Implementation/Common/primitives/sig/BiT-* "$impl"/Optimized_Implementation/Common/primitives/sig/BiT-*; do
    [ "$(grep -c '(void)pseudoXOF((unsigned long long)outlen \* 8,' "$d/symmetric.c")" = 3 ] &&
        grep -Fq 'bit_xof256_3(temp_seed_y, BIT_SEEDBYTES' "$d/sign.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done
ref=$impl/Reference_Implementation
P=$ref/CreTAKE128/CreTAKE-K2S-PLAC128-BiT128
KEM=$ref/Common/primitives/kem/POLARLAC-128
SIG=$ref/Common/primitives/sig/BiT-128
grep -Fq 'sig_sign(skb, skb_len_bytes, signed_msg, sizeof(signed_msg), sig, &l_sig);' "$P/KEX_AlgorithmInstance.c" &&
    grep -Fq 'sig_keygen(pkb,pkb_len_bytes,skb,skb_len_bytes);' "$P/KEX_AlgorithmInstance.c" &&
    grep -Fq 'bit_xof256_nonce(buf, sizeof(buf), seed, BIT_SEEDBYTES, *nonce);' "$SIG/sample.c" || bad "K2S-PLAC128-BiT128 differs from the archive"
n=$(grep -l 'sig_sign(' "$ref"/CreTAKE*/CreTAKE-*/KEX_AlgorithmInstance.c | wc -l)
echo "source: the six embedded BiT copies drop the pseudoXOF status in bit_xof256, bit_xof256_nonce and bit_xof256_3; $n reference CreTAKE instances sign with them"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tail -n 1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
D='-DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0'
F='-std=c99 -O2 -w'
cc1() { gcc $F $D "$@" 2>>"$scratch/cc" || { cat "$scratch/cc"; bad "build failed: $*"; }; }
cc1 -I"$SIG" -c "$here/reproduce_bit_alloc_failure.c" -o "$scratch/drv.o"
for f in KEX_AlgorithmInstance.c auxfunc.c drng.c secure_bzero.c; do cc1 -I"$P" -I"$KEM" -I"$SIG" -c "$P/$f" -o "$scratch/p_$f.o"; done
for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do cc1 -I"$KEM" -c "$KEM/$f" -o "$scratch/k_$f.o"; done
for f in SIG_AlgorithmInstance.c fips202.c ntt.c packing.c poly.c polyvec.c sample.c sign.c symmetric.c; do cc1 -I"$SIG" -c "$SIG/$f" -o "$scratch/s_$f.o"; done
gcc -o "$scratch/k2s" "$scratch"/*.o -lm -Wl,--wrap=malloc,--wrap=bit_sig_sign,--wrap=bit_sig_keygen 2>>"$scratch/cc" || { cat "$scratch/cc"; bad "link failed"; }

s=$("$scratch/k2s" seed 16 2>/dev/null) || bad "seed run failed"
sc=$("$scratch/k2s" seed 16 none 2>/dev/null) || bad "seed control failed"
y=$("$scratch/k2s" sampler 20 2>/dev/null) || bad "sampler run failed"
yc=$("$scratch/k2s" sampler 20 none 2>/dev/null) || bad "sampler control failed"
k=$("$scratch/k2s" keygen 2>/dev/null) || bad "keygen run failed"
printf '%s\n' "$s" "$sc" "$y" "$yc" "$k" | grep '^mode='
[ "$(get "$s" accepted)" = 16 ] && [ "$(get "$s" pair_s0_recovered)" -ge 1 ] || bad "mask-seed failure: no s0 recovered"
[ "$(get "$y" accepted)" = 20 ] && [ "$(get "$y" exact)" -ge 1 ] && [ "$(get "$y" exact)" = "$(get "$y" public_secret_differences)" ] ||
    bad "sampler failure: no exact difference"
[ "$(get "$sc" same_mask_pairs)" = 0 ] && [ "$(get "$yc" public_secret_differences)" = 0 ] && [ "$(get "$k" control_equal_pairs)" = 0 ] ||
    bad "controls differ"
[ "$(get "$k" weak_working_long_term_keys)" -ge 1 ] || bad "keygen failure gave no weak working key"
echo "ATTACK kex-03-17 K2S-PLAC128-BiT128 CONFIRMED: 16/16 mask-seed-faulted sessions accepted, $(get "$s" pair_s0_recovered) signature pairs give the responder's s0 from public data; $(get "$y" exact)/20 sampler-faulted sessions give an s0 difference; $(get "$k" weak_working_long_term_keys)/6 faulted kex_init_b calls return working keys with two equal secret polynomials"
exit 0
