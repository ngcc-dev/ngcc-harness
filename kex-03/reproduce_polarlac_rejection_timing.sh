#!/bin/sh
# kex-03: the PolarLAC copies embedded in CreTAKE re-encrypt the decrypted
# message in kem_dec with coins derived from it, and PKE_Encrypt draws r and
# e1 through sample_screened_poly, whose loop repeats until spectral_bound
# holds. The decapsulation time therefore depends on the decrypted message.
# Ten instance pairs decapsulate under a static PolarLAC key: K2K (responder
# kem_dec under skb; initiator twokem_dec under ska), K2S (initiator, ska) and
# S2K (responder, skb) at the three levels, and K2K-PLAC512Star.
#
# Checks the loop, the re-encryption and the 20 static-key call sites in the
# reference and optimized trees. Then builds the unmodified reference
# K2K-PLAC128 sources (gcc -std=c99 -O2, -DBIT_USE_SHAKE=0
# -DRL_KEM_USE_CONJ_NTT_REJECTION=0) with an in-process probe that counts
# ternary draws inside the responder's kem_dec, and plays an unauthenticated
# initiator: 200 chosen c_j (half honest, half with c2 tampered), each sent
# twice in fresh first messages, must give the same draw count both times
# and at least two different counts; the c_j with the fewest and the most
# draws are then each sent 1,000 times, interleaved, and the responder's whole
# kex_generate_pass2_msg_b call (which also runs its own randomised 2Encaps)
# is timed with rdtsc. Required: the higher-count c_j is slower in median and
# in at least 60% of the paired rounds. No key recovery is attempted. About
# 5 seconds; timings depend on the host. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
case $(uname -m) in x86_64|amd64) ;; *) echo "SKIP $id: rdtsc timing needs x86-64"; exit 77 ;; esac
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-03/Implementations
for t in Reference Optimized; do
    for s in 128 256 512 512-Star; do
        d=$impl/${t}_Implementation/Common/primitives/kem/POLARLAC-$s
        grep -Eq '^static void sample_screened_poly\(polarlac_poly \*poly, const uint8_t \*seed, uint8_t \*nonce\)' "$d/pke.c" &&
        grep -Eq 'poly_generate_tenary\((candidate\.|poly->)coeffs, seed, \*nonce\);' "$d/pke.c" &&
        grep -Eq 'if \(spectral_bound\((candidate\.|poly->)coeffs\)\)' "$d/pke.c" &&
        grep -Eq 'sample_screened_polyvec(_pair)?\(&r, ' "$d/pke.c" &&
        grep -Fq 'ret = derive_g(ss_valid, seed_enc, m, pk_stored);' "$d/KEM_AlgorithmInstance.c" &&
        grep -Fq 'PKE_Encrypt(ct_check, pk_stored, m, seed_enc);' "$d/KEM_AlgorithmInstance.c" ||
            bad "$d differs from the archive"
    done
done
n=0
for t in Reference Optimized; do
    for f in "$impl/${t}_Implementation"/CreTAKE*/CreTAKE-*PLAC*/KEX_AlgorithmInstance.c; do
        if grep -Eq 'kem_dec\(sk[ab], sk[ab]_len_bytes, ct_[ij]|twokem_dec\(ska, ska_len_bytes' "$f"; then n=$((n + 1)); fi
    done
    for f in "$impl/${t}_Implementation"/CreTAKE128/CreTAKE-K2K-PLAC128/twokem.c "$impl/${t}_Implementation"/CreTAKE256/CreTAKE-K2K-PLAC256/twokem.c; do
        grep -Fq 'kem_dec(sk1, sk1_len_bytes, c1, PKE_CIPHERTEXT_BYTES, ss1, &ss1_len_bytes)' "$f" || bad "$f differs"
    done
    for f in "$impl/${t}_Implementation"/CreTAKE512/CreTAKE-K2K-PLAC512*/twokem.c; do
        grep -Fq 'twopke_enc(pk1, pk2, m, seed_enc1, seed_enc2, ct_check);' "$f" || bad "$f differs"
    done
done
[ "$n" = 20 ] || bad "$n PolarLAC instances decapsulate under a static key, expected 20"
echo "source: the eight embedded PolarLAC copies re-encrypt in kem_dec through the sample_screened_poly rejection loop; $n PolarLAC-based instances (10 pairs, reference and optimized) decapsulate under a static key"

ref=$impl/Reference_Implementation
d=$ref/CreTAKE128/CreTAKE-K2K-PLAC128
k=$ref/Common/primitives/kem/POLARLAC-128
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
F='-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0'
(
    for f in KEX_AlgorithmInstance.c twokem.c auxfunc.c drng.c secure_bzero.c; do gcc $F -I"$d" -I"$k" -c "$d/$f" -o "$scratch/p_$f.o" || exit 1; done
    gcc $F -I"$d" -I"$k" -c "$here/reproduce_polarlac_rejection_timing.c" -o "$scratch/drv.o"
) 2>"$scratch/cc1" &
(
    for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do gcc $F -I"$k" -c "$k/$f" -o "$scratch/k_$f.o" || exit 1; done
) 2>"$scratch/cc2" &
wait
gcc -o "$scratch/t" "$scratch"/*.o -lm -Wl,--wrap=poly_generate_tenary,--wrap=kem_dec 2>"$scratch/cc3" ||
    { cat "$scratch/cc1" "$scratch/cc2" "$scratch/cc3"; bad 'build failed'; }
out=$("$scratch/t" 200 1000) || bad 'run failed'
echo "$out" | grep -v '^RESULT' | sed 's/^/K2K-PLAC128: /' | cut -c1-400
res=$(echo "$out" | sed -n 's/^RESULT //p')
get() { echo "$res" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
[ "$(get repeatable)" = 1 ] || bad 'a chosen c_j gave different draw counts in two handshakes'
[ "$(get distinct)" -ge 2 ] || bad 'all chosen c_j gave the same draw count'
lo=$(get med_lo); hi=$(get med_hi); w=$(get wins); T=$(get T)
[ "$hi" -gt "$lo" ] && [ $((w * 10)) -ge $((T * 6)) ] || bad "timing did not separate the classes (median $lo vs $hi cycles, $w/$T rounds)"
echo "CONFIRMED $id K2K-PLAC128: the responder's draw count in its static-key decapsulation is a repeatable function of the attacker's c_j ($(get dmin) to $(get dmax) draws), and the whole pass-2 response is slower for the higher count (median $lo vs $hi cycles, slower in $w/$T paired rounds)"
exit 0
