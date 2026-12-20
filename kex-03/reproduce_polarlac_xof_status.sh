#!/bin/sh
# kex-03: the PolarLAC copies embedded in CreTAKE ignore the status of
# bit_xof / bit_xof_bytes in PKE_KeyGen and of bit_xof128_stream_squeeze in the
# samplers; PKE_Encrypt and PKE_Decrypt return void. With the default SM3
# backend these reach the contest pseudoXOF, which returns before writing when
# one of its fixed-size allocations fails.
#
# Checks the calls in the eight copies (reference and optimized), then builds
# the unmodified reference K2K-PLAC128 sources (gcc -std=c99 -O2,
# -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0) with malloc wrapped and
# runs one session per DRBG seed (three seeds) in each mode:
#   n  no failure: every call succeeds, the keys agree (control);
#   k  PKE_KeyGen's seed-expansion allocation fails inside kex_init_b: rc 0,
#      a long-term key other than the one the same DRBG output gives, and a
#      session with it completes;
#   d  the first sampler-XOF allocation fails inside the responder's kem_dec
#      in pass 2: every call succeeds and the two session keys differ.
# About 5 seconds. Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-03/Implementations
for t in Reference Optimized; do
    for s in 128 256 512 512-Star; do
        d=$impl/${t}_Implementation/Common/primitives/kem/POLARLAC-$s
        grep -Eq '^    bit_xof(\(PKE_EXPANDED_SEED_BYTES \* 8ULL, seed, KEM_SEED_LEN_BYTES \* 8ULL, expanded\)|_bytes\(expanded, PKE_EXPANDED_SEED_BYTES, seed, KEM_SEED_LEN_BYTES\));' "$d/pke.c" &&
        grep -Fq '    memcpy(seed_se, expanded + PK_SEED_LEN_BYTES, KEM_SEED_LEN_BYTES);' "$d/pke.c" &&
        grep -Eq '^ +bit_xof128_stream_squeeze\(&stream, buf, ' "$d/sample.c" &&
        grep -Fq 'void PKE_Encrypt(' "$d/pke.c" && grep -Fq 'void PKE_Decrypt(' "$d/pke.c" ||
            bad "$d differs from the archive"
    done
done
ref=$impl/Reference_Implementation
d=$ref/CreTAKE128/CreTAKE-K2K-PLAC128
k=$ref/Common/primitives/kem/POLARLAC-128
grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d/auxfunc.c differs"
echo 'source: the eight embedded PolarLAC copies call bit_xof / bit_xof_bytes in PKE_KeyGen and bit_xof128_stream_squeeze in the samplers as bare statements, and PKE_Encrypt / PKE_Decrypt return void'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
F='-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0'
(
    for f in KEX_AlgorithmInstance.c twokem.c auxfunc.c drng.c secure_bzero.c; do gcc $F -I"$d" -I"$k" -c "$d/$f" -o "$scratch/p_$f.o" || exit 1; done
    gcc $F -I"$d" -I"$k" -c "$here/reproduce_polarlac_xof_status.c" -o "$scratch/drv.o"
) 2>"$scratch/cc1" &
(
    for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do gcc $F -I"$k" -c "$k/$f" -o "$scratch/k_$f.o" || exit 1; done
) 2>"$scratch/cc2" &
wait
gcc -o "$scratch/t" "$scratch"/*.o -lm -Wl,--wrap=malloc,--wrap=kem_dec 2>"$scratch/cc3" ||
    { cat "$scratch/cc1" "$scratch/cc2" "$scratch/cc3"; bad 'build failed'; }
for s in 1 2 3; do
    for m in n k d; do
        out=$("$scratch/t" $m $s 2>/dev/null) || bad "mode $m seed $s run failed"
        echo "K2K-PLAC128 seed $s: $out"
        case $m in
            n) want='mode=n faults=0,0 rc=0,0,1,0,0 pk_differs_from_unfaulted=0 keys_agree=1' ;;
            k) want='mode=k faults=1,0 rc=0,0,1,0,0 pk_differs_from_unfaulted=1 keys_agree=1' ;;
            d) want='mode=d faults=0,1 rc=0,0,1,0,0 pk_differs_from_unfaulted=0 keys_agree=0' ;;
        esac
        [ "$out" = "$want" ] || bad "mode $m seed $s differs"
    done
done
echo "CONFIRMED $id K2K-PLAC128: one failed pseudoXOF allocation gave kex_init_b rc 0 with a working long-term key other than the specified one (3/3 seeds), and, in the responder's decapsulation, a session in which every call succeeded with mismatched keys (3/3); unfaulted controls agreed"
exit 0
