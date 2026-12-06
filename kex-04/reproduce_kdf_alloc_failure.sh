#!/bin/sh
# kex-04 DKEX: at DKEX-512 the session-key KDF is the contest pseudoXOF,
# whose status ADKEX_derive_ss_a (void) and ADKEX_derive_ss_b drop;
# kex_derive_ss_a / kex_derive_ss_b then report a 64-byte key and return 0.
# One failed allocation inside the KDF leaves the caller's output buffer as
# it was. Builds the reference DKEX-512 with build.sh's sources and flags
# (hard-coded: the harness copy has no build.sh) and malloc wrapped; DKEX-128
# (SM3 KDF, no allocation in either derive call) is the control. Never writes
# into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-04-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-04/Implementations
for d in "$impl"/Reference_Implementation/DKEX-512 "$impl"/Optimized_Implementation/DKEX-512 \
         "$impl"/Additional_Implementation/AArch64_NEON/DKEX-512; do
    grep -Fq '#  define ADKEX_KDF(ob, in, inb, out)  pseudoXOF((unsigned long long)(ob), (in), (inb), (out))' "$d/ADKEX_parameters.h" &&
    grep -Fq '    ADKEX_KDF(ADKEX_KDF_OUTBITS, sta, ADKEX_KDF_INBITS, ss);' "$d/adkex_derand.c" &&
    grep -Fq '    ADKEX_KDF(ADKEX_KDF_OUTBITS, stb, ADKEX_KDF_INBITS, ss);' "$d/adkex_derand.c" &&
    grep -Fq '    ADKEX_derive_ss_a(ssa, sta);' "$d/KEX_AlgorithmInstance.c" &&
    grep -Fq '    int rc = ADKEX_derive_ss_b(ssb, ma, stb, pka);' "$d/KEX_AlgorithmInstance.c" &&
    grep -Fq '		return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done
echo 'source: three DKEX-512 KEX trees call pseudoXOF for the session key and drop its status'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for v in 128:2 512:5; do
    N=${v%:*}; lv=${v#*:}; D="$impl/Reference_Implementation/DKEX-$N"; o="$scratch/o$N"; mkdir -p "$o"
    CF="-std=c99 -O2 -w -fcommon -DDKE_FORCE_SCALAR -DADKEX_MODE=$N -DDKE_MODE=$N -DDKE_HASH=0 -DDKE_RANDOM=0 -DADKEX_SIG_BACKEND_MLDSA -DADKEX_SIG_MLDSA_LEVEL=$lv -DDILITHIUM_MODE=$lv"
    {
        for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa drng auxfunc; do
            gcc $CF -c "$D/$f.c" -o "$o/core_$f.o" || exit 1; done
        for f in fips202 ntt packing poly polyvec reduce rounding sign symmetric-shake; do
            gcc $CF -I"$D/dilithium" -c "$D/dilithium/$f.c" -o "$o/dil_$f.o" || exit 1; done
        for f in adkex_derand adkex_sig_mldsa KEX_AlgorithmInstance randombytes; do
            gcc $CF -I"$D" -I"$D/dilithium" -c "$D/$f.c" -o "$o/lay_$f.o" || exit 1; done
        gcc $CF -I"$D" -c "$here/reproduce_kdf_alloc_failure.c" -o "$o/drv.o" &&
        gcc "$o"/*.o -Wl,--wrap=malloc,--wrap=pseudoXOF -o "$scratch/dkex$N" -lm
    } >"$scratch/b$N.log" 2>&1 &
done
wait
for N in 128 512; do [ -x "$scratch/dkex$N" ] || { cat "$scratch/b$N.log"; bad "DKEX-$N build failed"; }; done
c=$("$scratch/dkex128" 2>/dev/null) || bad 'DKEX-128 run failed'
printf '%s\n' "$c" | sed 's/^/DKEX-128: /'
printf '%s\n' "$c" | grep -Fqx 'SS=32 passes rc 0 0 1; control: derive_a=0 derive_b=0 keys agree 1; allocations in derive_a=0 derive_b=0' ||
    bad 'DKEX-128 control changed'
out=$("$scratch/dkex512" 2>/dev/null) || bad 'DKEX-512 run failed'
printf '%s\n' "$out" | sed 's/^/DKEX-512: /'
for w in \
    'SS=64 passes rc 0 0 1; control: derive_a=0 derive_b=0 keys agree 1; allocations in derive_a=2 derive_b=2' \
    'A: alloc #0 fails, prefill 00: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'A: alloc #0 fails, prefill A5: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'A: alloc #1 fails, prefill 00: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'A: alloc #1 fails, prefill A5: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'B: alloc #0 fails, prefill 00: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'B: alloc #0 fails, prefill A5: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'B: alloc #1 fails, prefill 00: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'B: alloc #1 fails, prefill A5: pseudoXOF=-2 rc=0 len=64 key==prefill 1 key==control 0' \
    'unfaulted again: derive_b=0 key==control 1'; do
    printf '%s\n' "$out" | grep -Fqx -- "$w" || bad "missing '$w'"
done
echo "ATTACK $id DKEX-512 CONFIRMED: one failed KDF allocation makes kex_derive_ss_a and kex_derive_ss_b return 0 with a 64-byte key equal to the caller's prior buffer (0x00.. or 0xA5..)"
exit 0
