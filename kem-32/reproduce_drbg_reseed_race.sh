#!/bin/sh
# kem-32-8: kem_keygen reseeds the bundled AES-256 CTR DRBG in place from
# Key = 0 while kem_enc draws from the same unlocked state, so an encapsulation
# that runs during the reseed has a session key anyone can compute from pk.
#
# Checks the cited lines in all six trees, then builds
# kem-32/reproduce_drbg_reseed_race.c against the unmodified Reference QCTM128
# tree (gcc -O3 -fcommon -DAPI_PKC_KAT_DRNG_BRIDGE, as in the reference
# Makefile and the harness) with the official api/drng.c; the ICCS
# get_random_number is serialised. One key pair is generated (about 15 s).
#   - preempt: pinned to one CPU, a thread repeating kem_keygen's DRBG steps
#     (get_random_number, randombytes_init, randombytes of the 64-byte seed)
#     and a thread calling kem_enc, 10 s; control: the same calls in one thread;
#   - forced: kem_keygen paused inside randombytes_init at its first libcrypto
#     call (-Wl,--wrap=EVP_CIPHER_CTX_new) while kem_enc runs; control: an
#     encapsulation with no concurrent kem_keygen.
# Every encapsulation is compared with encapsulations computed from pk and the
# public DRBG states Key = 0, V = 0..9 by an independent DRBG implementation.
# About 1-2 minutes. NGCC_LONG=1 repeats both parts for QCTM256 and QCTM512
# (key generation 2-10 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-32-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_drbg_reseed_race.c
[ -f "$drv" ] || bad "driver $drv missing"
[ -f api/drng.c ] && [ -f api/drng.h ] || bad 'api/drng.c missing'

opt=kem-32/Implementations/Optimized_Implementation
ref=kem-32/Implementations/Reference_Implementation
for t in "$ref" "$opt"; do
    for s in 128 256 512; do
        d=$t/QCTM$s
        grep -Fq 'AES256_CTR_DRBG_struct  DRBG_ctx;' "$d/rng.c" &&
        grep -Fq '    memset(DRBG_ctx.Key, 0x00, 32);' "$d/rng.c" &&
        grep -Fq '    memset(DRBG_ctx.V, 0x00, 16);' "$d/rng.c" &&
        grep -Fq '    AES256_CTR_DRBG_Update(seed_material, DRBG_ctx.Key, DRBG_ctx.V);' "$d/rng.c" &&
        grep -Fq '        AES256_ECB(DRBG_ctx.Key, DRBG_ctx.V, block);' "$d/rng.c" &&
        grep -Fq '    memcpy(Key, temp, 32);' "$d/rng.c" &&
        grep -Fq 'randombytes_init(entropy_input, NULL, 256);' "$d/KEM_AlgorithmInstance.c" &&
        grep -Fq 'status = init_local_rng_from_api_pkc_drng();' "$d/KEM_AlgorithmInstance.c" &&
        grep -Fq 'status = ensure_local_rng_from_api_pkc_drng();' "$d/KEM_AlgorithmInstance.c" &&
        grep -Fq 'randombytes(bits, FIXED_WEIGHT_BYTES);' "$d/m2e.c" &&
        grep -Fq 'status = hash_session_key(ss, 1, e, ct);' "$d/kem.c" || bad "$d differs from the archive"
        if grep -q 'pthread_mutex\|_Atomic\|__sync_\|__atomic_' "$d/rng.c" "$d/KEM_AlgorithmInstance.c"; then bad "$d now has a lock"; fi
    done
done
echo 'source: randombytes_init zeroes the global DRBG_ctx.Key and .V and updates them in place; kem_keygen reseeds on every call and kem_enc reads the same state; no lock in rng.c or the adapter (reference and optimized, all three sets)'

scratch=$(mktemp -d) || exit 2
[ -n "$scratch" ] && [ -d "$scratch" ] || exit 2
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

printf '#include <openssl/evp.h>\nint main(void){return EVP_shake256()==0;}\n' > "$scratch/t.c"
gcc "$scratch/t.c" -lcrypto -o "$scratch/t" 2>/dev/null || { echo "SKIP $id: OpenSSL 3 libcrypto headers unavailable"; exit 77; }

build() {  # set out
    T=$ref/QCTM$1
    gcc -O3 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -pthread -I"$T" -Iapi \
        -Wl,--wrap=get_random_number -Wl,--wrap=EVP_CIPHER_CTX_new "$drv" \
        $T/keccak.c $T/kem.c $T/m2e.c $T/permutation.c $T/gf.c $T/poly.c $T/goppa.c $T/seeded_keygen.c \
        $T/qctm$1_kem_api.c $T/decode.c $T/roots.c $T/rng.c $T/KEM_AlgorithmInstance.c api/drng.c -lcrypto -o "$2"
}
check() {  # set outfile
    f=$2
    line=$(grep '^SUMMARY' "$f") || bad "QCTM$1 driver did not finish"
    case "$line" in *'serial_public=0 '*) ;; *) bad "QCTM$1 serial control produced a public-state encapsulation" ;; esac
    case "$line" in *'forced_control=0 '*) ;; *) bad "QCTM$1 control encapsulation equals a public-state encapsulation" ;; esac
    case "$line" in *'forced_public=1 recipient_same=1'*) ;; *) bad "QCTM$1 forced interleaving: $line" ;; esac
    p=$(sed -n 's/^PREEMPT threads: \([0-9]*\) reseeds, \([0-9]*\) encapsulations, \([0-9]*\) equal.*/\3 of \2 encapsulations (\1 reseeds)/p' "$f")
    echo "ATTACK $id QCTM$1 CONFIRMED: an encapsulation made while kem_keygen was paused inside its reseed returned (C, K) equal to the encapsulation from the public state Key = 0, V = 1, and the recipient decapsulated the same K; with ordinary preemption on one CPU, $p were public-state encapsulations"
    echo "CONTROL $id QCTM$1: encapsulations with the same calls in one thread, and one with no concurrent kem_keygen, matched no public-state encapsulation"
}

build 128 "$scratch/ref128" || bad 'reference QCTM128 failed to build'
"$scratch/ref128" 10 > "$scratch/r128.out" 2>&1
echo '== reference QCTM128'; cat "$scratch/r128.out"
check 128 "$scratch/r128.out"

[ "${NGCC_LONG:-0}" = 1 ] || exit 0
build 256 "$scratch/ref256" & p1=$!
build 512 "$scratch/ref512" & p2=$!
wait $p1 || bad 'reference QCTM256 failed to build'
wait $p2 || bad 'reference QCTM512 failed to build'
"$scratch/ref256" 5 > "$scratch/r256.out" 2>&1 & p1=$!
"$scratch/ref512" 5 > "$scratch/r512.out" 2>&1 & p2=$!
wait $p1; wait $p2
for s in 256 512; do echo "== reference QCTM$s"; cat "$scratch/r$s.out"; check $s "$scratch/r$s.out"; done
