#!/bin/sh
# kem-32-9: the optimized QCTM tree keeps the encapsulation column cache,
# the decryption Goppa cache and the root-finding scratch in unlocked
# process-global storage. An encapsulation that runs while another thread
# rebuilds the column cache for a second public key can produce the
# ciphertext of that second key, whose holder then decapsulates the session
# key; concurrent decapsulations crash.
#
# Checks the cited lines in all three optimized trees, then builds
# kem-32/reproduce_opt_shared_state_race.c against the unmodified Optimized
# QCTM128 tree (gcc -O3 -fcommon -DAPI_PKC_KAT_DRNG_BRIDGE, as for the
# reference Makefile; the optimized tree ships no Makefile) with the
# official api/drng.c; get_random_number is serialised. Each run generates
# two key pairs (about 10 s) and decapsulates one honest ciphertext under each.
#   - enc threads: thread V encapsulates to pk1 continuously while thread M
#     encapsulates to pk2 four times, 0.4 s apart; V's encapsulations from
#     the last quarter of each M call are decapsulated with sk2 and sk1;
#     control: the same calls in one thread;
#   - dec threads: two threads decapsulate their own honest ciphertexts under
#     sk1, 50 rounds; control: the same calls in one thread.
# About 2 minutes.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-32-9
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_opt_shared_state_race.c
[ -f "$drv" ] || bad "driver $drv missing"
[ -f api/drng.c ] && [ -f api/drng.h ] || bad 'api/drng.c missing'

opt=kem-32/Implementations/Optimized_Implementation
for s in 128 256 512; do
    d=$opt/QCTM$s
    grep -Fq '    static unsigned char *cached_cols = NULL;' "$d/kem.c" &&
    grep -Fq '    static unsigned char *cached_pk = NULL;' "$d/kem.c" &&
    grep -Fq '    static int cached_valid = 0;' "$d/kem.c" &&
    grep -Fq '    memset(cols, 0, (size_t)PUBLIC_T_COLUMNS * (size_t)SYNDROME_BYTES);' "$d/kem.c" &&
    grep -Fq '    cache_hit = cached_valid &&' "$d/kem.c" &&
    grep -Fq '        memcpy(cached_pk, pk, PUBLICKEY_BYTES);' "$d/kem.c" &&
    grep -Fq '    (void)get_encrypt_column_cache(pk, &cached_cols);' "$d/kem.c" &&
    grep -Fq 'static goppa_t cached_dec_gamma = NULL;' "$d/kem.c" &&
    grep -Fq '        free_goppa(cached_dec_gamma);' "$d/kem.c" &&
    grep -Fq '    gamma->explicit_syndrome_input = 2;' "$d/kem.c" &&
    grep -Fq 'poly_t * tr, * aux1, * aux2, * aux3, * tr_aux, * sq_aux ;' "$d/roots.c" || bad "QCTM$s optimized source differs from the archive"
    if grep -q 'pthread_mutex\|_Atomic\|__sync_\|__atomic_\|_Thread_local\|__thread' "$d/kem.c" "$d/roots.c"; then bad "QCTM$s now has a lock or thread-local state"; fi
done
echo 'source: get_encrypt_column_cache keeps cached_cols/cached_pk/cached_valid in static storage and rebuilds in place (memset, then column by column) with cached_valid still 1 and cached_pk naming the old key; cached_dec_gamma is static and freed on replacement; roots.c scratch is file-scope; no locks (all three sets)'

scratch=$(mktemp -d) || exit 2
[ -n "$scratch" ] && [ -d "$scratch" ] || exit 2
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

printf '#include <openssl/evp.h>\nint main(void){return EVP_aes_256_ecb()==0;}\n' > "$scratch/t.c"
gcc "$scratch/t.c" -lcrypto -o "$scratch/t" 2>/dev/null || { echo "SKIP $id: OpenSSL 3 libcrypto headers unavailable"; exit 77; }

T=$opt/QCTM128
gcc -O3 -fcommon -w -DAPI_PKC_KAT_DRNG_BRIDGE -pthread -I"$T" -Iapi -Wl,--wrap=get_random_number "$drv" \
    $T/kem.c $T/m2e.c $T/seeded_keygen.c $T/goppa.c $T/poly.c $T/gf.c $T/keccak.c $T/decode.c $T/roots.c \
    $T/permutation.c $T/rng.c $T/CryptHash_AlgorithmInstance.c $T/KEM_AlgorithmInstance.c \
    $T/libkeccak.a.headers/SimpleFIPS202.c api/drng.c -lcrypto -o "$scratch/opt128" || bad 'optimized QCTM128 failed to build'

"$scratch/opt128" enc 4 threads > "$scratch/et.out" 2>&1 & p1=$!
"$scratch/opt128" enc 4 serial > "$scratch/es.out" 2>&1 & p2=$!
wait $p1; wait $p2
"$scratch/opt128" dec 50 threads > "$scratch/dt.out" 2>&1 & p1=$!
"$scratch/opt128" dec 50 serial > "$scratch/ds.out" 2>&1 & p2=$!
wait $p1; wait $p2
echo '== optimized QCTM128'; cat "$scratch/et.out" "$scratch/es.out" "$scratch/dt.out" "$scratch/ds.out"

grep -q '^SUMMARY serial exposed=0 sample=20 sample_ok=20$' "$scratch/es.out" || bad 'single-thread encapsulation control failed'
grep -q '^DEC serial: 50 rounds of two decapsulations under sk1, wrong keys 0$' "$scratch/ds.out" || bad 'single-thread decapsulation control failed'
x=$(sed -n 's/^SUMMARY threads exposed=\([0-9]*\) .*/\1/p' "$scratch/et.out")
[ -n "$x" ] || bad 'concurrent encapsulation run did not finish'
[ "$x" -gt 0 ] || bad 'no encapsulation to pk1 decapsulated under sk2 to its key in this run (timing dependent; rerun)'
l=$(sed -n 's/^ENC threads: .*; \([0-9]*\) made in the last quarter.*/\1/p' "$scratch/et.out")
echo "ATTACK $id QCTM128 CONFIRMED: $x of $l encapsulations to pk1 made in the last quarter of a concurrent kem_enc(pk2) have session keys that kem_dec with sk2 returns; kem_enc returned 0 for all"
if grep -q '^DEC threads: process killed' "$scratch/dt.out"; then d='the process was killed'
elif grep -q '^DEC threads: .*wrong keys [1-9]' "$scratch/dt.out"; then d='decapsulation returned wrong keys'
else bad 'concurrent decapsulations neither crashed nor returned wrong keys'; fi
echo "ATTACK $id QCTM128 CONFIRMED: two threads decapsulating honest ciphertexts under one key: $d"
echo "CONTROL $id: the same calls in one thread gave no such ciphertext and every honest decapsulation agreed"
