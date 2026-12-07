#!/bin/sh
# kem-05-3: the ICCS adapter of BIKE-MLThre reseeds one process-wide,
# unlocked AES-256-CTR DRBG (FromNIST/rng.c) at the start of every kem_keygen
# and kem_enc, and the reseed zeroes Key and V before it computes the new state.
# Concurrent calls therefore draw from each other's state or from the zeroed
# one: an eavesdropper computes some session keys from the ciphertext alone,
# and two callers can receive one encapsulation seed m or one key pair.
#
# Checks the cited lines, then builds BIKE-MLThre-128 (reference) with the
# Makefile flags (hard-coded; the harness has no Makefile) and the ICCS DRBG
# serialised. Default (about 1 minute): 2,000 pairs of concurrent kem_enc calls
# to two recipients, with 1,000 serial and 1,000 caller-locked pairs as
# controls. NGCC_LONG=1 adds 200 pairs of concurrent kem_keygen calls with a
# serial control (about 5 minutes more).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-05-3
CC=${CC:-gcc}
R=kem-05/Implementations/reference
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

grep -Fqx 'AES256_CTR_DRBG_struct  DRBG_ctx;' "$R/FromNIST/rng.c" &&
grep -Fqx '    memset(DRBG_ctx.Key, 0x00, 32);' "$R/FromNIST/rng.c" &&
grep -Fqx '    memset(DRBG_ctx.V, 0x00, 16);' "$R/FromNIST/rng.c" &&
grep -Fqx '    randombytes_init_with_seed_len(seed, sizeof(seed), NULL, 0, 256);' "$R/kat/KEM_AlgorithmInstance.c" &&
[ "$(grep -Fxc '    if (seed_bike_rng_from_kat_drng())' "$R/kat/KEM_AlgorithmInstance.c")" = 2 ] &&
grep -Fq '    randombytes(seeds->raw, sizeof(double_seed_t));' "$R/kem.h" ||
  bad "source changed"
[ ! -f "$R/Makefile" ] || { grep -Fqx 'CFLAGS := -m64 -O3 -std=c99' "$R/Makefile" &&
  grep -Fqx 'CPPFLAGS := -I. -DNIST_RAND=1' "$R/Makefile"; } || bad "Makefile flags differ from the hard-coded ones"
echo "source: kem_keygen and kem_enc reseed the global DRBG_ctx (kat/KEM_AlgorithmInstance.c:49,68), which zeroes Key and V first (FromNIST/rng.c:164-165)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
F="-m64 -O3 -I$R -I$R/kat -DNIST_RAND=1 -DBIKE_SECURITY_128 -DBIKE_MLTHRE_ENABLED=1 -w"
"$CC" $F -std=c99 -c "$R/FromNIST/rng.c" -o "$tmp/rng.o" 2>/dev/null || { echo "SKIP $ID: OpenSSL headers needed by FromNIST/rng.c"; exit 77; }
k=0
for f in auxfunc.c conversions.c decode_ml.c hash_wrapper.c kem.c mlthre_model.c mlthre_policy.c \
         mlthre_runtime_sampling.c ntl.c ring_buffer.c sampling.c threshold.c utilities.c xof_prng.c \
         kat/KEM_AlgorithmInstance.c; do
  "$CC" $F -std=c99 -c "$R/$f" -o "$tmp/o$k.o" || bad "build failed ($f)"
  k=$((k + 1))
done
"$CC" $F -std=c99 -Dget_random_number=iccs_get_random_number -c "$R/kat/drng.c" -o "$tmp/drng.o" &&
"$CC" $F -std=gnu99 -pthread -c "$here/reproduce_concurrent_drbg.c" -o "$tmp/w.o" &&
"$CC" -pthread -o "$tmp/w" "$tmp"/*.o -lcrypto -lm || { echo "SKIP $ID: link failed (libcrypto?)"; exit 77; }

run() { # <mode> <pairs> <ctl> -> sets Z ZOK S SOK
  set -- $("$tmp/w" "$@")
  [ "${1:-}" = R ] && [ "$7" = 0 ] || bad "run failed or API errors"
  Z=$3 ZOK=$4 S=$5 SOK=$6
}
for c in serial locked; do
  run enc 1000 $c
  echo "kem_enc control ($c): 1000 pairs, $Z zero-state ciphertexts, $S pairs with one m"
  [ $((Z + S)) = 0 ] || bad "the $c control shared DRBG output"
done
run enc 2000 threads
echo "kem_enc, two threads at once: 2000 pairs; $Z ciphertexts carry an m drawn from the zeroed DRBG key ($ZOK session keys computed from the ciphertext alone and accepted by the recipient); $S pairs carry one m ($SOK times recipient 0 computed recipient 1's key)"
[ "$ZOK" -gt 0 ] || [ "$SOK" -gt 0 ] || bad "no shared or zeroed DRBG output in 2000 concurrent pairs; rerun"
[ "$ZOK" = "$Z" ] && [ "$SOK" = "$S" ] || bad "a detected ciphertext did not give the expected key"
msg="$ZOK of 4000 concurrent encapsulations have a session key computable from the ciphertext alone; $S of 2000 pairs shared m"
if [ "${NGCC_LONG:-0}" = 1 ]; then
  run keygen 50 serial
  echo "kem_keygen control (serial): 50 pairs, $S identical key pairs, $Z zero-state keys"
  [ $((Z + S)) = 0 ] || bad "the serial key-generation control shared DRBG output"
  run keygen 200 threads
  echo "kem_keygen, two threads at once: 200 pairs; $S gave both callers one key pair ($SOK work across the two callers); key pairs drawn from the zeroed DRBG key: $Z ($ZOK decapsulate with the precomputed secret key)"
  [ "$SOK" = "$S" ] && [ "$ZOK" = "$Z" ] || bad "a detected key pair did not work as expected"
  msg="$msg; $S of 200 key-generation pairs returned one key pair; public key pairs: $Z"
fi
echo "ATTACK $ID BIKE-MLThre-128 CONFIRMED: $msg; serial and locked controls shared nothing"
exit 0
