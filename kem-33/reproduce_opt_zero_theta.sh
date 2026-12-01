#!/bin/sh
# kem-33-8: optimized QUBE encapsulation ignores pseudohash's status. At
# QUBE-384 and -512 a failed pseudohash leaves the encryption seed theta zero,
# and crypto_kem_enc returns 0 with a shared secret anyone can compute from
# the public key and the ciphertext.
#
# Checks the source lines, then builds the submitted Optimized_Implementation
# (qube-1/3/4/5) in a temporary directory with the candidate's -O3 flags and
# malloc wrapped so that exactly one allocation of the size pseudohash first
# requests fails. Controls: an unfaulted encapsulation of each set, for which
# the attacker's computation fails and decapsulation agrees; and qube-1/3,
# whose 32-byte keys leave no zero bytes in theta.
set -u
cd "$(dirname "$0")/.." || exit 2
bad() { echo "NOT CONFIRMED kem-33-8: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-33-8: gcc unavailable'; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo 'SKIP kem-33-8: optimized tree is x86-64/AVX2 only'; exit 77 ;; esac
grep -q '\bavx2\b' /proc/cpuinfo 2>/dev/null || { echo 'SKIP kem-33-8: AVX2 unavailable'; exit 77; }

opt=kem-33/Implementations/Optimized_Implementation
grep -Fq 'uint8_t K_theta[SHARED_SECRET_BYTES + SEED_BYTES] = {0};' "$opt/src/common/kem.c" &&
    grep -Fq 'hash_g(K_theta, hash_ek_kem, m, c_kem_t.salt);' "$opt/src/common/kem.c" &&
    grep -Fq '    pseudohash((SHARED_SECRET_BYTES+SEED_BYTES)*8,randomness,8*(PARAM_SECURITY_BYTES+32+SALT_BYTES),K_theta);' "$opt/src/common/kem.c" &&
    grep -Fq 'memcpy(theta, K_theta + SHARED_SECRET_BYTES, SEED_BYTES);' "$opt/src/common/kem.c" &&
    grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$opt/lib/api_pkc/auxfunc.c" ||
    bad 'kem.c or auxfunc.c differs from the archive'
for p in 4 5; do
    grep -Eq 'define CRYPTO_BYTES +64' "$opt/src/x86/qube-$p/api.h" &&
        grep -Eq 'define SEED_BYTES +32' "$opt/src/x86/qube-$p/parameters.h" || bad "qube-$p sizes differ"
done
echo 'source: crypto_kem_enc discards the status of pseudohash, which overwrites the 96-byte K_theta that hash_g filled only to 64 bytes'

scratch=$(mktemp -d) || exit 2
case "$scratch" in /tmp/tmp.*) ;; *) echo 'unexpected temporary path' >&2; exit 2 ;; esac
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
cp -rL "$opt" "$scratch/opt" || exit 2
cp kem-33/reproduce_opt_zero_theta.c "$scratch/" || exit 2

for p in 1 3 4 5; do
    (
        cd "$scratch/opt" || exit 2
        P=src/x86/qube-$p
        gcc -O3 -march=x86-64 -mavx2 -mavx -mbmi -mpclmul -fomit-frame-pointer -std=c99 -D_GNU_SOURCE -w \
            -Wno-error=incompatible-pointer-types -Wl,--wrap=malloc \
            -I"$P" -Isrc/common -Isrc/x86 -Ilib/fips202 -Ilib/api_pkc -Ilib/bitpolymul_x86 -Ibenchmark \
            "$scratch/reproduce_opt_zero_theta.c" src/common/*.c src/x86/*.c lib/api_pkc/*.c \
            lib/bitpolymul_x86/*.c lib/fips202/fips202.c "$P"/*.c -o "$scratch/zt-$p"
    ) || bad "optimized qube-$p failed to build"
    out=$("$scratch/zt-$p" 2>/dev/null) || bad "qube-$p run failed"
    echo "qube-$p: $(echo "$out" | tr '\n' ' ')"
    case "$out" in
        *'control: rc=0 theta_zero=0 attacker_matches=0 dec_agrees=1'*) ;;
        *) bad "qube-$p control differs" ;;
    esac
    case "$p:$out" in
        [45]:*'faulted: alloc='*' rc=0 theta_zero=1 attacker_matches=1 dec_agrees=0'*) ;;
        [13]:*'faulted: alloc='*' rc=0 theta_zero=0 attacker_matches=0'*) ;;
        *) bad "qube-$p faulted run differs" ;;
    esac
done
echo 'ATTACK kem-33-8: one failed pseudohash allocation makes optimized QUBE-384 and -512 encapsulation return 0 with theta = 0 and a shared secret computed from pk and ct alone: CONFIRMED'
exit 0
