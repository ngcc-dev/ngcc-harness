#!/bin/sh
# kem-30 (PolarLAC, default SM3 backend -DBIT_USE_SHAKE=0): the PKE ignores the status of bit_xof and
# bit_xof128_stream_squeeze (contest pseudoXOF) and PKE_Encrypt/PKE_Decrypt return void. One failed
# helper allocation makes kem_keygen return 0 with a key pair other than the one its DRBG output
# specifies (secret seed from stale stack), kem_enc return 0 with a ciphertext its recipient
# decapsulates to another key, and kem_dec return 0 with a wrong key for an honest ciphertext.
# Builds the ten x86 trees (reference and optimized; candidate defines, gcc -O2) with malloc wrapped.
# Controls: unfaulted runs agree and give the unfaulted public key. About 30 s.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-30-5
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: the optimized trees need AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
fail=0
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for T in Reference Optimized; do for s in Light 128 256 512 512-Star; do
    d=kem-30/Implementations/${T}_Implementation/x86/POLARLAC-$s
    { grep -Fq '    bit_xof(PKE_EXPANDED_SEED_BYTES * 8ULL, seed, KEM_SEED_LEN_BYTES * 8ULL, expanded);' "$d/pke.c" ||
      grep -Fq '    bit_xof_bytes(expanded, PKE_EXPANDED_SEED_BYTES, seed, KEM_SEED_LEN_BYTES);' "$d/pke.c"; } &&
    grep -Fq '    memcpy(seed_se, expanded + PK_SEED_LEN_BYTES, KEM_SEED_LEN_BYTES);' "$d/pke.c" &&
    grep -Fq '    PKE_Encrypt(ct, pk, m, seed_enc);' "$d/KEM_AlgorithmInstance.c" || bad "$d differs from the archive"
    srcs=$(cd "$d" && ls *.c *.S 2>/dev/null | grep -v -e '^test.c$' -e '^cycles_test.c$' -e '^KAT_KEM.c$' | tr '\n' ' ')
    # shellcheck disable=SC2086
    (cd "$d" && gcc -O2 -w -mavx2 -mbmi2 -mpopcnt -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0 -I. \
        -Wl,--wrap=malloc -o "$scratch/w" "$here/reproduce_xof_status.c" $srcs -lm) 2>"$scratch/cc" ||
        { cat "$scratch/cc"; echo "NOT CONFIRMED $id: $T PolarLAC-$s build failed"; fail=1; continue; }
    out=$(for m in n k e d; do "$scratch/w" $m 1 2>/dev/null; done)
    echo "$T PolarLAC-$s: $(echo "$out" | tr '\n' ' ')"
    ok=1
    for want in 'mode=n faults=0,0,0 rc=0,0,0 pk_differs_from_unfaulted=0 keys_agree=1' \
                'mode=k faults=1,0,0 rc=0,0,0 pk_differs_from_unfaulted=1 keys_agree=1' \
                'mode=e faults=0,1,0 rc=0,0,0 pk_differs_from_unfaulted=0 keys_agree=0' \
                'mode=d faults=0,0,1 rc=0,0,0 pk_differs_from_unfaulted=0 keys_agree=0'; do
        printf '%s\n' "$out" | grep -Fqx "$want" || ok=0
    done
    if [ $ok -eq 1 ]; then
        echo "ATTACK $id $T-PolarLAC-$s CONFIRMED: one failed pseudoXOF allocation gave rc 0 from kem_keygen (a working key pair other than the specified one), kem_enc (the recipient derives another key) and kem_dec (a wrong key for the honest ciphertext); the unfaulted control agreed"
    else echo "NOT CONFIRMED $id: $T PolarLAC-$s"; fail=1; fi
done; done
exit $fail
