#!/bin/sh
# kex-09 TriQ-KEX: every session sends one static TriQ-KEM ciphertext to each
# party's long-term key (CT_A under ek_B in M1, CT_B under ek_A in M2). Their
# first component u = r1 + h*r2 is the kem-37 [2n, n] decoding instance of
# weight 2*w_r with n cyclic rotations, so the same-key DS-DOOM crossings of
# kem-37 apply to the honest sessions received under one static key.
#
# Checks, in all eight trees, that parameters.h is byte-identical to the
# TriQ-KEM file of the same tree and level (PARAM_N, PARAM_OMEGA_R), that
# encryption samples r2 and r1 with weight PARAM_OMEGA_R and forms u = r1 + r2*h,
# and that pass 1 and pass 2 encapsulate under the peer's static key from
# kex_init_a / kex_init_b. It then runs the hash-pinned DS-DOOM witness
# security/reproduce_code_multi_instance.py on these instances (it downloads
# the pinned estimator; set NGCC_ESTIMATOR_PYTHON to a Python with numpy and
# scipy) and reports each first below-target crossing with its above-target
# control. Cost model only: no decoder is run.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-09-11
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
kx=kex-09/TriQ-KEX/Implementations
km=kem-37/Implementations
[ -d "$kx" ] && [ -d "$km" ] || bad "kex-09 or kem-37 tree not found"
for t in Reference:ref Optimized:opt; do
    T=${t%%:*}_Implementation; s=${t#*:}
    for v in 128:16301:67 256:50363:132 384:97651:196 512:157627:260; do
        L=${v%%:*}; r=${v#*:}; n=${r%%:*}; w=${r#*:}
        d=$kx/$T/TriQ-KEX-$L
        p=$d/src/$s/triq-$L/parameters.h
        cmp -s "$p" "$km/$T/TriQ-KEM-$L/src/$s/triq-$L/parameters.h" || bad "$p differs from TriQ-KEM-$L"
        tr -d '\r' <"$p" | grep -Eq "^ *#define PARAM_N +$n\$" && tr -d '\r' <"$p" | grep -Eq "^ *#define PARAM_OMEGA_R +$w\$" ||
            bad "$p: PARAM_N or PARAM_OMEGA_R changed"
        [ "$(grep -c 'vect_sample_fixed_weight_bd(&theta_xof_ctx, r[12], PARAM_OMEGA_R, PARAM_BD_L, PARAM_BD_GAMMA, PARAM_BD_N_MAX);' "$d/src/$s/triq_pke.c")" = 2 ] &&
            grep -Fq '// Compute u = r1 + r2.h' "$d/src/$s/triq_pke.c" || bad "$d triq_pke.c: ciphertext randomness changed"
        grep -Fq 'if (crypto_kem_keypair(pka, ska + SK_KEM_OFF) != 0) return -21;' "$d/KEX_AlgorithmInstance.c" &&
        grep -Fq 'if (crypto_kem_keypair(pkb, skb + SK_KEM_OFF) != 0) return -24;' "$d/KEX_AlgorithmInstance.c" &&
        grep -Fq 'if (triq_kem_enc_with_coins(ct_a, k_a, pkb, coins) != 0) return -33;' "$d/KEX_AlgorithmInstance.c" &&
        grep -Fq 'if (triq_kem_enc_with_coins(ct_b, k_b, pka, coins_b) != 0) return -45;' "$d/KEX_AlgorithmInstance.c" ||
            bad "$d KEX_AlgorithmInstance.c: static encapsulations changed"
    done
done
echo 'source: all eight TriQ-KEX trees use the TriQ-KEM parameters.h unchanged (n = 16301/50363/97651/157627, w_r = 67/132/196/260), u = r1 + r2*h, and encapsulate CT_A under ek_B (pass 1) and CT_B under ek_A (pass 2)'

w=security/reproduce_code_multi_instance.py
[ -f "$w" ] || bad "$w not found"
out=$(python3 "$w" kem-37 2>&1); rc=$?
[ "$rc" = 77 ] && { printf '%s\n' "$out" | tail -n 1; echo "SKIP $id: pinned DS-DOOM estimator unavailable"; exit 77; }
printf '%s\n' "$out" | grep -q '^CODE_MULTI_INSTANCE_ESTIMATES=PASS$' || { printf '%s\n' "$out"; bad "DS-DOOM witness failed (rc=$rc)"; }
for L in 128 256 384 512; do
    line=$(printf '%s\n' "$out" | grep "^kem-37 TriQ-KEM-$L: .*BELOW-TARGET-MODEL\$") || bad "no TriQ-KEM-$L crossing"
    e=$(printf '%s\n' "$line" | sed -n 's/.*sessions=\(2^[0-9]*\) .*/\1/p')
    t=$(printf '%s\n' "$line" | sed -n 's/.* time=\(2^[0-9.]*\) .*/\1/p')
    m=$(printf '%s\n' "$line" | sed -n 's/.* memory=\(2^[0-9.]*\) .*/\1/p')
    echo "ATTACK $id TriQ-KEX-$L CONFIRMED (model): with $e honest sessions under one static key, decoding one of their static ciphertexts costs $t bit operations ($m memory) < 2^$L in the pinned DS-DOOM model; the preceding exponent stays above target"
done
exit 0
