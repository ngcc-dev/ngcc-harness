#!/bin/sh
# kex-05 Loom (ICCS reference build): xof256_init casts the status of
# init_random_number to void. If SM3_DRNG_Instantiate cannot allocate its
# seed_material buffer it returns with the context zeroed, and the next
# squeeze returns one public constant whatever seed was meant to be absorbed.
#
# Builds the unmodified LoomKEX-128, -256 and -512 reference sources with the
# harness flags (-O2 -std=gnu11 -fwrapv -fno-strict-aliasing, LOOM_MODE 1/3/5)
# and the driver, which #includes sig/sign.c for its static helpers. Wrapping
# expand_seeds / expand_signing_seeds only arms a one-shot failure of the next
# malloc (the seed_material buffer). Checks:
#   keygen: kex_init_b with that failure in the first expand_seeds returns 0;
#     at LoomKEX-256 the key pair is the same for every DRBG seed, and an
#     attacker holding its own faulted key completes a session as the victim
#     responder (control: an honest key is rejected by the initiator). At
#     LoomKEX-128 and -512 the constant candidate fails the norm window and
#     key generation retries (no fixed key; reported, not required).
#   sign: NGCC_SESSIONS (default 10) Loom sessions per level with the failure
#     in the initiator's first expand_signing_seeds; from pk_A and m3 only,
#     s1 is solved, the key completed, and a fresh-message signature verifies.
#     Unfaulted sessions are the control.
# Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-05-12
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
ref="kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation"
opt="kex-05/Implementations and Test_Vectors/Implementations/Optimized_Implementation"
for L in 128 256 512; do
    for t in "$ref" "$opt"; do
        sed -n 94p "$t/LoomKEX-$L/loom/symmetric-iccs.c" | grep -Fq '(void)init_random_number(ctx, seed, (unsigned long long)seed_len);' ||
            bad "$t LoomKEX-$L symmetric-iccs.c:94 changed"
    done
    d="$ref/LoomKEX-$L"
    sed -n 243,249p "$d/loom/drng.c" | tr -d '\n' | grep -Fq 'memset(drng, 0, sizeof(*drng));    seed_material = (unsigned char *)malloc(MAX_INT(nonce_len_bytes, SEEDLEN));' ||
        bad "LoomKEX-$L drng.c:243-249 changed"
    grep -Fq '    xof256_init(&ctx, in, sizeof(in));' "$d/sig/polyvec.c" &&
    grep -Fq '    xof256_init(&ctx, in, off);' "$d/sig/polyvec.c" &&
    grep -Fq '    ret = crypto_sign_keypair_xi(pk, sk, xi);' "$d/loom/loom.c" || bad "LoomKEX-$L call sites changed"
done
echo 'source: xof256_init discards init_random_number (symmetric-iccs.c:94, reference and optimized); drng.c:243-249 zeroes the context, then returns on a failed malloc'

n=${NGCC_SESSIONS:-10}
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
KEM='cbd.c indcpa.c kem_cpaf.c msgenc.c ntt.c poly.c poly_invq.c polyvec.c reduce.c verify.c'
SIG='rounding.c polyvec.c sampler.c sampler_u.c irs.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c'
for v in 128:1:q15361n256 256:3:q61441n512 512:5:q59393n1024; do
    L=${v%%:*}; r=${v#*:}; M=${r%%:*}; Qs=${r#*:}; o="$scratch/o$L"; mkdir -p "$o"
    d="$scratch/src$L"; ln -s "$PWD/$ref/LoomKEX-$L" "$d" || exit 2   # the tree path contains spaces
    CF="-O2 -std=gnu11 -fwrapv -fno-strict-aliasing -D_GNU_SOURCE -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -DLOOM_MODE=$M"
    INC="-I$d/loom -I$d/kem -I$d/sig"
    (
        for f in loom.c prf_mac.c state_serialize.c drng.c auxfunc.c symmetric-iccs.c KEX_LoomKEX-$L.c; do
            gcc $CF $INC -c "$d/loom/$f" -o "$o/l_$f.o" || exit 1; done
        for f in $KEM; do gcc $CF $INC -c "$d/kem/$f" -o "$o/k_$f.o" || exit 1; done
        for f in $SIG; do gcc $CF $INC -c "$d/sig/$f" -o "$o/s_$f.o" || exit 1; done
        gcc $CF $INC -c "$d/sig/ntt/$Qs/ntt_ref.c" -o "$o/s_ntt_ref.o" &&
        gcc $CF $INC -c "$here/reproduce_xof_alloc_failure.c" -o "$o/drv.o" &&
        gcc "$o"/*.o -o "$scratch/loom$L" -lm \
            -Wl,--wrap=malloc,--wrap=shuttle${L}_ref_expand_seeds,--wrap=shuttle${L}_ref_expand_signing_seeds
    ) >"$scratch/b$L.log" 2>&1 &
done
wait
for L in 128 256 512; do [ -x "$scratch/loom$L" ] || { tail -20 "$scratch/b$L.log"; bad "LoomKEX-$L build failed"; }; done
get() { sed -n "s/^RESULT $2.* $3=\([-0-9]*\).*/\1/p" "$1" | head -1; }
for L in 128 256 512; do
    "$scratch/loom$L" keygen >"$scratch/k$L" 2>/dev/null || bad "LoomKEX-$L keygen run failed"
    sed "s/^/LoomKEX-$L keygen: /" "$scratch/k$L" | grep -v RESULT
    grep -q '^control: 3 unfaulted kex_init_b, rc=0, distinct secret keys 1$' "$scratch/k$L" &&
    grep -q '^fault (seed_material of the first expand_seeds, [0-9]* bytes): 4 seeds, rc=0, faults hit 4,' "$scratch/k$L" ||
        bad "LoomKEX-$L: faulted kex_init_b did not return 0 with the fault hit"
    if [ "$L" = 256 ]; then
        grep -q '^RESULT keygen fixed=1 impersonation=1 control=0$' "$scratch/k$L" &&
        grep -q '^attacker key == victim key: 1;' "$scratch/k$L" || bad 'LoomKEX-256: no fixed key pair or impersonation'
        echo "ATTACK $id LoomKEX-256 keygen CONFIRMED: kex_init_b returns 0 with one fixed long-term key pair; an attacker with its own faulted key generation completes a session as the victim responder"
    fi
    "$scratch/loom$L" sign "$n" >"$scratch/s$L" 2>/dev/null || bad "LoomKEX-$L sign run failed"
    sed "s/^/LoomKEX-$L sign: /" "$scratch/s$L" | grep -v RESULT
    c0=$(get "$scratch/s$L" "sign fault=0" done); h0=$(get "$scratch/s$L" "sign fault=0" hit)
    d1=$(get "$scratch/s$L" "sign fault=1" done); k1=$(get "$scratch/s$L" "sign fault=1" const)
    h1=$(get "$scratch/s$L" "sign fault=1" hit); s1=$(get "$scratch/s$L" "sign fault=1" solved)
    f1=$(get "$scratch/s$L" "sign fault=1" forged); o1=$(get "$scratch/s$L" "sign fault=1" oracle)
    # a solve needs the challenge c' to be invertible mod q; the rest must all complete and forge
    [ "$c0" = "$n" ] && [ "$h0" = 0 ] && [ "$d1" = "$n" ] && [ "$k1" = "$n" ] && [ "${h1:-0}" -ge "${s1:-0}" ] && [ "${s1:-0}" -ge 1 ] &&
    [ "$f1" = "$s1" ] && [ "$o1" = "$s1" ] || bad "LoomKEX-$L sign: control=$c0/$h0 fault done=$d1 const=$k1 hit=$h1 solved=$s1 forged=$f1 oracle=$o1"
    echo "ATTACK $id LoomKEX-$L sign CONFIRMED: $d1/$n faulted sessions completed with seed_y = Z; the faulted iteration was the accepted one in $h1/$n; s1 recovered from pk_A and one m3 in $s1/$n (c' invertible), each giving an accepted fresh-message forgery; 0/$n without the fault"
done
exit 0
