#!/bin/sh
# sign-23 Shuttle (ICCS builds): xof256_init casts the status of
# init_random_number to void (symmetric.c:77, all nine trees). If
# SM3_DRNG_Instantiate cannot allocate its fixed-size seed_material buffer it
# returns with the context zeroed (drng.c:243-249), and the next squeeze
# returns one public constant whatever input was meant to be absorbed.
#
# Builds the unmodified SHUTTLE-128, -256 and -512 reference sources with the
# Makefile flags (-std=c99 -O2) and the driver, which #includes sign.c for its
# static helpers. Wrapping init_random_number only arms a one-shot failure of
# the next malloc (the seed_material buffer) for the first instantiation with
# a chosen domain tag inside one sig_* call. Checks, per level:
#   keygen: sig_keygen with the ExpandSeeds instantiation failing returns 0;
#     at SHUTTLE-256 the key pair is the same for every DRBG seed, and an
#     attacker that ran the same faulted key generation signs a fresh message
#     that the victim's public key accepts (control: an honest own key). At
#     SHUTTLE-128 and -512 the constant candidate fails the norm window and key
#     generation retries (reported, not required).
#   sign: NGCC_SIGNATURES (default 10) sig_sign calls with the first
#     ExpandSigningSeeds instantiation failing; from pk and the signature only,
#     s1 is solved, the key completed and a fresh-message signature verifies.
#     Unfaulted signatures are the control.
#   verify: a signature made from pk alone (seedC = zero-state HashCh output,
#     z1 = 0, hint = 0) is accepted for fresh messages when the verifier's
#     HashCh instantiation fails, and rejected otherwise (control).
# The AVX2 optimized SHUTTLE-256 tree (NGCC_LONG=1: all three levels; Makefile
# flags without -flto and -mtune=native, so that the link-time wrappers see
# the calls) repeats the three checks and, when the CPU has AVX2, also fails the tree's own
# drng_avx2.c allocation in the first SampleY lane batch: s_1 and s_2 follow
# from one signature (s_3 does not). Never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-23-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl="sign-23/Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations"
[ -d "$impl/Reference_Implementation" ] || bad "$impl missing"
for t in Reference Optimized Additional; do
    for L in 128 256 512; do
        d="$impl/${t}_Implementation/SHUTTLE-$L"
        sed -n 77p "$d/symmetric.c" | grep -Fq '(void)init_random_number(ctx, seed, (unsigned long long)seed_len);' ||
            bad "$t SHUTTLE-$L symmetric.c:77 changed"
        sed -n 243,249p "$d/drng.c" | tr -d '\n' | grep -Fq 'memset(drng, 0, sizeof(*drng));    seed_material = (unsigned char *)malloc(MAX_INT(nonce_len_bytes, SEEDLEN));' ||
            bad "$t SHUTTLE-$L drng.c:243-249 changed"
        grep -Fq '    xof256_init(&ctx, in, off);' "$d/polyvec.c" &&
        grep -Fq '    rc = crypto_sign_keypair_xi(pk, sk, xi);' "$d/SIG_AlgorithmInstance.c" || bad "$t SHUTTLE-$L call sites changed"
    done
done
for L in 128 256 512; do
    sed -n 119p "$impl/Optimized_Implementation/SHUTTLE-$L/symmetric_avx2.c" |
        grep -Fq '(void)init_random_number_avx2(ctx, seed, (unsigned long long)seed_len);' || bad "symmetric_avx2.c:119 changed"
    sed -n 87,89p "$impl/Optimized_Implementation/SHUTTLE-$L/drng_avx2.c" | tr -d '\n' |
        grep -Fq 'malloc(NW * mlen);    if (buf == NULL)        return DRNG_MEMORY_ALLOCATION_FAILED;' || bad "drng_avx2.c:87-89 changed"
done
echo 'source: xof256_init discards init_random_number (symmetric.c:77, nine trees); drng.c:243-249 zeroes the context, then returns on a failed malloc; the AVX2 lane batch discards init_random_number_avx2 (symmetric_avx2.c:119), whose own malloc is drng_avx2.c:87'

n=${NGCC_SIGNATURES:-10}
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
SRCS='SIG_AlgorithmInstance.c polyvec.c sampler.c sampler_u.c irs.c rounding.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c symmetric.c drng.c auxfunc.c'
WRAP='-Wl,--wrap=malloc,--wrap=init_random_number'
build() { # label tree level qset cflags extra-sources extra-wrap
    lab=$1; d="$scratch/src$1"; o="$scratch/o$1"; mkdir -p "$o"
    ln -s "$PWD/$impl/$2/SHUTTLE-$3" "$d" || return 1      # the tree path contains spaces
    for f in $SRCS ntt/$4/ntt_ref.c $6; do
        gcc $5 -DSHUTTLE_MODE=$3 -w -I"$d" -I"$d/ntt/$4" -c "$d/$f" -o "$o/$(echo "$f" | tr / _).o" || return 1
    done
    gcc $5 -DSHUTTLE_MODE=$3 -w -I"$d" -I"$d/ntt/$4" -c "$here/reproduce_drbg_alloc_failure.c" -o "$o/drv.o" || return 1
    gcc $5 "$o"/*.o -o "$scratch/bin$lab" -lm $WRAP $7
}
REF='-std=c99 -O2'
OPT='-O3 -march=x86-64 -mavx2 -fomit-frame-pointer -std=c99 -mbmi2 -mpopcnt -mno-avx512f -DUSE_AVX2_NTT -DUSE_AVX2_SAMPLER -DUSE_AVX2_SHAKE4X -DUSE_AVX2_XOF_NWAY -DNGCC_NWAY'
(build 128 Reference_Implementation 128 q15361n256 "$REF" '' '') >"$scratch/b128.log" 2>&1 &
(build 256 Reference_Implementation 256 q61441n512 "$REF" '' '') >"$scratch/b256.log" 2>&1 &
(build 512 Reference_Implementation 512 q59393n1024 "$REF" '' '') >"$scratch/b512.log" 2>&1 &
wait
AVX='avx256'; [ "${NGCC_LONG:-0}" = 1 ] && AVX='avx128 avx256 avx512'
for b in $AVX; do
    L=${b#avx}; case $L in 128) Qs=q15361n256;; 256) Qs=q61441n512;; *) Qs=q59393n1024;; esac
    (build $b Optimized_Implementation $L $Qs "$OPT" "$Qs/ntt.S $Qs/ntt_consts.c symmetric_avx2.c drng_avx2.c auxfunc_avx2.c" '-Wl,--wrap=init_random_number_avx2') >"$scratch/b$b.log" 2>&1 &
done
wait
for b in 128 256 512 $AVX; do [ -x "$scratch/bin$b" ] || { tail -20 "$scratch/b$b.log"; bad "build $b failed"; }; done

get() { sed -n "s/^RESULT $2.* $3=\([-0-9]*\).*/\1/p" "$1" | head -1; }
avx2=0; grep -qw avx2 /proc/cpuinfo 2>/dev/null && avx2=1
for b in 128 256 512 $AVX; do
    case $b in avx*) lab="SHUTTLE-${b#avx} AVX2"; [ $avx2 = 1 ] || { echo "SKIP $id $lab: no AVX2 on this CPU"; continue; };; *) lab="SHUTTLE-$b";; esac
    x="$scratch/bin$b"
    "$x" keygen >"$scratch/k$b" 2>/dev/null || bad "$lab keygen run failed"
    sed "s/^/$lab keygen: /" "$scratch/k$b" | grep -v RESULT
    grep -q '^control: 3 unfaulted sig_keygen, rc=0, distinct secret keys 1$' "$scratch/k$b" &&
    grep -q 'ignored): 4 seeds, sig_keygen rc=0, faults hit 4,' "$scratch/k$b" || bad "$lab: faulted sig_keygen did not return 0 with the fault hit"
    case $b in 256|avx256)
        grep -q '^RESULT keygen fixed=1 forged=1 control=0$' "$scratch/k$b" || bad "$lab: no fixed key pair or forgery"
        echo "ATTACK $id $lab keygen CONFIRMED: sig_keygen returns 0 with one fixed key pair for every DRBG seed; a fresh-message signature made with the attacker's own faulted key generation verifies under the victim's public key";;
    esac
    "$x" sign "$n" >"$scratch/s$b" 2>/dev/null || bad "$lab sign run failed"
    sed "s/^/$lab sign: /" "$scratch/s$b" | grep -v RESULT
    d0=$(get "$scratch/s$b" "sign fault=0" done); h0=$(get "$scratch/s$b" "sign fault=0" hit)
    d1=$(get "$scratch/s$b" "sign fault=1" done); h1=$(get "$scratch/s$b" "sign fault=1" hit)
    s1=$(get "$scratch/s$b" "sign fault=1" solved); f1=$(get "$scratch/s$b" "sign fault=1" forged); o1=$(get "$scratch/s$b" "sign fault=1" oracle)
    # a solve needs the faulted iteration to be the accepted one and c' invertible mod q
    [ "$d0" = "$n" ] && [ "$h0" = 0 ] && [ "$d1" = "$n" ] && [ "${s1:-0}" -ge 1 ] && [ "$f1" = "$s1" ] && [ "$o1" = "$s1" ] ||
        bad "$lab sign: control=$d0/$h0 fault done=$d1 hit=$h1 solved=$s1 forged=$f1 oracle=$o1"
    echo "ATTACK $id $lab sign CONFIRMED: $d1/$n faulted signatures verify; the faulted iteration was the accepted one in $h1/$n; s1 recovered from pk and one signature in $s1/$n, each giving an accepted fresh-message forgery; 0/$n without the fault"
    "$x" verify >"$scratch/v$b" 2>/dev/null || bad "$lab verify run failed"
    sed "s/^/$lab verify: /" "$scratch/v$b" | grep -v RESULT
    vn=$(get "$scratch/v$b" "verify packed=1" n); vf=$(get "$scratch/v$b" "verify packed=1" fault); vc=$(get "$scratch/v$b" "verify packed=1" control)
    [ -n "$vn" ] && [ "$vn" -ge 1 ] && [ "$vf" = "$vn" ] && [ "$vc" = 0 ] || bad "$lab verify: n=$vn fault=$vf control=$vc"
    echo "ATTACK $id $lab verify CONFIRMED: a signature made from the public key alone is accepted for $vf/$vn fresh messages when the verifier's HashCh allocation fails; 0/$vn otherwise"
    case $b in avx*)
        "$x" nway "$n" >"$scratch/w$b" 2>/dev/null || bad "$lab nway run failed"
        sed "s/^/$lab: /" "$scratch/w$b" | grep -v RESULT
        w0=$(get "$scratch/w$b" "nway fault=0" solved); w1=$(get "$scratch/w$b" "nway fault=1" solved); wo=$(get "$scratch/w$b" "nway fault=1" oracle)
        [ "$w0" = 0 ] && [ "${w1:-0}" -ge 1 ] && [ "$wo" = "$w1" ] || bad "$lab nway: control=$w0 fault=$w1 oracle=$wo"
        echo "ATTACK $id $lab SampleY lane batch CONFIRMED (partial): with the tree's own drng_avx2.c allocation failing, s_1 and s_2 of the key follow from pk and one signature in $w1/$n; s_3 is not recovered; 0/$n without the fault";;
    esac
done
exit 0
