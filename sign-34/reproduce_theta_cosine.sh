#!/bin/sh
# YuanYang.DSA: theta_div_q62() takes its cosine from fpr_cos_2pi_q62(), a
# Taylor polynomial of cos(x) evaluated on the unreduced sampler centre, not
# cos(2 pi c), so Delta1 does not apply the specified correction (sign-34-8).
#
# Part A builds each of the six trees' fpr.c with its Makefile flags and checks
# fpr_cos_2pi_q62 against cos(2 pi c) on 4,000,001 centres in [-2000, 2000];
# control: the same file's fpr_cos_2pi(). Part B builds the three unmodified
# reference trees, links them with -Wl,--wrap=fpr_cos_2pi_q62 and a read-only
# recorder, and signs with one key per set. Controls: the first signature equals
# that of an unwrapped build, every signature verifies, and the error is compared
# with the size of the correction itself. About 40 s; NGCC_LONG=1 signs more.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-34-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
ref=sign-34/Implementations/Reference_Implementation
opt="sign-34/Implementations/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"
drv=$here/reproduce_theta_cosine.c
[ -f "$drv" ] || drv=$(pwd)/sign-34/reproduce_theta_cosine.c
[ -f "$drv" ] || { echo "SKIP $ID: driver reproduce_theta_cosine.c missing"; exit 77; }
if [ "${NGCC_LONG:-0}" = 1 ]; then N512=2000; N1024=1000; N2048=500; else N512=300; N1024=150; N2048=100; fi

for t in "$ref" "$opt"; do
    for d in 512 1024 2048; do
        f="$t/yuanyang-$d"
        grep -qF 'uint64_t x_q62 = yy_mul64_rshift_rne(x.v, x.v, 24u);' "$f/fpr.c" &&
        grep -qF 's.v = yy_horner_q62(yy_cos_q62_d12_even, NB_COS_COEFFS, x_q62);' "$f/fpr.c" &&
        grep -qF 'fpr_cos_2pi_q62(center)' "$f/sign.c" || {
            echo "NOT CONFIRMED $ID: cosine source lines changed in $f"; exit 1; }
        printf 'source %s: x*x at fpr.c:%s, Horner at fpr.c:%s, fpr_cos_2pi_q62(center) at sign.c:%s\n' \
            "yuanyang-$d ($(basename "$t" | cut -c1-14))" \
            "$(grep -nF 'uint64_t x_q62 = yy_mul64_rshift_rne(x.v, x.v, 24u);' "$f/fpr.c" | cut -d: -f1)" \
            "$(grep -nF 's.v = yy_horner_q62(yy_cos_q62_d12_even' "$f/fpr.c" | cut -d: -f1)" \
            "$(grep -nF 'fpr_cos_2pi_q62(center)' "$f/sign.c" | cut -d: -f1 | paste -sd, -)"
    done
done

tmp=$(mktemp -d) || exit 2
case "$tmp" in /?*) [ -d "$tmp" ] ;; *) echo 'unexpected temporary path' >&2; exit 2 ;; esac
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rc=0

# Part A: the cosine in all six trees, each with its Makefile's flags.
grid() { # name dir cflags
    gcc $3 -I"$2" -c "$2/fpr.c" -o "$tmp/$1.o" &&
    gcc -std=gnu99 -O2 $4 -DTHETA_GRID -I"$2" -o "$tmp/$1" "$drv" "$tmp/$1.o" -lm
}
for d in 512 1024 2048; do
    grid gr$d "$ref/yuanyang-$d" "-std=c99 -O2" "" >"$tmp/gr$d.log" 2>&1 &
    grid go$d "$opt/yuanyang-$d" "-std=c99 -Ofast -march=native -flto -fomit-frame-pointer" "-flto" >"$tmp/go$d.log" 2>&1 &
    wait
done
r512=0; r1024=0; r2048=0
for b in gr512 gr1024 gr2048 go512 go1024 go2048; do
    [ -x "$tmp/$b" ] || { echo "SKIP $ID: build of $b failed"; sed -n 1,10p "$tmp/$b.log"; exit 77; }
    out=$("$tmp/$b")
    [ $b = gr512 ] && echo "$out" | grep '^c='
    g=$(echo "$out" | grep '^grid')
    echo "$b fpr_cos_2pi_q62 vs cos(2 pi c): $g"
    echo "$g" | awk '{ split($3, w, "="); split($5, c, "="); sub("%", "", w[2]); exit !(w[2] + 0 > 90 && c[2] + 0 < 1e-9) }' ||
        eval "r${b#g?}=1"
done

# Part B: honest signing with the unmodified reference trees.
build() { # set twiddles
    d=$1; B=$tmp/b$d; mkdir -p "$B"
    (cd "$ref/yuanyang-$d" || exit 1
    objs=""
    for f in common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
        SIG_AlgorithmInstance.c sign.c sign_ntt.c vrfy.c sampler.c keygen/keygen.c \
        keygen/pairgen.c keygen/perturbation.c keygen/fft.c keygen/security_loss.c \
        keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c \
        keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c \
        keygen/ntrugen/src/twiddles$2.c; do
        o=$B/$(echo "$f" | tr / _ | sed 's/\.c$/.o/')
        gcc -std=c99 -O2 -DNGCC_KATS -I. -Ikeygen/ntrugen/src -c "$f" -o "$o" || exit 1
        objs="$objs $o"
    done
    gcc -std=gnu99 -O2 -DNGCC_KATS -I. -Ikeygen/ntrugen/src -c "$drv" -o "$B/drv.o" &&
    gcc -std=gnu99 -O2 -DNGCC_KATS -DNOWRAP -I. -Ikeygen/ntrugen/src -c "$drv" -o "$B/drv0.o" &&
    gcc -o "$B/wrap" "$B/drv.o" $objs -Wl,--wrap=fpr_cos_2pi_q62 -lm &&
    gcc -o "$B/plain" "$B/drv0.o" $objs -lm) >"$tmp/b$d.log" 2>&1
}
build 512 9 & build 1024 10 & build 2048 11 & wait
for d in 512 1024 2048; do
    [ -x "$tmp/b$d/wrap" ] && [ -x "$tmp/b$d/plain" ] || {
        echo "SKIP $ID: build of yuanyang-$d failed"; sed -n 1,10p "$tmp/b$d.log"; exit 77; }
done
for d in 512 1024 2048; do
    case $d in 512) n=$N512; eta=1.026 ;; 1024) n=$N1024; eta=0.974 ;; 2048) n=$N2048; eta=0.928 ;; esac
    a=$("$tmp/b$d/plain" 1 3 $eta | sed -n 's/^firstsig=\([0-9a-f]*\).*/\1/p')
    out=$("$tmp/b$d/wrap" $n 3 $eta)
    echo "== YuanYang.DSA-$d reference, $n signatures (Table 3 eta = $eta)"
    echo "$out" | sed 's/^/  /'
    sdv=$(echo "$out" | sed -n 's/^sd_cos_error=\([^ ]*\).*/\1/p')
    case $d in 512) t4="129 21592.9 0.06 1.125" ;; 1024) t4="293 1908.6 0.69 1.0078125" ;; 2048) t4="653 168.7 7.75 1.00006103515625" ;; esac
    echo "$t4" | awk -v sd="$sdv" '{ lam=$1; a=$2; loss=$3; ratio=$4; V=sd*sd; l2=a*V/(2*log(2)); T=lam-loss-1; C=(lam-T*a/(a-1))/l2; Cb=2*log(2)*(sqrt(lam)-sqrt(T))^2/V; printf "  Theorem 5.2 G3->G4 with this error: log2 R_ap = %.2e per sample (internal-state bound); more than 1 bit beyond Table 4 after Qs = 2^%.1f at a_p = %s, 2^%.1f at the best order\n", l2, log(C/ratio)/log(2), a, log(Cb/ratio)/log(2) }'
    b=$(echo "$out" | sed -n 's/^firstsig=\([0-9a-f]*\).*/\1/p')
    echo "  identity: unwrapped build first signature $a"
    ok=1
    [ -n "$a" ] && [ "$a" = "$b" ] || ok=0
    echo "$out" | grep -qF "verified=$n/$n" || ok=0
    echo "$out" | awk '/^calls=/ { split($3, w, "="); sub("%", "", w[2]); ok1 = w[2] + 0 > 90 }
        /^sd_cos_error=/ { split($1, e, "="); split($2, c, "="); ok2 = e[2] + 0 > c[2] + 0 }
        END { exit !(ok1 && ok2) }' || ok=0
    eval "rd=\$r$d"
    if [ $ok = 1 ] && [ "$rd" = 0 ]; then
        echo "ATTACK $ID YuanYang.DSA-$d CONFIRMED: fpr_cos_2pi_q62 misses cos(2 pi c) on >90% of centres in both trees; in honest signing its centre-dependent ln Delta1 error ($(echo "$out" | sed -n 's/^sd_cos_error=\([^ ]*\) sd_correction=\([^ ]*\).*/sd \1 vs correction sd \2/p')) exceeds the correction"
    else
        rc=1
    fi
done
if [ $rc -eq 0 ]; then
    exit 0
fi
echo "NOT CONFIRMED $ID: Delta1 cosine error not reproduced as expected"
exit 1
