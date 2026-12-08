#!/bin/sh
# sign-34: sampler_zero returns early on the secret sign bit and otherwise
# loads yuanyang_large_zero_berexp[z0].  Checks the source in all six trees,
# the branch and the indexed load in compiled code (reference: GCC and Clang
# -O2; optimized: the submitted -Ofast -march=native -flto build with GCC),
# and runs a perfect-leakage recovery of A00 and f f* + g g* on
# YuanYang.DSA-512.  NGCC_LONG=1 signs 100,000 messages instead of 10,000.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2

id=sign-34-7
ref=sign-34/Implementations/Reference_Implementation
opt="sign-34/Implementations/Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version"
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }
command -v objdump >/dev/null 2>&1 || { echo "SKIP $id: objdump not found"; exit 77; }
[ "$(uname -m)" = x86_64 ] || { echo "SKIP $id: x86-64 host required"; exit 77; }
clang=
for c in clang-21 /usr/bin/clang-21 clang; do
	if command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64'; then
		clang=$c
		break
	fi
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
fail=0

# 1. Source: the branch, the indexed load and the early-exit compare, all six trees.
for t in "$ref/yuanyang-512" "$ref/yuanyang-1024" "$ref/yuanyang-2048" \
	"$opt/yuanyang-512" "$opt/yuanyang-1024" "$opt/yuanyang-2048"; do
	f="$t/sampler.c"
	if grep -qF 'if (bit == 0u) {' "$f" && grep -qF '*out = -z0;' "$f" \
		&& grep -qF 'yuanyang_large_zero_berexp[z0], rng);' "$f" \
		&& grep -qF '} while (!w && i > 0);' "$f" \
		&& grep -qF 'rc = yuanyang_samplerz_large_zero(&x0[u], rng);' "$t/sign.c"; then
		:
	else
		echo "NOT CONFIRMED $id: cited source lines changed in $f"
		exit 1
	fi
done
echo "source: sign branch, table load and early-exit compare present in all six trees"

# 2. Machine code.  The sign test is a bt followed by jae to the negate-and-return
# path; the load is a scaled-index read from the table.
check_asm() { # file label table-symbol-or-empty
	d=$(objdump -d --no-show-raw-insn "$1" | awk '/<(yuanyang_samplerz_large_zero|sampler_zero[.a-z0-9]*)>:/,/^$/')
	if echo "$d" | grep -q 'bt ' && echo "$d" | grep -q 'jae ' && echo "$d" | grep -q 'neg ' \
		&& echo "$d" | grep -Eq 'mov +(0x0)?\(%r[a-z0-9]+,%r[a-z0-9]+,8\),%r'; then
		echo "machine code $2: bt/jae sign branch and scaled-index table load present"
	else
		echo "NOT CONFIRMED $id: branch or table load not found in $2"
		fail=1
	fi
}
for p in 512 1024 2048; do
	gcc -std=c99 -O2 -DNGCC_KATS -I"$ref/yuanyang-$p" -c "$ref/yuanyang-$p/sampler.c" \
		-o "$tmp/r$p-gcc.o" || { echo "NOT CONFIRMED $id: build failed"; exit 1; }
	check_asm "$tmp/r$p-gcc.o" "reference $p, GCC -O2"
	if [ -n "$clang" ]; then
		"$clang" -std=c99 -O2 -DNGCC_KATS -I"$ref/yuanyang-$p" -c "$ref/yuanyang-$p/sampler.c" \
			-o "$tmp/r$p-clang.o" || { echo "NOT CONFIRMED $id: build failed"; exit 1; }
		check_asm "$tmp/r$p-clang.o" "reference $p, Clang -O2"
	fi
done
of="-std=c99 -Ofast -fopenmp -march=native -flto -fomit-frame-pointer -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS -DYUANYANG_HAVE_AVX2_IMPL=1 -DNGCC_KATS"
for p in 512 1024 2048; do
	case $p in 512) tw=twiddles9.c ;; 1024) tw=twiddles10.c ;; 2048) tw=twiddles11.c ;; esac
	src="$opt/yuanyang-$p"
	mkdir -p "$tmp/o$p"
	objs=
	for s in SIG_AlgorithmInstance.c codec.c common.c ntt.c poly_inv_ntt.c keygen/keygen.c \
		sign.c sign_ntt.c vrfy.c keygen/pairgen.c keygen/perturbation.c sampler.c prng.c \
		fpr.c fft.c keygen/fft.c keygen/security_loss.c auxfunc.c drng.c \
		keygen/ntrugen/src/ntrugen.c keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c \
		keygen/ntrugen/src/cfft.c keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c \
		"keygen/ntrugen/src/$tw" KAT_SIG.c; do
		o="$tmp/o$p/$(echo "$s" | tr / _).o"
		# shellcheck disable=SC2086
		gcc $of -I"$opt" -I"$src" -I"$src/keygen" -I"$src/keygen/ntrugen/src" -c "$src/$s" -o "$o" \
			2>/dev/null || { echo "NOT CONFIRMED $id: optimized build failed"; exit 1; }
		objs="$objs $o"
	done
	for s in ntt_avx2.c sign_ntt_avx2.c; do
		# shellcheck disable=SC2086
		gcc $of -mavx2 -I"$opt" -I"$src" -I"$src/keygen" -I"$src/keygen/ntrugen/src" \
			-c "$src/$s" -o "$tmp/o$p/$s.o" 2>/dev/null || { echo "NOT CONFIRMED $id: optimized build failed"; exit 1; }
		objs="$objs $tmp/o$p/$s.o"
	done
	for s in sysrng.c cpu_features.c; do
		# shellcheck disable=SC2086
		gcc $of -I"$opt" -I"$src" -c "$opt/$s" -o "$tmp/o$p/$s.o" 2>/dev/null \
			|| { echo "NOT CONFIRMED $id: optimized build failed"; exit 1; }
		objs="$objs $tmp/o$p/$s.o"
	done
	# shellcheck disable=SC2086
	gcc $of -flto=2 -o "$tmp/o$p/KAT_SIG" $objs -lm 2>/dev/null \
		|| { echo "NOT CONFIRMED $id: optimized link failed"; exit 1; }
	check_asm "$tmp/o$p/KAT_SIG" "optimized $p, GCC -Ofast -march=native -flto"
done
[ "$fail" -eq 0 ] || exit 1

# 3. Perfect-leakage recovery on the unmodified reference YuanYang.DSA-512.
n=10000
[ "${NGCC_LONG:-0}" = 1 ] && n=100000
r="$ref/yuanyang-512"
objs=
mkdir -p "$tmp/r512"
for s in common.c prng.c fpr.c fft.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
	SIG_AlgorithmInstance.c sign.c sign_ntt.c vrfy.c sampler.c keygen/keygen.c keygen/pairgen.c \
	keygen/perturbation.c keygen/fft.c keygen/security_loss.c keygen/ntrugen/src/ntrugen.c \
	keygen/ntrugen/src/bigint.c keygen/ntrugen/src/bigintgcd.c keygen/ntrugen/src/cfft.c \
	keygen/ntrugen/src/complex.c keygen/ntrugen/src/fft.c keygen/ntrugen/src/twiddles9.c \
	drng_algorithm.c; do
	o="$tmp/r512/$(echo "$s" | tr / _).o"
	gcc -std=c99 -O2 -DNGCC_KATS -I"$r" -I"$r/keygen/ntrugen/src" -c "$r/$s" -o "$o" \
		|| { echo "NOT CONFIRMED $id: build failed"; exit 1; }
	objs="$objs $o"
done
# shellcheck disable=SC2086
gcc -std=gnu11 -O2 -I"$r" -I"$r/keygen/ntrugen/src" -o "$tmp/leak" \
	"$here/reproduce_sampler_zero_sign.c" $objs -Wl,--wrap=yuanyang_samplerz_large_zero -lm \
	|| { echo "NOT CONFIRMED $id: witness build failed"; exit 1; }
"$tmp/leak" "$n"
