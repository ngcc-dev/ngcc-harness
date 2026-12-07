#!/bin/sh
# kem-26: the first Reed-Solomon decoding in a fresh process runs before gf_init and fails at
# exactly max_errors symbol errors.  Builds the reference NSS-HQC-128 and -256 with the
# Makefile flags and decodes in forked children that are uninitialised or warmed by one encoding.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-26-10
drv=$here/reproduce_cold_decode.c
B="kem-26/Implementations and Test_Vectors/Implementations"
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }

fail=0
need() { grep -qF "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
for t in Reference_Implementation Optimized_Implementation; do
    for v in 128 256 384 512; do
        f=$B/$t/HQC-$v/code_layer.c
        need "$f" 'static uint8_t gf_ready = 0u;'
        need "$f" 'static int rs_decode(uint8_t *m, const uint8_t *received, const uint8_t *erased)'
        need "$f" 'if (rs_try_decode(m, received, erased, erasures, (uint32_t)errors) == 0) {'
        [ "$(grep -c '^    gf_init();' "$f")" -eq 2 ] || { echo "NOT CONFIRMED $id: gf_init call sites changed in $f"; fail=1; }
    done
done
[ $fail -eq 0 ] || exit 1
echo "source: gf_init only in rs_eval_encode and rs_compute_syndromes_eval, in all 8 code_layer.c"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
for v in 128 256; do
    d=$B/Reference_Implementation/HQC-$v
    # Makefile: CFLAGS ?= -std=c99 -O2 -Wall -Wextra -pedantic; CORE_OBJS without KAT_KEM.o
    (cd "$d" && gcc -std=c99 -O2 -Wall -Wextra -pedantic -I. -o "$tmp/w$v" "$drv" KEM_AlgorithmInstance.c \
        nss_hqc_core.c code_layer.c auxfunc.c drng.c) >"$tmp/log" 2>&1 ||
        { cat "$tmp/log"; echo "NOT CONFIRMED $id: NSS-HQC-$v build failed"; exit 1; }
done

# 1. code layer: exactly max_errors symbol errors
for v in 128 256; do
    out=$("$tmp/w$v" decoder 5) || { echo "NOT CONFIRMED $id: decoder run failed"; exit 1; }
    echo "$out" | sed "s/^/NSS-HQC-$v /"
    l1=$(echo "$out" | sed -n 1p); l2=$(echo "$out" | sed -n 2p); l3=$(echo "$out" | sed -n 3p)
    case "$l1" in *"cold: ok=0 wrong=0 fail=5 | warm: ok=5 wrong=0 fail=0") ;; *) echo "NOT CONFIRMED $id: NSS-HQC-$v radius case"; fail=1 ;; esac
    case "$l2$l3" in *"cold: ok=5 wrong=0 fail=0 | warm: ok=5 wrong=0 fail=0"*"cold: ok=5 wrong=0 fail=0 | warm: ok=5 wrong=0 fail=0") ;;
        *) echo "NOT CONFIRMED $id: NSS-HQC-$v control below the radius"; fail=1 ;; esac
done
[ $fail -eq 0 ] && echo "ATTACK $id NSS-HQC-128/256 CONFIRMED: a word with max_errors symbol errors fails in 5 of 5 uninitialised processes and decodes in 5 of 5 warmed ones; one error fewer decodes in both"

# 2. KEM: honest NSS-HQC-256 encapsulations whose RS stage has exactly max_errors symbol errors
# (3 of 7,500 seed indices 0..7499 in an instrumented search), and neighbouring indices
EDGE="863 1724 6923"
CTRL="862 864"
out=$("$tmp/w256" kem $EDGE $CTRL) || { echo "NOT CONFIRMED $id: kem run failed"; exit 1; }
echo "$out" | sed 's/^/NSS-HQC-256 /'
for i in $EDGE; do
    echo "$out" | grep -qx "kem idx=$i cold=wrong warm=ok" || { echo "NOT CONFIRMED $id: idx $i"; fail=1; }
done
for i in $CTRL; do
    echo "$out" | grep -qx "kem idx=$i cold=ok warm=ok" || { echo "NOT CONFIRMED $id: control idx $i"; fail=1; }
done
[ $fail -eq 0 ] && echo "ATTACK $id NSS-HQC-256 CONFIRMED: honest encapsulations $EDGE decapsulate to the wrong key as a process's first decapsulation and correctly after one encoding; neighbours $CTRL decapsulate in both"
[ $fail -eq 0 ] || exit 1
exit 0
