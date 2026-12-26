#!/usr/bin/env sh
# kex-03-27 (CreTAKE): All 12 CreTAKE-S2S-* KEX_AlgorithmInstance.c files call
# CPA-only PKE_Decrypt / pke_dec on attacker-controlled ct_tilde BEFORE calling
# sig_verify, contradicting kex-03-spec.pdf Figure 4 (physical p. 11 / printed
# p. 10), whereas all 12 CreTAKE-K2S-* files verify before decrypting.
#
# Checks:
#  1. Static audit of all 12 CreTAKE-S2S-* (6 Ref + 6 Opt) and all 12
#     CreTAKE-K2S-* (6 Ref + 6 Opt) KEX_AlgorithmInstance.c files confirming
#     12/12 S2S decrypt before sig_verify (and only zeroize sta after
#     sig_verify == 0), while 12/12 K2S verify before decrypting.
#  2. Dynamic --wrap call-order and sta-persistence test on forged m2
#     (corrupted ct_tilde and corrupted sig, two consecutive calls to
#     kex_derive_ss_a) across:
#     - Ref CreTAKE-S2S-BiT128-ePLAC128 (dec_seq=1, ver_seq=2, dec_cnt=2, sta_preserved=1)
#     - Opt CreTAKE-S2S-BiT128-ePLAC128 (dec_seq=1, ver_seq=2, dec_cnt=2, sta_preserved=1)
#     - Ref CreTAKE-S2S-BiT128-eZEN128  (dec_seq=1, ver_seq=2, dec_cnt=2, sta_preserved=1)
#     - Controls Ref CreTAKE-K2S-PLAC128-BiT128 and Ref CreTAKE-K2S-ZEN128-BiT128
#       (dec_seq=0, ver_seq=1, dec_cnt=0, sta_preserved=1).
#  3. Valgrind Memcheck taint check (when valgrind + <valgrind/memcheck.h> are
#     installed): marking sta undefined before kex_derive_ss_a on forged m2
#     reaches secret-dependent CPA decoders BEFORE sig_verify rejects (rc=-1)
#     in BOTH Ref S2S-BiT128-ePLAC128 (Decode_m, poly.c:327/332) AND Ref
#     S2S-BiT128-eZEN128 (SimpleDecoding t2[idx], pke.c:186), with zero
#     decryption reports on both K2S controls.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}"

ID=kex-03-27
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler ($CC) unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

TMPDIR="${TMPDIR:-/tmp}"
WORK=$(mktemp -d "$TMPDIR/kex03-27-s2s-dbv.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Static audit of all 12 S2S and 12 K2S KEX_AlgorithmInstance.c files
python3 -B - << 'PY' || bad "24-file S2S/K2S static audit failed"
import re
from pathlib import Path

base = Path("kex-03/Implementations")
s2s_files = sorted(base.glob("*_Implementation/CreTAKE*/CreTAKE-S2S-*/KEX_AlgorithmInstance.c"))
k2s_files = sorted(base.glob("*_Implementation/CreTAKE*/CreTAKE-K2S-*/KEX_AlgorithmInstance.c"))
assert len(s2s_files) == 12, f"expected 12 S2S files, got {len(s2s_files)}"
assert len(k2s_files) == 12, f"expected 12 K2S files, got {len(k2s_files)}"

def locate_in_derive_a(path: Path):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = None
    for idx, line in enumerate(lines, 1):
        if "int kex_derive_ss_a(" in line:
            start = idx
            break
    assert start is not None, f"missing kex_derive_ss_a in {path}"
    end = len(lines)
    for idx in range(start + 1, len(lines) + 1):
        if lines[idx - 1].startswith("int kex_derive_ss_b("):
            end = idx
            break
    dec_line = ver_line = zero_line = None
    for idx in range(start, end):
        ln = lines[idx - 1]
        if dec_line is None and re.search(r"\b(?:PKE_Decrypt|pke_dec)\s*\(", ln):
            dec_line = idx
        if ver_line is None and re.search(r"\bsig_verify\s*\(", ln):
            ver_line = idx
        if zero_line is None and re.search(r"\bsecure_bzero\s*\(\s*sta\b", ln):
            zero_line = idx
    return dec_line, ver_line, zero_line

for f in s2s_files:
    rel = str(f.relative_to(base))
    dl, vl, zl = locate_in_derive_a(f)
    assert dl is not None and vl is not None and zl is not None, f"missing call in {rel}: {(dl, vl, zl)}"
    assert dl < vl < zl, f"expected dec < ver < bzero in {rel}, got {(dl, vl, zl)}"
    if "ePLAC" in rel:
        assert (dl, vl, zl) == (196, 200, 207), f"unexpected ePLAC lines in {rel}: {(dl, vl, zl)}"
    elif "Optimized_Implementation/CreTAKE128/CreTAKE-S2S-BiT128-eZEN128" in rel:
        assert (dl, vl, zl) == (195, 199, 206), f"unexpected Opt S2S-eZEN128 lines: {(dl, vl, zl)}"
    else:
        assert (dl, vl, zl) == (189, 193, 200), f"unexpected eZEN lines in {rel}: {(dl, vl, zl)}"

for f in k2s_files:
    rel = str(f.relative_to(base))
    dl, vl, zl = locate_in_derive_a(f)
    assert dl is not None and vl is not None and zl is not None, f"missing call in {rel}: {(dl, vl, zl)}"
    assert vl < dl < zl, f"expected ver < dec < bzero in K2S control {rel}, got {(dl, vl, zl)}"

# Check underlying CPA decoder lines
plac_poly = (base / "Reference_Implementation/Common/primitives/kem/POLARLAC-128/poly.c").read_text().splitlines()
assert "if (centered > (RATIO - 1))" in plac_poly[326] and "llr_table[centered + RATIO - 1]" in plac_poly[331]
zen_pke = (base / "Reference_Implementation/Common/primitives/kem/ZEN_128/pke.c").read_text().splitlines()
assert "t2[idx] = t1[i] & 1;" in zen_pke[185]

print("source: 12/12 CreTAKE-S2S-* decrypt before sig_verify (6 ePLAC :196/:200/:207; 5 eZEN :189/:193/:200; Opt eZEN128 :195/:199/:206); 12/12 CreTAKE-K2S-* verify before decrypting")
PY

# Driver for --wrap call-order & sta-persistence check
cat > "$WORK/wrap_drv.c" << 'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static int g_armed = 0;
static int g_seq = 0;
static int g_dec_seq = 0;
static int g_ver_seq = 0;
static int g_dec_cnt = 0;

#if USE_PLAC
extern void __real_PKE_Decrypt(uint8_t *m, const uint8_t *c, const uint8_t *sk);
void __wrap_PKE_Decrypt(uint8_t *m, const uint8_t *c, const uint8_t *sk) {
    if (g_armed) {
        g_dec_cnt++;
        if (g_dec_seq == 0) g_dec_seq = ++g_seq;
    }
    __real_PKE_Decrypt(m, c, sk);
}
#else
extern void __real_pke_dec(unsigned char *sk, unsigned char *ct, unsigned char *m);
void __wrap_pke_dec(unsigned char *sk, unsigned char *ct, unsigned char *m) {
    if (g_armed) {
        g_dec_cnt++;
        if (g_dec_seq == 0) g_dec_seq = ++g_seq;
    }
    __real_pke_dec(sk, ct, m);
}
#endif

extern int __real_sig_verify(
    unsigned char *pk, unsigned long long pk_len_bytes,
    unsigned char *sig, unsigned long long sig_len_bytes,
    unsigned char *msg, unsigned long long msg_len_bytes);
int __wrap_sig_verify(
    unsigned char *pk, unsigned long long pk_len_bytes,
    unsigned char *sig, unsigned long long sig_len_bytes,
    unsigned char *msg, unsigned long long msg_len_bytes) {
    if (g_armed) {
        if (g_ver_seq == 0) g_ver_seq = ++g_seq;
    }
    return __real_sig_verify(pk, pk_len_bytes, sig, sig_len_bytes, msg, msg_len_bytes);
}

static unsigned char *alloc32(size_t n) {
    void *p = NULL;
    size_t sz = (n + 63u) & ~(size_t)31u;
    if (posix_memalign(&p, 32, sz) != 0) exit(99);
    memset(p, 0, sz);
    return (unsigned char *)p;
}

int main(void) {
    unsigned char seed[64];
    memset(seed, 0x33, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);

    unsigned long long PKA = kex_get_pk_len_bytes_initiator();
    unsigned long long SKA = kex_get_sk_len_bytes_initiator();
    unsigned long long PKB = kex_get_pk_len_bytes_responder();
    unsigned long long SKB = kex_get_sk_len_bytes_responder();
    unsigned long long STA = kex_get_sta_len_bytes();
    unsigned long long STB = kex_get_stb_len_bytes();
    unsigned long long TOT = kex_get_total_msg_len_bytes();
    unsigned long long SS = kex_get_ss_len_bytes();

    unsigned char *pka = alloc32((size_t)(PKA + 64)), *ska = alloc32((size_t)(SKA + 64));
    unsigned char *pkb = alloc32((size_t)(PKB + 64)), *skb = alloc32((size_t)(SKB + 64));
    unsigned char *sta = alloc32((size_t)(STA + 64)), *sta_snap = alloc32((size_t)(STA + 64));
    unsigned char *stb = alloc32((size_t)(STB + 64));
    unsigned char *m1 = alloc32((size_t)(TOT + 64)), *m2 = alloc32((size_t)(TOT + 64));
    unsigned char *ssa = alloc32((size_t)(SS + 64));
    unsigned long long l_pka = 0, l_ska = 0, l_pkb = 0, l_skb = 0, l_sta = 0, l_stb = 0, l_m1 = 0, l_m2 = 0;
    unsigned long long l_ssa = 0xDEADULL;

    if (kex_init_a(pka, &l_pka, ska, &l_ska, sta, &l_sta) != 0) return 2;
    if (kex_init_b(pkb, &l_pkb, skb, &l_skb, stb, &l_stb) != 0) return 3;
    if (kex_generate_pass1_msg_a(ska, l_ska, pkb, l_pkb, sta, &l_sta, m1, &l_m1) != 0) return 4;
    if (kex_generate_pass2_msg_b(skb, l_skb, pka, l_pka, m1, l_m1, stb, &l_stb, m2, &l_m2) != 1) return 5;

    memcpy(sta_snap, sta, (size_t)l_sta);
    memset(ssa, 0xA5, (size_t)SS);

    /* Forge m2: corrupt ct_tilde (byte 0) and signature (last byte) */
    m2[0] ^= 0xFF;
    m2[l_m2 - 1] ^= 0xFF;

    g_armed = 1;
    int rc1 = kex_derive_ss_a(ska, l_ska, pkb, l_pkb, m2, l_m2, sta, l_sta, ssa, &l_ssa);
    int sta_preserved = (memcmp(sta, sta_snap, (size_t)l_sta) == 0);
    int ssa_untouched = (l_ssa == 0xDEADULL);
    for (unsigned long long i = 0; i < SS; i++) {
        if (ssa[i] != 0xA5) ssa_untouched = 0;
    }
    /* Flip another byte of ct_tilde and retry with the preserved sta */
    m2[1] ^= 0x55;
    int rc2 = kex_derive_ss_a(ska, l_ska, pkb, l_pkb, m2, l_m2, sta, l_sta, ssa, &l_ssa);
    g_armed = 0;

    printf("rc1=%d rc2=%d dec_seq=%d ver_seq=%d dec_cnt=%d sta_preserved=%d ssa_untouched=%d\n",
           rc1, rc2, g_dec_seq, g_ver_seq, g_dec_cnt, sta_preserved, ssa_untouched);
    return 0;
}
EOF

# Driver for Valgrind Memcheck taint verification on forged m2
cat > "$WORK/vg_drv.c" << 'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

int main(void) {
    unsigned char seed[64];
    memset(seed, 0x44, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);

    unsigned long long PKA = kex_get_pk_len_bytes_initiator();
    unsigned long long SKA = kex_get_sk_len_bytes_initiator();
    unsigned long long PKB = kex_get_pk_len_bytes_responder();
    unsigned long long SKB = kex_get_sk_len_bytes_responder();
    unsigned long long STA = kex_get_sta_len_bytes();
    unsigned long long STB = kex_get_stb_len_bytes();
    unsigned long long TOT = kex_get_total_msg_len_bytes();
    unsigned long long SS = kex_get_ss_len_bytes();

    unsigned char *pka = calloc((size_t)(PKA + 64), 1), *ska = calloc((size_t)(SKA + 64), 1);
    unsigned char *pkb = calloc((size_t)(PKB + 64), 1), *skb = calloc((size_t)(SKB + 64), 1);
    unsigned char *sta = calloc((size_t)(STA + 64), 1), *stb = calloc((size_t)(STB + 64), 1);
    unsigned char *m1 = calloc((size_t)(TOT + 64), 1), *m2 = calloc((size_t)(TOT + 64), 1);
    unsigned char *ssa = calloc((size_t)(SS + 64), 1);
    unsigned long long l_pka = 0, l_ska = 0, l_pkb = 0, l_skb = 0, l_sta = 0, l_stb = 0, l_m1 = 0, l_m2 = 0, l_ssa = 0;

    if (kex_init_a(pka, &l_pka, ska, &l_ska, sta, &l_sta) != 0) return 2;
    if (kex_init_b(pkb, &l_pkb, skb, &l_skb, stb, &l_stb) != 0) return 3;
    if (kex_generate_pass1_msg_a(ska, l_ska, pkb, l_pkb, sta, &l_sta, m1, &l_m1) != 0) return 4;
    if (kex_generate_pass2_msg_b(skb, l_skb, pka, l_pka, m1, l_m1, stb, &l_stb, m2, &l_m2) != 1) return 5;

    /* Forge m2 (corrupt ct_tilde and signature) and taint initiator ephemeral state sta */
    m2[0] ^= 0xFF;
    m2[l_m2 - 1] ^= 0xFF;
    VALGRIND_MAKE_MEM_UNDEFINED(sta, (size_t)l_sta);
    int rc = kex_derive_ss_a(ska, l_ska, pkb, l_pkb, m2, l_m2, sta, l_sta, ssa, &l_ssa);
    printf("forged_rc=%d\n", rc);
    return 0;
}
EOF

REF="kex-03/Implementations/Reference_Implementation"
OPT="kex-03/Implementations/Optimized_Implementation"

build_ref_inst() {
    name=$1; kd=$2; kem=$3; use_plac=$4; drv=$5; extra_ld=$6
    od="$WORK/obj_$name"
    mkdir -p "$od"
    F="-std=c99 -O2 -g -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
    sig="$REF/Common/primitives/sig/BiT-128"
    if [ "$use_plac" = 1 ]; then
        for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do
            $CC $F -I"$kem" -c "$kem/$f" -o "$od/k_${f%.c}.o"
        done
    else
        for f in sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c; do
            $CC $F -I"$kem" -c "$kem/$f" -o "$od/k_${f%.c}.o"
        done
    fi
    ar rcs "$od/libkem.a" "$od"/k_*.o
    for f in "$sig"/*.c; do
        bn=$(basename "$f")
        case "$bn" in KAT_SIG.c|auxfunc.c|drng.c) continue ;; esac
        $CC $F -I"$sig" -c "$f" -o "$od/s_${bn%.c}.o"
    done
    ar rcs "$od/libsig.a" "$od"/s_*.o
    inc="-I$kd -I$kem -I$sig"
    for f in KEX_AlgorithmInstance.c auxfunc.c drng.c secure_bzero.c; do
        $CC $F $inc -c "$kd/$f" -o "$od/p_${f%.c}.o"
    done
    $CC $F -DUSE_PLAC="$use_plac" $inc -c "$drv" -o "$od/drv.o"
    $CC -g "$od"/p_*.o "$od/drv.o" "$od/libkem.a" "$od/libsig.a" $extra_ld -lm -o "$WORK/$name"
}

build_opt_s2s_plac128() {
    name=$1; drv=$2; extra_ld=$3
    kd="$OPT/CreTAKE128/CreTAKE-S2S-BiT128-ePLAC128"
    kem="$OPT/Common/primitives/kem/POLARLAC-128"
    sig="$OPT/Common/primitives/sig/BiT-128"
    od="$WORK/obj_$name"
    mkdir -p "$od"
    FK="-O2 -mavx2 -march=native -w -DBIT_USE_SHAKE=0"
    for f in kem_random.c symmetric.c sample.c poly.c pke.c polar.c ntt.c ntt_tables.c ntt_avx2.c fft.c KEM_AlgorithmInstance.c; do
        $CC $FK -I"$kem" -c "$kem/$f" -o "$od/k_${f%.c}.o"
    done
    ar rcs "$od/libkem.a" "$od"/k_*.o
    FS="-O2 -mavx2 -mfma -march=native -DASM_ALIASES -w"
    for f in "$sig"/*.c; do
        bn=$(basename "$f")
        case "$bn" in KAT_SIG.c|auxfunc.c|drng.c) continue ;; esac
        $CC $FS -I"$sig" -c "$f" -o "$od/s_${bn%.c}.o"
    done
    for f in f1600x4.S ntt.S intt.S pointwise.S; do
        $CC $FS -I"$sig" -x assembler-with-cpp -c "$sig/$f" -o "$od/s_${f%.S}_s.o"
    done
    ar rcs "$od/libsig.a" "$od"/s_*.o
    inc="-I$kd -I$kem -I$sig"
    for f in KEX_AlgorithmInstance.c auxfunc.c drng.c secure_bzero.c; do
        $CC $FK -std=c99 $inc -c "$kd/$f" -o "$od/p_${f%.c}.o"
    done
    $CC $FK -std=c99 -DUSE_PLAC=1 $inc -c "$drv" -o "$od/drv.o"
    $CC "$od"/p_*.o "$od/drv.o" "$od/libkem.a" "$od/libsig.a" $extra_ld -lm -o "$WORK/$name"
}

HAS_AVX2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw fma /proc/cpuinfo 2>/dev/null && HAS_AVX2=1

HAS_VG=0
if command -v valgrind >/dev/null 2>&1 && printf '#include <valgrind/memcheck.h>\n' | $CC -E - >/dev/null 2>&1; then
    HAS_VG=1
fi

# Parallel builds of --wrap targets and (when available) Valgrind targets
build_ref_inst wrap_s2s_plac "$REF/CreTAKE128/CreTAKE-S2S-BiT128-ePLAC128" "$REF/Common/primitives/kem/POLARLAC-128" 1 "$WORK/wrap_drv.c" "-Wl,--wrap=PKE_Decrypt -Wl,--wrap=sig_verify" >"$WORK/b1.log" 2>&1 &
build_ref_inst wrap_s2s_zen  "$REF/CreTAKE128/CreTAKE-S2S-BiT128-eZEN128"  "$REF/Common/primitives/kem/ZEN_128"      0 "$WORK/wrap_drv.c" "-Wl,--wrap=pke_dec -Wl,--wrap=sig_verify"     >"$WORK/b2.log" 2>&1 &
build_ref_inst wrap_k2s_plac "$REF/CreTAKE128/CreTAKE-K2S-PLAC128-BiT128" "$REF/Common/primitives/kem/POLARLAC-128" 1 "$WORK/wrap_drv.c" "-Wl,--wrap=PKE_Decrypt -Wl,--wrap=sig_verify" >"$WORK/b3.log" 2>&1 &
build_ref_inst wrap_k2s_zen  "$REF/CreTAKE128/CreTAKE-K2S-ZEN128-BiT128"  "$REF/Common/primitives/kem/ZEN_128"      0 "$WORK/wrap_drv.c" "-Wl,--wrap=pke_dec -Wl,--wrap=sig_verify"     >"$WORK/b4.log" 2>&1 &
if [ "$HAS_AVX2" = 1 ]; then
    build_opt_s2s_plac128 wrap_opt_s2s_plac "$WORK/wrap_drv.c" "-Wl,--wrap=PKE_Decrypt -Wl,--wrap=sig_verify" >"$WORK/b5.log" 2>&1 &
fi
if [ "$HAS_VG" = 1 ]; then
    build_ref_inst vg_s2s_plac "$REF/CreTAKE128/CreTAKE-S2S-BiT128-ePLAC128" "$REF/Common/primitives/kem/POLARLAC-128" 1 "$WORK/vg_drv.c" "" >"$WORK/b6.log" 2>&1 &
    build_ref_inst vg_s2s_zen  "$REF/CreTAKE128/CreTAKE-S2S-BiT128-eZEN128"  "$REF/Common/primitives/kem/ZEN_128"      0 "$WORK/vg_drv.c" "" >"$WORK/b7.log" 2>&1 &
    build_ref_inst vg_k2s_plac "$REF/CreTAKE128/CreTAKE-K2S-PLAC128-BiT128" "$REF/Common/primitives/kem/POLARLAC-128" 1 "$WORK/vg_drv.c" "" >"$WORK/b8.log" 2>&1 &
    build_ref_inst vg_k2s_zen  "$REF/CreTAKE128/CreTAKE-K2S-ZEN128-BiT128"  "$REF/Common/primitives/kem/ZEN_128"      0 "$WORK/vg_drv.c" "" >"$WORK/b9.log" 2>&1 &
fi
wait

for b in wrap_s2s_plac wrap_s2s_zen wrap_k2s_plac wrap_k2s_zen; do
    [ -x "$WORK/$b" ] || { cat "$WORK"/b*.log; bad "failed to build $b"; }
done

# 2. Run --wrap call-order & sta-persistence checks
for pair in \
    "wrap_s2s_plac:Ref S2S-BiT128-ePLAC128:rc1=-1 rc2=-1 dec_seq=1 ver_seq=2 dec_cnt=2 sta_preserved=1 ssa_untouched=1" \
    "wrap_s2s_zen:Ref S2S-BiT128-eZEN128:rc1=-1 rc2=-1 dec_seq=1 ver_seq=2 dec_cnt=2 sta_preserved=1 ssa_untouched=1" \
    "wrap_k2s_plac:Ref K2S-PLAC128-BiT128 (control):rc1=-1 rc2=-1 dec_seq=0 ver_seq=1 dec_cnt=0 sta_preserved=1 ssa_untouched=1" \
    "wrap_k2s_zen:Ref K2S-ZEN128-BiT128 (control):rc1=-1 rc2=-1 dec_seq=0 ver_seq=1 dec_cnt=0 sta_preserved=1 ssa_untouched=1"; do
    bin=${pair%%:*}; rest=${pair#*:}; lbl=${rest%%:*}; exp=${rest#*:}
    out=$("$WORK/$bin")
    [ "$out" = "$exp" ] || bad "$lbl got '$out', expected '$exp'"
    echo "wrap: $lbl -> $out"
done

if [ "$HAS_AVX2" = 1 ] && [ -x "$WORK/wrap_opt_s2s_plac" ]; then
    out=$("$WORK/wrap_opt_s2s_plac")
    exp="rc1=-1 rc2=-1 dec_seq=1 ver_seq=2 dec_cnt=2 sta_preserved=1 ssa_untouched=1"
    [ "$out" = "$exp" ] || bad "Opt S2S-BiT128-ePLAC128 got '$out', expected '$exp'"
    echo "wrap: Opt S2S-BiT128-ePLAC128 -> $out"
fi

# 3. Run Valgrind Memcheck taint checks (when available)
if [ "$HAS_VG" = 1 ]; then
    for b in vg_s2s_plac vg_s2s_zen vg_k2s_plac vg_k2s_zen; do
        [ -x "$WORK/$b" ] || { cat "$WORK"/b*.log; bad "failed to build $b"; }
    done
    valgrind --error-limit=no "$WORK/vg_s2s_plac" >"$WORK/vo1" 2>"$WORK/vg1" &
    valgrind --error-limit=no "$WORK/vg_s2s_zen"  >"$WORK/vo2" 2>"$WORK/vg2" &
    valgrind --error-limit=no "$WORK/vg_k2s_plac" >"$WORK/vo3" 2>"$WORK/vg3" &
    valgrind --error-limit=no "$WORK/vg_k2s_zen"  >"$WORK/vo4" 2>"$WORK/vg4" &
    wait

    grep -Fq 'forged_rc=-1' "$WORK/vo1" || bad "vg_s2s_plac did not reject forged m2"
    grep -Fq 'Decode_m (poly.c:327)' "$WORK/vg1" && grep -Fq 'PKE_Decrypt (pke.c:233)' "$WORK/vg1" &&
        grep -Fq 'kex_derive_ss_a (KEX_AlgorithmInstance.c:196)' "$WORK/vg1" || {
        cat "$WORK/vg1"; bad "vg_s2s_plac missing pre-auth Decode_m taint report";
    }
    echo "memcheck: Ref S2S-BiT128-ePLAC128 forged m2 (rc=-1) reached secret-dependent Decode_m (poly.c:327) <- PKE_Decrypt (pke.c:233) <- kex_derive_ss_a (:196)"

    grep -Fq 'forged_rc=-1' "$WORK/vo2" || bad "vg_s2s_zen did not reject forged m2"
    grep -A1 'Use of uninitialised value of size 8' "$WORK/vg2" | grep -Fq 'pke_dec (pke.c:186)' &&
        grep -Fq 'kex_derive_ss_a (KEX_AlgorithmInstance.c:189)' "$WORK/vg2" || {
        cat "$WORK/vg2"; bad "vg_s2s_zen missing pre-auth pke_dec (pke.c:186) taint report";
    }
    echo "memcheck: Ref S2S-BiT128-eZEN128 forged m2 (rc=-1) reached secret-dependent store index in pke_dec (pke.c:186) <- kex_derive_ss_a (:189)"

    grep -Fq 'forged_rc=-1' "$WORK/vo3" || bad "vg_k2s_plac control failed"
    if grep -Eq 'Decode_m|PKE_Decrypt' "$WORK/vg3"; then
        cat "$WORK/vg3"; bad "vg_k2s_plac control unexpectedly reached decryption";
    fi
    grep -Fq 'forged_rc=-1' "$WORK/vo4" || bad "vg_k2s_zen control failed"
    if grep -Fq 'pke_dec' "$WORK/vg4"; then
        cat "$WORK/vg4"; bad "vg_k2s_zen control unexpectedly reached decryption";
    fi
    echo "memcheck: Ref K2S-PLAC128-BiT128 and K2S-ZEN128-BiT128 controls reported 0 decryption taint events on forged m2"
else
    echo "memcheck: Valgrind/memcheck.h unavailable; skipped taint check"
fi

echo "CONFIRMED $ID: all 12 CreTAKE-S2S-* wrappers invoke CPA-only PKE_Decrypt/pke_dec before sig_verify (12/12 K2S controls verify first), reaching secret-dependent ePLAC and eZEN decoders on forged m2 with sta unzeroed on error"
exit 0
