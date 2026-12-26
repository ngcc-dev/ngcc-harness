#!/usr/bin/env sh
# kex-03-28 (CreTAKE): All 4 Optimized_Implementation embedded PolarLAC params.h
# headers hardcode KEM_REJECT_SEED_BYTES = 32 instead of PKE_MESSAGE_BYTES
# (16/32/64/64), shifting SK lengths (+16 B at 128, 0 B control at 256, -32 B at
# 512 and 512-Star) across 7 Optimized CreTAKE instances, shrinking twokem.c's
# buf_rej in both K2K-PLAC512 and K2K-PLAC512Star, rejecting cross-tree kem_dec
# with -3, and halving the 512-bit FO implicit-rejection seed z to 256 bits.
#
# Checks:
#  1. Static audit of all 8 kex-03 embedded PolarLAC params.h headers (plus all
#     20 standalone kem-30 params.h headers when present), all 8 kex-03
#     KEM_AlgorithmInstance.h docstrings, and all 13 PolarLAC CreTAKE instance
#     SK / buf_rej sizes (confirming exact 7 affected Opt CreTAKE instances).
#  2. Dynamic dlopen cross-tree embedded KEM check across all 4 PolarLAC sets
#     (128, 256 control, 512, 512-Star): verifies Ref/Opt SK lengths, self
#     round-trips (1/1), cross-tree kem_dec (-3 on 128/512/512-Star; 0 on 256),
#     and that flipping osk[osk_len-1] alters the implicit-rejection key
#     (opt_rej_tail_live=1) on all 4 sets.
#  3. Full CreTAKE-K2K-PLAC512Star KEX API check confirming Opt SK = 6650 vs
#     Ref SK = 6682 (-32 B) and live Opt self-agreement.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}"

ID=kex-03-28
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: C compiler ($CC) unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

TMPDIR="${TMPDIR:-/tmp}"
WORK=$(mktemp -d "$TMPDIR/kex03-28-rejseed.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Static audit across kex-03 (8 PolarLAC headers + 13 CreTAKE pairs) and kem-30 (20 headers when present)
python3 -B - << 'PY' || bad "static audit failed"
import re
from pathlib import Path

kex = Path("kex-03/Implementations")
fams = [
    ("POLARLAC-128", 16, 1570, 1586, 47),
    ("POLARLAC-256", 32, 3140, 3140, 46),
    ("POLARLAC-512", 64, 6276, 6244, 46),
    ("POLARLAC-512-Star", 64, 6682, 6650, 45),
]

for fam, msg_b, ref_sk, opt_sk, opt_ln in fams:
    rp = kex / "Reference_Implementation/Common/primitives/kem" / fam / "params.h"
    op = kex / "Optimized_Implementation/Common/primitives/kem" / fam / "params.h"
    rlines = rp.read_text(encoding="utf-8", errors="replace").splitlines()
    olines = op.read_text(encoding="utf-8", errors="replace").splitlines()
    assert any(re.match(r"^\s*#define\s+KEM_REJECT_SEED_BYTES\s+PKE_MESSAGE_BYTES\b", l) for l in rlines), f"Ref {fam} unexpected"
    assert re.match(r"^\s*#define\s+KEM_REJECT_SEED_BYTES\s+32\b", olines[opt_ln - 1]), f"Opt {fam}:{opt_ln} unexpected: {olines[opt_ln - 1]}"
    assert any(re.match(rf"^\s*#define\s+MESSAGE_LEN_BYTES\s+{msg_b}\b", l) for l in olines), f"Opt {fam} MESSAGE_LEN_BYTES != {msg_b}"

    # Verify doc drift ("32-byte reject seed") across all 8 KEM_AlgorithmInstance.h headers
    for tree in ("Reference_Implementation", "Optimized_Implementation"):
        hdr = (kex / tree / "Common/primitives/kem" / fam / "KEM_AlgorithmInstance.h").read_text(encoding="utf-8", errors="replace")
        assert "32-byte" in hdr and "reject seed" in hdr, f"missing 32-byte reject seed comment in {tree}/{fam}"

    # Verify kem_dec enforces sk_len_bytes == kem_get_sk_len_bytes() returning -3
    kc = (kex / "Optimized_Implementation/Common/primitives/kem" / fam / "KEM_AlgorithmInstance.c").read_text(encoding="utf-8", errors="replace")
    assert "sk_len_bytes != kem_get_sk_len_bytes()" in kc and "return -3;" in kc

# Verify exact 7 affected Optimized CreTAKE instances and both 512-bit twokem.c buf_rej uses
kex_pairs = sorted(kex.glob("Optimized_Implementation/CreTAKE*/CreTAKE-*PLAC*/primitive_interfaces.h"))
assert len(kex_pairs) == 13, f"expected 13 Opt PolarLAC CreTAKE instances, got {len(kex_pairs)}"
affected = []
for pif in kex_pairs:
    inst = pif.parent.name
    txt = pif.read_text(encoding="utf-8", errors="replace")
    cp = (pif.parent / "cretake_params.h").read_text(encoding="utf-8", errors="replace")
    if "S2S-" in inst:
        continue  # S2S uses BiT SK and CPA PKE only
    if "POLARLAC-256/" in txt:
        continue  # 256-bit control: PKE_MESSAGE_BYTES == 32
    if "KEM_SK_BYTES" in cp or "kem_get_sk_len_bytes" in (pif.parent / "KEX_AlgorithmInstance.c").read_text(encoding="utf-8", errors="replace"):
        affected.append(inst)

expected_aff = sorted([
    "CreTAKE-K2K-PLAC128",
    "CreTAKE-K2S-PLAC128-BiT128",
    "CreTAKE-S2K-BiT128-PLAC128",
    "CreTAKE-K2K-PLAC512",
    "CreTAKE-K2S-PLAC512-BiT512",
    "CreTAKE-S2K-BiT512-PLAC512",
    "CreTAKE-K2K-PLAC512Star",
])
assert sorted(affected) == expected_aff, f"affected mismatch: {sorted(affected)}"

for inst, ref_buf, opt_buf in [("CreTAKE-K2K-PLAC512", 5184, 5152), ("CreTAKE-K2K-PLAC512Star", 6004, 5972)]:
    tc = (kex / "Optimized_Implementation/CreTAKE512" / inst / "twokem.c").read_text(encoding="utf-8", errors="replace")
    assert "buf_rej[KEM_REJECT_SEED_BYTES + 2 * PKE_CIPHERTEXT_BYTES]" in tc
    assert "memcpy(buf_rej, reject_seed, KEM_REJECT_SEED_BYTES);" in tc

kem30_msg = "kem-30 absent"
kem30 = Path("kem-30/Implementations")
if kem30.is_dir():
    k30_headers = sorted(kem30.rglob("params.h"))
    assert len(k30_headers) == 20, f"expected 20 kem-30 params.h, got {len(k30_headers)}"
    for h in k30_headers:
        assert re.search(r"^\s*#define\s+KEM_REJECT_SEED_BYTES\s+PKE_MESSAGE_BYTES\b", h.read_text(encoding="utf-8", errors="replace"), re.M), f"kem-30 {h} differs"
    kem30_msg = "all 20/20 standalone kem-30 params.h use PKE_MESSAGE_BYTES"

print(f"source: 4/4 kex-03 Opt PolarLAC params.h hardcode KEM_REJECT_SEED_BYTES=32 (4/4 Ref use PKE_MESSAGE_BYTES; {kem30_msg}); 7 Opt CreTAKE instances affected; both Opt 512 K2K twokem.c buf_rej shrunk by 32 B")
PY

# 2. Build shared libraries (.so) for all 4 Ref + 4 Opt embedded PolarLAC KEMs in parallel
REF_K="kex-03/Implementations/Reference_Implementation/Common/primitives/kem"
OPT_K="kex-03/Implementations/Optimized_Implementation/Common/primitives/kem"

cat > "$WORK/drng_def.c" << 'EOF'
#include "drng.h"
DRNG_ctx drng_algorithm;
EOF

build_ref_so() {
    fam=$1; out=$2
    d="$REF_K/$fam"
    $CC -shared -fPIC -std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0 -I"$d" \
        "$WORK/drng_def.c" "$d/auxfunc.c" "$d/drng.c" "$d/fips202.c" "$d/symmetric.c" "$d/sample.c" "$d/poly.c" \
        "$d/pke.c" "$d/polar.c" "$d/ntt.c" "$d/fft.c" "$d/KEM_AlgorithmInstance.c" \
        -lm -o "$out"
}

build_opt_so() {
    fam=$1; out=$2
    d="$OPT_K/$fam"
    $CC -shared -fPIC -O2 -mavx2 -march=native -w -DBIT_USE_SHAKE=0 -I"$d" \
        "$WORK/drng_def.c" "$d/auxfunc.c" "$d/drng.c" "$d/kem_random.c" "$d/symmetric.c" "$d/sample.c" "$d/poly.c" \
        "$d/pke.c" "$d/polar.c" "$d/ntt.c" "$d/ntt_tables.c" "$d/ntt_avx2.c" "$d/fft.c" \
        "$d/KEM_AlgorithmInstance.c" \
        -lm -o "$out"
}

for fam in POLARLAC-128 POLARLAC-256 POLARLAC-512 POLARLAC-512-Star; do
    build_ref_so "$fam" "$WORK/ref_${fam}.so" >"$WORK/br_${fam}.log" 2>&1 &
    build_opt_so "$fam" "$WORK/opt_${fam}.so" >"$WORK/bo_${fam}.log" 2>&1 &
done

# Also build tiny KEX API check for Opt and Ref CreTAKE-K2K-PLAC512Star
cat > "$WORK/kex_check.c" << 'EOF'
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "cretake_params.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned char *al(size_t n) {
    void *p = NULL;
    if (posix_memalign(&p, 32, (n + 63u) & ~(size_t)31u) != 0) exit(99);
    memset(p, 0, (n + 63u) & ~(size_t)31u);
    return (unsigned char *)p;
}

int main(void) {
    unsigned char seed[64];
    memset(seed, 0x5A, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pk_l = kex_get_pk_len_bytes();
    unsigned long long sk_l = kex_get_sk_len_bytes();
    unsigned long long st_a = kex_get_sta_len_bytes(), st_b = kex_get_stb_len_bytes();
    unsigned long long tot = kex_get_total_msg_len_bytes(), ss_l = kex_get_ss_len_bytes();
    unsigned char *pka = al((size_t)pk_l), *ska = al((size_t)sk_l);
    unsigned char *pkb = al((size_t)pk_l), *skb = al((size_t)sk_l);
    unsigned char *sta = al((size_t)st_a), *stb = al((size_t)st_b);
    unsigned char *m1 = al((size_t)tot), *m2 = al((size_t)tot);
    unsigned char *ssa = al((size_t)ss_l), *ssb = al((size_t)ss_l);
    unsigned long long a1, a2, a3, b1, b2, b3, l1, l2, sa, sb;
    int ok = 1;
    ok &= (kex_init_a(pka, &a1, ska, &a2, sta, &a3) == 0);
    ok &= (kex_init_b(pkb, &b1, skb, &b2, stb, &b3) == 0);
    ok &= (kex_generate_pass1_msg_a(ska, a2, pkb, b1, sta, &a3, m1, &l1) == 0);
    ok &= (kex_generate_pass2_msg_b(skb, b2, pka, a1, m1, l1, stb, &b3, m2, &l2) == 1);
    ok &= (kex_derive_ss_a(ska, a2, pkb, b1, m2, l2, sta, a3, ssa, &sa) == 0);
    ok &= (kex_derive_ss_b(skb, b2, pka, a1, m1, l1, stb, b3, ssb, &sb) == 0);
    int agree = (ok && sa == sb && memcmp(ssa, ssb, (size_t)sa) == 0);
    unsigned long long buf_rej_sz = (unsigned long long)(KEM_REJECT_SEED_BYTES + 2 * PKE_CIPHERTEXT_BYTES);
    printf("sk_len=%llu buf_rej=%llu agree=%d\n", sk_l, buf_rej_sz, agree);
    return agree ? 0 : 1;
}
EOF

build_k2k512star() {
    mode=$1; out=$2
    od="$WORK/obj_kex_$mode"
    mkdir -p "$od"
    if [ "$mode" = "ref" ]; then
        kd="kex-03/Implementations/Reference_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512Star"
        pd="$REF_K/POLARLAC-512-Star"
        F="-std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0"
        for f in fips202.c symmetric.c sample.c poly.c pke.c polar.c ntt.c fft.c KEM_AlgorithmInstance.c; do
            $CC $F -I"$pd" -c "$pd/$f" -o "$od/k_${f%.c}.o"
        done
    else
        kd="kex-03/Implementations/Optimized_Implementation/CreTAKE512/CreTAKE-K2K-PLAC512Star"
        pd="$OPT_K/POLARLAC-512-Star"
        F="-O2 -mavx2 -march=native -w -DBIT_USE_SHAKE=0"
        for f in kem_random.c symmetric.c sample.c poly.c pke.c polar.c ntt.c ntt_tables.c ntt_avx2.c fft.c KEM_AlgorithmInstance.c; do
            $CC $F -I"$pd" -c "$pd/$f" -o "$od/k_${f%.c}.o"
        done
    fi
    for f in KEX_AlgorithmInstance.c twokem.c twopke.c auxfunc.c drng.c secure_bzero.c; do
        $CC $F -std=c99 -I"$kd" -I"$pd" -c "$kd/$f" -o "$od/p_${f%.c}.o"
    done
    $CC $F -std=c99 -I"$kd" -I"$pd" -c "$WORK/kex_check.c" -o "$od/drv.o"
    $CC "$od"/*.o -lm -o "$out"
}

build_k2k512star ref "$WORK/kex_ref" >"$WORK/bk_ref.log" 2>&1 &
build_k2k512star opt "$WORK/kex_opt" >"$WORK/bk_opt.log" 2>&1 &
wait

for fam in POLARLAC-128 POLARLAC-256 POLARLAC-512 POLARLAC-512-Star; do
    [ -f "$WORK/ref_${fam}.so" ] && [ -f "$WORK/opt_${fam}.so" ] || { cat "$WORK"/b*.log; bad "failed building .so for $fam"; }
done
[ -x "$WORK/kex_ref" ] && [ -x "$WORK/kex_opt" ] || { cat "$WORK"/bk_*.log; bad "failed building K2K-PLAC512Star check"; }

# Build dlopen tester
cat > "$WORK/dl_test.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

typedef unsigned long long (*len_fn)(void);
typedef int (*kg_fn)(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*enc_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*dec_fn)(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);

typedef struct {
    void *h;
    len_fn pk_len, sk_len, ss_len, ct_len;
    kg_fn keygen;
    enc_fn enc;
    dec_fn dec;
    void *drng;
    void (*init_rng)(void *, unsigned char *, unsigned long long);
} kem_api;

static void load_kem(kem_api *k, const char *path) {
    k->h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!k->h) { fprintf(stderr, "dlopen %s: %s\n", path, dlerror()); exit(2); }
    k->pk_len = (len_fn)dlsym(k->h, "kem_get_pk_len_bytes");
    k->sk_len = (len_fn)dlsym(k->h, "kem_get_sk_len_bytes");
    k->ss_len = (len_fn)dlsym(k->h, "kem_get_ss_len_bytes");
    k->ct_len = (len_fn)dlsym(k->h, "kem_get_ct_len_bytes");
    k->keygen = (kg_fn)dlsym(k->h, "kem_keygen");
    k->enc = (enc_fn)dlsym(k->h, "kem_enc");
    k->dec = (dec_fn)dlsym(k->h, "kem_dec");
    k->drng = dlsym(k->h, "drng_algorithm");
    k->init_rng = (void (*)(void *, unsigned char *, unsigned long long))dlsym(k->h, "init_random_number");
    if (!k->pk_len || !k->sk_len || !k->keygen || !k->enc || !k->dec || !k->drng || !k->init_rng) {
        fprintf(stderr, "dlsym failed for %s\n", path); exit(3);
    }
}

int main(int argc, char **argv) {
    if (argc != 4) return 9;
    const char *fam = argv[1];
    kem_api r, o;
    load_kem(&r, argv[2]);
    load_kem(&o, argv[3]);

    unsigned char seed[64];
    memset(seed, 0x2A, sizeof seed);
    r.init_rng(r.drng, seed, sizeof seed);
    o.init_rng(o.drng, seed, sizeof seed);

    unsigned long long rpk_n = r.pk_len(), rsk_n = r.sk_len(), rct_n = r.ct_len(), rss_n = r.ss_len();
    unsigned long long opk_n = o.pk_len(), osk_n = o.sk_len(), oct_n = o.ct_len(), oss_n = o.ss_len();

    unsigned char *rpk = calloc(rpk_n, 1), *rsk = calloc(rsk_n, 1), *rct = calloc(rct_n, 1), *rss1 = calloc(rss_n, 1), *rss2 = calloc(rss_n, 1);
    unsigned char *opk = calloc(opk_n, 1), *osk = calloc(osk_n, 1), *oct = calloc(oct_n, 1), *oss1 = calloc(oss_n, 1), *oss2 = calloc(oss_n, 1);
    unsigned char *rej1 = calloc(oss_n, 1), *rej2 = calloc(oss_n, 1), *tmp = calloc(oss_n + rss_n, 1);
    unsigned long long l1, l2, l3, l4;

    int r_self = 0, o_self = 0;
    if (r.keygen(rpk, &l1, rsk, &l2) == 0 && r.enc(rpk, l1, rss1, &l3, rct, &l4) == 0 && r.dec(rsk, l2, rct, l4, rss2, &l3) == 0)
        r_self = (memcmp(rss1, rss2, rss_n) == 0);
    if (o.keygen(opk, &l1, osk, &l2) == 0 && o.enc(opk, l1, oss1, &l3, oct, &l4) == 0 && o.dec(osk, l2, oct, l4, oss2, &l3) == 0)
        o_self = (memcmp(oss1, oss2, oss_n) == 0);

    int opt_dec_ref_sk = o.dec(rsk, rsk_n, oct, oct_n, tmp, &l3);
    int ref_dec_opt_sk = r.dec(osk, osk_n, rct, rct_n, tmp, &l3);

    /* Confirm the last byte of Opt's 32-byte reject_seed enters derive_reject_key */
    oct[0] ^= 0xFF;
    int rc_rej1 = o.dec(osk, osk_n, oct, oct_n, rej1, &l3);
    osk[osk_n - 1] ^= 0x01;
    int rc_rej2 = o.dec(osk, osk_n, oct, oct_n, rej2, &l3);
    int tail_live = (rc_rej1 == 0 && rc_rej2 == 0 && memcmp(rej1, rej2, oss_n) != 0);

    long long diff = (long long)osk_n - (long long)rsk_n;
    printf("%s: sk=%llu/%llu (%+lld) self=%d/%d opt_dec(ref_sk)=%d ref_dec(opt_sk)=%d opt_rej_tail_live=%d\n",
           fam, rsk_n, osk_n, diff, r_self, o_self, opt_dec_ref_sk, ref_dec_opt_sk, tail_live);
    dlclose(r.h);
    dlclose(o.h);
    return 0;
}
EOF
$CC -std=c99 -O2 -w "$WORK/dl_test.c" -ldl -o "$WORK/dl_test"

# Run dlopen tests across all 4 PolarLAC families
for spec in \
    "POLARLAC-128:POLARLAC-128: sk=1570/1586 (+16) self=1/1 opt_dec(ref_sk)=-3 ref_dec(opt_sk)=-3 opt_rej_tail_live=1" \
    "POLARLAC-256:POLARLAC-256: sk=3140/3140 (+0) self=1/1 opt_dec(ref_sk)=0 ref_dec(opt_sk)=0 opt_rej_tail_live=1" \
    "POLARLAC-512:POLARLAC-512: sk=6276/6244 (-32) self=1/1 opt_dec(ref_sk)=-3 ref_dec(opt_sk)=-3 opt_rej_tail_live=1" \
    "POLARLAC-512-Star:POLARLAC-512-Star: sk=6682/6650 (-32) self=1/1 opt_dec(ref_sk)=-3 ref_dec(opt_sk)=-3 opt_rej_tail_live=1"; do
    fam=${spec%%:*}; exp=${spec#*:}
    out=$("$WORK/dl_test" "$fam" "$WORK/ref_${fam}.so" "$WORK/opt_${fam}.so")
    [ "$out" = "$exp" ] || bad "$fam got '$out', expected '$exp'"
    echo "dlopen: $out"
done

# 3. Run CreTAKE-K2K-PLAC512Star KEX API comparison
kr=$("$WORK/kex_ref")
ko=$("$WORK/kex_opt")
[ "$kr" = "sk_len=6682 buf_rej=6004 agree=1" ] || bad "Ref K2K-PLAC512Star unexpected: $kr"
[ "$ko" = "sk_len=6650 buf_rej=5972 agree=1" ] || bad "Opt K2K-PLAC512Star unexpected: $ko"
echo "kex: Ref K2K-PLAC512Star ($kr) vs Opt K2K-PLAC512Star ($ko)"

echo "CONFIRMED $ID: all 4 kex-03 Optimized PolarLAC params.h hardcode KEM_REJECT_SEED_BYTES=32, shifting SK sizes (+16/0/-32/-32 B) across 7 Opt CreTAKE instances, rejecting cross-tree kem_dec with -3, shrinking 512-bit twokem buf_rej by 32 B, and halving 512-bit FO rejection seeds to 256 bits"
exit 0
