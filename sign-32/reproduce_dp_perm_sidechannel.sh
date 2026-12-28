#!/bin/sh
# sign-32-10 (GitHub #507): Diagonal-permutation module fq_arithmetic/dp.c
# (byte-identical across all 6 UVW trees) performs secret-permutation-indexed
# reads/writes and variable-time hardware-division Fisher-Yates shuffles
# repeatedly on every signature (and keygen).
#
# Checks:
#   1. Source audit across all 6 submitted UVW trees:
#      - byte-identical fq_arithmetic/dp.c (SHA-256 8eb46abf...);
#      - secret-permutation indexing at dp.c:108 (dp_left_product_matrix, 0
#        callers), :115,:119 (dp_right_product_matrix), :126 (dp_right_product_vector),
#        :152-153 (dp_transpose_and_copy);
#      - hardware-division j = j % (len - i) and arr[i+j] swaps in
#        dp_csprng_shuffle_size_t (:17-28, called by dp_shuffle :86-88) plus
#        matching Fisher-Yates pattern in uvw.c:26-36 and uvw.c:155.
#   2. Live end-to-end UVW-128 Opt call-count wrap (-O3 -march=native -mtune=native
#      -DUSE_API_PKC): runs one live sig_keygen + sig_sign (verifying
#      uvw_verify=1 and long-term sk.d n=9,700 usage; asserting shuf==1, rpm>=3,
#      tr>=2, rpv>=3, lpm==0).
#   3. Isolated Valgrind Memcheck taint (n=64, rows=8, tainting ONLY dp->p and
#      exercising all four dp_* routines including uncalled dp_left_product_matrix)
#      across Ref $CC -O2 and Opt $CC -O3 -march=x86-64-v3 (plus native host
#      Clang -O2 / -O3 -march=x86-64-v3 when available): 0 clean control errors
#      vs 1,472 errors across 9 contexts (vf3_copy, vf3_set_coeff, dp.c:153).
#   4. Objdump hardware div count checks in dp_shuffle ($CC Ref -O2 and shipped
#      Opt -O3 -march=native -mtune=native >= 1; host Clang -O2/-O3 >= 2 when
#      available) and uvw_opt_gcc.o (>= 5 total).
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=sign-32-10
CC=${CC:-gcc}

bad() {
    printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"
    exit 1
}

for t in "$CC" valgrind objdump python3; do
    command -v "$t" >/dev/null 2>&1 || { printf 'SKIP %s: %s unavailable\n' "$ID" "$t"; exit 77; }
done
printf '#include <valgrind/memcheck.h>\nint main(void){return 0;}\n' \
    | "$CC" -x c - -c -o /dev/null >/dev/null 2>&1 \
    || { printf 'SKIP %s: <valgrind/memcheck.h> unavailable\n' "$ID"; exit 77; }

IMPL="$ROOT/sign-32/Implementations"
[ -d "$IMPL/Optimized_Implementation/UVW-128" ] && [ -d "$IMPL/Reference_Implementation/UVW-128" ] ||
    bad "UVW implementation trees not found"

# 1. Source audit across all 6 trees
python3 -B - "$IMPL" <<'PY' || bad "source audit failed"
import hashlib, pathlib, re, sys

impl = pathlib.Path(sys.argv[1])
dp_hashes = set()
left_callers = 0

for fam in ("Reference_Implementation", "Optimized_Implementation"):
    for lvl in ("128", "256", "512"):
        d = impl / fam / f"UVW-{lvl}"
        raw = (d / "fq_arithmetic" / "dp.c").read_bytes()
        dp_hashes.add(hashlib.sha256(raw).hexdigest())
        lines = raw.decode("utf-8").splitlines()
        assert "j = j % (len - i);" in lines[22]
        assert "arr[i] = arr[i + j];" in lines[24]
        assert "csprng_shuffle_size_t(dp->p, dp->d->size);" in lines[86]
        assert "vf3_copy(&r->rows[i], &m->rows[dp->p[i]]);" in lines[107]
        assert "size_t dst_col = dp->p[i];" in lines[114]
        assert "mf3_setcoeff(r, row, dst_col, val);" in lines[118]
        assert "vf3_set_coeff(dp->p[i], y," in lines[125]
        assert "vf3_set_coeff(dp->p[i], dpt->d," in lines[151]
        assert "dpt->p[dp->p[i]] = i;" in lines[152]

        # Verify dp_left_product_matrix has 0 callers outside its decl/def
        for p in d.rglob("*.c"):
            txt = p.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r"\bdp_left_product_matrix\s*\(", txt):
                line = txt[:m.start()].splitlines()[-1] if txt[:m.start()] else ""
                if not line.strip().startswith("void"):
                    left_callers += 1

        u_lines = (d / "uvw.c").read_text(encoding="utf-8").splitlines()
        assert "j = j % (len - i);" in u_lines[31]
        assert "csprng_get_size_t() % (h_z->n_col - h_z->n_row + 1)" in u_lines[154]

assert len(dp_hashes) == 1
dp_sha = next(iter(dp_hashes))
assert dp_sha.startswith("8eb46abf8651aae4"), dp_sha
assert left_callers == 0, f"unexpected dp_left_product_matrix callers: {left_callers}"
print(
    f"source: 6/6 fq_arithmetic/dp.c identical ({dp_sha[:16]}), "
    "secret-perm indexing at :108(0 callers),:115,:119,:126,:152-153 and hardware-div shuffle at :23 (plus uvw.c:32,155)"
)
PY

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign32-dp-sc.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# Locate native host clang (skipping cross-compilers in PATH)
CLANG_CC=""
for c_try in ${CLANG:+"$CLANG"} /usr/bin/clang clang; do
    command -v "$c_try" >/dev/null 2>&1 || continue
    if printf 'int main(void){return 0;}\n' | "$c_try" -x c - -o "$tmp/c_probe" >/dev/null 2>&1 \
        && "$tmp/c_probe" >/dev/null 2>&1; then
        CLANG_CC="$c_try"
        break
    fi
done
rm -f "$tmp/c_probe"

OPT128="$IMPL/Optimized_Implementation/UVW-128"
REF128="$IMPL/Reference_Implementation/UVW-128"

# 2. Live end-to-end call-count driver on Opt UVW-128
cat > "$tmp/callcount_drv.c" <<'EOF'
#include "SIG_AlgorithmInstance.h"
#include "uvw.h"
#include "drng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;

void __real_dp_shuffle(dp_e *dp);
void __real_dp_left_product_matrix(mf3_e *r, const dp_e *dp, const mf3_e *m);
void __real_dp_right_product_matrix(mf3_e *r, const dp_e *dp, const mf3_e *m);
void __real_dp_right_product_vector(vf3_e *y, const dp_e *dp, const vf3_e *x);
void __real_dp_transpose_and_copy(dp_e *dpt, const dp_e *dp);
bool __real_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign);

static size_t c_shuf, c_lpm, c_rpm, c_rpv, c_tr, c_shuf_n9700, c_rpm_n9700, c_rpv_n9700;
static int g_vfy = -1;

static void reset_counts(void) {
    c_shuf = c_lpm = c_rpm = c_rpv = c_tr = 0;
    c_shuf_n9700 = c_rpm_n9700 = c_rpv_n9700 = 0;
}

void __wrap_dp_shuffle(dp_e *dp) {
    c_shuf++;
    if (dp->d->size == 9700) c_shuf_n9700++;
    __real_dp_shuffle(dp);
}
void __wrap_dp_left_product_matrix(mf3_e *r, const dp_e *dp, const mf3_e *m) {
    c_lpm++;
    __real_dp_left_product_matrix(r, dp, m);
}
void __wrap_dp_right_product_matrix(mf3_e *r, const dp_e *dp, const mf3_e *m) {
    c_rpm++;
    if (dp->d->size == 9700 && m->n_row == 4850 && m->n_col == 9700) c_rpm_n9700++;
    __real_dp_right_product_matrix(r, dp, m);
}
void __wrap_dp_right_product_vector(vf3_e *y, const dp_e *dp, const vf3_e *x) {
    c_rpv++;
    if (dp->d->size == 9700) c_rpv_n9700++;
    __real_dp_right_product_vector(y, dp, x);
}
void __wrap_dp_transpose_and_copy(dp_e *dpt, const dp_e *dp) {
    c_tr++;
    __real_dp_transpose_and_copy(dpt, dp);
}
bool __wrap_uvw_verify(const uvw_public_key pk, shake256_ctx *ctx, const uvw_signature sign) {
    bool r = __real_uvw_verify(pk, ctx, sign);
    g_vfy = r ? 1 : 0;
    return r;
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x10 + i);
    init_random_number(&drng_algorithm, seed, 48 * 8);

    unsigned long long pk_cap = sig_get_pk_len_bytes();
    unsigned long long sk_cap = sig_get_sk_len_bytes();
    unsigned long long sn_cap = sig_get_sn_len_bytes();
    unsigned char *pk = (unsigned char *)malloc(pk_cap);
    unsigned char *sk = (unsigned char *)malloc(sk_cap);
    unsigned char *sn = (unsigned char *)malloc(sn_cap);
    unsigned long long pkl = pk_cap, skl = sk_cap, snl = sn_cap;
    unsigned char msg[] = "sign-32-10 dp callcount";

    reset_counts();
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 1;
    printf("KEYGEN shuf=%zu rpm=%zu lpm=%zu tr=%zu rpv=%zu shuf9700=%zu rpm9700=%zu\n",
           c_shuf, c_rpm, c_lpm, c_tr, c_rpv, c_shuf_n9700, c_rpm_n9700);

    reset_counts();
    if (sig_sign(sk, skl, msg, sizeof(msg) - 1, sn, &snl) != 0) return 2;
    printf("SIGN shuf=%zu rpm=%zu lpm=%zu tr=%zu rpv=%zu shuf9700=%zu rpm9700=%zu rpv9700=%zu\n",
           c_shuf, c_rpm, c_lpm, c_tr, c_rpv, c_shuf_n9700, c_rpm_n9700, c_rpv_n9700);

    g_vfy = -1;
    sig_verify(pk, pkl, sn, snl, msg, sizeof(msg) - 1);
    printf("VERIFY_OK %d\n", g_vfy);
    free(pk); free(sk); free(sn);
    return g_vfy == 1 ? 0 : 3;
}
EOF

# 3. Isolated Valgrind Memcheck taint driver (n=64, rows=8, tainting ONLY dp->p)
cat > "$tmp/dp_taint_drv.c" <<'EOF'
#include "fq_arithmetic/dp.h"
#include "fq_arithmetic/mf3.h"
#include "fq_arithmetic/vf3.h"
#include "drng.h"
#include <valgrind/memcheck.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;
DRNG_ctx *uvw_drng = &drng_algorithm;

int main(int argc, char **argv) {
    int taint = (argc >= 2 && strcmp(argv[1], "taint") == 0);
    const size_t n = 64, rows = 8;

    dp_e *dp = dp_alloc(n);
    dp_e *dpt = dp_alloc(n);
    for (size_t i = 0; i < n; i++) {
        vf3_set_coeff(i, dp->d, (uint8_t)((i & 1) + 1));
        dp->p[i] = (i * 17u + 5u) % n; /* bijection since gcd(17, 64) == 1 */
    }

    mf3_e *m_sq = mf3_alloc(n, n);
    mf3_e *r_sq = mf3_alloc(n, n);
    mf3_e *m_rect = mf3_alloc(rows, n);
    mf3_e *r_rect = mf3_alloc(rows, n);
    vf3_e *x = vf3_alloc(n);
    vf3_e *y = vf3_alloc(n);

    for (size_t r = 0; r < n; r++) {
        vf3_set_coeff(r, x, (uint8_t)((r % 3)));
        for (size_t c = 0; c < n; c++) {
            mf3_setcoeff(m_sq, r, c, (uint8_t)((r + c) % 3));
            if (r < rows) mf3_setcoeff(m_rect, r, c, (uint8_t)((r * 3 + c) % 3));
        }
    }

    if (taint) {
        /* Taint ONLY the secret permutation array dp->p */
        VALGRIND_MAKE_MEM_UNDEFINED(dp->p, n * sizeof(size_t));
    }

    dp_left_product_matrix(r_sq, dp, m_sq);
    dp_right_product_matrix(r_rect, dp, m_rect);
    dp_right_product_vector(y, dp, x);
    dp_transpose_and_copy(dpt, dp);

    VALGRIND_MAKE_MEM_DEFINED(dpt->p, n * sizeof(size_t));
    VALGRIND_MAKE_MEM_DEFINED(y->r0, y->alloc * sizeof(wave_word));
    VALGRIND_MAKE_MEM_DEFINED(y->r1, y->alloc * sizeof(wave_word));
    printf("DP_TAINT taint=%d dpt0=%zu y0=%016llx\n", taint, dpt->p[0], (unsigned long long)y->r0[0]);

    dp_free(dp); dp_free(dpt);
    mf3_free(m_sq); mf3_free(r_sq); mf3_free(m_rect); mf3_free(r_rect);
    vf3_free(x); vf3_free(y);
    return 0;
}
EOF

UVW_SRCS="SIG_AlgorithmInstance.c uvw.c gauss.c auxfunc.c drng.c fq_arithmetic/vf3.c fq_arithmetic/mf3.c fq_arithmetic/dp.c"
srcs_opt=""
for s in $UVW_SRCS; do srcs_opt="$srcs_opt $OPT128/$s"; done

"$CC" -DUSE_API_PKC -O3 -march=native -mtune=native -w -I"$OPT128" \
    "$tmp/callcount_drv.c" $srcs_opt \
    -Wl,--wrap=dp_shuffle,--wrap=dp_left_product_matrix,--wrap=dp_right_product_matrix,--wrap=dp_right_product_vector,--wrap=dp_transpose_and_copy,--wrap=uvw_verify \
    -o "$tmp/callcount" || bad "callcount build failed"

# Launch callcount in background while compiling Valgrind and objdump targets
( "$tmp/callcount" >"$tmp/callcount.out" 2>/dev/null; printf '%s\n' "$?" > "$tmp/rc_cc" ) &

# Build isolated Valgrind Memcheck binaries across Ref/Opt x $CC (and Clang if available)
DP_UNIT_SRCS="fq_arithmetic/dp.c fq_arithmetic/vf3.c fq_arithmetic/mf3.c drng.c auxfunc.c"
build_dp_unit() {
    cc_bin="$1"
    srcdir="$2"
    flags="$3"
    out="$4"
    slist=""
    for s in $DP_UNIT_SRCS; do slist="$slist $srcdir/$s"; done
    "$cc_bin" -DUSE_API_PKC $flags -g -w -I"$srcdir" "$tmp/dp_taint_drv.c" $slist -o "$out" \
        || bad "dp unit build $out failed"
}

build_dp_unit "$CC" "$REF128" "-O2" "$tmp/dp_ref_gcc"
build_dp_unit "$CC" "$OPT128" "-O3 -march=x86-64-v3" "$tmp/dp_opt_gcc"
if [ -n "$CLANG_CC" ]; then
    build_dp_unit "$CLANG_CC" "$REF128" "-O2" "$tmp/dp_ref_clg"
    build_dp_unit "$CLANG_CC" "$OPT128" "-O3 -march=x86-64-v3" "$tmp/dp_opt_clg"
fi

run_vg() {
    name="$1"
    shift
    ( valgrind --tool=memcheck --leak-check=no --error-limit=no --log-file="$tmp/vg_$name.log" "$@" >/dev/null 2>&1; printf '%s\n' "$?" > "$tmp/rc_$name" ) &
}

for tag in dp_ref_gcc dp_opt_gcc; do
    run_vg "${tag}_clean" "$tmp/$tag" clean
    run_vg "${tag}_taint" "$tmp/$tag" taint
done
if [ -n "$CLANG_CC" ]; then
    for tag in dp_ref_clg dp_opt_clg; do
        run_vg "${tag}_clean" "$tmp/$tag" clean
        run_vg "${tag}_taint" "$tmp/$tag" taint
    done
fi

# 4. Compile dp.o and uvw.o for hardware div objdump checks
"$CC" -DUSE_API_PKC -O2 -w -I"$REF128" -c "$REF128/fq_arithmetic/dp.c" -o "$tmp/dp_ref_gcc.o" || bad "dp_ref_gcc.o failed"
"$CC" -DUSE_API_PKC -O3 -march=native -mtune=native -w -I"$OPT128" -c "$OPT128/fq_arithmetic/dp.c" -o "$tmp/dp_opt_gcc.o" || bad "dp_opt_gcc.o failed"
"$CC" -DUSE_API_PKC -O3 -march=native -mtune=native -w -I"$OPT128" -c "$OPT128/uvw.c" -o "$tmp/uvw_opt_gcc.o" || bad "uvw_opt_gcc.o failed"
if [ -n "$CLANG_CC" ]; then
    "$CLANG_CC" -DUSE_API_PKC -O2 -w -I"$REF128" -c "$REF128/fq_arithmetic/dp.c" -o "$tmp/dp_ref_clg.o" || bad "dp_ref_clg.o failed"
    "$CLANG_CC" -DUSE_API_PKC -O3 -march=native -mtune=native -w -I"$OPT128" -c "$OPT128/fq_arithmetic/dp.c" -o "$tmp/dp_opt_clg.o" || bad "dp_opt_clg.o failed"
fi

wait

python3 -B - "$tmp" "${CLANG_CC:+1}" <<'PY' || bad "runtime/memcheck/objdump assertions failed"
import pathlib, re, subprocess, sys

tmp = pathlib.Path(sys.argv[1])
has_clang = len(sys.argv) > 2 and sys.argv[2] == "1"

# Parse callcount
rc_cc = int((tmp / "rc_cc").read_text().strip())
assert rc_cc == 0, f"callcount exited rc={rc_cc}"
cc = {}
for line in (tmp / "callcount.out").read_text().splitlines():
    parts = line.split()
    if len(parts) == 2:
        cc[parts[0]] = int(parts[1])
    elif parts:
        cc[parts[0]] = {kv.split("=")[0]: int(kv.split("=")[1]) for kv in parts[1:]}

assert cc["VERIFY_OK"] == 1
kg, sn = cc["KEYGEN"], cc["SIGN"]
assert kg["shuf"] >= 1 and kg["rpm"] >= 1 and kg["lpm"] == 0
assert sn["shuf"] == 1 and sn["shuf9700"] == 1
assert sn["rpm"] >= 3 and sn["rpm9700"] >= 1
assert sn["tr"] >= 2 and sn["rpv"] >= 3 and sn["rpv9700"] >= 1
assert sn["lpm"] == 0
print(
    f"live Opt UVW-128: sig_keygen(shuf={kg['shuf']}, rpm={kg['rpm']}, lpm={kg['lpm']}); "
    f"sig_sign(uvw_verify=1, shuf={sn['shuf']}[n=9700], rpm={sn['rpm']}[sk.d={sn['rpm9700']}], "
    f"tr={sn['tr']}, rpv={sn['rpv']}[sk.d={sn['rpv9700']}], lpm={sn['lpm']})"
)

# Parse Valgrind Memcheck
tags = ["dp_ref_gcc", "dp_opt_gcc"] + (["dp_ref_clg", "dp_opt_clg"] if has_clang else [])
for tag in tags:
    for mode in ("clean", "taint"):
        rc = int((tmp / f"rc_{tag}_{mode}").read_text().strip())
        assert rc == 0, f"{tag}_{mode} rc={rc}"
    cln_txt = (tmp / f"vg_{tag}_clean.log").read_text(encoding="utf-8", errors="replace")
    tnt_txt = (tmp / f"vg_{tag}_taint.log").read_text(encoding="utf-8", errors="replace")
    mc = re.search(r"ERROR SUMMARY:\s+([0-9,]+)\s+errors\s+from\s+([0-9,]+)\s+contexts", cln_txt)
    mt = re.search(r"ERROR SUMMARY:\s+([0-9,]+)\s+errors\s+from\s+([0-9,]+)\s+contexts", tnt_txt)
    assert mc and mt
    ec = int(mc.group(1).replace(",", ""))
    et = int(mt.group(1).replace(",", ""))
    ct = int(mt.group(2).replace(",", ""))
    assert ec == 0, f"{tag} clean={ec}"
    assert et == 1472 and ct == 9, f"{tag} expected 1472 errs / 9 ctx, got {et} / {ct}"
    assert "dp.c:153" in tnt_txt and "vf3_copy" in tnt_txt and "vf3_set_coeff" in tnt_txt
    print(f"valgrind memcheck ({tag}, n=64, dp->p tainted): clean={ec}, tainted={et} ({ct} ctx: vf3_copy, vf3_set_coeff, dp.c:153)")

# Objdump hardware div checks
def count_func_divs(obj_path, func_name):
    out = subprocess.check_output(["objdump", "-d", str(obj_path)], text=True)
    in_fn = False
    divs = 0
    for line in out.splitlines():
        if re.match(r"^[0-9a-f]+ <([^>]+)>:", line):
            in_fn = (f"<{func_name}>:" in line)
            continue
        if in_fn and re.search(r"\tdiv[qlw]?\s+", line):
            divs += 1
    return divs

def count_all_divs(obj_path):
    out = subprocess.check_output(["objdump", "-d", str(obj_path)], text=True)
    return len(re.findall(r"\tdiv[qlw]?\s+", out))

d_rg = count_func_divs(tmp / "dp_ref_gcc.o", "dp_shuffle")
d_og = count_func_divs(tmp / "dp_opt_gcc.o", "dp_shuffle")
d_uvw = count_all_divs(tmp / "uvw_opt_gcc.o")
assert d_rg >= 1 and d_og >= 1 and d_uvw >= 5, f"div counts rg={d_rg} og={d_og} uvw={d_uvw}"
msg = f"objdump hardware div: dp_shuffle GCC(Ref-O2={d_rg}, Opt-O3={d_og})"
if has_clang:
    d_rc = count_func_divs(tmp / "dp_ref_clg.o", "dp_shuffle")
    d_oc = count_func_divs(tmp / "dp_opt_clg.o", "dp_shuffle")
    assert d_rc >= 2 and d_oc >= 2, f"Clang div counts rc={d_rc} oc={d_oc}"
    msg += f", Clang(Ref-O2={d_rc}, Opt-O3={d_oc})"
msg += f"; uvw_opt.o total div={d_uvw}"
print(msg)
PY

if [ -n "$CLANG_CC" ]; then
    COMP_STR="$CC + Clang"
else
    COMP_STR="$CC only (native clang unavailable)"
fi
printf 'CONFIRMED %s: 6/6 source audit (dp.c identical, 0 dp_left_product_matrix callers, uvw.c div shuffles); live Opt UVW-128 keygen + 1 sign (uvw_verify=1, sk.d n=9700); isolated n=64 Valgrind Memcheck taint (0 clean vs 1,472 errors / 9 ctx, Ref/Opt %s); objdump hardware div in dp_shuffle (%s) and uvw_opt.o\n' "$ID" "$COMP_STR" "$COMP_STR"
