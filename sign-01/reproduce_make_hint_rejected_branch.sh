#!/bin/sh
# sign-01-19: rejected-attempt hint generation is not covered by accepted-signature
# reconstruction.  Audit all trees by source, inspect unmodified Reference Set I
# machine code, and compare instrumented original/branchless-coefficient builds.
set -eu
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
bad() { echo "NOT CONFIRMED sign-01-19: $*" >&2; exit 1; }
for x in gcc python3 objdump; do
    command -v "$x" >/dev/null 2>&1 || { echo "SKIP sign-01-19: $x unavailable"; exit 77; }
done
impl=sign-01/Implementations/Implementations
ref=$impl/Reference_Implementation/Aigis-Sig+-I
[ -d "$ref" ] || bad "Reference Set I tree missing"

python3 - "$impl" sign-01/sign-01-spec.md <<'PY' || exit 1
from pathlib import Path
import sys
root = Path(sys.argv[1])
trees = sorted(p for p in root.glob("**/Aigis-Sig+-*") if p.is_dir())
assert len(trees) == 12, f"expected 12 trees, found {len(trees)}"
scalar = simd = 0
for p in trees:
    sign = (p / "sign.c").read_text(encoding="utf-8").replace("\r", "")
    polyvec = (p / "polyvec.c").read_text(encoding="utf-8").replace("\r", "")
    call = "n = polyveck_make_hint(&h, &tmp, &w1);"
    reject = "if (n > OMEGA || n == -1)"
    pack = "*smlen = pack_sig(sm, &z, cseed, &h);"
    assert call in sign and reject in sign and pack in sign, p
    assert sign.index(call) < sign.index(reject) < sign.index(pack), p
    assert "if (s > NHW)" in polyvec and "return -1;" in polyvec, p
    rounding = p / "rounding.c"
    is_scalar = rounding.exists() and "unsigned int make_hint(" in rounding.read_text(encoding="utf-8")
    is_simd = "sec_make_hint" in polyvec
    assert is_scalar != is_simd, p
    scalar += is_scalar
    simd += is_simd
assert (scalar, simd) == (6, 6), (scalar, simd)
spec = Path(sys.argv[2]).read_text(encoding="utf-8")
assert "execution time is independent of secret-dependent values" in spec
assert "<!-- PDF page 49 -->" in spec and "## 9 Side-Channel Vulnerabilities and Countermeasures" in spec
assert "<!-- PDF page 50 -->" in spec and "**Fig. 6:**" in spec
assert "<!-- PDF page 51 -->" in spec and "must be performed securely" in spec
print("source audit PASS: 12/12 reject before pack_sig; 6 scalar + 6 SIMD coefficient paths; all 12 have the NHW block early return")
print("specification citations PASS: constant-time claim PDF p. 49; Fig. 6 p. 50; rejection-sampling discussion p. 51")
PY

T=$(mktemp -d) || exit 2
trap 'rm -rf -- "$T"' EXIT HUP INT TERM

# Disassemble the unmodified scalar function, not an instrumented substitute.
for opt in O2 O3; do
    (cd "$ref" && gcc -std=gnu99 -"$opt" -march=native -mtune=native -fomit-frame-pointer \
        -Wno-incompatible-pointer-types -DPARAMS=1 -DUSE_SHA3 -I. -c rounding.c -o "$T/round-$opt.o") \
        >"$T/cc-$opt.log" 2>&1 || { cat "$T/cc-$opt.log"; bad "unmodified $opt build failed"; }
    objdump -d --disassemble=make_hint "$T/round-$opt.o" >"$T/dis-$opt.txt" || bad "objdump $opt failed"
    sed -n '/<make_hint>:/,/^$/p' "$T/dis-$opt.txt" >"$T/function-$opt.txt"
    grep -E '[[:space:]]j(a|ae|b|be|e|ne|g|ge|l|le|s|ns)[[:space:]]' "$T/function-$opt.txt" >"$T/branches-$opt.txt" ||
        bad "unmodified GCC $opt make_hint has no conditional branch"
    echo "unmodified Reference Set I GCC -$opt make_hint conditional branch:"
    head -3 "$T/branches-$opt.txt" | sed 's/^/  /'
done

# A cross-compiler is not evidence for this host.  Use Clang only when its object
# can actually be disassembled by the host objdump.
if command -v clang >/dev/null 2>&1; then
    if (cd "$ref" && clang -std=gnu99 -O2 -Wno-incompatible-pointer-types \
        -DPARAMS=1 -DUSE_SHA3 -I. -c rounding.c -o "$T/round-clang.o") >"$T/cc-clang.log" 2>&1 &&
       objdump -d --disassemble=make_hint "$T/round-clang.o" >"$T/dis-clang.txt" 2>/dev/null; then
        echo "host-matching Clang make_hint disassembly (informational; no branch pattern asserted):"
        sed -n '/<make_hint>:/,/^$/p' "$T/dis-clang.txt" | head -12 | sed 's/^/  /'
    else
        echo "SKIP Clang disassembly: no host-matching Clang/objdump combination"
    fi
else
    echo "SKIP Clang disassembly: clang unavailable"
fi

mkdir "$T/original" "$T/control"
cp -a "$ref/." "$T/original/"
cp -a "$ref/." "$T/control/"
cat >"$T/driver.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "api.h"
#include "rounding.h"

unsigned long ngcc_hint_coeff_calls = 0;
unsigned long ngcc_hint_attempts = 0;
unsigned long ngcc_rejected_hints = 0;
unsigned long ngcc_early_rejects = 0;
unsigned long ngcc_omega_rejects = 0;
unsigned long ngcc_domain_violations = 0;
unsigned int ngcc_message_ctr = 0;

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);
void randombytes(unsigned char *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    buf[i] = (unsigned char)((rng_state * UINT64_C(2685821657736338717)) >> 56);
  }
}

static uint64_t hash_bytes(const unsigned char *p, size_t n) {
  uint64_t h = UINT64_C(1469598103934665603);
  for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= UINT64_C(1099511628211); }
  return h;
}

/* The submitted scalar expression, retained as the equivalence reference. */
static unsigned int reference_make_hint(const int32_t a, const int32_t b) {
  if (a <= GAMMA2 || a > PARAM_Q - GAMMA2 ||
      (a == PARAM_Q - GAMMA2 && b == 0))
    return 0;
  return 1;
}

int main(void) {
  /* amodq's output domain is 0 <= a < q; b matters only through b == 0. */
  uint64_t cases = 0;
  for (int32_t a = 0; a < PARAM_Q; a++) {
    for (int b = 0; b <= 1; b++) {
      unsigned int got = make_hint(a, b);
      unsigned int want = reference_make_hint(a, b);
      if (got != want) {
        printf("COEFF_MISMATCH a=%d b=%d got=%u want=%u\n", a, b, got, want);
        return 6;
      }
      cases++;
    }
  }
  printf("COEFF_EQUIV cases=%llu domain=0..%d b=0,1 PASS\n",
         (unsigned long long)cases, PARAM_Q - 1);

  unsigned char pk[SIG_PUBLICKEYBYTES], sk[SIG_SECRETKEYBYTES];
  unsigned char sm[SIG_BYTES], m[33];
  if (msig_keygen(pk, sk)) return 2;
  unsigned int messages = 0;
  for (unsigned int ctr = 0; ctr < 512; ctr++) {
    ngcc_message_ctr = ctr;
    for (unsigned int i = 0; i < sizeof m; i++) m[i] = (unsigned char)(i + ctr * 33);
    unsigned long long smlen = 0;
    int rc = msig_sign(sk, m, sizeof m, sm, &smlen);
    if (rc) { printf("SIGN_ERROR msg=%u rc=%d\n", ctr, rc); return 3; }
    int vr = msig_verf(pk, sm, smlen, m, sizeof m);
    printf("SIGN_RETURN msg=%u verify=%d len=%llu sig_hash=%016llx rejected_total=%lu\n",
           ctr, vr, smlen, (unsigned long long)hash_bytes(sm, smlen), ngcc_rejected_hints);
    if (vr) return 4;
    messages++;
    if (ngcc_rejected_hints) break;  /* stop after an accepted signature following a live hint rejection */
  }
  printf("DYNAMIC_SUMMARY messages=%u hint_attempts=%lu rejected_hints=%lu early_rejects=%lu omega_rejects=%lu domain_violations=%lu\n",
         messages, ngcc_hint_attempts, ngcc_rejected_hints, ngcc_early_rejects,
         ngcc_omega_rejects, ngcc_domain_violations);
  if (!ngcc_hint_attempts || !ngcc_rejected_hints || ngcc_domain_violations)
    return 5;
  puts("DYNAMIC_PASS: rejected hint attempts preceded packed accepted signatures; no physical timing or key recovery tested");
  return 0;
}
EOF
cp "$T/driver.c" "$T/original/driver.c"
cp "$T/driver.c" "$T/control/driver.c"

python3 - "$T/original" "$T/control" <<'PY' || exit 1
from pathlib import Path
import sys

def instrument_sign(path):
    s = path.read_text(encoding="utf-8").replace("\r", "")
    anchor = "#include <stdbool.h>\n"
    helper = r'''
extern unsigned long ngcc_hint_coeff_calls;
extern unsigned long ngcc_hint_attempts;
extern unsigned long ngcc_rejected_hints;
extern unsigned long ngcc_early_rejects;
extern unsigned long ngcc_omega_rejects;
extern unsigned int ngcc_message_ctr;
static uint64_t ngcc_hash_polyveck(const polyveck *v) {
  uint64_t h = UINT64_C(1469598103934665603);
  for (int i = 0; i < PARAM_K; i++) for (int j = 0; j < PARAM_N; j++) {
    uint32_t x = (uint32_t)v->vec[i].coeffs[j];
    for (int k = 0; k < 4; k++) { h ^= (x >> (8 * k)) & 0xff; h *= UINT64_C(1099511628211); }
  }
  return h;
}
'''
    assert anchor in s, path
    s = s.replace(anchor, anchor + helper, 1)
    old = """  n = polyveck_make_hint(&h, &tmp, &w1);
  if (n > OMEGA || n == -1)
    goto rej;
"""
    new = """  ngcc_hint_coeff_calls = 0;
  ngcc_hint_attempts++;
  uint64_t ngcc_tmp_hash = ngcc_hash_polyveck(&tmp);
  uint64_t ngcc_w1_hash = ngcc_hash_polyveck(&w1);
  n = polyveck_make_hint(&h, &tmp, &w1);
  if (n > OMEGA || n == -1) {
    ngcc_rejected_hints++;
    if (n == -1) ngcc_early_rejects++; else ngcc_omega_rejects++;
    printf("HINT_REJECT msg=%u nonce=%u n=%d coeff_calls=%lu tmp_hash=%016llx w1_hash=%016llx\\n",
           ngcc_message_ctr, (unsigned int)(nonce - PARAM_L), n, ngcc_hint_coeff_calls,
           (unsigned long long)ngcc_tmp_hash, (unsigned long long)ngcc_w1_hash);
    goto rej;
  }
  printf("HINT_ACCEPT msg=%u nonce=%u n=%d coeff_calls=%lu tmp_hash=%016llx w1_hash=%016llx\\n",
         ngcc_message_ctr, (unsigned int)(nonce - PARAM_L), n, ngcc_hint_coeff_calls,
         (unsigned long long)ngcc_tmp_hash, (unsigned long long)ngcc_w1_hash);
"""
    assert old in s, path
    path.write_text(s.replace(old, new, 1), encoding="utf-8")

original = """unsigned int make_hint(const int32_t a, const int32_t b) {
  ngcc_hint_coeff_calls++;
  ngcc_domain_violations += ((uint32_t)a >= (uint32_t)PARAM_Q);
  if (a <= GAMMA2 || a > PARAM_Q - GAMMA2 || (a == PARAM_Q - GAMMA2 && b == 0))
    return 0;
  return 1;
}"""
control = """unsigned int make_hint(const int32_t a, const int32_t b) {
  ngcc_hint_coeff_calls++;
  ngcc_domain_violations += ((uint32_t)a >= (uint32_t)PARAM_Q);
  uint32_t ua = (uint32_t)a;
  uint32_t in_range = (ua - (uint32_t)(GAMMA2 + 1)) <=
                      (uint32_t)(PARAM_Q - 2 * GAMMA2 - 1);
  uint32_t edge = (ua == (uint32_t)(PARAM_Q - GAMMA2));
  return in_range & (~edge | (uint32_t)(b != 0));
}"""
old = """unsigned int make_hint(const int32_t a, const int32_t b) {
  if(a <= GAMMA2 || a > PARAM_Q - GAMMA2 || (a == PARAM_Q - GAMMA2 && b == 0))
\t  return 0;
  return 1;
}"""
for name, replacement in [(sys.argv[1], original), (sys.argv[2], control)]:
    root = Path(name)
    instrument_sign(root / "sign.c")
    p = root / "rounding.c"
    s = p.read_text(encoding="utf-8").replace("\r", "")
    assert old in s, p
    s = s.replace(old, "extern unsigned long ngcc_hint_coeff_calls;\nextern unsigned long ngcc_domain_violations;\n" + replacement, 1)
    p.write_text(s, encoding="utf-8")
print("temporary instrumentation generated; submitted source trees remain unchanged")
PY

sources='sign.c polyvec.c packing.c poly.c reduce.c ntt.c rounding.c fips202.c hashkdf.c auxfunc.c pspm.c driver.c'
for build in original control; do
    (cd "$T/$build" && gcc -std=gnu99 -O2 -w -Wno-incompatible-pointer-types \
        -DPARAMS=1 -DUSE_SHA3 -I. -o witness $sources) >"$T/build-$build.log" 2>&1 ||
        { cat "$T/build-$build.log"; bad "$build instrumented build failed"; }
    "$T/$build/witness" >"$T/$build.trace" 2>&1 || { cat "$T/$build.trace"; bad "$build dynamic run failed"; }
done
cmp -s "$T/original.trace" "$T/control.trace" || {
    diff -u "$T/original.trace" "$T/control.trace" | head -80
    bad "branchless coefficient control changed the trace or signatures"
}

grep -q 'COEFF_EQUIV cases=8343554 domain=0..4171776 b=0,1 PASS' "$T/original.trace" || bad "exhaustive coefficient equivalence did not run"
awk '
  /HINT_REJECT/ {
    n=""; calls="";
    for (i=1;i<=NF;i++) { split($i,a,"="); if (a[1]=="n") n=a[2]; if (a[1]=="coeff_calls") calls=a[2]; }
    if (n!="-1" && n+0>72 && calls==1024) found=1;
  }
  END { exit(found ? 0 : 1) }
' "$T/original.trace" || bad "no live total-weight rejection after all 1024 coefficients was demonstrated"

echo "dynamic original/branchless-coefficient traces and accepted signatures are byte-identical"
grep -m1 'COEFF_EQUIV' "$T/original.trace"
grep -m5 'HINT_REJECT' "$T/original.trace" | sed 's/^/  /'
grep -m2 'SIGN_RETURN' "$T/original.trace" | sed 's/^/  /'
grep 'DYNAMIC_SUMMARY\|DYNAMIC_PASS' "$T/original.trace" | sed 's/^/  /'

# The coefficient rewrite itself is branchless at both optimization levels.  This
# does not certify the still-instrumented signer or remove polyvec.c's early return.
for opt in O2 O3; do
    (cd "$T/control" && gcc -std=gnu99 -"$opt" -w -Wno-incompatible-pointer-types \
        -DPARAMS=1 -DUSE_SHA3 -I. -c rounding.c -o "$T/control-$opt.o") || bad "control $opt build failed"
    objdump -d --disassemble=make_hint "$T/control-$opt.o" >"$T/control-$opt.txt"
    sed -n '/<make_hint>:/,/^$/p' "$T/control-$opt.txt" >"$T/control-function-$opt.txt"
    if grep -E '[[:space:]]j(a|ae|b|be|e|ne|g|ge|l|le|s|ns)[[:space:]]' "$T/control-function-$opt.txt"; then
        bad "branchless coefficient control still has a conditional branch at $opt"
    fi
    echo "branchless coefficient control GCC -$opt: no conditional branch (functional control only; block early return unchanged)"
done

echo "CONFIRMED sign-01-19: source/machine-code and instrumented rejected-attempt evidence only; no all-tree runtime, physical-channel, or key-recovery claim"
exit 0
