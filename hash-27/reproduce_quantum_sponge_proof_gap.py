#!/usr/bin/env python3
"""hash-27-5 (Status: Proof gap, Severity: Medium): audit Vedak's parameters,
padding decoder, squeezing scope, and conditional quantum-bound illustrations.

Bhaumik's Eq. (7) and Theorems 1--2 (Eqs. 9--11) use

    delta_sp = sqrt(b * 2^-c + 2^-r)
    Adv <= min{1, C * ell_bar^6 * s^3 * q^3 * delta_sp + C * 2^-b}.

C is an unspecified positive absolute constant; the paper does not state
C >= 1.  Accordingly, the printed values are C = 1, minimal-length
(ell_bar = s) displayed-term crossovers, not unconditional vacuity
thresholds.  A ceiling for all C >= 1 and ell_bar >= s is conditional on that
extra assumption.

The primary [ACMT25, Section VI] direct collision/preimage theorems concern
full-r-bit, single-squeeze outputs.  They do not directly cover Vedak-512 or
Vedak-768's truncated d < r outputs, or Vedak-1024's two-block squeeze.  The
script checks representative pad10*1 decode/extension round-trips; the report
contains the structural injectivity and efficient-inversion argument, rather
than treating a finite sample as a universal proof.

Standard library only; writes no files.
"""
from decimal import Decimal, getcontext
import math
import os
import subprocess
import sys

getcontext().prec = 80

BASE = os.path.join("hash-27", "Vedak", "Implementations", "Reference_Implementation")
SPEC_MD = os.path.join("hash-27", "hash-27-spec.md")
SPEC_PDF = os.path.join("hash-27", "hash-27-spec.pdf")
TIERS = [
    # name, output bits, expected r, expected c, expected squeeze blocks, preimage claim
    ("Vedak-512", 512, 1536, 1024, 1, "256"),
    ("Vedak-768", 768, 1024, 1536, 1, "384"),
    ("Vedak-1024", 1024, 512, 2048, 2, "512"),
]


def vedak_pad_bits(msg_bits: str, r: int) -> str:
    """Vedak pad10*1: append 1, zeroes to -2 mod r, then final 1."""
    rem = (r - ((len(msg_bits) + 2) % r)) % r
    return msg_bits + "1" + ("0" * rem) + "1"


def decode_vedak_extension(ext: str, r: int):
    """Decode PAD(x) || 0^(r*j), or return None for a malformed encoding.

    The last 1 is the final padding marker.  Everything after it must be
    whole zero rate blocks, which determines j.  Scanning back over zeroes
    from that marker finds the initial padding 1 and hence x.  Canonical
    re-padding is checked as well; this is a decoder, not a sample-only
    injectivity proof.
    """
    if not ext or len(ext) % r:
        return None
    last_one = ext.rfind("1")
    if last_one < 0:
        return None
    suffix = ext[last_one + 1:]
    if any(bit != "0" for bit in suffix) or len(suffix) % r:
        return None
    j = len(suffix) // r
    padded = ext[:last_one + 1]
    if len(padded) < 2 or len(padded) % r or padded[-1] != "1":
        return None
    i = len(padded) - 2
    while i >= 0 and padded[i] == "0":
        i -= 1
    if i < 0 or padded[i] != "1":
        return None
    msg = padded[:i]
    if vedak_pad_bits(msg, r) != padded:
        return None
    if padded + ("0" * (r * j)) != ext:
        return None
    return msg, j


def check_representative_padding_roundtrips(r: int = 512) -> int:
    """Exercise the decoder on representative messages and extension lengths."""
    samples = ["", "0", "1", "0110", "1" * (r - 2), "0" * (r - 1),
               "10" * (r // 2), "1" * (r + 5)]
    count = 0
    for msg in samples:
        padded = vedak_pad_bits(msg, r)
        assert len(padded) >= r and len(padded) % r == 0 and padded[-1] == "1"
        for j in (0, 1, 2):
            ext = padded + ("0" * (r * j))
            decoded = decode_vedak_extension(ext, r)
            if decoded != (msg, j):
                sys.exit(f"pad10*1 round-trip failed for message length {len(msg)}, j={j}")
            count += 1
    # A non-zero suffix whose length is not a whole number of rate blocks
    # is malformed (changing only the final bit can instead encode another
    # valid padded message, so it is not a useful negative test).
    malformed = vedak_pad_bits("0110", r) + "1" + ("0" * (r - 1))
    assert decode_vedak_extension(malformed, r) is None
    return count


def bhaumik_delta_sp(b: int, r: int, c: int) -> Decimal:
    """Bhaumik Eq. (7): delta_sp = sqrt(b * 2^-c + 2^-r)."""
    return (Decimal(b) * (Decimal(2) ** Decimal(-c))
            + (Decimal(2) ** Decimal(-r))).sqrt()


def bhaumik_thm_raw(b: int, r: int, c: int, q: Decimal, s: int,
                    ell_bar: int, const_c: Decimal = Decimal(1)) -> Decimal:
    """Displayed Eq. (9)/(11) right-hand side before min{1, ...}."""
    delta = bhaumik_delta_sp(b, r, c)
    return (const_c * (Decimal(ell_bar) ** 6) * (Decimal(s) ** 3)
            * (q ** 3) * delta + const_c * (Decimal(2) ** Decimal(-b)))


def log2_dec(x: Decimal) -> float:
    return float(x.ln() / Decimal(2).ln())


def check_spec_text() -> str:
    if os.path.isfile(SPEC_MD):
        with open(SPEC_MD, encoding="utf-8") as fp:
            txt = fp.read()
        src_tag = "hash-27-spec.md"
    elif os.path.isfile(SPEC_PDF):
        txt = subprocess.check_output(["pdftotext", SPEC_PDF, "-"], text=True)
        src_tag = "hash-27-spec.pdf"
    else:
        return "skipped (no local spec text; harness mode)"
    assert "Security Analysis" in txt
    assert "256, 384, and 512" in txt
    assert "2025/731" in txt
    return f"verified ({src_tag})"


def main() -> None:
    if not os.path.isdir(BASE):
        sys.exit("run from the repository root")

    roundtrips = check_representative_padding_roundtrips(512)
    print(f"[1] Specification Section 4 check: {check_spec_text()}; "
          f"representative pad10*1 decode/extension round-trips: {roundtrips} PASS "
          "(structural injectivity argument is in the report, not inferred from samples)")

    b = 2560
    crossovers = []
    for name, ell, exp_r, exp_c, exp_s, claim_pre_str in TIERS:
        src_p = os.path.join(BASE, name, "CryptHash_AlgorithmInstance.c")
        with open(src_p, encoding="utf-8") as fp:
            src = fp.read()
        assert "2560u - (size_t)(2 * digest_len_bits)" in src
        assert "while (copied_words < out_words)" in src

        r = b - 2 * ell
        c = 2 * ell
        s_blocks = math.ceil(ell / r)
        if (r, c, s_blocks) != (exp_r, exp_c, exp_s):
            sys.exit(f"unexpected parameters for {name}: {(r, c, s_blocks)}")

        m = min(r, c)
        delta = bhaumik_delta_sp(b, r, c)
        q_delta_only = (Decimal(1) / delta) ** (Decimal(1) / Decimal(3))
        # Minimum nonempty extended input: one padded block plus s-1 zero
        # blocks, hence ell_bar = s.  This is a normalized illustration.
        ell_bar_min = s_blocks
        q_thm_min = (Decimal(1) /
                     (delta * (Decimal(ell_bar_min) ** 6)
                      * (Decimal(s_blocks) ** 3))) ** (Decimal(1) / Decimal(3))
        claim_pre = Decimal(claim_pre_str)
        raw_at_claim = bhaumik_thm_raw(
            b, r, c, Decimal(2) ** claim_pre, s=s_blocks,
            ell_bar=ell_bar_min, const_c=Decimal(1))
        if raw_at_claim < 1:
            sys.exit(f"{name}: normalized C=1 illustration did not cross 1 at 2^{claim_pre_str}")

        acmt_indiff_scale = m / 9.0
        bhaumik_scale = m / 6.0
        full_r_direct_scale = m / 5.0
        if s_blocks == 1 and ell < r:
            direct_scope = f"full-r single-squeeze reference 2^{full_r_direct_scale:.2f}; d<r reduction missing"
        elif s_blocks > 1:
            direct_scope = f"full-r single-squeeze reference 2^{full_r_direct_scale:.2f}; s=2 and truncation not covered"
        else:
            direct_scope = f"full-r single-squeeze reference 2^{full_r_direct_scale:.2f}"
        crossovers.append((log2_dec(q_delta_only), log2_dec(q_thm_min)))
        print(f"[2] {name}: (b={b}, r={r}, c={c}, min={m}, s={s_blocks}, output={ell}) | "
              f"C=1,ell_bar={ell_bar_min} Eq.{9 if s_blocks == 1 else 11} "
              f"displayed-term crossover=2^{log2_dec(q_thm_min):.6f} "
              f"(conditional ceiling only if C>=1,ell_bar>=s); "
              f"delta_sp^-1/3=2^{log2_dec(q_delta_only):.6f}; "
              f"raw Eq. at preimage 2^{claim_pre_str} evaluated with Decimal; "
              f"ACMT25 indiff scale=2^{acmt_indiff_scale:.2f}, "
              f"Bhaumik asymptotic scale=2^{bhaumik_scale:.2f}; {direct_scope}")

    if not (crossovers[2][1] < crossovers[1][1]
            and crossovers[2][0] < crossovers[0][0]):
        sys.exit("expected Vedak-1024 rate/multi-squeeze bottleneck below Vedak-512/-768")

    print("PROOF-GAP hash-27-5 parameter and wording checks passed; "
          "C=1 minimal-length illustrations 2^168.78/2^170.67/2^82.33 "
          "(delta-only 2^168.78/2^170.67/2^85.33) are conditional, and full-r "
          "single-squeeze theorems are not truncated/multi-block certificates")


if __name__ == "__main__":
    main()
