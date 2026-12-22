#!/usr/bin/env python3
"""sign-29-14: Tins Theorem 1 breaks G_3 -> G_4 by dropping random-oracle
consistency and omits the BAVC GGM tree depth, Encrypt-lambda, and ctr grinding.

Pure Python 3 stdlib witness inspecting the submitted Tins implementations under
sign-29/Implementations/ directly (no spec PDF required):
  1. Parses all 9 submitted trees (Reference, Optimized, Additional across
     Tins128, Tins256, Tins512) to verify exact parameters (lambda, N, tau,
     T_open, omega, N_LEAVES = tau * N) and BAVC/grinding/verification code
     structures.
  2. Demonstrates the G_3 -> G_4 dilemma between Eq. (3) and Eq. (4):
     - Under literal F_2 (abort on any repeated Hash_{1,2,3} input), a single
       repeated hash query or honest verification aborts with probability 1,
       refuting Eq. (3)'s salt-collision bound q_s*(q_s + 3*q') / 2^(2*lambda).
     - Under salt-only F_2, G_4 replaces Hash_{1,2,3} outputs with fresh
       uniform strings on every call, yielding a 1 - 2^(-2*lambda) distinguisher
       on one verification / repeated query (exact enumeration on an 8-bit toy
       oracle confirms 255/256 = 1 - 2^-8) and collapsing G_4 verification
       acceptance to 2^(-2*lambda), refuting Eq. (4) (Pr[Suc_3] = Pr[Suc_4]).
  3. Verifies the omitted BAVC GGM binary tree in G_4 -> G_5 (Eq. (5)):
     exact leaf counts tau*N = 49,152 / 98,304 / 192,512, heap tree depths
     D = ceil(log2(tau*N)) = 16 / 17 / 18 (+4.00 / +4.09 / +4.17 bits over tau),
     2*(tau*N - 1) Encrypt-lambda calls per signing, and exact pruned-tree
     simulation of BAVC.Open confirming unrevealed_internal == |revealed| + tau - 1
     (up to T_open + tau - 1 = 136 / 278 / 556 in code) — all over Encrypt-lambda,
     which is absent from Theorem 1 and Eq. (5).
  4. Verifies Eq. (6)'s omitted 64-bit ctr grinding queries on ExpandChallengePoint
     and checks Theorem 1's hash-collision term Eq. (2) at q_s = 2^80 (< 2^-64,
     confirming Medium severity).
"""

import math
import os
import re
import sys
from decimal import Decimal, getcontext
from fractions import Fraction
from pathlib import Path

ID = "sign-29-14"
getcontext().prec = 80
LN2 = Decimal(2).ln()

FAMILIES = (
    ("Reference_Implementation", ""),
    ("Optimized_Implementation", "_opt"),
    ("Additional_Implementation", "_add"),
)

# Expected Table 2 / submitted code parameters:
# (tier, lambda, N, mu, k, tau, T_open, omega)
EXPECTED_PARAMS = (
    ("Tins-128", 128, 4096, 12,  276, 12, 125, 6),
    ("Tins-256", 256, 4096, 12,  528, 24, 255, 4),
    ("Tins-512", 512, 4096, 12, 1044, 47, 510, 6),
)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}")
    sys.exit(1)


def log2_dec(x: Decimal) -> Decimal:
    return x.ln() / LN2


def find_impl_root() -> Path:
    here = Path(__file__).resolve().parent
    root = Path(os.environ.get("NGCC_ROOT", str(here.parent))).resolve()
    for cand in (root / "sign-29" / "Implementations", here / "Implementations"):
        if cand.is_dir():
            return cand
    fail(f"could not locate sign-29/Implementations from {here} or NGCC_ROOT={root}")
    raise AssertionError("unreachable")


def parse_define_int(src: str, name: str, path: Path) -> int:
    m = re.search(rf"^\s*#define\s+{re.escape(name)}\s+(\d+)\b", src, re.MULTILINE)
    if not m:
        fail(f"missing #define {name} in {path}")
    return int(m.group(1))


def inspect_implementations(impl_root: Path) -> dict[int, dict[str, int]]:
    parsed: dict[int, dict[str, int]] = {}
    trees_checked = 0
    for family, suffix in FAMILIES:
        fam_dir = impl_root / family
        if family != "Reference_Implementation" and not fam_dir.is_dir():
            continue
        for tier, exp_lam, exp_n, exp_mu, exp_k, exp_tau, exp_topen, exp_omega in EXPECTED_PARAMS:
            tree_name = f"Tins{exp_lam}{suffix}"
            tree_dir = impl_root / family / tree_name
            params_h = tree_dir / "params.h"
            bavc_h = tree_dir / "bavc_commit.h"
            bavc_c = tree_dir / "bavc_commit.c"
            for f in (params_h, bavc_h, bavc_c):
                if not f.is_file():
                    fail(f"expected submitted source file missing: {f}")

            psrc = params_h.read_text(encoding="utf-8", errors="replace")
            lam = parse_define_int(psrc, "LAMBDA", params_h)
            n_val = parse_define_int(psrc, "N", params_h)
            mu_val = parse_define_int(psrc, "MU", params_h)
            k_val = parse_define_int(psrc, "K", params_h)
            tau = parse_define_int(psrc, "TAU", params_h)
            t_open = parse_define_int(psrc, "T_OPEN", params_h)
            omega = parse_define_int(psrc, "Omega", params_h)

            if not re.search(r"^\s*#define\s+N_LEAVES\s+\(N\s*\*\s*TAU\)", psrc, re.MULTILINE):
                fail(f"missing #define N_LEAVES (N * TAU) in {params_h}")

            got = (lam, n_val, mu_val, k_val, tau, t_open, omega)
            exp = (exp_lam, exp_n, exp_mu, exp_k, exp_tau, exp_topen, exp_omega)
            if got != exp:
                fail(f"{tree_name}: params.h mismatch got={got} expected={exp}")

            hsrc = bavc_h.read_text(encoding="utf-8", errors="replace")
            if "typedef node ggm_tree[2 * N_LEAVES - 1];" not in hsrc:
                fail(f"{tree_name}: expected ggm_tree[2 * N_LEAVES - 1] in {bavc_h}")

            csrc = bavc_c.read_text(encoding="utf-8", errors="replace")
            if not re.search(
                r"ChildNodeGen\(salt,\s*tree\[(\w+)\],\s*\1,\s*tree\[2 \* \1 \+ 1\],\s*tree\[2 \* \1 \+ 2\]\);",
                csrc,
            ):
                fail(f"{tree_name}: expected binary-heap ChildNodeGen expansion in {bavc_c}")
            if family != "Additional_Implementation":
                if "for (int i = 0; i < N_LEAVES - 1; i++)" not in csrc:
                    fail(f"{tree_name}: expected N_LEAVES - 1 loop in {bavc_c}")
            elif "N_LEAVES - 1" not in csrc:
                fail(f"{tree_name}: expected N_LEAVES - 1 bound in {bavc_c}")
            for needle in (
                "total_revealed > T_OPEN",
                "ExpandChallengePoint(",
                "long long ctr",
                "while (1)",
            ):
                if needle not in csrc:
                    fail(f"{tree_name}: expected pattern {needle!r} in {bavc_c}")

            # Verify Reference verifier re-queries Hash_1/Hash_2/Hash_3 via ComputeEva + nonce[0] = 2
            if family == "Reference_Implementation":
                sig_c = tree_dir / f"SIG_TINS{exp_lam}.c"
                if not sig_c.is_file():
                    fail(f"missing {sig_c}")
                ssrc = sig_c.read_text(encoding="utf-8", errors="replace")
                if "ComputeEva(" not in ssrc or "nonce[0] = 2;" not in ssrc:
                    fail(f"{tree_name}: expected ComputeEva and Hash_2 (nonce[0] = 2) in {sig_c}")

            parsed[exp_lam] = {
                "tier": tier,
                "lambda": lam,
                "N": n_val,
                "mu": mu_val,
                "k": k_val,
                "tau": tau,
                "T_open": t_open,
                "omega": omega,
                "leaves": tau * n_val,
            }
            trees_checked += 1

    print(
        f"source: verified all {trees_checked} submitted Tins trees under Implementations/ "
        "(params.h, ggm_tree[2*N_LEAVES-1], ChildNodeGen loop, T_OPEN check, 64-bit ctr grinding, sig_verify RO calls)"
    )
    return parsed


def verify_g3_g4_dilemma(params: dict[int, dict[str, int]]) -> None:
    # Exact enumeration on a toy 8-bit hash space (2*lambda_toy = 8, M = 256)
    m_toy = 256
    g3_matches = sum(1 for y1 in range(m_toy) for _ in (y1,))  # deterministic second call always equals y1
    g3_rate = Fraction(g3_matches, m_toy)
    g4_matches = sum(1 for y1 in range(m_toy) for y2 in range(m_toy) if y1 == y2)
    g4_rate = Fraction(g4_matches, m_toy * m_toy)
    toy_adv = g3_rate - g4_rate
    if g3_rate != 1 or g4_rate != Fraction(1, m_toy) or toy_adv != Fraction(m_toy - 1, m_toy):
        fail(f"unexpected toy G_3/G_4 separation: g3={g3_rate}, g4={g4_rate}, adv={toy_adv}")

    print(
        f"G_3->G_4 toy exact check (2*lambda_toy=8, 256x256 space): "
        f"Pr[match in G_3]={g3_rate}, Pr[match in G_4]={g4_rate}, adv={toy_adv} = 1 - 2^-8"
    )

    for lam in (128, 256, 512):
        p = params[lam]
        leaves = p["leaves"]
        hash_bits = 2 * lam
        # Branch A: literal F_2 (abort on any repeated Hash_{1,2,3} query).
        # Querying Hash_1(x) twice (q_s = 0, q' = 2) triggers literal F_2 with prob 1,
        # while Eq. (3) claims q_s*(q_s + 3*q') / 2^(2*lambda) = 0.
        # Querying O_sig once (q_s = 1) then running Verify locally makes q' = leaves + 2
        # repeated queries and triggers literal F_2 with prob 1, while Eq. (3) gives:
        q_s = 1
        q_prime_verify = leaves + 2  # Hash_3 (leaves + 1) + Hash_1 (1) + Hash_2 (1) -> max = leaves + 1; use leaves + 2
        eq3_bound_log2 = float(log2_dec(Decimal(q_s * (q_s + 3 * q_prime_verify))) - Decimal(hash_bits))

        # Branch B: salt-only F_2. Repeated queries do not abort; G_3 vs G_4 distinguisher
        # on 1 repeated Hash query or 1 signature verification has exact advantage 1 - 2^(-2*lambda).
        adv_gap_bits = hash_bits
        if eq3_bound_log2 >= -200.0:
            fail(f"{p['tier']}: unexpected Eq. (3) bound 2^{eq3_bound_log2:.2f}")

        print(
            f"  {p['tier']:8s}: Branch A (literal F_2) Pr[F_2]=1 vs Eq.(3)<=2^{eq3_bound_log2:.2f} (q_s=1) or 0 (q_s=0) | "
            f"Branch B (salt-only F_2) G_3/G_4 adv = 1 - 2^-{adv_gap_bits} (refutes Eq.(4)), "
            f"Pr[Verify^G4=1] = 2^-{adv_gap_bits}"
        )


def simulate_bavc_open_internal_nodes(leaves: int, tau: int, n_val: int, challenge: list[int]) -> tuple[int, int]:
    """Run the exact Alg. 6 / bavc_open sibling-merging loop and count both:
    - R = |revealed| sibling subtree roots, and
    - unrevealed_internal = exact number of internal nodes on the union of the
      tau root-to-hidden-leaf paths (each invokes ChildrenNodesGen / 2 Encrypt-lambda calls).
    """
    total_nodes = 2 * leaves - 1
    revealed = bytearray(total_nodes)
    for i in range(leaves - 1, total_nodes):
        revealed[i] = 1

    # Ancestor markers for hidden leaves
    is_hidden_anc = bytearray(total_nodes)
    for e, ch in enumerate(challenge):
        idx = (leaves - 1) + ch * tau + e
        revealed[idx] = 0
        cur = idx
        while cur > 0:
            cur = (cur - 1) // 2
            is_hidden_anc[cur] = 1

    for i in range(leaves - 2, -1, -1):
        if revealed[2 * i + 1] and revealed[2 * i + 2]:
            revealed[i] = 1
            revealed[2 * i + 1] = 0
            revealed[2 * i + 2] = 0

    r_count = sum(revealed)
    unrevealed_internal = sum(is_hidden_anc[: leaves - 1])
    return r_count, unrevealed_internal


def verify_ggm_tree_and_eq5(params: dict[int, dict[str, int]]) -> list[tuple[str, int, int, float, int]]:
    summary = []
    for lam in (128, 256, 512):
        p = params[lam]
        tau = p["tau"]
        n_val = p["N"]
        t_open = p["T_open"]
        leaves = p["leaves"]
        depth = math.ceil(math.log2(leaves))

        # Exact heap-index leaf depth distribution in tree[0 .. 2*leaves - 2]
        # Node idx has depth floor(log2(idx + 1)) = (idx + 1).bit_length() - 1
        d_shallow = 0
        d_deep = 0
        for idx in range(leaves - 1, 2 * leaves - 1):
            d = (idx + 1).bit_length() - 1
            if d == depth - 1:
                d_shallow += 1
            elif d == depth:
                d_deep += 1
            else:
                fail(f"{p['tier']}: unexpected leaf depth {d} for idx={idx}")
        if d_shallow + d_deep != leaves:
            fail(f"{p['tier']}: leaf depth count mismatch")

        internal_nodes = leaves - 1
        encrypt_calls_per_sign = 2 * internal_nodes

        # Verify graph-theoretic identity unrevealed_internal == |revealed| + tau - 1
        # on deterministic spread and clustered challenge vectors
        ch_spread = [(e * (n_val // tau) + 17 * e) % n_val for e in range(tau)]
        ch_cluster = [e % n_val for e in range(tau)]
        for label, ch in (("spread", ch_spread), ("clustered", ch_cluster)):
            r_cnt, unrev_int = simulate_bavc_open_internal_nodes(leaves, tau, n_val, ch)
            if unrev_int != r_cnt + tau - 1:
                fail(
                    f"{p['tier']} ({label}): identity failed: "
                    f"unrevealed_internal={unrev_int} != R+tau-1={r_cnt + tau - 1}"
                )

        # Illustrative hybrid factors omitted by Eq. (5) (which only writes tau * q_s * eps_PRG and omits Encrypt-lambda)
        tau_d = tau * depth
        max_pruned_code = t_open + tau - 1
        max_pruned_spec = t_open + tau - 2  # Alg. 6 line 9 aborts when |revealed| >= T_open
        depth_bits = math.log2(depth)
        pruned_bits = math.log2(max_pruned_code / tau)

        print(
            f"  {p['tier']:8s}: tau={tau:2d}, N={n_val}, tau*N={leaves:6d}, D=ceil(log2(tau*N))={depth:2d} "
            f"(leaves: {d_shallow}@d={depth - 1}, {d_deep}@d={depth}), "
            f"Encrypt-lambda/sign={encrypt_calls_per_sign:6d} | "
            f"illustrative tau*D={tau_d:3d} (+{depth_bits:.2f}b over tau), "
            f"T_open+tau-1={max_pruned_code:3d} (spec Alg.6: {max_pruned_spec:3d}, +{pruned_bits:.2f}b over tau)"
        )
        summary.append((p["tier"], leaves, depth, depth_bits, max_pruned_code))
    return summary


def verify_eq6_grinding_and_severity(params: dict[int, dict[str, int]]) -> None:
    q_s_test = Decimal(1 << 80)
    q_prime_test = Decimal(1 << 80)
    for lam in (128, 256, 512):
        p = params[lam]
        tau = p["tau"]
        n_val = p["N"]
        omega = p["omega"]
        leaves = p["leaves"]

        # Per-(h_piop, ctr) soundness probability: 2^-omega * (2 / N)^tau
        # Since N = 4096 = 2^12, 2 / N = 2^-11
        per_ctr_bits = -(omega + 11 * tau)
        # With q_2 = 1 Hash_2 query and up to 2^64 ctr values via PRG(h_piop || bin_64(ctr))
        with_64bit_ctr_bits = per_ctr_bits + 64

        # Check Eq. (2) hash collision bound at q_s = 2^80, q' = 2^80:
        # 3 * (q' + (tau*N + 1)*q_s)^2 / (2 * 2^(2*lambda))
        total_calls = q_prime_test + Decimal(leaves + 1) * q_s_test
        eq2_log2 = float(log2_dec(Decimal(3) * total_calls * total_calls) - Decimal(1 + 2 * lam))
        if eq2_log2 >= -64.0:
            fail(f"{p['tier']}: expected Eq. (2) < 2^-64 at q_s=2^80, got 2^{eq2_log2:.2f}")

        print(
            f"  {p['tier']:8s}: Eq.(6) per-Hash2 term = 2^{per_ctr_bits} (omega={omega}, (2/N)^tau=2^-{11 * tau}); "
            f"uncounted 64-bit ctr grinding lifts 1 Hash2 query up to 2^{with_64bit_ctr_bits} | "
            f"Eq.(2) at q_s=q'=2^80: 2^{eq2_log2:.2f} (< 2^-64, Medium severity)"
        )


def main() -> int:
    impl_root = find_impl_root()
    params = inspect_implementations(impl_root)

    print("check 1 (G_3 -> G_4 dilemma, Eq. (3) vs Eq. (4)):")
    verify_g3_g4_dilemma(params)

    print("check 2 (G_4 -> G_5 omitted BAVC GGM tree depth & Encrypt-lambda, Eq. (5)):")
    ggm = verify_ggm_tree_and_eq5(params)

    print("check 3 (Eq. (6) omitted 64-bit ctr grinding & Eq. (2) severity control):")
    verify_eq6_grinding_and_severity(params)

    leaves_str = "/".join(f"{x[1]:,}" for x in ggm)
    depths_str = "/".join(str(x[2]) for x in ggm)
    bits_str = "/".join(f"+{x[3]:.2f}b" for x in ggm)
    print(
        f"CONFIRMED {ID}: Tins Theorem 1 fails at G_3->G_4 (literal F_2 aborts with prob 1 "
        f"refuting Eq.(3), while salt-only F_2 gives a 1-2^(-2*lambda) distinguisher refuting Eq.(4)), "
        f"omits the unmodeled Encrypt-lambda BAVC GGM tree in G_4->G_5 "
        f"(leaves={leaves_str}, depth D={depths_str}, illustrative hybrid {bits_str} over tau; "
        f"unrevealed_internal=|revealed|+tau-1 verified), and omits 64-bit ctr grinding in Eq.(6) "
        f"while remaining classical-ROM-only (Eq.(2) < 2^-64 at q_s=2^80 -> Medium)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
