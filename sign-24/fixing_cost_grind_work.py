#!/usr/bin/env python3
"""Fixing-cost arithmetic for sign-24-8 (Sigurd regularity check at iota*tau = lambda).

Counts, for the Sigurd reference implementation:
  - the signature-size control: the serialized layout (spec Sec. 6.3.4,
    physical p. 32; sig_serialize_signature) with the variable number h_open
    of Merkle authentication hashes, against the "sample" sizes of Table 2
    (physical p. 30); h_open implied by each sample, and its expectation when
    the Q_VC opened slots are distinct and uniform (hash_to_rand_Open) and the
    authentication set is the minimal one (collect_required_merkle_nodes);
  - SM3 compressions of one alpha_mask hash (pseudohash-512 or -1024 over
    mh || alpha_poly || G, one-shot over the whole buffer as sig_hash_ctx_final
    does) and of the Delta expansion (pseudoXOF), with and without a 4-byte
    grinding counter;
  - the expected added hash calls when 3 zero bits are ground before Delta
    (2^3 expected attempts, 7 more than submitted), against a lower bound on
    the SM3 compressions of one signature: the Merkle trees and the expansion
    of H, which the reference signer recomputes on every call;
  - the bytes of a 4-byte counter, and as an alternative the signature bytes
    when tau grows by one (17 and 33), with the attack cost and Theorem 8.2's
    sum after each repair.

Nothing is measured and no part of the scheme is implemented.  Inputs:
  Reference_Implementation/Sigurd-{128,256,512}/sig_core.h enum values;
  sig_core.c: sig_hash_bytes (:96-101), derive_xof_bytes (:384-408),
    random_H / sig_build_public_state_direct (:566-569), merkle (:818-866),
    collect_required_merkle_nodes (:873-), hash_to_rand_Mask (:1736 / :1735),
    hash_to_rand_Open (:1747), Prover mask step (256: :1851-1856),
    Verifier mask step (256: :1927-1932);
  auxfunc.c (identical in the three sets): sm3_bit, hmac, pseudohash_512,
    pseudohash_1024, pseudoXOF.

Run: python3 -B sign-24/fixing_cost_grind_work.py
"""

from math import lgamma, exp, log2

W = 3            # ground bits: ceil(log2(B + 1)) with B = 6
CTR = 4          # counter bytes (LE32, the width of the h_open field)
IOTA = 16

# name: lambda, tau = RAW_POLY_LEN, t_Sigma, M, N' , N, total_groups,
#       Merkle leaves per tree, Q_VC = opennum, digest bytes, hash kind,
#       embded_num, seed bytes, Table 2 sample signature bytes
SETS = {
    "128": dict(lam=128, tau=10, ts=10, m=1302, np=392, n=1568, g=2,
                leaves=1024, q=160, d=32, hash="sm3", emb=576, seed=40,
                sample=25108),
    "256": dict(lam=256, tau=16, ts=16, m=2748, np=651, n=5208, g=6,
                leaves=1024, q=171, d=64, hash="ph512", emb=1184, seed=64,
                sample=74756),
    "512": dict(lam=512, tau=32, ts=32, m=5676, np=1239, n=19824, g=8,
                leaves=4096, q=256, d=128, hash="ph1024", emb=2456, seed=128,
                sample=282692),
}


def c_sm3(nbytes):
    """SM3 compressions of sm3_bit over nbytes (one final block if <= 447 bits remain)."""
    return (8 * nbytes + 65 + 511) // 512


def c_hmac(nbytes):
    """hmac(): SM3(K1 || msg) and SM3(K2 || H1), K1 and K2 of 64 bytes."""
    return c_sm3(64 + nbytes) + c_sm3(64 + 32)


def c_hash(kind, nbytes):
    """SM3 compressions of one sig_hash_bytes call."""
    if kind == "sm3":
        return c_sm3(nbytes)
    if kind == "ph512":      # k1 = HMAC(02 00 || msg), h1 = SM3(msg || 02 00), h2 = SM3(k1 || h1)
        return c_hmac(nbytes + 2) + c_sm3(nbytes + 2) + c_sm3(64)
    if kind == "ph1024":     # as ph512, then k2..k4 = HMAC(h_i), h3 = SM3(h2||k2), h4 = SM3(k3||h3||k4)
        return (c_hmac(nbytes + 2) + c_sm3(nbytes + 2) + c_sm3(64)
                + 3 * c_hmac(32) + c_sm3(64) + c_sm3(96))
    raise ValueError(kind)


def c_xof(out_bits, nbytes):
    """pseudoXOF: one SM3 call over msg || ct per 256 output bits."""
    return ((out_bits + 255) // 256) * c_sm3(nbytes + 4)


def node_ranges(leaves):
    """Leaf ranges of the Merkle nodes 0 .. 2L-3 (children of j: 2j+2, 2j+3)."""
    rng = {}
    # virtual root -1 covers [0, L); its children are 0 and 1
    stack = [(-1, 0, leaves)]
    while stack:
        j, lo, hi = stack.pop()
        if j >= 0:
            rng[j] = (lo, hi)
        if hi - lo > 1:
            mid = (lo + hi) // 2
            stack.append((2 * j + 2, lo, mid))
            stack.append((2 * j + 3, mid, hi))
    return rng


def expected_hopen(p):
    """E[h_open]: a node is sent iff its subtree has no opened leaf and its
    sibling's has one; opened slots are q distinct uniform of N = g*G."""
    total, q, g, L = p["n"], p["q"], p["g"], p["leaves"]
    G = total // g
    cache = {}

    def none_opened(x):      # C(N - x, q) / C(N, q)
        if x not in cache:
            cache[x] = 0.0 if total - x < q else exp(
                lgamma(total - x + 1) - lgamma(total - x - q + 1)
                - lgamma(total + 1) + lgamma(total - q + 1))
        return cache[x]

    rng = node_ranges(L)

    def real(j):
        lo, hi = rng[j]
        return max(0, min(hi, G) - lo)

    per_tree = 0.0
    for parent in range(-1, L - 2):
        a, b = 2 * parent + 2, 2 * parent + 3
        ra, rb = real(a), real(b)
        both = none_opened(ra + rb)
        per_tree += (none_opened(ra) - both) + (none_opened(rb) - both)
    return g * per_tree


def merkle_calls(p):
    """Hash calls of merkle(): real leaves, live internal nodes, roots."""
    L, g = p["leaves"], p["g"]
    G = p["n"] // g
    rng = node_ranges(L)
    live_internal = sum(1 for j in range(L - 2) if rng[j][0] < G)
    return g * G, g * live_internal, g


def fixed_bytes(p, tau=None):
    tau = p["tau"] if tau is None else tau
    P = 2 * tau
    return (p["g"] * p["d"] + 2 * P + 2 * p["ts"] * P + 6 * P
            + p["np"] * P + 4 + p["q"] * P)


def main():
    print("Signature-size control (Table 2, physical p. 30)")
    for name, p in SETS.items():
        fx = fixed_bytes(p)
        rest = p["sample"] - fx
        eh = expected_hopen(p)
        print(f"  Sigurd-{name}: fixed part {fx} bytes; sample {p['sample']} "
              f"-> h_open = {rest} / {p['d']} = {rest / p['d']:g}; "
              f"E[h_open] = {eh:.1f}, expected size {fx + eh * p['d']:.0f} "
              f"({100 * (fx + eh * p['d']) / p['sample'] - 100:+.2f}% "
              f"against the sample)")

    for name in ("256", "512"):
        p = SETS[name]
        lam, tau, kind = p["lam"], p["tau"], p["hash"]
        P = 2 * tau
        inp = 2 * p["d"] + 6 * P            # mh || alpha_poly || G_0..G_5
        h0 = c_hash(kind, inp)
        h1 = c_hash(kind, inp + CTR)
        label = len(f"SIG{name}:mask")
        x = c_xof(16 * tau, label + p["d"])
        extra = 2 ** W - 1
        print(f"\nSigurd-{name} (iota*tau = {IOTA * tau}, lambda = {lam})")
        print(f"  alpha_mask input {inp} bytes ({p['d']} + {p['d']} + 6 x {P}); "
              f"{kind}: {h0} SM3 compressions, {h1} with a {CTR}-byte counter "
              f"({inp + CTR} bytes); Delta XOF {x} "
              f"({label} + {p['d']} + 4 bytes, {16 * tau} bits)")
        add_h = extra * h1 + (h1 - h0)
        add_hx = extra * (h1 + x) + (h1 - h0)
        print(f"  grinding {W} bits: {2 ** W} expected attempts, {extra} added; "
              f"signing adds {add_h} compressions (hash only) or {add_hx} "
              f"(hash and XOF per attempt); verification adds {h1 - h0}")
        leaf, inner, roots = merkle_calls(p)
        c_leaf = c_hash(kind, 2 * P)
        c_node = c_hash(kind, 2 * p["d"])
        merk = leaf * c_leaf + (inner + roots) * c_node
        hbits = p["emb"] * p["m"]
        hx = c_xof(hbits, len(f"SIG{name}:H") + p["seed"])
        base = merk + hx
        print(f"  signing, lower bound: Merkle {leaf} leaves x {c_leaf} + "
              f"{inner + roots} nodes x {c_node} = {merk}; H expansion "
              f"{(hbits + 255) // 256} XOF blocks = {hx}; total {base}")
        print(f"  added share: {100 * add_h / base:.3f}% (hash only), "
              f"{100 * add_hx / base:.3f}% (with XOF)")
        print(f"  signature +{CTR} bytes: {100 * CTR / p['sample']:.4f}% of the "
              f"Table 2 sample")
        # attack cost after each repair, in hash calls, and Theorem 8.2 sums
        F = IOTA * tau
        eps_s = 2.0 ** -(IOTA * p["ts"]) + 2.0 ** -F
        print(f"  attack: 2^{F - log2(6):.2f} trials submitted; "
              f"2^{F + W - log2(6):.2f} hash calls with grinding; "
              f"2^{IOTA * (tau + 1) - log2(6):.2f} trials with tau = {tau + 1}")
        # eps_Sigma's 2^-iota*tau term rests on the same Delta (Algorithm 5.3,
        # check (b)); "both ground" applies the 2^-W to it as well.
        both = 8 * 2.0 ** -(F + W) + 2.0 ** -(IOTA * p["ts"])
        print(f"  Theorem 8.2 eps_reg + eps_Sigma: submitted "
              f"2^{log2(7 * 2.0 ** -F + eps_s):.2f}; grinding "
              f"2^{log2(7 * 2.0 ** -(F + W) + eps_s):.2f} "
              f"(2^{log2(both):.2f} with both Delta terms ground); "
              f"tau = {tau + 1} "
              f"2^{log2(7 * 2.0 ** -(F + IOTA) + 2.0 ** -(IOTA * p['ts']) + 2.0 ** -(F + IOTA)):.4f}; "
              f"the 2^-iota*t_Sigma term alone is 2^-{IOTA * p['ts']}")
        fx1 = fixed_bytes(p, tau + 1)
        dfx = fx1 - fixed_bytes(p)
        print(f"  alternative tau = {tau + 1}: signature +{dfx} bytes "
              f"({100 * dfx / p['sample']:.2f}%); per-lane work x{(tau + 1) / tau:.4f}, "
              f"schoolbook extension products x{((tau + 1) / tau) ** 2:.4f}; "
              f"Merkle leaf hash {c_hash(kind, 2 * P)} -> "
              f"{c_hash(kind, 2 * (P + 2))} compressions")


if __name__ == "__main__":
    main()
