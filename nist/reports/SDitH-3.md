# SDitH-3 — Informational: Unhedged signing coins expose the witness under two-signature nonce reuse or single-signature duplicated-half/partial RNG faults

Severity: Informational
Status: Confirmed
Layer: Design
Affected: All 12 parameter sets under signing root-seed and retained-salt reuse or single-signature root-seed exposure
Discovery: Non-trivial
Exploitation: End-to-end key reconstruction and fresh-message forgery from two repeated-RNG signatures or one duplicated-half/partial-RNG signature
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Freeman Slaughter, with AI assistance (single-signature duplicated-half/partial root-seed failure analysis)
Date: 2026-10-18

SDitH signing draws `salt` and `rseed` directly from a single `2 * lambda_bytes`
randomness buffer — copying `global_salt = entropy[0..lambda_bytes)` and
`root_seed = entropy[lambda_bytes..2*lambda_bytes)` at
`src/sdith_signature.c:349-350`
— without a KDF or hedging step combining `(sk, msg, fresh_randomness)`, and
publishes the masked witness `circuit_in_pub = wit XOR u` at
`src/piop_circuit.c:24`.
This unhedged design exposes the full signing witness under two distinct
external-RNG failure modes:

1. **Two-signature signing-entropy reuse:** If two signatures on different
   messages reuse `root_seed` and the salt bits that Algorithm 5's `TweakSalt`
   retains (at Category I, `TweakSalt` clears 24 low bits and overwrites 1 or 2
   high domain bits, so equality of the remaining 103 or 102 salt bits suffices;
   an exact RNG repeat meets this trivially), both signatures share the same GGM
   trees, VOLE masks, and public witness corrections `circuit_in_pub` while
   their distinct Fiat–Shamir challenges normally hide different leaves. For any
   repetition with distinct hidden leaves, the union of the two openings reveals
   all `N` leaves of that repetition, reconstructing its VOLE mask and exposing
   `wit = circuit_in_pub XOR u`.
2. **Single-signature per-call duplicated-half or partial second-half RNG
   fault:** Because `entropy` is sliced directly in half with no mixing between
   halves or with `sk`, an RNG malfunction within one signing call that makes
   the second `lambda_bytes` half predictable from public data — a per-call
   duplicated half (`root_seed == global_salt`, e.g. a buffer-fill routine
   that copies one `lambda_bytes` block twice while still drawing a new block
   on each call) or a partial fill leaving the second half all-zero (cf.
   [SDitH-12](/nist/reports/SDitH-12.html)) — exposes `wit` from **a single signature**. This
   is narrower than a continuous `lambda_bytes`-periodic RNG stream: such a
   stream would also repeat `global_salt` on later signing calls, which is the
   two-signature case 1 rather than a fresh-salt single-signature case. Testing `root_seed_cand = global_salt`
   (or `0^lambda`) against the signature's public BAVC commitments immediately
   identifies the GGM root seed, expands repetition 0's VOLE vector `u` from
   `(global_salt, root_seed_cand)`, and recovers `wit = circuit_in_pub XOR u`.

Because the remaining secret-key prefix is the public key (`pk_seed || y`), the
recovered `wit` reconstructs a complete working signing key `pk || wit` in both
modes.

The retained runtime witness exercises both failure modes on the `cat1_fast`
reference library: (a) resetting the submitted 48-byte harness DRBG before two
signing calls on distinct messages and recovering `wit` from the two public
openings alone, and (b) signing one message under a duplicated-half
(`root_seed == global_salt`) `32`-byte entropy buffer and recovering `wit` from
that single public signature alone; it also signs one message with an
all-zero second half and recovers `wit` from that signature with candidate
`root_seed = 0^lambda`. The script verifies the emitted signatures, confirms
exact witness recovery, and signs fresh messages with the reconstructed keys; distinct-DRBG-seed and independent-halves controls
do not recover the witness:

```sh
python3 SDitH/reproduce_sdith_3.py
```

Both modes lie outside EUF-CMA because an attacker cannot normally reset,
truncate, or duplicate halves of the signer's external RNG output; they model a
stuck/forked RNG, VM snapshot restore, or per-call duplicated/partial RNG
buffer fault across all 12 parameter sets. Because NIST Call for Proposals §4.B.4 (physical p. 18) treats
resilience to RNG malfunction and nonce reuse as desirable rather than mandatory
and SDitH makes no hedged-signing claim, the finding remains rated
**Informational**. Deriving `(salt, root_seed)` via a KDF or XOF over
`H(sk, msg, fresh_randomness)` with distinct domain separation for `salt` and
`root_seed` mitigates both cross-signature RNG repetition and single-call
duplicated-half/partial `root_seed` failures.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-3
```
