# SDitH-8 — Informational: Unmasked witness embedding and quotient-syndrome decoding enable single-trace power witness recovery

Severity: Informational
Status: Confirmed
Layer: Side-channel
Affected: On-Ramp Round 3 Reference_Implementation and Optimized_Implementation signing across all 24 directories (byte-identical prover_cst_vole_packed_secret_input_ct_ref in src/piop_circuit.c:10-41; Category I physically measured on an isolated Cortex-M4 loop, Categories III and V analyzed algebraically)
Discovery: Non-trivial
Exploitation: Published single-trace profiled Cortex-M4 power attack on the isolated witness-embedding loop (100/100 witnesses at -Os with 4,000 profiling traces, 91/100 at -O3 with 16,000 profiling traces); local reproduction verifies the 24-directory unmasked C target and runs the quotient-syndrome meet-in-the-middle decoder to recover 616-bit cat1_fast witnesses from noisy mux-digit rankings and forge fresh signatures
Remediation: Moderate
Credit: Profiled power attack and quotient-syndrome decoder by Jaeyeon Lee, Jaeho Jeon, and Young-Sik Kim (ePrint 2026/2760); Round-3 24-directory source verification and local quotient-syndrome recovery and forgery reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

## Target operation in the Round-3 C package

Across all 12 `Reference_Implementation` and all 12 `Optimized_Implementation`
directories in the pinned On-Ramp Round 3 package, `src/piop_circuit.c` is
byte-identical (SHA-256
`7c3ede763f8556b7c9eedb1ea7908867945227a1fb1c2ad1a00c61468009c729`). During
every signature, `sdith_signature.c:403-409` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L403`)
calls `prover_cst_vole_packed_secret_input_ct_ref` directly on the long-term
serialized witness `sk.skey_encoded_solution`; `Optimized_Implementation` has
no `piop_circuit_avx2.c` and no AVX2 dispatch override for this routine.

Inside `piop_circuit.c:35-40` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/piop_circuit.c#L35`),
after `memset(out_f, 0, 2 * num_inputs * lambda_bytes)`, the prover embeds each
serialized witness bit in the clear as the constant term of its degree-1 VOLE
polynomial `P_i(X) = wit_i + v_i X`:

```c
for (uint64_t i = 0; i < num_inputs; i++) {
  uint8_t* const fi = f + i * 2 * lambda_bytes;
  fi[0] = (inval[i >> 3] >> (i & 7)) & 1;
  vole_params->flambda_set(fi + lambda_bytes, rvp_v + i * lambda_bytes);
}
```

Although this loop has public control flow and public memory addresses — so it
is digitally constant-time and distinct from the portable AES/Rijndael table
lookups and `div_rem_u32_ct_ref` branch in [SDitH-1](/nist/reports/SDitH-1.html) and
[SDitH-4](/nist/reports/SDitH-4.html) (which are eliminated by the AVX2 backend) — it processes
every bit of the fixed long-term witness `wit` sequentially and unmasked on
every signing call (`616` bits at Category I, `876` bits at Category III, and
`1,144` bits at Category V). Because `sdith_sign` derives signatures solely
from `(pkey_seed, pkey_y, skey_encoded_solution)` and fresh signing entropy,
recovering `wit` is equivalent to full secret-key recovery.

## Quotient-syndrome decoder

Lee, Jeon, and Kim (*"Structure-Aided Side-Channel Witness Recovery on SDitH"*,
[ePrint 2026/2760](https://eprint.iacr.org/2026/2760)) show that noisy power
classifications of the mixed-radix mux digits (`mu = (4, 4, 4, 3)` at Category
I, encoding each block position `s_i in {0, ..., 184}` into `3 + 3 + 3 + 2 = 11`
witness bits across `w = 56` regular blocks) can be combined with the public
RSD parity-check equation `H x = y` (`n = 10,360`, `R = n - k = 432`) even when
several true block positions fall outside small per-block candidate lists:

1. **Top-`K` affine correction system (§4).** Scoring reachable positions
   `s in [m]` by `L_i(s) = sum_{j=1}^4 log p_hat_{i,j}(a_j(s))` yields ranked
   lists. Retaining the Top-`K` (`K = 8`) candidates `C_i = (s_i^(1), ..., s_i^(8))`
   per block defines a reference position `s_hat_i = s_i^(1)`, residual
   `b = y xor (xor_{i=0}^{w-1} h_{i, s_hat_i})`, and `432 x 392` binary
   difference matrix `D` with columns `delta_{i,j} = h_{i, s_hat_i} xor h_{i, s_i^(j)}`
   (`2 <= j <= 8`), leaving a margin of `g = R - 7w = 40` parity equations
   (`g_8 = 81` with `K_lin = 9` at Category III; `g_8 = 72` with `K_lin = 8` at
   Category V). (In the submitted C package,
   `rsd.c:69-90` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L69`)
   places the identity block on the left, `H = [I_R | H']`, and
   `rsd.c:269` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L269`)
   omits coordinate `0` of each one-hot mux digit; `ePrint 2026/2760` §2.2–2.3
   follows the specification prose `[H' | I_R]` and omitted last coordinate,
   while its Table 2 records the C code's `H = [I_R | H']`.)
2. **Left-kernel projection and meet-in-the-middle matching (`Algorithm 1`, §5.2–5.3).**
   Gaussian elimination on `[D | I_R]` produces an `eta x R` left-kernel basis
   `Q` (`Q D = 0`, `eta = R - rank(D) >= 40`) and stored row operations. Any
   covered block's true correction lies in `Col(D) = ker(Q)`, so the set of
   uncovered blocks `tau* = {(i, s*_i) : s*_i not in C_i}` satisfies
   `xor_{(i,s) in tau*} v_{i,s} = Q b` with `v_{i,s} = Q(h_{i, s_hat_i} xor h_{i,s})`.
   Projecting the deeper search set `L = {(i, s) : 8 < rank_i(s) <= K'}`
   (`K' = 48`, `|L| = 2,240`, `N_2 = 2,464,000` distinct-block pairs) and
   matching `T_{ceil(u/2)}` against `T_{floor(u/2)}` locates up to `u_max = 4`
   uncovered blocks without enumerating `binom(56, u)` block subsets. For each
   quotient-syndrome match `tau`, stored row operations yield a particular
   solution `z_tau` to `D z = b_tau`, and checking block validity
   (`wt(z_{G_i}) <= 1`, `z_{G_i} = 0` for `i in blk(tau)`) across `z_tau + ker(D)`
   (`nu <= nu_max = 12`) recovers all `616` witness bits in `< 0.5 s`.

## Published physical evidence and local reproduction

- **Published Cortex-M4 measurements ([ePrint 2026/2760](https://eprint.iacr.org/2026/2760), §6):**
  Lee, Jeon, and Kim profiled Category I on an STM32F405 ARM Cortex-M4
  (`7.3728 MHz`) using a ChipWhisperer Husky (`7.3728 MS/s`) and
  `arm-none-eabi-gcc 13.3.0` (`-Os` and `-O3`, `-fno-lto -fno-tree-vectorize`),
  training four mux-digit CNNs on disjoint profiling keys (`1` trace per
  profiling key) and testing on `100` held-out target keys:
  - **Single target trace (`M = 1`):** `Algorithm 1` (`K = 8, K' = 48, u_max = 4, nu_max = 12`)
    recovered **`100/100`** exact 616-bit witnesses under `-Os` with `T = 4,000`
    profiling traces (already `76/100` at `T = 50` and `94/100` at `T = 100`,
    mean Python decode time `261.1 ms`), and **`91/100`** under `-O3` with
    `T = 16,000` (mean decode time `387.0 ms`), whereas naive Top-1 selection
    recovered **`0/100`** across every evaluated `T` under both `-Os` and `-O3`.
  - **Multi-trace averaging (`M = 64`):** `Algorithm 1` recovered **`100/100`**
    witnesses for every evaluated profiling size `T >= 50` under both `-Os` and
    `-O3` (where naive Top-1 under `-O3` remained `<= 50/100` even at `M = 100`).
- **Local reproduction (`reproduce_sdith_8.py`):**
  1. Verifies byte-identical `src/piop_circuit.c`, `src/sdith_signature.c`, and
     `src/rsd.c` across all 24 `Reference_Implementation` and
     `Optimized_Implementation` directories and confirms the absence of any
     AVX2 `piop_circuit` replacement.
  2. Compiles unmodified `Reference_Implementation/cat1_fast` in a temporary
     directory, generates `8` independent `(pk, sk)` keypairs, and expands
     `H = [I_432 | H']` and `y` strictly from `pk`.
  3. Under simulated single-trace mux-digit posteriors calibrated to the
     paper's `-O3`/`-Os` single-trace accuracy (`0.614` mean block Top-1
     accuracy, `32..36` of `56` blocks at Top-1, and `1..3` uncovered blocks in
     ranks `9..19`), naive Top-1 recovers `0/8` keys and Top-8 affine-only
     decoding (`u = 0`) recovers `0/8` keys, whereas our pure-Python
     `Algorithm 1` verifies `Q D = 0` and recovers all `616` serialized witness
     bits on **`8/8`** keys (`89.1 ms` mean decode time, exercising meet-in-the-middle
     stages up to `u = 3`).
  4. Assembles `forged_sk = pkey_seed || pkey_y || recovered_wit` from
     `(pk, recovered_wit)` alone and signs fresh messages via unmodified
     `crypto_sign`: unmodified `crypto_sign_open` accepts **`8/8`** (`rc == 0`),
     while rejecting **`8/8`** 1-block-perturbed witnesses and **`8/8`**
     1-bit-flipped messages (`rc != 0`).

## Experimental limits and classification

Informational / Confirmed / Side-channel. Under the project's
[classification policy](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/classification.md) for non-timing physical
side channels, power-analysis attacks against submitted reference or unmasked
software implementations that include no physical masking countermeasures and
make no power-analysis resistance claim are rated **Informational** (even when
the published power recovery and algebraic decoder are verified end to end).
Only submitted code that explicitly claims resistance beyond digital timing
side-channel resistance is graded against those physical claims. Three scope
boundaries also apply:

1. **Isolated MCU loop:** Bit-packed `H'` at Category I occupies `~524 KiB`,
   exceeding the STM32F405's `192 KiB` SRAM. The published physical experiment
   therefore executed the GPIO-triggered witness-embedding loop in isolation on
   the Cortex-M4 (using 32-bit loop indices and 32-bit word copies for
   `flambda_set`) on packed witnesses and fresh `rvp_v` inputs transferred from
   host v3.0 signing runs, rather than executing full on-chip `crypto_sign`.
2. **Categories III and V:** Physical power traces were collected only for
   Category I; Categories III and V share the identical unmasked C loop and
   have algebraic margins `g_8 = 81` (`K_lin = 9`, `K_uniq(40) = 188`) and
   `g_8 = 72` (`K_lin = 8`, `K_uniq(40) = 158`), respectively, in Theorem 1–4
   of [ePrint 2026/2760](https://eprint.iacr.org/2026/2760), but were not
   measured on hardware.
3. **Local witness boundary:** `reproduce_sdith_8.py` exercises the real
   unmodified `cat1_fast` C library and `Algorithm 1` decoder on simulated
   noisy mux-digit posteriors; it does not collect hardware power traces.

## Remediation

Apply fresh per-signature Boolean masking `wit = wit^(0) xor wit^(1)` to the
serialized witness during signing and keep the shares separated across witness
embedding (`prover_cst_vole_packed_secret_input_ct_ref`), the `circuit_in_pub`
correction `Delta_wit = wit xor r_wit` (preventing joint leakage of `r_wit` or
intermediate accumulators with `Delta_wit`), and all subsequent
witness-dependent PIOP mux-gate evaluations (§7 of
[ePrint 2026/2760](https://eprint.iacr.org/2026/2760)). Shuffling bit/block
processing order or packing multiple witness bits per word complicates trace
alignment but leaves the public syndrome constraint intact and should only be
used in addition to masking.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_8.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-8
```
