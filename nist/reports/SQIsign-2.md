# SQIsign-2 — Medium: variable-time secret response arithmetic produces a measured per-signature signing timing channel

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference p324_3, p500_27, and p664_17 signing (measured on shipped ref Release GCC -O2 LTO build of p324_3)
Discovery: Moderate
Exploitation: Source-confirmed variable-time multiprecision arithmetic (ibz_invmod retains 211 conditional jumps after LTO) and measured per-signature secret-state timing variance in shipped Release signing (hundreds-fold variance ratio vs A/A); whole-call timing mixes ibz_invmod with rejection sampling and does not isolate the long-term key
Remediation: Moderate
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; measured signing timing channel by Bhabani Sankar Das (@007bsd), with AI assistance
Date: 2026-12-16

Upgraded from `Low` to `Medium` on 2026-12-16 under the measured-channel row of
the constant-time ladder after replicating a strong per-signature signing timing
channel on the shipped `Release` build.

## Source-level path

The reference signer passes a secret response norm directly to a multiprecision
modular inverse whose loop counts, branches, division shapes, and copy lengths
depend on those values. This is a concrete path from per-signature secret state
to the program's control-flow and memory trace in every submitted parameter set.

During response generation, `quat_response_element` derives `ideal_skchall`
from the secret ideal, challenge ideal, and randomized response work at
`sign.c:266` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L266`).
The signer passes `ideal_skchall.norm` to `ibz_invmod` at
`sign.c:331` (`SQIsign/submission/SQIsign/Reference_Implementation/src/signature/ref/lvlx/sign.c#L331`).
It also branches on GCD/sampling results at lines 276–313. A second inverse at
line 359 uses `deg_odd`; that value is the response degree `q_rsp` disclosed by
the signature representation (specification physical pp. 8 and 105), so it does
not support this secret-dependent trace. The source path rests on the first
inverse and the surrounding variable-time signing helpers.

`ibz_invmod` labels itself variable time and uses the secret operand to choose
initial ordering, trim limb lengths, control the outer Lehmer loop, select
Lehmer versus division steps, size temporary arrays/copies, and terminate at
`mp.c:2446` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/lvlx/mp.c#L2446`).
Representative secret-dependent sites include the comparison at line 2467,
length scans at lines 2479–2485 and 2549–2555, loop termination at lines
2488–2491, and the division/Lehmer choice at lines 2495–2508.

This is not an accidental contradiction in the documentation. The
[specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf), §8.5 (physical PDF page 111), states that the
supplied implementation is not constant time overall. The submitted
`README.md:100` (`SQIsign/submission/SQIsign/Reference_Implementation/README.md#L100`)
and
`ct-quaternion.supp:1` (`SQIsign/submission/SQIsign/Reference_Implementation/test/ct-quaternion.supp#L1`)
deliberately exclude the multiprecision, quaternion, and `id2iso` layers from
the general ctgrind result. Those disclosures correctly limit the implementation
claim; they do not remove the secret-dependent execution behavior from the
submitted signer.

## Measured signing timing channel

Building the unmodified submission with its shipped CMake `Release` flags
(`SQISIGN_BUILD_TYPE=ref`, `CMAKE_BUILD_TYPE=Release`, GCC 15.2 `-O2` with LTO)
for `p324_3` confirms both the surviving object-code branches and a large
execution-time dependence on per-signature secret randomness:

- **Surviving LTO branches:** `objdump -d` on the linked `p324_3` signing binary
  confirms that `sqisign_gen_ibz_invmod` survives LTO as a local function
  retaining **211 conditional jumps**.
- **Fixed-vs-random signing timing (fixed key and fixed 32-byte message):**
  Interleaving class 0 (fixed per-signature DRBG seed, so all class-0
  signatures are byte-identical) against class 1 (fresh per-signature DRBG seed,
  producing all distinct signatures) with fenced `rdtsc`/`lfence` on a pinned
  core and Welch's t-test after pooled top-5% cropping shows strong, repeatable
  timing dependence across hosts:
  - **AMD EPYC-Milan (GCC 15.2 `-O2` LTO):** full runs showed
    `t_crop95 = -18.17` (`t_raw = -14.54`) with **235x–355x** cropped
    (`~1000x` raw) class-1-to-class-0 variance ratios. The fast repository
    reproducer executes all four measurements strictly sequentially on one
    pinned CPU (`N = 150` × 2 seeds `0xA101` and `0x5E1F0002`, plus `N = 100`
    each for A/A and positive controls; ~27 s timing / ~32 s total): across two
    consecutive runs on pinned CPU 1, `0xA101` reproduced `t_crop95 = -10.23`
    and `-10.39` (`t_raw = -9.68, -9.94`, `104.09M`–`104.19M` vs
    `113.54M`–`113.68M` cycles, cropped variance ratio `171x` / `1595x`,
    95%-trimmed `1417x` / `5947x`) and `0x5E1F0002` reproduced
    `t_crop95 = +11.32` and `+13.58` (`t_raw = +6.18, +6.68`,
    `123.72M`–`123.94M` vs `113.37M`–`114.28M` cycles, cropped variance ratio
    `304x` / `230x`, 95%-trimmed `647x` / `7215x`), while the A/A negative
    control (`N = 100`, `0xC303`) stayed null (`t_crop95 = -2.02, +0.01`,
    symmetric cropped variance ratio `1.52x, 1.27x`, 95%-trimmed `1.40x, 1.14x`)
    and the calibrated ~2%-shift positive control (`N = 100`, `0xD505`) fired
    (`t_crop95 = -7.02, -5.84`).
  - **Intel Xeon E3-1505M v6 (Kaby Lake, `N = 2,000` per run, GCC 15.2):**
    two independent re-derived runs gave `t_crop95 = -17.68` (`0x5E1F0001`,
    `sd0 = 2.90M` vs `sd1 = 9.26M` cycles) and `t_crop95 = +55.32`
    (`0x5E1F0002`, `sd0 = 2.51M` vs `sd1 = 10.41M` cycles), alongside initial
    runs at `t_crop95 = -36.30` and `-6.89`, with a **10–17x** variance ratio
    in every fixed-vs-random run, while A/A controls stayed null
    (`|t_crop95| = 0.11, 0.76`) and positive controls fired
    (`t_crop95 = -14.79, -11.12`). A second Intel check (Core i5-8265U)
    reproduced the fixed-vs-random contrast at `t = -30.5`.
- **Sign-independent spread and public-feature control:** Because class 0 fixes
  one secret signing path, the sign of the mean difference depends on whether
  that single path falls below or above the random-class mean (e.g., `-10.39`
  on `0xA101` vs `+13.58` on `0x5E1F0002`); the sign-independent signature of
  the channel is the large variance ratio (`var1 / var0`) versus ~1.0–1.1x in
  A/A. Public signature features (both hints, bit lengths of the four
  basis-change matrix entries and challenge coefficient, and weight of
  `E_aux_A`) explain **`< 2%`** of class-1 timing variance (`R^2 = 0.009 / 0.013`,
  5-fold CV `R^2 < 0`, every single-feature `|corr| <= 0.07`), and the
  fixed-vs-random contrast survives regressing them out (`residual t = -22.2`
  and `+46.7`).

## Scope and limits

- **Disclosed non-constant-time status:** The specification (§8.5) and
  `README.md` explicitly disclose that the reference signer is not constant
  time overall and exclude `mp`, `quaternion`, and `id2iso` from ctgrind.
- **No single-site isolation:** Whole-call timing of `crypto_sign` does not
  separate `ibz_invmod` from secret-dependent rejection-sampling candidate
  counts in `commit`, `quat_response_element`, and
  `quat_random_ideal_O0_given_arbitrary_odd_norm`, or from other variable-time
  multiprecision and `id2iso` routines.
- **No long-term key channel or recovery shown:** A key-A-versus-key-B contrast
  with fresh signing randomness on Intel Core i5-8265U was null (`t = 0.88` and
  `0.80`). The measured timing channel is demonstrated on per-signature secret
  state rather than directly on the long-term secret key, and no key or secret
  recovery is attempted or claimed.
- **Parameter coverage:** Timing was measured on `p324_3`; `p500_27` and
  `p664_17` share the identical `sign.c` and `mp.c` sources.

## Reproduction

Run the combined source certificate, LTO disassembly check, and fast pinned-core
timing witness on x86-64 Linux with:

```sh
python3 SQIsign/reproduce_sqisign_2.py --output SQIsign/results/SQIsign-2.json
```

The script verifies the all-parameter harness inventory, the secret-to-inverse
call sites, the variable-time inverse implementation, the stated ctgrind
exclusions, and the Euclid trace control; it then builds `p324_3` with the
shipped CMake `ref` `Release` flags in a temporary directory, confirms via
`objdump -d` that `sqisign_gen_ibz_invmod` retains `>= 100` conditional jumps
(`211` under GCC 15.2), and executes strictly sequentially on one pinned CPU
(exiting `77`/`SKIP` if `os.sched_setaffinity` pinning cannot be established)
two fixed-vs-random signing runs (`N = 150` each) followed by A/A (`N = 100`)
and calibrated positive (`N = 100`) controls.

## Severity and remediation

The rating is **Medium** under the constant-time ladder because a replicated,
controlled timing channel on per-signature secret state is measured in the
shipped `Release` signing binary, without secret recovery.

The specific `ideal_skchall.norm` inverse can be closed by replacing
`ibz_invmod` with a fixed-bound constant-time inverse. The modulus `remain` is
a power of two, and the same submitted `mp.c` already contains the
fixed-iteration Newton–Hensel helper `ibz_invmod_2e`, used by `ibz_invmat`.
Exposing or adapting that helper for this call is a concrete starting point,
although its complete operand-level constant-time behavior and bounds still
require validation. Closing the full measured whole-call signing timing
variance additionally requires addressing the remaining variable-time secret
paths across the exempted multiprecision, quaternion, and `id2iso` layers
(including rejection-sampling visibility), followed by unsuppressed taint and
controlled timing tests on all three parameter sets; remediation remains
**Moderate**.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-2
```
