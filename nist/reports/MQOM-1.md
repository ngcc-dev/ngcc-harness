# MQOM-1 — Medium: portable table Rijndael exposes secret-dependent cache addresses with a measured primitive timing channel

**Severity:** Medium
**Status:** Confirmed
**Layer:** Side-channel
**Affected:** On-Ramp Round 3 portable `RIJNDAEL_TABLE` backend; all 18 parameter sets on non-constant-time table hardware (microbenchmark measured on `mqom3_cat1_gf16_fast_ct`)
**Discovery:** Trivial
**Exploitation:** Measured sub-cycle primitive microbenchmark timing shift in RIJNDAEL_TABLE enc_encrypt_x2_x2 vs RIJNDAEL_BITSLICE (significant after 5% outlier crop); end-to-end signing unmeasured and no key recovery
**Remediation:** Local
**Credit:** Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; measured RIJNDAEL_TABLE microbenchmark timing channel by Bhabani Sankar Das (@007bsd), with AI assistance
**Date:** 2026-12-16

Upgraded from `Low` to `Medium` on 2026-12-16 under the measured-channel row of
the constant-time ladder after replicating a controlled primitive timing
channel on `RIJNDAEL_TABLE` that disappears under `RIJNDAEL_BITSLICE`.

## Affected code and observation model

The finding covers the submitted `RIJNDAEL_TABLE` backend for all 18 MQOM
parameter directories when it runs on a machine whose table lookups are not
constant time. The public harness's reference-library Makefile selects this backend
with `-DRIJNDAEL_TABLE` for practical KAT runtime. An attacker must observe a
fine-grained local cache or memory-access trace during signing (key generation
runs Rijndael only on public seeds). The report does not claim a remote timing attack.

In the representative category-1 source,
`seed_commit_impl.h` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/blc/seed_commit_impl.h#L101`)
passes the secret tree seed as both plaintexts to `sc_encrypt_x2_x2` at line
105. `rijndael_table.c` (`MQOM/submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/rijndael/rijndael_table.c#L471`)
indexes `Te0` through `Te3` with cipher-state bytes at lines 475–493 and the
S-box with state bytes at lines 498–519. Those addresses therefore depend on
the secret seed even though MQOM's cipher keys are public tweaked salts. The
same files are byte-identical across all 18 submitted reference directories.

The specification explicitly characterizes the table implementation as
constant time only on platforms with constant-time table lookup, giving a
cacheless Cortex-M4 with tables in SRAM as an example (specification §3.4.3,
physical p. 55). It also supplies a constant-time bitsliced backend. Accordingly,
this is a documented limitation of one implementation choice, rather than an
MQOM design break or a contradiction of a general constant-time claim.

## Measured primitive timing channel

On cacheful x86-64 hardware, the secret-indexed table lookups produce a
replicated timing difference in a pinned-core `rdtsc`/`lfence` microbenchmark
calling `enc_encrypt_x2_x2(&ctx, seed, seed, out0, out1)` on
`mqom3_cat1_gf16_fast_ct` (matching the `SeedCommit_F` call shape with a
fixed public key schedule, branch-free class selection, and Welch's t-test
after a pooled top-5% outlier crop):

- **Intel Xeon E3-1505M v6 (Kaby Lake, GCC 15.2 `-O2`, `N = 2,000,000`):**
  With a 64 KiB L1 eviction sweep before each call (`evict=1`), `RIJNDAEL_TABLE`
  fixed-vs-random secret seeds showed replicated sub-cycle shifts of `0.1–0.6`
  cycles on a `~342`-cycle call (`t_crop95 = -124.91` on `0x1A01` and `-37.28`
  on `0x1A02`; uncropped `|t_raw| <= 1.48`). Hot-loop runs (`evict=0`) also
  fired (`t_crop95 = -96.40` and `-62.30`, `~0.4`-cycle shift; `|t_raw| <= 1.12`).
  In the same harness, the submitted bitsliced backend `RIJNDAEL_BITSLICE`
  (`t_crop95 = -0.65`) and the `RIJNDAEL_TABLE` A/A control (`t_crop95 = -0.53`)
  stayed null (`|t| <= 1.3`), while the positive control (`K = 8`) fired at
  `t_crop95 = -871.83`.
- **AMD EPYC-Milan (GCC 15.2 `-O2`, `N = 1,000,000`, `evict=1`):** The fast
  repository reproducer replicates `|t_crop95| > 9` on both `RIJNDAEL_TABLE`
  fixed-vs-random runs (e.g., `t_crop95 = +13.58` / `-52.18` on `0x1A01` and
  `-16.30` / `-41.05` on `0x1A02`; sub-cycle to ~1-cycle shifts on
  `~322–360`-cycle calls; uncropped `|t_raw| <= 0.96`), while
  `RIJNDAEL_BITSLICE` (`|t_crop95| <= 1.54`) and `RIJNDAEL_TABLE` A/A
  (`|t_crop95| <= 1.62`) stay null and the positive control (`K = 8`) fires
  (`t_crop95 ≈ -300`). Both backends produce identical ciphertexts on the
  built-in KAT vector.

## Impact and classification

Source review and dynamic taint analysis prove secret-dependent memory
addresses on ordinary cacheful systems, and the primitive microbenchmark
confirms a replicated execution-time channel in `RIJNDAEL_TABLE` that
disappears under `RIJNDAEL_BITSLICE`. Under the constant-time severity ladder,
a replicated, controlled measured timing channel without recovery places
**MQOM-1 at Medium**.

This is the **narrowest Medium case** in the study, and its limits are
explicitly recorded:

1. **Sub-cycle, trimmed-only effect:** The mean shift is sub-cycle to ~1 cycle
   (`~0.1–0.3%` of a `~322–342`-cycle two-block call) and reaches statistical
   significance only after pooled top-5% outlier trimming (`|t_raw| <= 2.1` on
   all `evict=1` runs).
2. **Primitive microbenchmark only:** End-to-end `crypto_sign` was not timed
   (public grinding-loop iteration variance confounds raw full-signing timing),
   and no cache-state trace (Prime+Probe / Flush+Reload), GGM seed inference,
   or signing-key recovery is shown.
3. **Documented optional backend with local replacement:** Specification
   §3.4.3 (physical p. 55) already discloses that `RIJNDAEL_TABLE` is constant
   time only on platforms with constant-time table lookups (such as a cacheless
   Cortex-M4), while supplying the constant-time bitsliced `rijndael_ct64.c`
   (`RIJNDAEL_BITSLICE`, measuring `|t| <= 1.3` on Kaby Lake and `< 1.6` on
   EPYC-Milan) and native hardware-AES backends as a local replacement.

This finding is independent of KAT correctness. The `ct` suffix in MQOM
parameter names identifies the correlated-tree protocol variant; it is not a
constant-time implementation claim.

## Reproduction

From the public harness root:

```sh
python3 MQOM/reproduce_mqom_1.py --output MQOM/results/MQOM-1.json
```

The witness first checks the pinned `rijndael_table.c` hash across all 18
reference parameter directories, the secret-seed call path, the secret-indexed
round expressions, the harness backend selection, and the presence of the
submitted bitsliced `rijndael_ct64.c` alternative. On x86-64 Linux with `gcc`,
it then builds `RIJNDAEL_TABLE` and `RIJNDAEL_BITSLICE` microbenchmark drivers
for `mqom3_cat1_gf16_fast_ct` in a temporary directory, checks functional
output equivalence, and runs `N = 1,000,000` pinned-core `evict=1` trials for
two `RIJNDAEL_TABLE` fixed-vs-random seeds (`0x1A01`, `0x1A02`), a
`RIJNDAEL_BITSLICE` negative control (`0x1A03`), a `RIJNDAEL_TABLE` A/A
control (`0x1A04`), and a `RIJNDAEL_TABLE` positive control (`0x1A05`,
`K = 8`). No candidate source is modified.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MQOM-1
```
