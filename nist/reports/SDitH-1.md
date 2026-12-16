# SDitH-1 — Medium: portable reference backend has secret-dependent tables and a measured division-branch timing channel

**Severity:** Medium
**Status:** Confirmed
**Layer:** Side-channel
**Affected:** On-Ramp Round 3 portable reference key generation and signing; all 12 parameter sets, including repository KAT builds
**Discovery:** Trivial
**Exploitation:** Measured fixed-vs-random timing channel at rsd.c:63 (sampling quotient bits) in shipped CMake Release key generation; AES T-table path unmeasured at this resolution; no witness map or key recovery
**Remediation:** Local
**Credit:** Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; measured rsd.c:63 timing channel by Bhabani Sankar Das (@007bsd), with AI assistance
**Date:** 2026-12-16

## Affected operations

The public harness deliberately builds the portable submitted reference backend
with `ONLY_REF_IMPLEMENTATION` for all 12 libraries. Secret-dependent traces
occur in both key generation and signing.

During key generation, `sdith_prng.c:1002-1024` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_prng.c#L1002`)
uses the secret-key seed directly as the AES-128 or Rijndael-256 key for the
key-generation PRG. At Category 1, the reference cipher's
`aes_ansi_littleendian_ref.c:338-385` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/lib/aes/aes_ansi_littleendian_ref.c#L338`)
indexes `Te0` through `Te3` with cipher state and also uses `Te4` during the
key schedule. At Categories 3 and 5, the reference Rijndael-256 cipher indexes
its byte S-box with secret state at `lib/aes/rijndael256.c:69` and with key
bytes in the key schedule at `lib/aes/rijndael256.c:140-145`. Those memory
addresses therefore depend on the secret seed on a cacheful machine.

Witness positions are derived from the same secret PRG in
`rsd.c:46-64` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/rsd.c#L46`).
The accepted 32-bit draw is passed at `rsd.c:63` to
`div_rem_u32_ct_ref` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/ct_utils.c#L27`),
whose fixed 32-round loop branches on the secret partial remainder at lines
33–36. In shipped CMake `Release` builds (`-O3 -g3 -Wall -Werror -DNDEBUG`,
`-DONLY_REF_IMPLEMENTATION`), `objdump` confirms a secret `cmp` + conditional
`jb` under both GCC 15.2 (one `cmp`/`jb` in the loop) and Clang 21.1 (two
`cmp`/`jb` pairs in the 2x-unrolled loop). A second call site in
`rsd_encode_solution_ref` at `rsd.c:264` passes the witness positions
themselves to `div_rem_u32_ct_ref`; its isolated timing channel and emulated
branch-trace witness recovery are recorded separately as [SDitH-4](/nist/reports/SDitH-4.html).

Signing reaches the same reference table cipher with ephemeral secret state.
`sdith_signature.c:348-358` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c#L348`)
copies fresh entropy into the secret GGM root seed and invokes the prover tree
expansion. The expansion derives every internal node and leaf, then schedules
each leaf seed as an AES/Rijndael key
(`vole_expansion.c:146-218` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/vole_expansion.c#L146`),
`sdith_prng.c:19-70` (`SDitH/submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_prng.c#L19`)).
The reference key schedule and encryption therefore expose table addresses
derived from secret GGM seeds on every signature. In particular, recovering a
hidden leaf seed would expose its VOLE mask; the public opening and witness
correction then give a route to the long-term witness. This report does not
demonstrate that cache-key recovery step.

All 12 reference directories have identical relevant source hashes. The
submitted optimized directories contain AES-instruction and AVX2 helper paths;
`ct_utils.c:7-14` itself warns that the readable C helpers are not hardened and
directs constant-time builds to the AVX function table.

## Measured timing channel (`rsd.c:63`)

Revised on 2026-12-16 following shipped-build fixed-vs-random timing
measurements isolating the `rsd.c:63` call site
([ngcc-harness#268](https://github.com/ngcc-dev/ngcc-harness/issues/268),
companion to [ngcc-harness#266](https://github.com/ngcc-dev/ngcc-harness/issues/266)):

- **Setup (`Reference_Implementation/cat1_fast`, shipped CMake `Release` with `-DBUILD_KATS=OFF`):**
  `crypto_sign_keypair(pk, sk)` is timed with `rdtsc`/`lfence` on a pinned
  x86-64 core using a driver-owned `randombytes` (`pk_seed` identical in both
  classes; class 0 = fixed `sk_seed`, class 1 = fresh random `sk_seed`,
  interleaved in random order; pooled 95th-percentile crop; Welch `t`-test,
  threshold `|t| > 4.5` in both replicate runs). Build `S63` switches
  `rsd.c:264` to a branch-free value-barrier helper so that only the `rsd.c:63`
  sampling reduction branches; `NC` makes `div_rem_u32_ct_ref` branch-free
  everywhere; `PC` adds an injected secret branch (`inj_work`) to `NC`.
- **Local reproduction on AMD EPYC-Milan (`gcc 15.2`, `N = 40,000` calls/run, seeds `0x4D31A001` / `0x4D31A002`):**
  - `S63` (only `rsd.c:63` branches): **`-9,468` / `-9,476` cycles**
    (`~10.7%`, `t_crop95 = -430.4` / `-452.8`).
  - `NC` (branch-free division helper, still running AES T-tables on `sk_seed`):
    `+6.6` / `+22.9` cycles (`t_crop95 = +0.32` / `+1.16`).
  - `PC` (`NC` + `inj_work(300)`): `-405.0` / `+370.6` cycles
    (`t_crop95 = -20.11` / `+18.51`).
- **External Kaby Lake measurements ([ngcc-harness#268](https://github.com/ngcc-dev/ngcc-harness/issues/268), Intel Xeon E3-1505M v6, `gcc 15.2` and `clang 21.1`, `N = 300,000` calls/run, 3 seeds):**
  - `S63` (only `rsd.c:63` branches): **`-9,570` to `-9,920` cycles**
    (`~9%`, `t_crop95 = -1,197.4 / -435.6 / -1,313.0`).
  - Shipped `T-gcc` / `T-clang` (both `rsd.c:63` and `rsd.c:264`): `-8,078` to
    `-11,138` cycles (`|t| = 79..1,256`).
  - `NC` (branch-free helper, still running AES T-tables on `sk_seed`):
    `-4` to `-8` cycles (`|t| <= 1.3`).
  - `PC` (`NC` + `inj_work(100)`): `|t| = 63.5..71.2`.
- **AES T-table path remains unmeasured at this resolution:** because `NC`
  continues to execute the reference AES-128 T-table key schedule and
  encryption on `sk_seed` yet shows no fixed-vs-random timing shift
  (`|t| <= 1.3` on Kaby Lake, `<= 1.16` on EPYC-Milan), the measured channel
  comes exclusively from the `div_rem_u32_ct_ref` branch at `rsd.c:63`; the
  cipher-table leakage remains source-level.

## Impact and limits

**Medium / Confirmed / Side-channel** (upgraded from `Low` on 2026-12-16 under
the measured-channel row of the constant-time ladder, "repeated secret leakage,
measured channel, or material rewrite; no recovery"):

- The measured timing channel at `rsd.c:63` leaks branch behavior on the
  **quotient bits** of each accepted 32-bit key-generation PRG draw (secret
  PRG output derived from `sk_seed`). The witness position itself is the
  remainder, which is essentially independent of the quotient on the accepted
  range. Accordingly, **no witness-recovery map or key recovery** follows from
  the `rsd.c:63` measurement alone (unlike the witness-determining call site
  `rsd.c:264` of the same helper, separately rated **Medium** in
  [SDitH-4](/nist/reports/SDitH-4.html)).
- The fixed-vs-random contrast measures repeated key generation on `cat1_fast`
  (all 12 parameter directories share byte-identical `ct_utils.c` and `rsd.c`).
  No cache trace was collected for the AES/Rijndael tables, and this report
  does not reconstruct witness positions or GGM seeds, recover a key, or forge
  a signature.
- The rejection loop at `rsd.c:57-63` also has a secret-derived iteration
  count, but each rejected PRG draw is discarded and independent of the
  accepted draw. No candidate-specific consequence from that rare count was
  identified; it is not the basis for a higher rating.

## Remediation

Local: replace the conditional branch in `div_rem_u32_ct_ref`
(`src/ct_utils.c:33-36`) with branch-free masking behind a compiler value
barrier (the verified `NC` control, shared with [SDitH-4](/nist/reports/SDitH-4.html)):

```c
uint64_t mask = -((((rem - (uint64_t)public_d) >> 63) ^ 1));  /* ~0 iff rem >= d */
__asm__("" : "+r"(mask));
rem -= (uint64_t)public_d & mask;
quo |= (uint32_t)(mask & 1) << i;
```

Switching to the submitted native AES-NI/AVX2 backend on supported x86-64
systems (or replacing the portable table ciphers with a bitsliced
implementation) additionally removes the secret-indexed AES/Rijndael table
lookups.

## Reproduction

```sh
python3 SDitH/reproduce_sdith_1.py
```

The Python witness checks all 12 exact reference source copies, long-term and
ephemeral secret flow into the table cipher, key-generation division at
`rsd.c:63`, harness backend selection, the supplied AVX2 helper alternative,
the shipped CMake `Release` disassembly of `div_rem_u32_ct_ref`, and the
two-seed fixed-vs-random timing measurement isolating `S63` against `NC` and
`PC` on x86-64 Linux. Default timing mode requires Linux single-CPU affinity
pinning (`os.sched_getaffinity`/`os.sched_setaffinity`) and exits `77` (`SKIP`)
if pinning is unavailable or fails rather than running unpinned. Pass
`--skip-timing` to run only the source checks on non-x86-64 hosts or
environments without CPU pinning.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SDitH-1
```
