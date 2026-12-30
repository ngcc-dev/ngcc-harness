# MAYO-12 — Low: Public `const sk_t *esk` signing APIs cast away `const` and mutate `esk->p` in place on `TARGET_BIG_ENDIAN` builds

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All five C implementations across MAYO-1/2/3/5 on big-endian builds (public expanded-key signing APIs only)
Discovery: Moderate
Exploitation: Forced-TARGET_BIG_ENDIAN x86-64 witness on public ESK signing APIs: PROT_READ SIGSEGV and concurrent race corruption on const sk_t *esk; NIST crypto_sign unaffected, no key recovery
Remediation: Local
Credit: Freeman Slaughter, with AI assistance; independent verification, PROT_READ SIGSEGV and concurrent signing race/corruption witnesses, and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

Freeman Slaughter reported that `sign_signature_internal` across the submitted
MAYO C implementations casts away `const` on `const sk_t *sk` and byte-swaps
`sk->p` (`P1` and `P2_or_L`) in place under `#ifdef TARGET_BIG_ENDIAN`,
violating the `const sk_t *esk` contract advertised by the public
`mayo_sign_signature_esk` and `mayo_sign_esk` APIs. Independent verification
against the pinned On-Ramp Round 3 package confirms that all five submitted C
trees share byte-identical `include/mayo.h`, `src/mayo.c`, and
`src/arithmetic.h` across all four parameter sets (`MAYO_1`, `MAYO_2`, `MAYO_3`,
and `MAYO_5`), and demonstrates deterministic `SIGSEGV` crashes on
read-only (`PROT_READ`) `const sk_t *esk` storage plus a ThreadSanitizer-confirmed
race when concurrent threads share one writable `const sk_t *esk`.

The runtime builds use `-DTARGET_BIG_ENDIAN` on little-endian x86-64 as fault
injection, not as a correct big-endian implementation. Limb reversal makes even
the single-threaded forced-BE baseline return `verify/open = -1`. Accordingly,
the concurrent `bad_sigs` counter measures length/byte mismatch against that
baseline, not `mayo_verify` failure; no independent non-verifying-forgery claim
is drawn from it.

## Defect

In [MAYO-spec.pdf](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/mayo_specification.pdf), Algorithm 7 (`MAYO.Sign(esk, M)`, physical
page 15, displayed page 14) takes a read-only expanded secret key `esk` as input
to support amortizing `MAYO.ExpandSK` across batch signing (Chapter 1, physical
page 5; Chapter 3, physical page 23). Correspondingly, across all five submitted
C trees (`Reference_Implementation`, `Optimized_Implementation`, and
`Additional_Implementations/{AVX2,GFNI,NEON}`), the public header
`include/mayo.h`
declares both expanded-key signing functions with `const sk_t *esk` and documents
reuse across many signatures without any mutation, read-only-storage, or
thread-safety caveat:

```c
/**
 * MAYO signature generation from an expanded secret key.
 *
 * Corresponds to Mayo.sign() in the Mayo spec: takes an already expanded secret
 * key (see mayo_expand_sk), so a caller can sign many messages without redoing
 * the key expansion.
 ...
 */
int mayo_sign_signature_esk(const mayo_params_t *p, unsigned char *sig,
              size_t *siglen, const unsigned char *m,
              size_t mlen, const sk_t *esk);

int mayo_sign_esk(const mayo_params_t *p, unsigned char *sm,
                  size_t *smlen, const unsigned char *m,
                  size_t mlen, const sk_t *esk);
```

However, inside
`src/mayo.c`
(and exit cleanup at
`src/mayo.c:540-548`),
`sign_signature_internal(..., const sk_t *sk, int use_l)` casts away `const` on
`sk->p` and byte-swaps all `P1` and `P2_or_L` limbs **in place** on entry and
again at `err:` on exit whenever `TARGET_BIG_ENDIAN` is defined:

```c
    uint64_t *P1 = (uint64_t *) sk->p;
    uint64_t *P2_or_L = P1 + PARAM_P1_limbs(p);
    uint64_t Mtmp[K_MAX * O_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK] = {0};

#ifdef TARGET_BIG_ENDIAN
    for (int i = 0; i < PARAM_P1_limbs(p); ++i) {
        P1[i] = BSWAP64(P1[i]);
    }
    for (int i = 0; i < PARAM_P2_limbs(p); ++i) {
        P2_or_L[i] = BSWAP64(P2_or_L[i]);
    }
#endif
```

`TARGET_BIG_ENDIAN` is enabled automatically on any big-endian target both at
compile time in
`src/arithmetic.h:11-14`
(`#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)`) and
in `.cmake/target.cmake:11-13`
(`CMAKE_SYSTEM_PROCESSOR MATCHES "^(s390x.*|S390X.*)"`). By contrast:

- `mayo_verify_epk(..., const uint64_t *epk)` at
    `src/mayo.c:757-769`
    honors `const` under `TARGET_BIG_ENDIAN` by copying `epk` into a local buffer
    `pk_be` before calling `BSWAP64`; and
- the NIST `crypto_sign` path (`mayo_sign` -> `mayo_sign_signature`,
    `src/mayo.c:568-617`)
    expands `csk` into a fresh private stack `sk_t sk` on each call and is
    unaffected.

On big-endian builds, mutating `const sk_t *esk` in place has three concrete
consequences for callers of the public expanded-key signing API:

1. **Undefined behavior on `const`-defined objects:** modifying an object
    originally defined with `const` qualification through a cast pointer invokes
    C99 §6.7.3p5 undefined behavior.
2. **Deterministic crash on read-only memory protection (`PROT_READ` / `.rodata`):**
    applications that expand `esk` once at startup and harden key pages with
    `mprotect(..., PROT_READ)` (or embed pre-expanded test/device keys in
    `.rodata`) crash immediately with `SIGSEGV` at `P1[0] = BSWAP64(P1[0])` on
    the first `mayo_sign_signature_esk` or `mayo_sign_esk` call.
3. **Concurrent byte corruption and data-race UB under concurrent signing:**
    when multiple worker threads share one `const sk_t *esk`, concurrent
    entry/exit `BSWAP64` loops race with `m_calculate_M_and_VPV` reads and with
    each other (`C11` data race UB). Because `sign_signature_internal` does not
    verify its output before returning `MAYO_OK` (`0`), callers can receive
    byte-mismatched output with `rc = 0`. In the little-endian forced-BE witness,
    `bad_sigs` compares each result with the single-threaded baseline and does
    not call `mayo_verify`; that baseline itself returns `verify = -1` because
    limb order is reversed. The counter therefore demonstrates corruption
    relative to the baseline, not an independent verification failure. Overlapping
    non-atomic read-modify-write stores can also change `esk->p`, but post-join
    key and subsequent-signature state are schedule-dependent; permanent
    corruption on every run is not claimed. Physical big-endian targets were not
    executed.

## Evidence

[`reproduce_mayo_12.py`](https://github.com/ngcc-dev/ngcc-harness/blob/main/nist/MAYO/reproduce_mayo_12.py) pins `MAYO-spec.pdf` (SHA-256 and
`pdftotext` anchors on physical pages 15, 21, and 23), pins `include/mayo.h`,
`src/mayo.c`, `src/arithmetic.h`, and `.cmake/target.cmake` across all five
submitted C trees, and compiles unmodified `Reference_Implementation` in a
temporary directory under `-DTARGET_BIG_ENDIAN` alongside little-endian and
repaired non-mutating copy controls. It exits `77` SKIP unless
`sys.byteorder == "little"`, records `baseline_verify` separately from the race
counter, and PASS-gates the forced-BE `-1` and little-endian `0` baseline results:

1. **Read-only (`PROT_READ`) `const sk_t *esk` crash witness (`MAYO_1`):**
    - Under `-DTARGET_BIG_ENDIAN`, calling **`mayo_sign_signature_esk`** on an
      `mmap` + `mprotect(..., PROT_READ)` `const sk_t *esk` terminates
      deterministically with `SIGSEGV` (`rc = -11`), with `SA_SIGINFO` confirming
      the exact fault address `si_addr == &esk->p[0]`.
    - Under `-DTARGET_BIG_ENDIAN`, calling **`mayo_sign_esk`** on the same
      `PROT_READ` `const sk_t *esk` likewise terminates deterministically with
      `SIGSEGV` (`rc = -11`, `si_addr == &esk->p[0]`). These faults occur at the
      first in-place swap and are independent of signature validity.
    - **Baseline and controls:** writable single-threaded forced-BE signing
      returns `rc = 0`, restores `*esk` byte-identical, and records
      `verify = -1`; forced-BE NIST `mayo_sign` records `sign = 0`, `open = -1`,
      and `match = 0`. Little-endian writable, `PROT_READ`, and NIST controls
      return `rc = 0` with `verify/open = 0` and `match = 1`. Repaired forced-BE
      copy controls return `rc = 0` with zero faults; their forced-BE
      `verify/open = -1` results are recorded but are not claimed as signature-
      correctness passes on a little-endian CPU.
2. **Concurrent multi-threaded `const sk_t *esk` data-race and byte-corruption
    witness (`MAYO_1`, 4 threads x 30 iterations = 120 calls with a thread-safe
    stateless `randombytes` so `esk` is the sole shared state):**
    - **Counter definition:** `bad_sigs` increments only when signing returns
      `MAYO_OK` and the result length or bytes differ from the deterministic
      single-threaded baseline. The race driver does not call `mayo_verify` for
      this counter. It separately records and PASS-gates `baseline_verify = -1`
      for unmodified and repaired forced-BE builds and `baseline_verify = 0` for
      the little-endian build.
    - **Unmodified `-DTARGET_BIG_ENDIAN` (`-O2 -pthread`):** retained runs
      included `120/120` and `115/120` byte mismatches while returning `MAYO_OK`
      (`rc = 0`); the latest confirmation produced `120/120` with
      `baseline_verify = -1`. The post-join `*esk` snapshot both changed and
      matched across runs, and the latest confirmation also produced a
      subsequent-signature byte mismatch. Counts and final key/signature state
      are schedule-dependent; PASS requires at least one byte mismatch, while
      post-join comparisons are recorded without requiring a particular state.
    - **ThreadSanitizer (`-fsanitize=thread`, when supported by host GCC):**
      deterministically flags `WARNING: ThreadSanitizer: data race` on `sk->p`
      inside `sign_signature_internal` (`src/mayo.c:456`) under unmodified
      `-DTARGET_BIG_ENDIAN`, and reports `0` races on both little-endian and the
      repaired `-DTARGET_BIG_ENDIAN` copy control.
    - **Little-endian and repaired `-DTARGET_BIG_ENDIAN` copy controls
      (`-O2 -pthread`, 120 concurrent calls each):** `0` byte mismatches, `0`
      error returns, `0` post-join `*esk` mutations, and `0` post-join signature
      mismatches. The little-endian baseline verifies (`0`); the repaired
      forced-BE baseline records `-1` but has zero concurrent mismatches.

## Classification and limits

Low / Confirmed / Implementation under the classification policy. Unlike
compile-only or internal-helper issues ([MAYO-9](/nist/reports/MAYO-9.html)),
`mayo_sign_signature_esk` and `mayo_sign_esk` are public, header-documented C
API entry points in `include/mayo.h` whose `const sk_t *esk` signature
explicitly advertises an immutable pre-expanded key for repeated signing. The
`PROT_READ` crash and ThreadSanitizer race directly witness the const/mutation
defect independently of signature validity. Concurrent byte mismatches demonstrate
corruption relative to the single-threaded forced-BE baseline, not independent
verification failures on little-endian x86-64.

On physical big-endian targets such as `s390x`, `TARGET_BIG_ENDIAN` is enabled
automatically and the same source-level const violation applies to callers using
read-only or shared expanded keys; those targets were not executed. Severity is
Low because the valid little-endian Reference and standard NIST compact-key
controls pass, other trees and physical big-endian targets were not executed,
and no direct key-recovery forgery against an uncorrupted single-threaded signer
was shown. Forced-BE NIST `mayo_sign` returning `sign = 0` with `open = -1` is
recorded as a limb-order limitation of the x86-64 fault-injection model, not as
a passing signature control.

## Remediation

Do not cast away `const` or mutate `sk->p` inside `sign_signature_internal`:

1. **Preferred (zero per-signature swap overhead):** store `sk->p` (`P1` and `L`)
    in `mayo_expand_sk` (`expand_sk_internal`, `src/mayo.c:380-399`) in the exact
    host-native `uint64_t` limb byte order expected by `sign_signature_internal`
    (simply removing the second `BSWAP64` pass at `src/mayo.c:395-399` and both
    in-place `BSWAP64` passes in `sign_signature_internal` at
    `src/mayo.c:454-461,540-548`), so `mayo_expand_sk` pays the conversion once
    and `const sk_t *esk` is genuinely read-only during signing on both little-
    and big-endian targets.
2. **Alternative:** copy `sk->p` into a private per-call buffer before
    byte-swapping under `TARGET_BIG_ENDIAN` (matching `mayo_verify_epk` at
    `src/mayo.c:757-769`), and wipe the temporary copy with `mayo_secure_clear`
    on exit.

## Reproduction

```sh
python3 MAYO/reproduce_mayo_12.py
```

Requires Python 3 on a little-endian host (`sys.byteorder == "little"`), `gcc`
with POSIX `pthread` and `mmap`/`mprotect` support, and `pdftotext`. It exits
`77` SKIP on a non-little-endian host or if a required tool is unavailable, and
automatically runs the ThreadSanitizer sub-check when host GCC provides
`-fsanitize=thread`. Forced-BE x86-64 results are fault-injection evidence for
const mutation and races, not valid big-endian signature-correctness controls;
`bad_sigs` means length/byte mismatch against the single-threaded baseline, not
`mayo_verify` failure. Builds strictly in a temporary directory and modifies no
submitted files.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py MAYO-12
```
