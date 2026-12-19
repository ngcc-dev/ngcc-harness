# SNOVA-20 — Low: gcc compiles odd-q constant-time field reductions into hardware divides on secret data

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Odd-characteristic parameter sets (Table 6 Alternatives A through F, `q` in `{11, 13, 19}`) in `Additional_Implementations/generic` (`snova_opt_q_r.c`, `snova_opt_q_s.c`) and in `Additional_Implementations/{AVX2,GFNI}`'s portable backends (`ARCH=portable_opt`, `ARCH=ref`, `src/snova_core/snova_rect.h:103,671`, shared by all 36 directories), when compiled with `gcc` under `-O3` on `aarch64` or `ppc64le` or under `-Os` on `x86-64` (and `clang -O0`); recommended `q = 16` sets (including `Optimized_Implementation/`, which ships `q = 16` only), `x86-64 gcc -O3`, and `clang -O3`/`-Os` are not affected; upstream `SNOVA` `main` (`bad3360841`) dropped the odd-q parameter sets and the AVX2/GFNI `rct` core, while the frozen Round 3 submission remains affected
Discovery: Moderate
Exploitation: Compiled-code hardware-divide census on secret signing and key-expansion operands (`sk_seed`-derived `T12`, Gaussian-elimination pivots, `gf_mult_sec`, and `T12 * solution`), contradicting §5.4 and `generic/README.md` constant-time claims; no timing measurement or key recovery is shown
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

## Defect

Specification §5.4 (p. 53) states that the optimized implementation of SNOVA is
constant time (citing Valgrind checks on KAT generation, which cannot detect
variable-latency hardware division instructions), and
`Additional_Implementations/generic/README.md:3,15-17` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/README.md#L3`)
describes that tree as *"the official constant-time optimized implementation of
the SNOVA signature scheme"* while documenting odd-`q` builds.
(`Optimized_Implementation/` ships only `q = 16` files `snova_opt_16.c` and
`snova_opt_16_5.c`, which enforce `#if SNOVA_q != 16 #error`; all odd-`q`
optimized code in the frozen Round 3 archive resides in
`Additional_Implementations/generic` and
`Additional_Implementations/{AVX2,GFNI}`.)

For odd prime `q` (Table 6 Alternatives A–F, `q in {11, 13, 19}`), both odd-`q`
optimized codebases reduce secret field operands using C's `% SNOVA_q` operator
rather than an explicit constant-time Barrett multiply-high reduction:

1. **`Additional_Implementations/generic` (`snova_opt_q_r.c` and `snova_opt_q_s.c`):**
   Secret-path modulo reductions appear in `ct_gf_inverse`
   (`snova_opt_q_r.c:56,58,62,65` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L56`)),
   `expand_T12`
   (`snova_opt_q_r.c:483` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_r.c#L483`),
   `T12coef[t_idx] = sk_data[idx] % SNOVA_q;` on raw `SHAKE256(sk_seed)` bytes),
   `genkeys` (`:566,581,599`), `sk_expand` (`:668,688`), and `sign` (`:808-1201`,
   including Gaussian system construction at `:1116`, pivot inversion and
   elimination at `:1129-1177`, and `T12 * solution` at `:1200-1201`), with the
   same pattern in
   `snova_opt_q_s.c:56-65,483,570-1312` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/generic/snova_opt_q_s.c#L56`).
2. **`Additional_Implementations/{AVX2,GFNI}` (all 36 directories, portable backends `ARCH=portable_opt` and `ARCH=ref`):**
   `src/snova_core/snova_rect.h:101-103` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L101`)
   and
   `src/snova_core/snova_rect.h:671` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/AVX2/SNOVA_I_K/src/snova_core/snova_rect.h#L671`)
   write:
   ```c
   static inline gf_t gf_mult_sec(const gf_t a, const gf_t b) {
   #if SNOVA_q != 16
       return (gf_t)(((unsigned)a * b) % SNOVA_q);
   ...
   /* expand_T12 (:671): sk_data = SHAKE256(sk_seed) */
   T12coef[t_idx] = sk_data[idx] % SNOVA_q;
   ```

Because `% SNOVA_q` leaves strength reduction to the compiler's cost model,
`gcc` lowers these secret-operand reductions into variable-latency hardware
integer-divide instructions whenever its target tuning or size optimization
deems hardware division cheaper than multiply-high — including at the shipped
`-O3` optimization level on `aarch64` (`udiv`) and `ppc64le` (`divwu`), and at
`-Os` on `x86-64` (`div`/`idiv`). Because `crypto_sign` re-expands `T12` from
the compact `sk_seed` on every call, the same secret seed bytes pass through
the divider repeatedly across signatures.

## Evidence

### Local verification (`x86-64` host: `gcc 15.2.0`, `clang 21.1.8`, GNU `objdump`)

The reproducer pins all odd-`q` sources across `Additional_Implementations/generic`
and all 36 `Additional_Implementations/{AVX2,GFNI}` directories (confirming
`Optimized_Implementation/` ships `q = 16` only), exhaustively checks Barrett
multiply-high constants over `[0, 324]` and `[0, 65535]` for `q in {11, 13, 19}`,
and runs a compiled-object divide census (`objdump -d -l`):

| Target and build (`x86-64`, locally compiled and disassembled) | Total `div`/`idiv` | Secret-path sites |
|---|---:|---|
| Positive control (`a % b`, `gcc -O2`) | `1` | `pos_mod: 1` (validates detector) |
| `generic` Alt A (`q=19`, `snova_opt_q_r.c`), `gcc -Os` | `56` | `sign: 33` (incl. `ct_gf_inverse` `:58,:62`, `:1116`, `:1200-1201`), `genkeys: 4`, `sk_expand: 2`, `expand_T12` `:483: 1` |
| `generic` Alt B (`q=13`, `snova_opt_q_s.c`), `gcc -Os` | `57` | `sign: 32` (incl. `:56,:58`), `genkeys: 4`, `sk_expand: 2`, `expand_T12` `:483: 1` |
| `generic` Alt C (`q=11`, `snova_opt_q_r.c`), `gcc -Os` | `53` | `sign: 32`, `genkeys: 4`, `sk_expand: 2`, `expand_T12` `:483: 1` |
| `AVX2` tree `ARCH=portable_opt` Alt A/B/C (`q=19,13,11`), `gcc -Os` | `28` / `28` / `26` | `snova_rect.h:103` (`gf_mult_sec`): `16` (`13` in `rct_sign_expanded`, `1` each in `expand_T12`, `gf_mat_mul_add_sec`, `gf_mat_mul_add_lr_sec`); `snova_rect.h:671` (`expand_T12`): `1` |
| `generic` / `AVX2` tree Alt A (`q=19`), `clang 21 -O0` | `61` / `17` | `snova_opt_q_r.c:483,1116,1200-1201,58,62`; `snova_rect.h:103,671` |
| Controls: `x86-64 gcc -O3`, `clang 21 -O3` / `-Os` (Alt A/B/C) | `0` | `0` (multiply-high emitted on x86-64 at `-O3`) |
| Control: `AVX2` tree `SNOVA_I_K` (`q=16`), `gcc -Os` | `5` | `0` secret (`0` at `:103`, `:671`, `expand_T12`; only public `% m1` / init) |
| Control: Barrett-patched `AVX2` tree & `generic` Alt A (`q=19`), `gcc -Os` | `11` / `13` | `0` secret divides (only the 3 public `i_prime` `% m1` indices in sign + public encode/init); linked binaries produce byte-identical `pk`, `sk`, and verified (`0`) `sm` |

### `aarch64` and `ppc64le` `gcc 15.2 -O3` cross-compilation census (attributed to Bhabani Sankar Das, `@007bsd`)

Because `aarch64-linux-gnu-gcc` and `powerpc64le-linux-gnu-gcc` are not
installed on the local x86-64 verification host, `reproduce_snova_20.py`
auto-detects and runs those cross-compilers when present on a runner host and
records them as absent otherwise. Using `gcc 15.2` cross-toolchains at the
shipped `-O3` optimization level, Bhabani Sankar Das reported:

- **`Additional_Implementations/{AVX2,GFNI}` `ARCH=portable_opt`, Alt A (`q=19`), `gcc 15.2 -O3`:**
  - `aarch64` (default tuning, `-march=armv8-a`, `armv9-a`, `cortex-a53`,
    `cortex-a76`, `neoverse-n1`, `neoverse-v1`, `apple-m1`): `512` `udiv`
    instructions (`rct_sign_expanded = 406`, `rct_genkeys = 65`,
    `rct_sk_expand = 32`; `475` at `snova_rect.h:103`, `2` at `:671` with
    `mov w24, #0x13; udiv w3, w0, w24`).
  - `ppc64le` (`-mcpu=power9`, `power10`): `588` `divwu` instructions
    (`rct_sign_expanded = 483`, `549` at `snova_rect.h:103`, `2` at `:671`);
    also `387` (`q=13`) and `579` (`q=11`).
- **`Additional_Implementations/generic` `snova_opt.c`, Alt A (`q=19`), `gcc 15.2 -O3`:**
  - `aarch64` (no `-march`): `213` `udiv` (`sign = 90`, `sk_expand = 38`,
    `genkeys = 37`; `snova_opt_q_r.c:483 = 4`, `:1116 = 24`, `:58 = 3`, `:62 = 1`),
    dropping to `0` only under `-mcpu=cortex-a72`.
  - `ppc64le` (`power9`): `234` `divwu` (`sign = 108`, `sk_expand = 51`,
    `genkeys = 34`; also `246` on `q=13`, `235` on `q=11`), dropping to `0`
    under `-mcpu=power8`.
- **Cross-target controls reported by `@007bsd`:** `clang 21` emitted `0`
  divides on both `aarch64` and `ppc64le`; `q = 16` emitted `0` on `aarch64`
  and `4` public `i_prime` `% m1` divides on `ppc64le`; and `qemu-user` KAT
  runs confirmed byte-identical 100-entry `.rsp` output against `snova_ref.c`.

## Classification and limits

Low / Confirmed / Side-channel: compiler-introduced secret-operand hardware
division instructions in code explicitly documented as constant time, with no
measured timing channel and a local repair — matching [SNOVA-8](/nist/reports/SNOVA-8.html),
[UOV-6](/nist/reports/UOV-6.html), and [SDitH-4](/nist/reports/SDitH-4.html).

- No timing measurement or SNOVA key recovery from per-divide latency on small
  dividends (`<= 324` in `gf_mult_sec`, `<= 255` in `expand_T12`) is shown.
- Only Table 6 odd-`q` alternatives are affected; the nine recommended `q = 16`
  sets are unaffected. (Table 6 odd-`q` alternatives are already rated High on
  cryptanalytic grounds in [SNOVA-1](/nist/reports/SNOVA-1.html).)
- **Upstream status:** upstream `SNOVA` `main` (`bad3360841`) dropped all
  odd-`q` parameter sets and removed the Round 3 AVX2/GFNI `rct` core, leaving
  only the nine `q = 16` sets; this defect is confined to the frozen NIST
  On-Ramp Round 3 submission archive.

Replace secret-operand `% SNOVA_q` reductions in both odd-`q` trees with
explicit Barrett multiply-high reductions — `t = (x * M) >> 16; r = x - q * t`
with `M = 5958, 5042, 3450` for `q = 11, 13, 19` over `x in [0, 324]` (covering
`gf_mult_sec` and `expand_T12`), and 32-bit multiply-high (`M = 390451573,
330382100, 226050911`, `>> 32`) for `uint16_t` accumulated sums up to `65,535`
— and gate CI disassembly for hardware divide mnemonics on `x86-64 -Os`,
`aarch64`, and `ppc64le`.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_20.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-20
```
