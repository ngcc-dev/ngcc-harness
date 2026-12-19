# SQIsign-19 — Low: clang default Release ThinLTO compiles ec_theta_to_montgomery into secret-selected address loads

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: ec_theta_to_montgomery (normalize.c and fp_select in fp.c / fp_generic.c) under host clang default Release (ThinLTO): Reference_Implementation p324_3 and Additional_Implementations/broadwell p324_3, p500_27, and p664_17; gcc Release and non-LTO builds are unaffected
Discovery: Moderate
Exploitation: Compiled-code disassembly and Valgrind Memcheck taint witness of loads from secret-selected addresses inside ec/gf modules claimed constant-time; pre-registered execution-time tests were null, cache-state observation was not tested, and no key recovery is shown
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance (upstream SQISign/the-sqisign#37); independent verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-19

Bhabani Sankar Das reported this compiler-introduced side-channel defect on
18 December 2026 (also filed upstream as
[SQISign/the-sqisign#37](https://github.com/SQISign/the-sqisign/issues/37)).
Independent builds, disassembly inspection, Valgrind Memcheck taint runs, and
value-barrier repair verification confirm the finding below.

## Defect

[Chapter 7](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 100),
[Section 8.5](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/sqisign_specification.pdf) (physical page 111), and
`README.md:100` (`SQIsign/submission/SQIsign/Reference_Implementation/README.md#L100`)
explicitly claim constant-time execution for the `gf`, `ec`, and `hd` modules
("the modules that do promise constant time ... and are therefore fully
checked are `hd`, `ec` and `gf`"). However,
`.cmake/flags.cmake:52` (`SQIsign/submission/SQIsign/Reference_Implementation/.cmake/flags.cmake#L52`)
enables link-time optimization (`CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE`,
which passes `-flto=thin` under clang) for every non-Debug, non-coverage build
*except* `ENABLE_CT_TESTING`, so the package's ctgrind CI job never checks the
shipped `Release` codegen.

In `normalize.c:99` (`SQIsign/submission/SQIsign/Reference_Implementation/src/ec/ref/lvlx/normalize.c#L99`),
`ec_theta_to_montgomery` computes a secret-derived model index
`max = ec_find_max_coefficient_in_list(&E->A, Montgomery_coefs, 6)` in
$\{0, \dots, 5\}$ (only `coef_is_zero` is declassified at lines 85–87; `max`
remains tainted) and selects the $2 \times 2$ coordinate-change matrix entries
`M->a`, `M->b`, `M->c`, `M->d` via six masked `fp2_select` calls at lines
110–117. Both `fp.c:9` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/ref/lvlx/fp.c#L9`)
(`d->fp[i] = a0->fp[i] ^ (cw & (a0->fp[i] ^ a1->fp[i]))`) and the Broadwell
backend `fp_generic.c:141` (`SQIsign/submission/SQIsign/Reference_Implementation/src/gf/sat64/lvlx/fp_generic.c#L141`)
compute the masked select without an optimization barrier on the mask.

When built with host `clang` (`Ubuntu clang 21.1.8`) in the submission's
default `Release` configuration (ThinLTO on), ThinLTO inlines `fp_select` into
`ec_theta_to_montgomery` and optimizes the masked arithmetic into a conditional
pointer selection (`cmov`) followed immediately by a memory load from the
secret-selected address:

```text
lea    0x528(%rsp),%rax | cmove  0x18(%rsp),%rax  | mov    (%rax),%rax
lea    0x530(%rsp),%rax | cmove  0x168(%rsp),%rax | mov    (%rax),%rax
lea    0x538(%rsp),%rax | cmove  0x170(%rsp),%rax | mov    (%rax),%rax
lea    0x540(%rsp),%rsi | cmove  0x178(%rsp),%rsi | mov    (%rsi),%rax
```

The function is called during both key generation (`protocols_keygen` $\to$
`dim2id2iso_arbitrary_isogeny_evaluation` $\to$ `splitting_to_elliptic_product`,
`splitting.c:104` (`SQIsign/submission/SQIsign/Reference_Implementation/src/hd/ref/lvlx/splitting.c#L104`),
`:115`) and signing (`protocols_sign` commitment, challenge, and auxiliary
2D isogenies).

## Evidence

The standalone reproducer pins `normalize.c`, `fp.c`, `fp2.c`, `fp_generic.c`,
`splitting.c`, `.cmake/flags.cmake`, `README.md`, and `test/ct-quaternion.supp`
(plus byte-identity of the shared sources across `broadwell` and `arm64`), and
executes all builds and Valgrind runs in a temporary directory on x86-64 Linux
(`Ubuntu clang 21.1.8`, `gcc 15.2.0`, `valgrind 3.26.0`):

| Build configuration (`p324_3`, unless noted) | `ec_theta_to_montgomery` pointer-select loads (`objdump`) | Valgrind Memcheck secret-address reports (`uninit size 8`) |
|---|---:|---:|
| `clang` default `Release` (`Reference_Implementation`, ThinLTO) | **12** | **48** (direct `Release` driver) |
| `clang` default `Release` (`broadwell` `p324_3` / `p500_27` / `p664_17`) | **12 / 16 / 44** | — |
| `clang` `RelWithDebInfo` + `-flto=thin` (`sqisign_test_ct_p324_3`) | **12** | **96** (48 at `normalize.c:113`, 48 at `:116`) |
| `gcc` default `Release` (`Reference_Implementation`, control) | **0** | **0** |
| `clang` default `Release` + value barrier `__asm__ volatile("" : "+r"(cw))` in `fp_select` (control) | **0** | **0** |

On `Reference_Implementation` `p500_27` and `p664_17`, `clang 21.1.8` keeps
`fp_select` out of line (26 calls, 0 pointer-select loads), whereas
`Additional_Implementations/broadwell` inlines it and exhibits 12, 16, and 44
pointer-select loads across all three security levels.

The reporter additionally ran a pre-registered execution-time test (isolated
`cmov`-then-load idiom at $n = 500{,}000$ per class, $|t| \le 2.25$ vs
positive branch control $|t| \approx 692$; whole `crypto_sign` at `p324_3`,
$N = 1{,}500$, $\max |t| = 1.29$), which was null. As expected for branchless
`cmov`, execution time does not measurably diverge; the remaining channel is
cache-state / sub-line address observation by a co-resident attacker, which was
not tested.

## Classification and limits

Low / Confirmed / Side-channel: unlike [SQIsign-2](/nist/reports/SQIsign-2.html) (exempt `mp`
layer with a measured timing channel, rated Medium) and
[SQIsign-13](/nist/reports/SQIsign-13.html) (unclaimed power channel, Informational), this
defect is introduced by a supported compiler (`clang`) in the default `Release`
build inside modules (`ec`/`gf`) that explicitly claim constant-time execution,
with a local repair (`__asm__ volatile` barrier). Because execution-time
testing was null and no cache-state channel or key recovery was demonstrated,
it stays Low rather than Medium.

- Codegen depends on compiler version and inlining heuristics (`clang 18.1.3`
  was reported clean on ref `p324_3`; ARM64 clang and AppleClang were not
  tested on this host).
- At most $\log_2(6)$ bits (`max`) are selected per call, and no reduction from
  these model indices to the secret signing key is known.

**Remediation (Local):** place an optimization barrier on the mask inside
`fp_select` in both `src/gf/ref/lvlx/fp.c` and `src/gf/sat64/lvlx/fp_generic.c`
(for example reusing the `CT_BARRIER_BODY` idiom already present in
`mp_ct.h:20` (`SQIsign/submission/SQIsign/Reference_Implementation/src/mp/ref/include/mp_ct.h#L20`)),
verify disassembly under `Release` + ThinLTO, and extend CI constant-time
checks to cover LTO builds.

## Reproduction

```sh
python3 SQIsign/reproduce_sqisign_19.py
```

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SQIsign-19
```
