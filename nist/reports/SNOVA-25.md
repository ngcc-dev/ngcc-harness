# SNOVA-25 — Informational: Vectorized SHAKE public-key expanders misplace padding and counter bytes for non-multiple-of-8 seed lengths and duplicate a byte on exact-remainder incremental calls

Severity: Informational
Status: Confirmed
Layer: Implementation
Affected: Optimized/generic x1/x4/x8 and AVX2/GFNI x1/x4/x8 SHAKE helpers, nine tuples; latent direct calls (shipped: 16 B)
Discovery: Trivial
Exploitation: Latent internal-helper misuse; no shipped-caller impact demonstrated
Remediation: Local
Credit: Bhabani Sankar Das (@007bsd), with AI assistance; independent verification and clean-checkout reproduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-30

Bhabani Sankar Das (`@007bsd`,
[`ngcc-dev/ngcc-harness#537`](https://github.com/ngcc-dev/ngcc-harness/issues/537)
and upstream
[`PQCLAB-SNOVA/SNOVA#21`](https://github.com/PQCLAB-SNOVA/SNOVA/issues/21))
reported two latent defects in SNOVA's vectorized SHAKE128 public-key expanders:
both vectorized codebases (`Optimized_Implementation` / `generic` and
`Additional_Implementations/{AVX2,GFNI}`) index their word-interleaved
multi-lane Keccak states using formulas that place the SHAKE domain byte and
64-bit block counter at the specified offsets only when the seed length is a
multiple of 8 bytes (`20` of `153` valid lengths `0 .. 152`), and the
incremental `snova_pk_expander()` routine in `symmetric.c` fails to clear
`bytes_left` when a call consumes the exact buffered remainder, re-emitting
stale bytes on the next call.

## Defect

SNOVA specification §1.8.1 Eq. (1.4) and Algorithm 5 (pp. 17–18) define the
parallelizable SHAKE128 public-key XOF for a seed `s` and output byte index `n`
using the 168-byte SHAKE128 rate and an 8-byte little-endian block counter
`b = floor(n / 168)`:

```text
XOF_P(s, n) = SHAKE128(s || le64(floor(n / 168)))[n mod 168]
```

The reference seed checks do not restrict the length to multiples of 8:
`Reference_Implementation/SNOVA_I_K/symmetric_ref.c:77`
and
`src/third_party/shake_xkcp/snova_shake_ref.c:19`
assert only `input_bytes <= 152` (so `s || le64(b)` plus `0x1F ... 0x80` fits in
one 168-byte block), while the internal
`snova_shake.h:15-20`
header documents `input_bytes` simply as *"The number of seed bytes"*. These are
internal implementation helpers: no submitted documentation establishes them as
supported public APIs, and exported symbols alone do not create such a contract.

### 1. Non-multiple-of-8 lane offset miscalculation (`P in {4, 8}`, and forced `P = 1` in `snova_shake_opt.c`)

Both vectorized expanders interleave `PARALLELISM` (`P` in `{1, 4, 8}`)
25-word Keccak states word-by-word (`uint64_t[25 * P]`), so logical byte `b`
(`0 <= b < 200`) of lane `idx` (`0 <= idx < P`) resides at byte offset
`((b / 8) * P + idx) * 8 + (b % 8)`. Writing `input_bytes = 8 * q + r` with
`0 <= r < 8`:

**Optimized and generic trees**

`Optimized_Implementation/SNOVA_I_K/symmetric.c:169,199-207`,
byte-identical across all 18 `Optimized_Implementation` directories and
`Additional_Implementations/generic/symmetric.c`,
active in the 9 SHAKE sets where `AESCTR` is undefined:

```c
prepared_state8[idx * 8 + (input_bytes + 8) * PARALLELISM] ^= 0x1F;
...
#if PARALLELISM == 1
    ... /* byte-by-byte XOR at input_bytes + iend: exact for all lengths */
#else
    buffer[instance->input_bytes * PARALLELISM / 8 + idx] ^= instance->block;
#endif
```

For `P > 1`, the domain byte lands at intra-block offset `8 * idx + P * r`
instead of `8 * idx + r` (agreeing only when `r == 0`), and the 64-bit word
XOR writes an aligned word at `(input_bytes * P) / 8 + idx` instead of
straddling words `q` and `q + 1` of lane `idx`. Consequently, `snova_pk_expand`
produces architecture-dependent outputs (`-march=x86-64` `x1` vs. AVX2 `x4`
vs. AVX-512 `x8`) for every `input_bytes` not divisible by 8.

**AVX2 and GFNI trees**

`src/third_party/shake_xkcp/snova_shake_opt.c:58,68,134,153,184`,
byte-identical across all 36 `Additional_Implementations/{AVX2,GFNI}`
directories: both one-shot `snova_shake_squeeze` (`:58,:68`, called from
`snova_shake_opt` `:184`) and streaming `snova_shake_stream_init` /
`snova_shake_stream_next` (`:134,:153`) use the same pad formula
`idx * 8 + (sponge->byteIOIndex + 8) * PARALLELISM` and word-aligned counter
XOR `states64[byteIOIndex * PARALLELISM / 8 + idx] ^= block;`. Because there
is no `PARALLELISM == 1` byte loop, even a forced `-DPARALLELISM=1` build of
`snova_shake_opt.c` truncates `byteIOIndex / 8` and XORs the counter over the
last `r` seed bytes whenever `r != 0`.

### 2. Exact-remainder duplicate-byte bug in incremental `snova_pk_expander()`

In
`Optimized_Implementation/SNOVA_I_K/symmetric.c:179-193`
(and `generic/symmetric.c:179-193`), buffered bytes left over from the previous
`168 * PARALLELISM`-byte permutation batch are drained with a strict `>` test:

```c
if (instance->bytes_left > 0) {
    uint8_t *state8 = (uint8_t*)instance->states;
    state8 += instance->rate * PARALLELISM - instance->bytes_left;

    if (instance->bytes_left > (int64_t)num_bytes) {
        memcpy(data, state8, num_bytes);
        instance->bytes_left -= num_bytes;
        instance->index += num_bytes;
        return;
    }

    memcpy(data8, state8, instance->bytes_left);
    instance->index += instance->bytes_left;
    data8 += instance->bytes_left;
}
```

When a call requests `num_bytes == instance->bytes_left` (`> 0`), execution
falls through lines 190–192 without resetting `instance->bytes_left = 0`,
reaches `instance->index == instance->last_idx`, and skips the `while` loop at
line 196. On the following call to `snova_pk_expander` — regardless of seed
length or `PARALLELISM` (`1`, `4`, or `8`) — `instance->bytes_left` is still
positive, so the tail of `instance->states` is emitted a second time (and under
repeated 1-byte calls, the final byte of the first batch at index
`168 * PARALLELISM - 1` repeats indefinitely from byte `168 * PARALLELISM`
onward).

### 3. One-shot XKCP output-tail contract is not enforced

The XKCP reference helper asserts `output_bytes % 8 == 0`, but the optimized
one-shot helper has no equivalent check. Its squeeze loop writes only complete
`uint64_t` words while advancing `index` by all requested bytes. In direct
one-shot calls with unaligned output lengths, the final partial word therefore
remains untouched. This is a separate output-alignment limitation, not something
the local seed/incremental repair below claims to fix. Shipped callers use padded
one-shot buffers or full-batch streaming reads, and no stale-tail security impact
is established.

## Evidence

`SNOVA/reproduce_snova_25.py` pins all 73 C implementation directories (`9`
SHAKE and `9` `#define AESCTR` directories in both `Optimized_Implementation`
and `Reference_Implementation`, `1` `Additional_Implementations/generic`
directory, and `36` `Additional_Implementations/{AVX2,GFNI}` directories),
uses balanced full-file call parsing (rejecting unparsed calls) to check that
every audited in-tree XOF caller passes `16` bytes
(`SEED_LENGTH_PUBLIC = 16` in
`snova_opt_16.c:357`,
`snova_opt_16_5.c:357`, `generic/snova_opt_16_2.c:458`,
`generic/snova_opt_q_{r,s}.c:336`, and `snova_ref.c:431`; literal `16` in
`snova_rect.h:573-575`
and
`pgen.h:77`)
with zero external incremental `snova_pk_expander` calls. Differential runtime
tests use `SNOVA_I_K` Reference, Optimized, and AVX2 representatives plus forced
lane-count builds; the other directories are hash/source-pinned, not an
all-parameter runtime matrix. A deliberate corruption of captured C output is
correctly detected by the comparator. Tests use a Python `hashlib.shake_128`
Eq. (1.4) oracle:

| Implementation & build | `input_bytes in 0..152` (`1,400` B output) | `inlen = 16`, output requests `0..4,032` | Incremental `snova_pk_expander` (`inlen = 16`: `1,349` x `1` B / half-batch `2 x (84*P) + 168*P`) |
|---|---|---|---|
| `Reference` `symmetric_ref.c` | `0 / 153` mismatches | `0 / 4,033` exact-length mismatches | N/A (stateless single-shot) |
| `Optimized` `symmetric.c` `x1` (`-mno-avx2`) | `0 / 153` mismatches | `0 / 4,033` exact-length mismatches (canary clean) | Fails at byte **`168`** (`1 * 168`; 1-byte tail `4e4e4e4e4e4e` vs. `b9da51e40556`) |
| `Optimized` `symmetric.c` `x4` (`-mavx2`) | **`133 / 153` mismatches** (all `r in {1..7}`; `0 / 20` for `r = 0`) | `0 / 4,033` exact-length mismatches (canary clean) | Fails at byte **`672`** (`4 * 168`; 1-byte tail `babababababa` vs. `b9da51e40556`) |
| `Optimized` `symmetric.c` `x8` (`SIMULATE_AVX512` & native `-mavx512f`) | **`133 / 153` mismatches** (all `r in {1..7}`; `0 / 20` for `r = 0`; both tested, seed sweeps identical) | `0 / 4,033` exact-length mismatches (canary clean) | Fails at byte **`1,344`** (`8 * 168`; 1-byte tail `b9b9b9b9b9b9` vs. `b9da51e40556`) |
| AVX2 `snova_shake_ref.c` (GFNI source-pinned) | `0 / 153` mismatches | `0 / 4,033` **padded-output** calls | N/A |
| AVX2 `snova_shake_opt.c` `x4` one-shot (GFNI source-pinned) | **`133 / 153` mismatches** (all `r in {1..7}`; `0 / 20` for `r = 0`) | `0 / 4,033` **padded-output** calls; not exact-length tests | N/A |
| AVX2 `snova_shake_stream_*` `x4` | **`133 / 153` mismatches**; one-shot == stream for the seed sweep | `0 / 4,033` exact-length, truncating full-batch reads | Full `4 * 168` B batches; `0` mismatches at `16` B seed |
| AVX2 `snova_shake_opt.c` (forced `-DPARALLELISM=1`) | **`133 / 153` mismatches** (`byteIOIndex / 8` truncation) | `0 / 4,033` **padded-output** calls | N/A |
| AVX2 one-shot `x4` and forced `x1`, output lengths `0..64` | N/A | **56/56** non-multiple-of-8 tails untouched; `0` complete-word prefix mismatches and `0` guard failures | N/A |
| Repaired controls (`symmetric.c` `x1`/`x4`/sim-`x8` & XKCP one-shot/stream `x4`) | **`0 / 153` mismatches** | **`0` mismatches**; exact for `symmetric.c` and stream, padded for one-shot XKCP | **`0` mismatches** (`1`-byte tail `b9da51e40556` exact; half-batch exact) |

## Classification and limits

Informational / Confirmed / Implementation:

- The balanced caller audit finds 16-byte seeds (`16 % 8 == 0`) in shipped
  calls, either one-shot or through the AVX2/GFNI full-batch streaming reader.
  The 16-byte seed avoids the demonstrated seed-offset defect. Exact-length and
  padded-output evidence is labelled separately above; this is not a claim that
  every direct helper call at every output length was tested. No shipped-caller
  failure or stale-tail security impact is demonstrated.
- Informational is retained because these are internal helpers, not documented
  supported public APIs. Direct reuse with a non-multiple-of-8 seed can diverge
  from Eq. (1.4), incremental exact-remainder calls can duplicate bytes, and
  unaligned one-shot XKCP output can leave a tail untouched. Exported symbols
  alone do not justify elevating those latent helper defects to Low.
- Runtime coverage is representative (`SNOVA_I_K` and forced lane counts);
  broad directory/parameter scope is source-derived from pinned identical
  files, not an all-parameter runtime certification.

## Proposed fixes

For the seed/counter defect, either enforce `input_bytes <= 152 &&
input_bytes % 8 == 0` explicitly or index the domain byte (`b = input_bytes + 8`)
and each counter byte (`b = input_bytes + i`, `0 <= i < 8`) via the true
word-interleaved lane offset `((b / 8) * PARALLELISM + idx) * 8 + (b % 8)`.
Change strict `>` to `>=` at `symmetric.c:183` for exact-remainder incremental
calls. Those seed/incremental repairs are verified across `x1`, `x4`, simulated
`x8`, and one-shot/streaming XKCP `x4` controls.

Separately, enforce `output_bytes % 8 == 0` in one-shot XKCP to match the
reference helper's contract, or implement a byte-wise output tail. The local
repaired controls do **not** claim to repair that output tail; the canary witness
only documents the original behavior.

Upstream issue
[`PQCLAB-SNOVA/SNOVA#21`](https://github.com/PQCLAB-SNOVA/SNOVA/issues/21)
tracked the surviving single-shot `src/symmetric.c` assumption on upstream
`main` (which had already removed the incremental `snova_pk_expander` API and
does not carry the Round 3 `shake_xkcp` tree), and the SNOVA team opened pull
request
[`PQCLAB-SNOVA/SNOVA#22`](https://github.com/PQCLAB-SNOVA/SNOVA/pull/22)
(*"symmetric: assert the seed length the SHAKE pk expander assumes"*). That
upstream change has not been evaluated as a revised submission, and the pinned
Round 3 classification is unchanged.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_25.py
```

Requires Python 3 and GCC on an x86-64 AVX2 host. Native AVX-512 is tested
alongside `SIMULATE_AVX512` when available; otherwise the result is visibly
`PASS_WITH_SKIP` and x8 evidence is simulated only. Runs in about 15–20 s inside
a temporary directory and modifies no submitted file.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-25
```
