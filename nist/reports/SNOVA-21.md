# SNOVA-21 — Medium: Sage reference verifier accepts arbitrary bytes before the salt and non-canonical partial blocks (SUF-CMA malleability)

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: `Additional_Implementations/sage/snova.sage` (`expand_gf` lines 124–138, `verify` lines 478–481) across all nine recommended Table 5 `q = 16` parameter sets and Table 6 partial-block sets (`q16-III-l5` and odd-`q` alternatives including `Alt-A`); all five submitted C trees (`Reference_Implementation`, `Optimized_Implementation`, `Additional_Implementations/{generic,AVX2,GFNI}`) and EUF-CMA are unaffected
Discovery: Moderate
Exploitation: Trivial same-message SUF-CMA forgery in the submitted Sage reference verifier: inserting any arbitrary byte sequence immediately before the 16-byte salt of a valid unmodified C-generated signature (`c_sig[:-16] + extra + c_sig[-16:]`) produces distinct accepted signatures across all nine recommended Table 5 `q = 16` sets (`SNOVA_I_S` and `SNOVA_I_K` verified), while Table 6 `q16-III-l5` accepts `15/15` non-zero high-nibble mutations in byte `387` and `Alt-A` accepts both same-length non-canonical final blocks (`+19^9`) and `+8` zero bytes before the salt; unmodified C `crypto_sign_open` rejects every mutated signature and EUF-CMA remains intact
Remediation: Local
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

## Defect

The submitted SageMath reference implementation
(`Additional_Implementations/sage/snova.sage` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/sage/snova.sage`))
shares one parser (`expand_gf`) and one verifier (`verify`) across all
parameter sets supported by the script (all nine recommended Table 5 `q = 16`
sets as well as Table 6 alternatives over `q in {11, 13, 16, 19, 23}`). Two
coupled parsing bugs — directly mirroring the §1.8 specification omissions in
Algorithms 2, 20, and 21 (see [SNOVA-22](/nist/reports/SNOVA-22.html)) — break strong
unforgeability (SUF-CMA) and encoding canonicality:

1. **Unbounded pre-salt signature insertion
   (`snova.sage:478-481` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/sage/snova.sage#L478`),
   `snova.sage:124-138` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/sage/snova.sage#L124`)):**
   `verify(pk, sig_bytes, msg)` (lines 474–512; indicates acceptance by
   returning `None` without raising and rejection by raising `Exception`) slices
   the 16-byte salt from the *end* of `sig_bytes`, decodes the entire prefix
   `sig_bytes[:-16]`, and checks only a *lower* bound on the decoded
   field-element count — never checking
   `len(sig_bytes) == BYTES_GF(n * l * r) + 16`:

   ```python
   salt = sig_bytes[-16:]
   gfsig = expand_gf(sig_bytes[:-16], n * l * r, check=True)
   if len(gfsig) < n * l * r:
       raise Exception('Verify failed.')
   ```

   Meanwhile `expand_gf(data, num, check=False)` iterates through all bytes of
   `data` and silently discards every extra decoded element via `return res[:num]`:

   ```python
   def expand_gf(data, num, check=False):
       res = []
       idx = 0
       while idx < len(data):
           sum = 0
           for i in range(min(PACK_BYTES, len(data) - idx)):
               sum += int(data[idx + i]) * int(256**i)
           idx += PACK_BYTES
           for i in range(PACK_GF):
               res.append(from_int(int(sum) % q))
               sum = sum // q
           if check and sum:
               raise Exception('expand_gf illegal data')
       return res[:num]
   ```

   For `q = 16` (`PACK_BYTES = 1`, `PACK_GF = 2`), every byte value `0..255`
   reduces to `sum == 0` after two divisions by `16`, so `check=True` never
   rejects any inserted byte. Taking any valid signature `c_sig` for any of the
   nine recommended Table 5 `q = 16` sets and splicing **any** non-empty byte
   string `extra` immediately before the trailing 16-byte salt
   (`c_sig[:-16] + extra + c_sig[-16:]`) leaves both `gfsig` (the first
   `n * l * r` field elements) and `salt` (`sig_bytes[-16:]`) identical, so
   `verify()` returns `None` without raising on infinitely many byte-distinct
   signatures for the same `(pk, msg)`. For odd `q` (e.g., `Alt-A`, `q = 19`),
   inserting multiples of `PACK_BYTES` zero bytes (`+8` zero bytes on `Alt-A`)
   before the salt likewise leaves `sum == 0` in the extra blocks and passes
   `verify()` without raising.

2. **Missing partial-block canonicality check
   (`snova.sage:133-137` (`SNOVA/submission/SNOVA_Round3/Additional_Implementations/sage/snova.sage#L133`)):**
   Because the inner loop unconditionally runs `for i in range(PACK_GF)` rather
   than stopping at `len(res) < num` (as C's `expand_gf` does at
   `snova_ref.c:319-332` (`SNOVA/submission/SNOVA_Round3/Reference_Implementation/SNOVA_I_K/snova_ref.c#L319`)),
   the remainder check `if check and sum:` tests only `< q^{PACK_GF}` rather
   than `< q^{rem}` on a partial final block:
   - On Table 6 `q16-III-l5` (`n * l * r = 31 * 5 * 5 = 775`, odd), the final
     packed signature byte (`sig[387]`) carries one element in its low nibble
     and four padding bits in its high nibble. All `15/15` non-zero high-nibble
     mutations (`sig[387] ^= (h << 4)` for `h in 1..15`) produce `sum == 0`
     after two divisions by `16` and are truncated away by `res[:775]`, yielding
     15 same-length valid signature aliases in `snova.sage` (whereas C's
     `expand_gf` checks `byte_array[num / 2] & 0xF0` and rejects all `15/15`).
   - On Table 6 `Alt-A` (`q = 19`, `n * l * r = 744 = 49 * 15 + 9`), the final
     5-byte partial block (`sig[392:397]`) holds 9 elements `< 19^9`, while
     `256^5 > 3 * 19^9` and `256^5 < 19^{15}`. Adding `19^9` to the 5-byte
     little-endian integer yields a same-length non-canonical signature that
     reduces to `sum == 0` after 15 divisions in `snova.sage` and passes
     `verify()` (whereas C stops after 9 divisions, observes remainder `1 != 0`,
     and rejects).

By contrast, all five submitted C trees fix `BYTES_SIGNATURE` at compile time,
split attached `crypto_sign_open` inputs strictly at `CRYPTO_BYTES` (so pre-salt
insertions shift the salt into the message and fail verification `-1`), and stop
`expand_gf` at `out_idx < num` with explicit high-nibble / remainder rejection.

## Evidence

`SNOVA/reproduce_snova_21.py` copies `Additional_Implementations/sage/` into a
temporary directory (leaving zero bytecode or cache files under `submission/`),
pins `snova.sage` and `snova_ref.c` SHA-256 digests, generates genuine C
signatures from unmodified `Reference_Implementation` (`SNOVA_I_S`, `SNOVA_I_K`)
and `Additional_Implementations/generic` (`q16-III-l5`, `Alt-A`), and tests
unmodified C `crypto_sign_open`, unmodified `snova.sage`, and a repaired
`snova.sage` control (in `snova.sage`, `verify()` signals acceptance by
returning `None` without raising and rejection by raising `Exception`):

| Parameter set | Signature test vector | Unmodified C `crypto_sign_open` | Unmodified `snova.sage` `verify()` | Repaired `snova.sage` control |
|---|---|---:|---:|---:|
| `SNOVA_I_S` (Table 5) | Honest unmodified C signature (`272` B) | Accept (`0`) | **Accept (no raise)** | Accept (no raise) |
| `SNOVA_I_S` (Table 5) | 1-bit body flip (`272` B) | Reject (`-1`) | Reject (raises) | Reject (raises) |
| `SNOVA_I_S` (Table 5) | `c_sig[:-16] + b"\x00" + c_sig[-16:]` (`273` B) | Reject (`-1`) | **Accept (no raise)** | Reject (raises) |
| `SNOVA_I_S` (Table 5) | `c_sig[:-16] + b"\xde\xad\xbe\xef" + c_sig[-16:]` (`276` B) | Reject (`-1`) | **Accept (no raise)** | Reject (raises) |
| `SNOVA_I_K` (Table 5) | Honest unmodified C signature (`528` B) | Accept (`0`) | **Accept (no raise)** | Accept (no raise) |
| `SNOVA_I_K` (Table 5) | 1-bit body flip (`528` B) | Reject (`-1`) | Reject (raises) | Reject (raises) |
| `SNOVA_I_K` (Table 5) | `c_sig[:-16] + b"\x00" + c_sig[-16:]` (`529` B) | Reject (`-1`) | **Accept (no raise)** | Reject (raises) |
| `SNOVA_I_K` (Table 5) | `c_sig[:-16] + b"\xde\xad\xbe\xef" + c_sig[-16:]` (`532` B) | Reject (`-1`) | **Accept (no raise)** | Reject (raises) |
| `q16-III-l5` (Table 6) | Honest C sig (`404` B) / low-nibble flip | Accept (`0`) / Reject (`-1`) | Accept (no raise) / Reject (raises) | Accept (no raise) / Reject (raises) |
| `q16-III-l5` (Table 6) | `15/15` non-zero high-nibble mutations at `sig[387]` (`404` B) | Reject (`0/15` accepted) | **Accept (`15/15` no raise)** | Reject (`0/15` accepted) |
| `Alt-A` (Table 6) | Honest C sig (`413` B) / 1-bit flip | Accept (`0`) / Reject (`-1`) | Accept (no raise) / Reject (raises) | Accept (no raise) / Reject (raises) |
| `Alt-A` (Table 6) | Same-length non-canonical final block (`+19^9` on `sig[392:397]`, `413` B) | Reject (`-1`) | **Accept (no raise)** | Reject (raises) |
| `Alt-A` (Table 6) | `+8` zero bytes before salt (`421` B) | Reject (`-1`) | **Accept (no raise)** | Reject (raises) |

Note also that `expand_p22` calls the same `expand_gf(..., NUMGF_PK, check=True)`
without checking `len(pk)`; for recommended sets `HASH_PK` hashes the full raw
`pk` bytes via `shake_256(pk).digest(48)`, so trailing bytes on `pk` still alter
`msg_hash` and fail verification.

## Classification and limits

Medium / Confirmed / Implementation under the classification policy, directly
parallel to [MQOM-6](/nist/reports/MQOM-6.html):

- An efficient public transformation turns any valid signature into infinitely
  many distinct accepted signatures on the same `(pk, msg)` across all nine
  recommended Table 5 parameter sets (plus same-length non-canonical aliases on
  partial-block Table 6 sets), breaking SUF-CMA end to end.
- The defect is confined to `Additional_Implementations/sage/snova.sage`. All
  five submitted C implementation trees reject every mutated signature, and
  NIST's required EUF-CMA security property remains intact with no fresh-message
  forgery or secret-key leakage.

## Remediation

In `Additional_Implementations/sage/snova.sage`:

1. Enforce `len(sig_bytes) == BYTES_GF(n * l * r) + 16` at the start of
   `verify()` (and `len(pk) == 16 + BYTES_GF(NUMGF_PK)`).
2. In `expand_gf(data, num, check=False)`, check `len(data) == BYTES_GF(num)`
   when `check=True`, cap the inner element-extraction loop to
   `min(PACK_GF, num - len(res))` so partial final blocks leave non-zero
   padding in `sum` for `if check and sum:` to reject, and reject any unread
   trailing bytes.

## Reproduction

```sh
python3 SNOVA/reproduce_snova_21.py
# or, if `sage` is not on PATH:
SAGE_BIN=/path/to/sage python3 SNOVA/reproduce_snova_21.py
```

Requires Python 3, a C11 compiler, and SageMath (`sage` on `PATH`, or set
`SAGE_BIN` to the path of a `sage` executable; exits `77` if SageMath is
unavailable). Copies `sage/` into a temporary directory with `DOT_SAGE`
inside the temporary directory and `PYTHONDONTWRITEBYTECODE=1`, leaving
`submission/` untouched.

## Harness reproduction

From the `ngcc-harness` checkout, run the pinned source script through the harness-side dispatcher:

```sh
python3 nist/reproduce.py SNOVA-21
```
