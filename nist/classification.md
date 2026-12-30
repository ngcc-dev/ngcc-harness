# NIST additional-signature report classification

This policy is specific to the NIST additional digital signature process. It
uses the required EUF-CMA model, claimed security categories, and evaluation
criteria on the official [NIST call page](https://csrc.nist.gov/Projects/pqc-dig-sig/standardization/call-for-proposals)
and in the [call PDF](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/call-for-proposals-dig-sig-sept-2022.pdf).
The call permits security estimates to assume at most `2^64` chosen-message
signing queries. Ratings here are independent project assessments, not ratings issued by NIST.
NGCC findings may supply prior evidence, but their ratings do not transfer
automatically.

Reports live beside each scheme as `Scheme-1.md`, `Scheme-2.md`, and so on.
Numbers are sequential within a scheme and remain stable when a report is
updated. The report identifies the affected version and parameter sets,
attacker access, result, evidence, limitations, remediation and reproduction
command. Historical attacks and withdrawn claims are labeled explicitly;
an earlier break is not automatically a break of a redesigned On-Ramp Round 3 scheme.

Each numbered report carries a `Credit` attribution and independent
`Severity`, `Status`, `Layer`, `Affected`, `Discovery`, `Exploitation`, and
`Remediation` fields. These use the same
classification axes as the NGCC study, but severity is assessed against the
NIST additional-signature call and the submission's own claims. An earlier
NGCC rating is evidence, not a rating that automatically transfers here.

Ratings describe cryptanalytic impact on the **affected scheme and parameters**:

| Rating | Interpretation |
|---|---|
| Critical | Full key recovery or general forgery invalidates the intended security target of a recommended parameter set; state query/work requirements and whether demonstrated or estimated. |
| High | A serious failure short of a required-property break: for example, a well-supported recovery/forgery path with one material gap, an end-to-end timing/cache side-channel recovery without an explicit constant-time claim, failure of a claimed SUF-CMA property when EUF-CMA remains intact, or a demonstrated break confined to non-recommended alternative parameter sets. |
| Medium | Confirmed repeated or measured leakage without recovery, a material constant-time rewrite, a demonstrated failure of an unclaimed stronger security property such as SUF-CMA, or a substantive binding/robustness defect whose attack consequence is unresolved. |
| Low | Source-level secret dependence without a measured channel when a local repair is known, or another narrow security-relevant robustness/API weakness. |
| Informational | Historical context, a withdrawn claim, a loss generic to a proof technique, a non-timing physical side-channel attack (such as power, electromagnetic, or fault analysis) against unhardened/unmasked code that makes no resistance claim for that channel, or an observation without an established attack and with no candidate-specific security consequence on this pinned version. |

A Critical rating does not mean every parameter can be attacked cheaply.
The result, concrete costs, scope and confidence must accompany the rating.
These are project assessments under the NIST evaluation baseline, not CVSS
scores or NIST-issued ratings. Strong-unforgeability, side-channel or fault
models are distinguished from the required EUF-CMA model.

Memory-residue and microarchitectural reports must state the required attacker
access (for example same-process execution, dead-stack disclosure, or local
timing measurement). Recovery or forgery that additionally assumes in-process
stack disclosure is not a black-box EUF-CMA break and cannot by itself support
Critical or High; absent an independent supported attack path, the demonstrated
implementation weakness follows the ordinary Low/Informational rules.

External results and attacks against hypothetical, modified, or non-submitted
verifiers are context, not evidence that the pinned implementation accepts the
attack. They do not raise the pinned report's severity. A demonstrated
specification/code interoperability mismatch is rated for that mismatch alone;
any omitted-check forgery hypothesis is labeled separately and remains unevaluated
until its target and parameter-set permissions are established from primary sources.

Critical is reserved for a break of a parameter set that the submission
recommends. A demonstrated key recovery or forgery that is confined to
non-recommended alternative parameter sets listed in the specification is
High: it is a serious failure of the submitted design, but the required
property is not shown to fail for the parameter sets the submission proposes.
The report title and `Affected` field must state that scope. Estimates, leads
and proof gaps that concern only alternative sets follow the ordinary rules.

A candidate-specific proof gap is normally Low when a reproduced calculation
shows that the submitted reduction becomes ineffective within NIST's stated
evaluation budget, but no attack follows. Generic looseness without a concrete
boundary is Informational. A limitation that the submission itself identifies
as a proof artifact remains Informational only when it is generic looseness
without a reproduced concrete boundary. A candidate-specific calculation that
makes the submitted reduction ineffective within NIST's stated evaluation
budget is Low even when the submission acknowledges the loss and no attack
follows. High requires a supported recovery or forgery path with a material
remaining gap; failure of a proof alone is not High.

A live, candidate-specific security-relevant defect is normally Low or above,
following the NGCC classification policy, when its consequence is
demonstrated in a submitted or supported build or through the submitted API.
In particular, a fail-open ignored randomness, allocation or primitive failure,
a resource leak in normal execution, an attacker-triggerable crash or hang
reachable through the submitted API, a canonicality or key-validation gap, and a
specification/code mismatch that breaks interoperability are Low when that
consequence is shown and no stronger one is. By contrast, a fail-closed
`NULL`-dereference crash on an unchecked fixed-size allocation (out-of-memory
failure with no attacker-controlled allocation size, no silent success, and no
resource leak), a behaviour shown to have no effect, a condition of negligible
probability for honest use, or a property that needs inputs an honest party
never produces stays Informational until such a consequence is demonstrated.
A candidate-specific false premise or invalid proof step is Low / Proof gap
even without a numeric boundary; the absence of a formal proof for a claimed
property is not by itself Low. Informational remains for losses generic to a
proof technique, historical or withdrawn records, the misuse cases rated
Informational by the randomness-reuse rule below, and non-timing physical
side-channel attacks against code without a matching resistance claim under the
physical side-channel rule below.

The `2^64` chosen-message figure is an estimation assumption, not a hard
boundary on relevant attacks. NIST's call §4.B.2 (physical p.14) says that
attacks using more messages may also be considered and that NIST is primarily
concerned with classical, rather than quantum, queries to the signing oracle.
Reports therefore state both the query count and query model; crossing `2^64`
does not by itself make an attack irrelevant, and a quantum-query reduction is
not presented as the call's primary signing-oracle model.

A concrete security-margin calculation may be a Low / Lead without a
demonstrated attack when it is candidate-specific, reproducible from a primary
model, and leaves less than two bits of margin under that model while a
documented unresolved modeling choice could erase the margin. The report must
identify the omitted cost, memory assumption, or heuristic and must not present
the calculation as an attack. A model-dependent observation without such a
concrete boundary is Informational.

`Status` describes evidence strength, independently of severity:

- **Confirmed:** source/specification reasoning, a mathematical certificate,
  or a controlled reproducible experiment directly establishes the exact
  reported behavior. This does not imply end-to-end exploitation.
- **Probable:** the mechanism and consequence are strongly supported, but an
  important source, platform, or experimental step remains unchecked.
- **Lead:** a plausible candidate-specific attack still depends on a material
  unvalidated assumption or experiment.
- **Proof gap:** a claimed theorem, reduction, or bound is insufficient, but
  an attack of the claimed strength has not been established.
- **Withdrawn:** the stable report is false, duplicate, out of scope, or
  superseded. Withdrawn reports have Informational severity. A withdrawn
  *candidate* or claim is recorded separately from report status.

`Layer` identifies the root cause:

- **Design:** the normative construction, parameter choice, proof, or
  advertised portable performance profile contains the weakness.
- **Implementation:** submitted code introduces an API, parser,
  memory-safety, arithmetic, or randomness defect not required by the design.
- **Side-channel:** the finding depends on a timing, branch, cache, division,
  power, fault, or other execution trace and does not meet the Design rule.
- **Evaluation:** the issue is confined to KAT, archive, build, provenance, or
  other evaluation material.

`Affected` states succinctly which submitted implementations or backends (or,
for a `Design` finding, which parameter sets) are affected, together with any
essential target, compiler, build, backend, or API condition, while excluding
code snippets, file or line lists, attack summaries, and verification
matrices.

`Discovery` records the reasoning needed to identify and substantiate the
mechanism, rather than severity or attack runtime: **Trivial** for direct local
inspection; **Moderate** for focused review or a standard attack pattern;
**Non-trivial** for a multi-step candidate-specific argument; and **Hard** for
substantial new cryptanalytic insight or engineering.

`Remediation` may be **None** for an accurate historical or withdrawn-claim record that requires no change to the pinned submission.

`Exploitation` is a short factual boundary such as `source-only`,
`measured-channel`, `candidate-specific path`, or `end-to-end`. It states the
strongest completed step and the observation model. `Remediation` is
**None**, **Local**, **Moderate**, or **Architectural**, describing respectively
no change for an accurate historical record; a small constant-time/API repair;
a material implementation replacement or proof/parameter reassessment that
preserves the construction and API; or a change to the construction, API, or
advertised performance profile.

## Proposed fixes

When a report records a proposed change, whether communicated publicly or
privately and cleared for publication, it places that material in a
`Proposed fixes` subsection and attributes the source. An attributed attack or
concern about a proposed change may also be recorded there, clearly scoped to
the proposal. Recording a proposal does not establish that a revision is
correct, sufficient, complete, compatible, or secure, and it does not alter
the evaluated submission's classification. A revised candidate or package
requires separate evaluation against its exact specification and artifacts.

The pinned NIST submission remains the evaluation target. An attack that
requires a proposed modification does not change the submitted candidate's
headline severity or status; discussion of that modified variant belongs
under `Proposed fixes`, clearly distinguished from evidence about the
submission. A report may state that one attack route is independent of another
mechanism, but must not turn that observation alone into a verdict on a
proposed fix. An auditor-devised hypothetical variant belongs in a separate
analysis note, clearly marked as hypothetical; it is neither a candidate
finding nor a submitter-proposed fix.

The `Remediation` field remains an independent estimate of the burden of a
credible repair. A `Proposed fixes` subsection records attributed proposals
and their evaluation status; it does not certify that they achieve that
remediation.

## Constant-time classification

Constant-time surveys distinguish public control flow from operations on a
secret or secret-derived operand. A report answers, in order: what is secret;
who can observe the trace; whether a channel was measured and repeated;
whether observations have a candidate-specific map to a key or forgery; and
whether that map was executed end to end. Source-level review alone is not a
timing measurement or a constant-time certification.

| Evidence and consequence (timing/cache constant-time channel) | Usual severity |
|---|---|
| Secret branch/address in source, no measured channel, local repair | Low |
| Repeated secret leakage, measured channel, or material rewrite; no recovery | Medium |
| Fine-grained leakage intrinsic to an advertised fast path with no supplied or known competitive portable constant-time realization | High may be justified |
| Stable timing/cache oracle and candidate-specific recovery path with one channel or scale gap | High |
| End-to-end timing/cache recovery/forgery without an explicit constant-time claim | High |
| End-to-end timing/cache recovery/forgery contradicting an explicit constant-time claim | Critical |

### Non-timing physical side channels (power, EM, and fault analysis)

NIST submissions are expected to provide portable/reference and optimized
software implementations, not masked or physically hardened hardware
implementations, unless submitted code explicitly claims physical side-channel
or fault resistance. Grading unhardened reference code at `High` or `Critical`
for power, electromagnetic (EM), or physical fault attacks is unfair when no
resistance to those physical channels was claimed. Accordingly:

- A power, EM, or physical fault attack against submitted code that makes **no**
  explicit claim of resistance to that physical channel (whether unmasked or
  containing only ad-hoc/partial mitigations) is rated **Informational**. Here
  `Informational` means the physical threat model is outside the submission's
  claims, not that the code is immune; the report still retains the verified
  leakage surface, algebraic reconstruction, and masking or hardening guidance
  for implementers.
- Only when submitted code explicitly claims resistance to a non-timing
  physical channel (such as a submitted masked, power-hardened, or
  fault-resistant implementation) is an attack graded against that claim, using
  the same evidence ladder as timing side channels: `Low` for a source-level
  countermeasure defect without a measured channel, `Medium` for measured
  leakage or a defeated countermeasure without recovery, `High` for a recovery
  path with a remaining gap, and `Critical` for an end-to-end key recovery or
  forgery directly refuting the explicit physical-resistance claim.

Remediation does not mechanically set severity. Local normally supports Low;
a Moderate rewrite supports Medium only when the report independently
establishes repeated finer-grained leakage and explains why the affected trace
must be hidden. Architectural remediation may support High for an intrinsic
advertised fast path. A costly repair alone does not raise source-only secret
dependence above Low, particularly when the specification treats the observed
predicate as public or simulatable. Public-indexed tables, branches on public
lengths, and verifier rejection paths are not secret leaks. The absence of a
hardened implementation by itself does not prove a design defect.

## Entropy and malleability classification

The survey traces key-generation and signing entropy from the NIST
`randombytes` boundary to all scheme-specific expanders and salts. Seed replay
in KAT testing is a control, not an attacker capability. Deterministic
signing or a signer that deliberately ignores fresh external coins is an
observation until the specification, proof, nonce-reuse behavior, or a
demonstrated attack makes it security relevant. Entropy estimates count
reachable states under the scheme's actual derivation and domain separation
rather than just buffer widths.

### Stock NIST KAT random-number generators

Stock NIST Known-Answer Test (KAT) DRBG files (such as `rng.c` implementing
`AES256_CTR_DRBG` per `NIST-API-notes.pdf`) are deterministic test fixtures
provided to reproduce KAT vectors (`PQCgenKAT_sign`), not production entropy
sources. They are not intended to be used in production, must remain
deterministic rather than calling an operating-system CSPRNG, and neither
their unguarded KAT contract nor the absence of a bundled operating-system
entropy backend in a NIST submission package is treated as an implementation
vulnerability in the submission. Only candidate-specific defects — such as an
author-written deterministic DRBG compiled into core library targets for
ordinary builds (for example, `SNOVA-18`), or candidate wrapper code that
mishandles `randombytes` failure or weakens entropy derivation — are
registered as findings.

NIST's call §4.B.4 (physical p.18) identifies resistance to isolated coding
errors, random-number-generator malfunction, and nonce reuse as a desirable
property, rather than a minimum acceptability requirement. This project rates
a break that requires one exact repeat of the external signing-RNG output
Informational when the submission makes no explicit hedged-signing or
randomness-reuse-resistance claim. The report still records a demonstrated key
recovery or fresh-message forgery and its precise operational consequence.
Low or a stronger rating requires an additional candidate-specific trigger in
the claimed operating model, a contradiction of an explicit robustness claim,
or a break that does not require RNG failure. FAEST cross-profile reuse remains
Low because its trigger includes the specified deterministic-signing mode and
missing profile separation, rather than only an external RNG malfunction.

Malleability tests distinguish (1) a modified signed message that verifies to
the same message, which is relevant to SUF-CMA or canonical encoding, from (2)
a modification that verifies to a different message, which is a direct
EUF-CMA concern. Sampled mutation, truncation, extension, zero-input, and
wrong-key tests provide negative evidence only for the tested cases. A
demonstrated efficient transformation of a valid signature into a distinct
valid signature on the same message is normally Medium even when the
submission does not claim SUF-CMA: it is an end-to-end break of a commonly
used additional signature property, while leaving NIST's required EUF-CMA
target intact. Failure of an explicit SUF-CMA claim is normally High. An EUF-CMA
forgery is Critical when it defeats the claimed category of a recommended
parameter set, and High when it is confined to alternative sets.

Reproduction records separate the following evidence:

- **Runtime attack:** recover a usable equivalent signing key or forge under
  the stated access model, with fresh-message verification and a control.
- **Root-cause witness:** exercise the actual sampler/encoding or compute an
  exact distribution/identity linked to pinned source; this alone does not
  demonstrate the complete published key-recovery pipeline.
- **Cost/model check:** recompute dimensions, formulas or published parameter
  comparisons. A projected attack cost is not a timed attack run.
- **Source review / external result:** cite the primary paper, announcement
  and artifact, identifying which claims were independently reproduced here.

Cheap deterministic controls should run without network access. Expensive
attacks and optional dependencies have explicit commands; unavailable tools
produce a visible SKIP, never PASS. Pin external attack code by commit and
content hash. Do not silently replace the submitted implementation with an
upstream repair when assessing the pinned package.

`harvest.py` retains source-fetch tooling and appends retrieval records to
`harvests.jsonl`. Original documents and extracted text are cached outside
Git, with content hashes in the log. Offline verification requires the latest
successful record to match the current canonical source configuration and URL,
cached object hashes, required text anchors, and any pinned artifact hash.
Reports link directly to primary sources and identify publication/update dates
separately from retrieval dates. No harvest posts a comment or sends a message
to any external service.
