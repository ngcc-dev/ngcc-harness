#!/usr/bin/env python3
"""kem-29-6 (Status: Proof gap, Severity: Medium): audit Polar-KEM's [Proven]
IND-CPA (Theorem 5.3 / Appendix B.1) and QROM IND-CCA2 (Theorem 5.4 /
Appendix B.2) proof defects in polarkem-spec.tex (and kem-29-spec.pdf/.md
when present).

Standard library only; writes no files.
"""
from __future__ import annotations

import math
from pathlib import Path
import re
import shutil
import subprocess
import sys


ID = "kem-29-6"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent if (HERE / "Submission_Package").is_dir() else Path.cwd()
CAND = ROOT / "kem-29"
SPEC_TEX = CAND / "Submission_Package" / "Algorithm_Text" / "polarkem-spec.tex"
SPEC_BIB = CAND / "Submission_Package" / "Algorithm_Text" / "references.bib"
SPEC_MD = CAND / "kem-29-spec.md"
SPEC_PDF = CAND / "kem-29-spec.pdf"

# Parameter sets from Table 1 (N, q, L) and Definition 4.1 (ternary error).
PARAM_SETS = (
    ("PolarKEM-128", 512, 12289, 5),
    ("PolarKEM-256", 1024, 12289, 5),
    ("PolarKEM-512", 2048, 18433, 6),
)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}", file=sys.stderr)
    raise SystemExit(1)


def audit_tex() -> None:
    tex = SPEC_TEX.read_text(encoding="utf-8")
    bib = SPEC_BIB.read_text(encoding="utf-8")

    # Strip the preamble macro definitions before counting confidence-tag uses.
    doc_start = tex.index(r"\begin{document}")
    preamble, body = tex[:doc_start], tex[doc_start:]

    if r"\newcommand{\prv}" not in preamble or r"\newcommand{\heuTag}" not in preamble:
        fail("expected \\prv and \\heuTag macro definitions in preamble")

    prv_uses = re.findall(r"\\prv\b", body)
    heu_uses = re.findall(r"\\heuTag\b", body)
    if len(prv_uses) != 2 or len(heu_uses) != 3:
        fail(f"expected 2 \\prv and 3 \\heuTag uses in body, got {len(prv_uses)} and {len(heu_uses)}")
    print("[1] Confidence tags in polarkem-spec.tex: [Proven]=2 (\\prv), [Heuristic]=3 (\\heuTag)")

    qh_matches = [m.start() for m in re.finditer(r"q_H\b", body)]
    qd_matches = [m.start() for m in re.finditer(r"q_D\b", body)]
    b2_matches = [m.start() for m in re.finditer(r"\\mathcal\{B\}_2\b", body)]
    if len(qh_matches) != 2:
        fail(f"expected exactly 2 q_H occurrences in body, got {len(qh_matches)}")
    if len(b2_matches) != 1:
        fail(f"expected exactly 1 \\mathcal{{B}}_2 occurrence in body, got {len(b2_matches)}")

    thm_cca_start = body.index(r"\begin{theorem}[IND-CCA2 Security of \polarKem]")
    thm_cca_end = body.index(r"\end{theorem}", thm_cca_start)
    if not all(thm_cca_start <= pos <= thm_cca_end for pos in qh_matches):
        fail("q_H appears outside Theorem 5.4's statement")
    if not (thm_cca_start <= b2_matches[0] <= thm_cca_end):
        fail("\\mathcal{B}_2 appears outside Theorem 5.4's statement")

    app_proofs = body[body.index(r"\section{Security Proof Details}") :]
    app_b1 = app_proofs[
        app_proofs.index(r"\subsection{Proof of Theorem~\ref{thm:indcpa}") :
        app_proofs.index(r"\subsection{Proof of Theorem~\ref{thm:indcca}")
    ]
    app_b2 = app_proofs[
        app_proofs.index(r"\subsection{Proof of Theorem~\ref{thm:indcca}") :
        app_proofs.index(r"\subsection{Concrete BKZ Cost Model}")
    ]
    if "q_H" in app_proofs:
        fail("q_H unexpectedly present in Appendix B")
    if r"\Adv^{\polarLIP}(\mathcal{B}) + q_D \cdot \delta + \negl(\lambda)" not in app_b2:
        fail("Appendix B.2 concluding inequality changed")
    print(
        f"[2] Query-parameter audit: q_H=2 (both inside Theorem 5.4, 0 in sketches/Appendix B; "
        f"dropped in Appendix B.2 final bound), orphaned B_2=1, q_D={len(qd_matches)}"
    )

    for needle in (
        r"We provide the full proof of \INDCCA security",
        r"\mathcal{S}$ maintains a list of random oracle queries",
        r"Searches its random oracle list for $\mathbf{m}$",
        r"\cite{HofheinzHoewmannsKiltz}",
    ):
        if needle not in app_b2:
            fail(f"Appendix B.2 missing expected text: {needle}")

    cites = re.findall(r"\\cite\{([^}]+)\}", body)
    cited_keys = {k.strip() for grp in cites for k in grp.split(",")}
    for uncited_qrom_key in ("Saito", "Jiang"):
        if rf"\bibitem{{{uncited_qrom_key}}}" not in body and f"{{{uncited_qrom_key}," not in bib:
            fail(f"expected bibliography entry {uncited_qrom_key} missing")
        if uncited_qrom_key in cited_keys:
            fail(f"{uncited_qrom_key} unexpectedly cited in body")
    if "HofheinzHoewmannsKiltz" not in cited_keys:
        fail("expected HofheinzHoewmannsKiltz citation missing")
    print(
        f"[3] QROM simulation & bibliography audit: classical RO query-list simulator present in "
        f"Appendix B.2; cited keys={sorted(cited_keys)}; Saito (EUROCRYPT'18) and Jiang (CRYPTO'18) "
        f"uncited in body/appendices (0 citations)"
    )

    def_lip = body[
        body.index(r"\begin{definition}[\polarLIP Problem]") :
        body.index(r"\end{definition}", body.index(r"\begin{definition}[\polarLIP Problem]"))
    ]
    if r"An orthogonal matrix $\mathbf{O}'$ and unimodular matrix $\mathbf{U}$" not in def_lip:
        fail("Definition 5.1 search output changed")
    for needle in (
        r"We provide the full proof of \INDCPA security",
        r"uniformly random basis of an isometric lattice class",
        r"and the error $\mathbf{e}$ has sufficient entropy, $\mathbf{c}$ is computationally close to uniform",
        r"Since $K = \Extract(\mathbf{m})$ and $\Extract$ is a strong extractor",
        r"This completes the proof. \qed",
    ):
        if needle not in app_b1:
            fail(f"Appendix B.1 missing expected text: {needle}")
    if r"\textsc{SHA3-256}(\mathbf{m} \| \text{``PolarKEM-v1''})" not in body:
        fail("unseeded SHA3-256 Extract definition missing")


def audit_md() -> None:
    if not SPEC_MD.is_file():
        fail(f"missing {SPEC_TEX} and {SPEC_MD}")
    md = SPEC_MD.read_text(encoding="utf-8")
    # Exclude Section 1.2's definition bullets of [Proven] and [Heuristic] by slicing from "## 2 Preliminaries"
    body = md[md.index("## 2 Preliminaries") :]
    prv_n = body.count("**[Proven]**")
    heu_n = body.count("**[Heuristic]**")
    if prv_n != 2 or heu_n != 3:
        fail(f"expected 2 [Proven] and 3 [Heuristic] in kem-29-spec.md body, got {prv_n} and {heu_n}")
    print("[1] Confidence tags in kem-29-spec.md: [Proven]=2, [Heuristic]=3")

    qh_matches = [m.start() for m in re.finditer(r"q_H\b", body)]
    qd_matches = [m.start() for m in re.finditer(r"q_D\b", body)]
    b2_matches = [m.start() for m in re.finditer(r"\\mathcal\{B\}_2\b", body)]
    if len(qh_matches) != 2 or len(b2_matches) != 1:
        fail(f"expected q_H=2 and B_2=1 in kem-29-spec.md, got q_H={len(qh_matches)}, B_2={len(b2_matches)}")

    app = body[body.index("## B Security Proof Details") :]
    app_b1 = app[app.index("### B.1 Proof of Theorem 5.3") : app.index("### B.2 Proof of Theorem 5.4")]
    app_b2 = app[app.index("### B.2 Proof of Theorem 5.4") : app.index("### B.3 Concrete BKZ Cost Model")]
    if "q_H" in app:
        fail("q_H unexpectedly present in Appendix B")
    for needle in (
        "maintains a list of random oracle queries",
        "Searches its random oracle list for",
        "FO analysis from [5]",
    ):
        if needle not in app_b2:
            fail(f"Appendix B.2 missing expected text: {needle}")

    refs_idx = body.index("## 10 References")
    non_refs = body[:refs_idx] + body[body.index("## A Mathematical Background") :]
    refs_sec = body[refs_idx : body.index("## A Mathematical Background")]
    if "[30] T. Saito" not in refs_sec or "[31] H. Jiang" not in refs_sec:
        fail("Bibliography entries [30]/[31] missing in kem-29-spec.md")
    if "[30]" in non_refs or "[31]" in non_refs:
        fail("[30] or [31] unexpectedly cited outside References")
    for needle in (
        "uniformly random basis of an isometric lattice class",
        "has sufficient entropy",
        "Extract is a strong extractor",
    ):
        if needle not in app_b1:
            fail(f"Appendix B.1 missing expected text: {needle}")
    print(
        f"[2] Query-parameter & QROM audit (kem-29-spec.md): q_H=2 (0 in Appendix B), "
        f"orphaned B_2=1, q_D={len(qd_matches)}, [30]/[31] uncited (0 citations)"
    )


def main() -> None:
    if SPEC_TEX.is_file() and SPEC_BIB.is_file():
        audit_tex()
    else:
        audit_md()

    # Support-size bound for Game 1 -> Game 2. Shannon entropy alone would not
    # justify a TV bound. With M=sum K_l messages and 3^N ternary errors,
    # |Supp(c)| <= 2^M * 3^N and TV(P,U) >= 1 - |Supp(P)| / q^N.
    for name, n_dim, q_mod, levels in PARAM_SETS:
        sum_k = sum(n_dim // (1 << ell) for ell in range(levels))
        uniform_bits = n_dim * math.log2(q_mod)
        log_support_upper = sum_k + n_dim * math.log2(3)
        deficit_lower = uniform_bits - log_support_upper
        if deficit_lower <= 10.0 * n_dim:
            fail(f"{name}: unexpected support deficit {deficit_lower}")
        print(
            f"    {name} (N={n_dim}, q={q_mod}, L={levels}): M={sum_k}, "
            f"N*log2(q)={uniform_bits:.6f}, log2|Supp(c)|<={log_support_upper:.6f}; "
            f"TV >= 1 - 2^-{deficit_lower:.6f}"
        )

    # Optional cross-check against kem-29-spec.pdf or kem-29-spec.md when available.
    if SPEC_PDF.is_file() and shutil.which("pdftotext"):
        pdf_txt = subprocess.check_output(
            ["pdftotext", "-layout", str(SPEC_PDF), "-"], text=True
        )
        if pdf_txt.count("[Proven]") != 2 or pdf_txt.count("[Heuristic]") != 3:
            fail("PDF [Proven]/[Heuristic] badge counts disagree with TeX source")
        if len(re.findall(r"\bqH\b", pdf_txt)) != 2:
            fail("PDF qH count != 2")
        print("[4] Cross-checked kem-29-spec.pdf via pdftotext: [Proven]=2, [Heuristic]=3, qH=2")
    elif SPEC_MD.is_file():
        md_txt = SPEC_MD.read_text(encoding="utf-8")
        if md_txt.count("[Proven]") != 2 or md_txt.count("[Heuristic]") != 3:
            fail("kem-29-spec.md [Proven]/[Heuristic] counts disagree with TeX source")
        print("[4] Cross-checked kem-29-spec.md: [Proven]=2, [Heuristic]=3")
    else:
        print("[4] PDF/MD cross-check skipped (archive TeX/Bib verified directly)")

    print(
        f"PROOF-GAP {ID}: Theorems 5.3 and 5.4 ([Proven]) lack valid decisional/QROM reductions; "
        f"Game 2's uniform replacement is statistically unjustified by the support-size bounds above. "
        f"No additional attack is demonstrated"
    )


if __name__ == "__main__":
    main()
