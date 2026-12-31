#!/usr/bin/env python3
"""Import reviewed NIST signature reports into the public harness package.

The import is intentionally deterministic: no network access, timestamps, or
Git metadata enter the output.  Use --check in CI to prove that the checked-in
publication snapshot still matches a private analysis checkout.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import posixpath
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote, unquote


PACKAGE = Path(__file__).resolve().parent.parent
SCHEMES = ("SQIsign", "HAWK", "MQOM", "SDitH", "MAYO", "QR-UOV", "SNOVA", "UOV", "FAEST")
FAMILIES = {
    "SQIsign": "Isogeny signatures",
    "HAWK": "Lattice-based signatures",
    "MQOM": "MPC-in-the-Head signatures",
    "SDitH": "MPC-in-the-Head signatures",
    "MAYO": "Multivariate signatures",
    "QR-UOV": "Multivariate signatures",
    "SNOVA": "Multivariate signatures",
    "UOV": "Multivariate signatures",
    "FAEST": "Symmetric-based signatures",
}
PUBLIC_REPOSITORY = "https://github.com/ngcc-dev/ngcc-harness"
PRIVATE_PROJECT_NAME = "nist" + "-sig3"
REPORT_ID = re.compile(r"(?:FAEST|HAWK|MAYO|MQOM|QR-UOV|SDitH|SNOVA|SQIsign|UOV)-[1-9][0-9]*")
# Optional list in the analysis checkout: registered report IDs that are not
# yet cleared for publication (one per line, `#` comments allowed).
WITHHELD_LIST = "security/unpublished.txt"
FENCED_CODE = re.compile(r"(?m)(^[ \t]*`{3,}[^\n]*\n[\s\S]*?^[ \t]*`{3,}[ \t]*$)")
INLINE_CODE_OR_LINK = re.compile(
    r"(`+[^`\n]+`+)|(\[(?:`+[^`\n]+`+|[^\[\]`])+\]\()((?:[^()\s]|\([^()\s]*\))+)(\))"
)
NIST_API_NOTES_URL = (
    "https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/"
    "example%20file/api-notes-pqc-dig-sig-page.pdf"
)
CANDIDATE_FIELDS = (
    "order", "family", "scheme", "candidate_status", "package_round", "candidate_page",
    "spec_label", "spec_url", "spec_sha256", "archive_label", "archive_url",
    "archive_bytes", "archive_sha256",
)
MANIFEST_FIELDS = ("SourcePath", "SourceSHA256", "OutputPath", "OutputSHA256")
REPRODUCER_FIELDS = (
    "ID", "ScriptPath", "ScriptSHA256", "NeedsOfficialSource",
    "BuildDirectory", "BuildTarget", "Prerequisites",
)
NO_OFFICIAL_SOURCE = {"HAWK-1", "QR-UOV-4", "UOV-2", "UOV-3", "UOV-4"}
BUILD = {
    "FAEST-1": ("FAEST", "libs"),
    "QR-UOV-3": ("QR-UOV", "libs"),
    "SDitH-3": ("SDitH", "libs"),
    "SNOVA-6": ("SNOVA", "libs"),
    "SQIsign-1": ("SQIsign", "libs"),
}
PREREQUISITES = {
    "FAEST-1": "Python 3; pycryptodome; C compiler; make; OpenSSL development files",
    "HAWK-1": "Python 3; harvested public evidence for complete verification",
    "MQOM-2": "Python 3; numpy; numba; pycryptodome; joblib",
    "QR-UOV-3": "C compiler; make; OpenSSL development files",
    "SDitH-2": "Python 3; C compiler; make; cmake; pdftotext; OpenSSL development files",
    "SDitH-3": "C compiler; make; OpenSSL development files",
    "SNOVA-1": "C compiler",
    "SNOVA-6": "C compiler; make; OpenSSL development files",
    "SNOVA-7": "Python 3; C compiler",
    "SQIsign-1": "C compiler; make; GMP development files",
    "SQIsign-3": "C compiler; GMP development files",
    "SQIsign-4": "Python 3",
    "FAEST-3": "Python 3; GCC; OpenSSL 3 development files",
    "FAEST-4": "Python 3; C compiler; C++23 compiler; OpenSSL development files; x86-64 CPU with AVX2",
    "FAEST-5": "Python 3; GCC; OpenSSL development files; Linux glibc getrandom with LD_PRELOAD; optional C++23 compiler and AVX2 CPU for the AVX2 part",
    "MAYO-4": "Python 3; C compiler",
    "MQOM-4": "Python 3; C compiler; Valgrind with memcheck.h",
    "MQOM-5": "Python 3; optional pdftotext",
    "QR-UOV-5": "Python 3; GCC; OpenSSL development files; x86-64 Linux host with AVX2, BMI2, and AES-NI; optional host clang",
    "SDitH-4": "Python 3; cmake; GCC; make; objdump; x86-64 Linux host with single-CPU affinity pinning; optional clang",
    "SDitH-5": "Python 3; C compiler; pdftotext",
    "SNOVA-8": "Python 3; GCC; host clang 15 to 21; Valgrind with memcheck.h; optional objdump and x86-64 CPU with AVX2",
    "SNOVA-9": "Python 3; C compiler",
    "SQIsign-6": "Python 3; pdftotext",
    "UOV-6": "Python 3; GCC; host clang 15 to 21; objdump; Valgrind with memcheck.h; OpenSSL development files; x86-64 Linux host with single-CPU affinity pinning; optional powerpc64le-linux-gnu-gcc and powerpc64le-linux-gnu-objdump",
    "MAYO-5": "Python 3; pdftotext",
    "MAYO-6": "Python 3; optional SageMath for MAYO/analysis/unbalanced_schur_toy.sage",
    "QR-UOV-6": "Python 3; pdftotext",
    "SDitH-6": "Python 3; C compiler; pdftotext",
    "SNOVA-10": "Python 3; C compiler; OpenSSL 3.3 or later development files; linker with --wrap",
    "SNOVA-11": "Python 3",
    "UOV-7": "Python 3; C compiler; OpenSSL development files; 64-bit host; about 8 GiB free memory",
    "FAEST-6": "Python 3; C compiler; OpenSSL development files; linker with --wrap; optional pdftotext",
    "FAEST-7": "Python 3; GCC and G++ (C++23); OpenSSL development files; linker with --wrap; x86-64 CPU with AVX2, AES-NI, and PCLMUL",
    "FAEST-8": "Python 3; GCC and G++ (C++23); OpenSSL development files; 64-bit Linux glibc >= 2.26 with tcache enabled; x86-64 CPU with AVX2, AES-NI, and PCLMUL",
    "SDitH-7": "Python 3; GCC; linker with --wrap; pdftotext",
    "SDitH-8": "Python 3; C compiler",
    "SNOVA-12": "Python 3; GCC; make; nm; Linux glibc getrandom; x86-64 CPU with AVX2, AES-NI, and PCLMUL",
    "SNOVA-13": "Python 3; C compiler; optional ThreadSanitizer",
    "SNOVA-14": "Python 3; C compiler",
    "SNOVA-15": "Python 3; C compiler; optional host clang with UBSan, x86-64 CPU with AVX2, and objdump",
    "SNOVA-16": "Python 3; C compiler with POSIX pthread; optional x86-64 CPU with AVX2 and GFNI",
    "SNOVA-17": "Python 3; C compiler",
    "SNOVA-18": "Python 3; C compiler; optional x86-64 CPU with AVX2",
    "SNOVA-19": "Python 3; C compiler; optional x86-64 CPU with AVX2",
    "SQIsign-7": "Python 3; C compiler; make; ThreadSanitizer; optional pdftotext",
    "SQIsign-8": "Python 3; C compiler; make",
    "SQIsign-9": "Python 3; C compiler; make; optional pdftotext",
    "SQIsign-10": "Python 3; C compiler; make; UndefinedBehaviorSanitizer",
    "SQIsign-11": "Python 3; C compiler; make; Linux glibc getrandom",
    "SQIsign-12": "Python 3; C compiler; make; optional pdftotext",
    "SQIsign-13": "Python 3; C compiler; make; optional pdftotext",
    "SQIsign-14": "Python 3; C compiler; make",
    "SQIsign-15": "Python 3; C compiler; make; pdftotext",
    "SQIsign-16": "Python 3; C compiler; make; optional pdftotext",
    "SQIsign-17": "Python 3; C compiler; make; POSIX host with os.fork; optional pdftotext",
    "UOV-8": "Python 3; C compiler; OpenSSL development files; linker with --wrap",
    "UOV-9": "Python 3; C compiler; OpenSSL development files; linker with --wrap",
    "MQOM-6": "Python 3; numpy; pycryptodome; C compiler; OpenSSL development files; optional numba and joblib",
    "UOV-10": "Python 3; C compiler; OpenSSL development files; optional x86-64 CPU with AVX2, AES-NI, and PCLMUL",
    "MAYO-7": "Python 3; C compiler; OpenSSL development files; official MAYO, UOV, SNOVA, and QR-UOV sources (`make -C nist fetch`)",
    "UOV-11": "Python 3; C compiler; OpenSSL development files; official UOV, MAYO, SNOVA, and QR-UOV sources (`make -C nist fetch`)",
    "MQOM-7": "Python 3; C compiler; make; linker with --wrap",
    "MQOM-8": "Python 3; C compiler; make",
    "MQOM-9": "Python 3; C compiler; make",
    "MQOM-10": "Python 3; optional pdftotext",
    "SDitH-9": "Python 3; x86-64 GCC with -flto; optional objdump",
    "SDitH-10": "Python 3; GCC with POSIX pthread; optional x86-64 CPU with AVX2, AES-NI, and PCLMULQDQ",
    "SDitH-11": "Python 3; pdftotext; optional cryptographic-estimators 2.1.1 for --with-cryptographic-estimators",
    "MQOM-11": "Python 3; C compiler; make; optional pdftotext",
    "SDitH-12": "Python 3; GCC; linker with --wrap; 64-bit Linux glibc >= 2.32 with tcache enabled",
    "SDitH-13": "Python 3; cmake; GCC; objdump; linker with --wrap; x86-64 Linux host",
    "SDitH-14": "Python 3; GCC; linker with --wrap; pdftotext",
    "SDitH-15": "Python 3; GCC; linker with --wrap; optional x86-64 CPU with AVX2, AES-NI, and PCLMULQDQ",
    "SDitH-16": "Python 3; GCC; linker with --wrap; pdftotext",
    "MQOM-12": "Python 3; GCC; make; objdump; linker with --wrap; UndefinedBehaviorSanitizer (-fsanitize=alignment); 64-bit Linux glibc host with AVX-512F and AVX-512VL",
    "SDitH-17": "Python 3; C compiler; UndefinedBehaviorSanitizer; optional x86-64 CPU with AVX2, AES-NI, and PCLMULQDQ",
    "FAEST-9": "Python 3; GCC; objdump; i386/-m32 object compiler (gcc -m32 or clang --target=i386-linux-gnu); Linux host with ~512 MiB anonymous mmap",
    "FAEST-10": "Python 3; GCC with POSIX pthread; OpenSSL development files; 64-bit Linux glibc >= 2.26 with tcache enabled",
    "FAEST-11": "Python 3; GCC; C++23 host clang++ and g++; objdump; Valgrind with memcheck.h; OpenSSL development files; x86-64 Linux CPU with AVX2, AES-NI, and PCLMUL",
    "MQOM-1": "Python 3; GCC; x86-64 Linux host with single-CPU affinity pinning",
    "SDitH-1": "Python 3; cmake; GCC; make; objdump; x86-64 Linux host with single-CPU affinity pinning; optional clang",
    "SQIsign-2": "Python 3; cmake; GCC; make; objdump; GMP development files; x86-64 Linux host with single-CPU affinity pinning",
    "FAEST-12": "Python 3; GCC with POSIX pthread; OpenSSL development files; pdftotext",
    "MAYO-8": "Python 3; C compiler; pdftotext; optional x86-64 CPU with AVX2",
    "MQOM-13": "Python 3; C compiler; make; linker with --wrap; optional pdftotext",
    "MQOM-14": "Python 3; C compiler; make; optional pdftotext",
    "QR-UOV-7": "Python 3; GCC; OpenSSL development files; pdftotext",
    "QR-UOV-8": "Python 3; GCC; OpenSSL development files; pdftotext; x86-64 Linux host with AVX2, BMI2, and AES-NI",
    "QR-UOV-9": "Python 3; x86-64 Linux host; GCC; objdump; OpenSSL development files; optional host clang, Valgrind with memcheck.h, and aarch64/ppc64le GCC cross-compilers",
    "SNOVA-20": "Python 3; x86-64 Linux host; GCC; objdump; optional host clang and aarch64/ppc64le GCC cross-compilers",
    "SQIsign-18": "Python 3; C compiler; make; pdftotext",
    "SQIsign-19": "Python 3; x86-64 Linux host; host clang; GCC; cmake; make; objdump; Valgrind with memcheck.h; optional pdftotext",
    "SQIsign-20": "Python 3; C compiler; make; pdftotext",
    "SQIsign-21": "Python 3; C compiler; cmake; make; optional pdftotext",
    "SQIsign-22": "Python 3; x86-64 Linux host; GCC; cmake; make; objdump; Valgrind with memcheck.h; optional gcc -m32 and pdftotext",
    "UOV-12": "Python 3; GCC with AddressSanitizer; linker with --wrap; OpenSSL development files; x86-64 Linux host with AVX2, AES-NI, and GFNI",
    "FAEST-13": "Python 3; GCC; OpenSSL development files; pdftotext",
    "FAEST-14": "Python 3; GCC; OpenSSL development files; pdftotext; optional C++23 g++ on an x86-64 CPU with AVX2, AES-NI, and PCLMUL",
    "FAEST-15": "Python 3; GCC; OpenSSL development files; pdftotext",
    "MQOM-15": "Python 3; C compiler with POSIX pthread; make; pdftotext",
    "QR-UOV-10": "Python 3; GCC with POSIX pthread; OpenSSL development files; pdftotext; optional x86-64 CPU with AVX2, BMI2, and AES-NI",
    "SQIsign-23": "Python 3; pdftotext",
    "MAYO-9": "Python 3; GCC with AddressSanitizer; linker with --wrap; pdftotext; optional x86-64 CPU with AVX2 and AES-NI",
    "FAEST-16": "Python 3; GCC; OpenSSL development files; 64-bit Linux LP64 host with 32-bit unsigned int and ~4.1 GiB PROT_READ anonymous MAP_NORESERVE virtual address space",
    "FAEST-17": "Python 3; GCC and G++ (C++23) with POSIX pthread; OpenSSL development files; 64-bit Linux x86-64 with AVX, AVX2, BMI1, BMI2, FMA, MOVBE, ABM, POPCNT, F16C, RDRAND, FSGSBASE, AES-NI, and PCLMULQDQ",
    "FAEST-18": "Python 3; GCC and G++ (C++23); OpenSSL development files; linker with --wrap; UBSan (-fsanitize=alignment,nonnull-attribute); pdftotext; 64-bit Linux x86-64 with AVX, AVX2, BMI1, BMI2, FMA, MOVBE, ABM, POPCNT, F16C, RDRAND, FSGSBASE, AES-NI, and PCLMULQDQ",
    "MAYO-10": "Python 3; pdftotext; host GCC and objdump; RISC-V GCC cross-compiler and matching objdump (riscv64-* for the full default-RV64 plus explicit-RV32 matrix; riscv32-* gives a reduced target set)",
    "MAYO-11": "Python 3; GCC (C99); pdftotext",
    "MAYO-12": "Python 3 on a little-endian host (SKIP otherwise); GCC with POSIX pthread and mmap/mprotect; pdftotext; optional GCC ThreadSanitizer (-fsanitize=thread)",
    "MQOM-18": "Python 3; GCC; make; 64-bit Linux LP64 host with 32-bit unsigned int and ~4.1 GiB PROT_READ MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE virtual address space",
    "MQOM-19": "Python 3; GCC with POSIX pthread; make; objdump",
    "MQOM-20": "Python 3; x86-64 GCC with AVX2; OpenSSL development files; make; ar; optional CPU with AVX-512F and AVX-512VL for the additional avx2->avx512 check",
    "MQOM-21": "Python 3; GCC",
    "SDitH-18": "Python 3; cmake; GCC; make (Unix Makefiles); 64-bit LP64 host with 32-bit unsigned int and ~4.1 GiB MAP_NORESERVE anonymous mmap; optional x86-64 CPU with AVX2, AES-NI, PCLMULQDQ, and SSE2 for Optimized runtime witnesses",
    "MQOM-16": "Python 3; GCC; linker with --wrap",
    "MQOM-17": "Python 3; pdftotext",
    "SNOVA-21": "Python 3; C compiler; SageMath",
    "SNOVA-22": "Python 3; C compiler; pdftotext",
    "SNOVA-23": "Python 3; GCC with AddressSanitizer",
    "SQIsign-24": "Python 3; C compiler; make; pdftotext",
    "SQIsign-25": "Python 3; C compiler; make; pdftotext",
    "UOV-13": "Python 3; C compiler; OpenSSL development files; pdftotext",
    "UOV-14": "Python 3; GCC; OpenSSL development files; linker with --wrap; pdftotext",
    "MAYO-13": "Python 3; GCC with POSIX pthread; pdftotext; optional x86-64 CPU with AVX2",
    "MAYO-14": "Python 3; GCC; pdftotext",
    "SNOVA-24": "Python 3; GCC; make; linker with --wrap; optional x86-64 CPU with AVX2 and GFNI",
    "SNOVA-25": "Python 3; C compiler; x86-64 CPU with AVX2; optional AVX-512F",
    "SDitH-19": "Python 3 on a 64-bit host; clang with --target=wasm32; wasm-ld; Node.js (node) with ~1.25 GiB WebAssembly.Memory; host 64-bit C compiler (gcc/cc) for the LP64 control; optional RV32 clang, ld.lld, and spike",
    "SDitH-20": "Python 3 on a 64-bit little-endian POSIX host with fork(); C compiler (gcc/cc); optional x86-64 CPU with AVX2, AES-NI, PCLMULQDQ, and SSE2",
    "SDitH-21": "Python 3 on a POSIX host with fork(); C compiler (gcc/cc); optional x86-64 CPU with AVX2, AES-NI, PCLMULQDQ, and SSE2",
    "SQIsign-26": "Python 3; C compiler; make; pdftotext",
    "SQIsign-27": "Python 3; C compiler; make; POSIX host with os.fork",
}


def public_inputs(source: Path) -> list[str]:
    """Files needed to inspect, fetch, build, and run the public witnesses."""
    paths = {
        "api/Makefile",
        "api/nist_sig.c",
        "api/nist_sig_api.h",
        "api/nist_sig_shim.c",
        "doc/NIST-rules.md",
        "FAEST/survey_runtime.py",
        "HAWK/survey_runtime.py",
        "MAYO/survey_runtime.py",
        "QR-UOV/kat/1q127L3-aes.tsv",
        "QR-UOV/kat/1q127L3-shake.tsv",
        "QR-UOV/kat/1q31L3-shake.tsv",
        "QR-UOV/kat/1q7L10-shake.tsv",
        "SDitH/kat/cat1_fast.tsv",
        "SQIsign/kat/p324_3.tsv",
        "SQIsign/kat/p500_27.tsv",
        "SQIsign/kat/p664_17.tsv",
        "security/artifacts/SNOVA-LPN.json",
        "security/artifacts/SNOVA-LPN.md",
        "security/harvest.py",
        "security/harvests.jsonl",
        "security/reproduce_hawk_1.py",
        "security/reproduce_snova_upstream.py",
        "security/reproductions/SNOVA-1.json",
        "security/sources.json",
        # QR-UOV-3 imports this helper; it is not itself a finding entry point.
        "QR-UOV/reproduce_qruov_3_model.py",
    }
    if (source / "security/source-retirements.json").is_file():
        paths.add("security/source-retirements.json")
    paths.update(registered_reproducers(source))
    for scheme in SCHEMES:
        directory = source / scheme
        for name in (
            "Makefile", "libraries.json", "internal-parameters.json",
            "parameters.csv", "alternative-parameters.csv", "provenance.json",
            f"{scheme}-spec.md",
        ):
            if (directory / name).is_file():
                paths.add(f"{scheme}/{name}")
        for pattern in ("analysis/**/*.py", "analysis/**/*.sage", "analysis/**/*.gp", "analysis/**/*.json", "analysis/**/*.jsonl", "analysis/**/README.md"):
            paths.update(path.relative_to(source).as_posix() for path in directory.glob(pattern) if path.is_file())
    missing = [path for path in sorted(paths) if not (source / path).is_file()]
    if missing:
        raise SystemExit("missing public harness input(s): " + ", ".join(missing))
    return sorted(paths)


def withheld_ids(source: Path) -> set[str]:
    """Registered report IDs that the analysis checkout holds back from publication."""
    path = source / WITHHELD_LIST
    if not path.is_file():
        return set()
    identifiers: set[str] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        if not REPORT_ID.fullmatch(entry):
            raise SystemExit(f"{WITHHELD_LIST}:{number}: invalid report ID {entry!r}")
        identifiers.add(entry)
    return identifiers


def publishable_findings(source: Path) -> tuple[list[dict[str, str]], bytes, list[dict[str, str]]]:
    """Return publishable registry rows, their CSV bytes, and the withheld rows.

    Rows of withheld reports are removed line by line, so the published
    registry is byte-identical to the source registry when nothing is held.
    """
    raw = (source / "security/findings.csv").read_bytes()
    rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8"), newline="")))
    held = withheld_ids(source)
    unknown = sorted(held - {row["ID"] for row in rows})
    if unknown:
        raise SystemExit(f"{WITHHELD_LIST} names unregistered report(s): " + ", ".join(unknown))
    if not held:
        return rows, raw, []
    lines = raw.decode("utf-8").splitlines(keepends=True)
    if len(lines) != len(rows) + 1:
        raise SystemExit("cannot withhold reports from a registry with multi-line records")
    kept = [lines[0]] + [line for line, row in zip(lines[1:], rows) if row["ID"] not in held]
    published = [row for row in rows if row["ID"] not in held]
    # Published numbers must stay gap-free per scheme: a gap would fail the
    # public checks and would show that lower-numbered reports are withheld.
    numbers: dict[str, list[int]] = {}
    for row in published:
        scheme, number = row["ID"].rsplit("-", 1)
        numbers.setdefault(scheme, []).append(int(number))
    for scheme, values in sorted(numbers.items()):
        if sorted(values) != list(range(1, len(values) + 1)):
            raise SystemExit(
                f"refusing to publish: {scheme} report numbers would not be sequential; "
                f"list every report numbered above a withheld one in {WITHHELD_LIST}, or renumber"
            )
    return (
        published,
        "".join(kept).encode("utf-8"),
        [row for row in rows if row["ID"] in held],
    )


def refuse_withheld_mentions(outputs: dict[str, bytes], withheld: list[dict[str, str]]) -> None:
    """Fail closed if any publication output names a withheld report or its script."""
    for row in withheld:
        needles = [re.compile(rb"(?<![A-Za-z0-9-])" + re.escape(row["ID"].encode("utf-8")) + rb"(?![0-9])")]
        script = Path(row.get("Reproducer") or "").name
        if script:
            needles.append(re.compile(re.escape(script.encode("utf-8"))))
        for path, content in sorted(outputs.items()):
            if any(needle.search(content) for needle in needles):
                raise SystemExit(
                    f"refusing to publish: {path} mentions a report listed in {WITHHELD_LIST}"
                )


def registered_reproducers(source: Path) -> set[str]:
    """Publish only scripts named by a registered finding, never draft witnesses."""
    findings, _, _ = publishable_findings(source)
    paths: set[str] = set()
    for row in findings:
        path = row.get("Reproducer") or ""
        if not path:
            continue
        parts = Path(path).parts
        if (Path(path).is_absolute() or ".." in parts or
                (parts[0] != row.get("Scheme") and path != "security/reproduce_hawk_1.py") or
                not Path(path).name.startswith("reproduce_") or
                not path.endswith(".py")):
            raise SystemExit(f"invalid registered reproducer path: {path}")
        paths.add(path)
    return paths


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def publication_text(data: bytes) -> bytes:
    """Normalize line endings and trailing whitespace in published text."""
    text = data.decode("utf-8")
    return ("\n".join(line.rstrip() for line in text.splitlines()) + "\n").encode("utf-8")


def normalize_analysis_readme(
    path: str, data: bytes, published: set[str] | None = None
) -> bytes:
    """Resolve scheme-report and unpublished links in copied auxiliary Markdown."""
    is_analysis_readme = "/analysis/" in path and path.endswith("/README.md")
    is_artifact_md = path.startswith("security/artifacts/") and path.endswith(".md")
    if not (is_analysis_readme or is_artifact_md):
        return data
    parent = posixpath.dirname(path)

    def rewrite_chunk(chunk: str) -> str:
        def replace(match: re.Match[str]) -> str:
            if match.group(1) is not None:
                return match.group(0)
            open_part, target, close_part = match.group(2), match.group(3), match.group(4)
            if target.startswith(("https://", "http://", "mailto:", "#")):
                return match.group(0)
            raw_path, has_frag, raw_frag = target.partition("#")
            if not raw_path:
                return match.group(0)
            resolved = posixpath.normpath(posixpath.join(parent, unquote(raw_path)))
            if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
                return match.group(0)
            frag_suffix = f"#{raw_frag}" if has_frag else ""
            resolved_parts = Path(resolved).parts
            if (
                len(resolved_parts) == 2
                and resolved_parts[0] in SCHEMES
                and REPORT_ID.fullmatch(Path(resolved).stem)
                and Path(resolved).suffix == ".md"
            ):
                rel_report = posixpath.relpath(f"reports/{Path(resolved).name}", parent)
                return f"{open_part}{rel_report}{frag_suffix}{close_part}"
            if published is not None and resolved not in published:
                label = open_part[1:-2]
                display = resolved + frag_suffix
                if label.strip("`") in {resolved, Path(resolved).name}:
                    return f"`{display}`"
                return f"{label} (`{display}`)"
            return match.group(0)

        return INLINE_CODE_OR_LINK.sub(replace, chunk)

    parts = FENCED_CODE.split(data.decode("utf-8"))
    rendered = "".join(
        part if index % 2 == 1 else rewrite_chunk(part)
        for index, part in enumerate(parts)
    )
    return rendered.encode("utf-8")


def public_wording(text: str) -> str:
    """Name the public harness directly instead of referring to a source checkout."""
    for old, new in (
        ("This repository's", "The public harness's"),
        ("this repository's", "the public harness's"),
        ("The repository's", "The public harness's"),
        ("the repository's", "the public harness's"),
        ("This repository", "The public harness"),
        ("this repository", "the public harness"),
        ("The repository", "The public harness"),
        ("the repository", "the public harness"),
    ):
        text = text.replace(old, new)
    return text


def csv_bytes(fields: tuple[str, ...], rows: list[dict[str, str]]) -> bytes:
    target = io.StringIO(newline="")
    writer = csv.DictWriter(target, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return target.getvalue().encode("utf-8")


def validate_source(source: Path) -> None:
    required = (
        source / "data/submissions.json",
        source / "security/findings.csv",
        source / "security/methodology.md",
        source / "security/sources.json",
    )
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise SystemExit("missing source input(s): " + ", ".join(missing))


def source_state(source: Path) -> tuple[str, str]:
    """Return source HEAD and exact porcelain state for before/after checks."""
    try:
        top = subprocess.run(
            ["git", "-C", str(source), "rev-parse", "--show-toplevel"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        if Path(top).resolve() != source:
            raise SystemExit(f"source must be the Git worktree root: {source}")
        revision = subprocess.run(
            ["git", "-C", str(source), "rev-parse", "--verify", "HEAD"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(source), "status", "--porcelain=v1", "--untracked-files=all"],
            check=True, capture_output=True, text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot inspect source Git state: {error}") from error
    return revision, status


def validate_tracked_inputs(
    source: Path, manifest: list[dict[str, str]], require_clean: bool
) -> None:
    """With --require-clean, refuse imported inputs that Git does not track."""
    if not require_clean:
        return
    try:
        result = subprocess.run(
            ["git", "-C", str(source), "ls-files", "-z"],
            check=True, capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot enumerate tracked source inputs: {error}") from error
    tracked = {
        entry.decode("utf-8") for entry in result.stdout.split(b"\0") if entry
    }
    imported = {
        row["SourcePath"] for row in manifest
        if not row["SourcePath"].startswith("content-digest:")
    }
    missing = sorted(imported - tracked)
    if missing:
        raise SystemExit(
            "refusing untracked publication input(s): " + ", ".join(missing)
        )


def candidates(source: Path) -> bytes:
    submissions = json.loads((source / "data/submissions.json").read_text(encoding="utf-8"))
    by_scheme = {row["scheme"]: row for row in submissions}
    if set(by_scheme) != set(SCHEMES):
        raise SystemExit("data/submissions.json does not contain exactly the nine expected schemes")
    rows: list[dict[str, str]] = []
    round3_page = "https://csrc.nist.gov/Projects/pqc-dig-sig/round-3-additional-signatures"
    for order, scheme in enumerate(SCHEMES, 1):
        item = by_scheme[scheme]
        withdrawn = scheme == "HAWK"
        rows.append({
            "order": str(order),
            "family": FAMILIES[scheme],
            "scheme": scheme,
            "candidate_status": "withdrawn" if withdrawn else "On-Ramp Round 3 candidate",
            "package_round": str(item["round"]),
            "candidate_page": round3_page,
            "spec_label": "Round 2 PDF" if withdrawn else "PDF",
            "spec_url": item["spec_url"],
            "spec_sha256": item["spec_sha256"],
            "archive_label": "Round 2 ZIP" if withdrawn else "ZIP",
            "archive_url": item["archive_url"],
            "archive_bytes": str(item["archive_bytes"]),
            "archive_sha256": item["archive_sha256"],
        })
    return csv_bytes(CANDIDATE_FIELDS, rows)


CLASSIFICATION_INTRODUCTION = """# NIST additional-signature report classification

This policy is specific to the NIST additional digital signature process. It
uses the required EUF-CMA model, claimed security categories, and evaluation
criteria on the official [NIST call page](https://csrc.nist.gov/Projects/pqc-dig-sig/standardization/call-for-proposals)
and in the [call PDF](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/call-for-proposals-dig-sig-sept-2022.pdf).
The call permits security estimates to assume at most `2^64` chosen-message
signing queries. Ratings here are independent project assessments, not ratings issued by NIST.
NGCC findings may supply prior evidence, but their ratings do not transfer
automatically.
"""


def classification(source: Path) -> bytes:
    policy = (source / "security/methodology.md").read_text(encoding="utf-8")
    if policy.startswith("# Security reports and reproducibility\n"):
        policy = policy.removeprefix("# Security reports and reproducibility\n")
    introduction = CLASSIFICATION_INTRODUCTION
    return public_wording(introduction.rstrip() + "\n\n" + policy.lstrip()).encode("utf-8")


def public_classification(source: Path) -> bytes:
    """Extract stable public policy while excluding repository workflow prose."""
    policy = (source / "security/methodology.md").read_text(encoding="utf-8")
    start_marker = "Each numbered report carries"
    end_marker = "Reproduction records separate the following evidence:"
    start = policy.find(start_marker)
    end = policy.find(end_marker)
    if start < 0 or end < 0 or end <= start:
        raise SystemExit("security/methodology.md lacks public-policy boundaries")
    body = policy[start:end].rstrip()
    body = body.replace(
        "Seed replay\nin this repository is a KAT control, not an attacker capability.",
        "Seed replay during testing is a control, not an attacker capability.",
    )
    body = body.replace("this pinned version", "the evaluated submission version")
    body = body.replace("the pinned submission", "the evaluated submission")
    return public_wording(
        CLASSIFICATION_INTRODUCTION.rstrip() + "\n\n" + body + "\n"
    ).encode("utf-8")


def source_path_for_link(scheme: str, target: str) -> str:
    path, separator, fragment = target.partition("#")
    decoded = unquote(path)
    normalized = posixpath.normpath(posixpath.join(scheme, decoded))
    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        raise ValueError(f"report link escapes the publication root: {target!r}")
    suffix = f"#{fragment}" if separator else ""
    return quote(normalized, safe="/") + suffix


def normalize_report(
    text: str, scheme: str, spec_url: str, identifier: str, has_reproducer: bool,
    published: set[str],
) -> str:
    """Resolve publication links without exposing the private analysis checkout."""
    # Public reports are new files in the harness repository, so Markdown hard
    # breaks copied from legacy metadata would make `git diff --check` fail on
    # every such line. Metadata is rendered as separate paragraphs/tables by
    # the site and does not need trailing spaces.
    text = "\n".join(line.rstrip() for line in text.splitlines()) + "\n"
    text = public_wording(text)

    def format_line_fragment(fragment: str) -> str:
        line_match = re.fullmatch(r"L(\d+)(?:-L?(\d+))?", fragment)
        if line_match:
            start, end = line_match.groups()
            return f":{start}-{end}" if end else f":{start}"
        return f"#{fragment}" if fragment else ""

    def rewrite_chunk(chunk: str) -> str:
        def replace(match: re.Match[str]) -> str:
            if match.group(1) is not None:
                return match.group(0)
            open_part, target, close_part = match.group(2), match.group(3), match.group(4)
            label = open_part[1:-2]
            if target.startswith(("https://", "http://", "mailto:", "#")):
                if re.search(
                    r"https?://[^\s)]*" + re.escape(PRIVATE_PROJECT_NAME),
                    target,
                    re.IGNORECASE,
                ):
                    return label
                return match.group(0)
            raw_path, has_frag, raw_frag = target.partition("#")
            path = unquote(raw_path)
            frag_suffix = f"#{raw_frag}" if has_frag else ""
            if REPORT_ID.fullmatch(Path(path).stem) and Path(path).suffix == ".md":
                return f"[{label}](/nist/reports/{Path(path).stem}.html{frag_suffix})"
            if Path(path).name == f"{scheme}-spec.pdf":
                return open_part + spec_url + frag_suffix + close_part
            repository_path = source_path_for_link(scheme, target)
            plain_path, _, fragment = repository_path.partition("#")
            unquoted_plain = unquote(plain_path)
            if unquoted_plain == "security/methodology.md":
                clean_label = label
                if clean_label == "`security/methodology.md`":
                    clean_label = "`classification.md`"
                elif clean_label == "security/methodology.md":
                    clean_label = "the classification policy"
                return f"[{clean_label}]({PUBLIC_REPOSITORY}/blob/main/nist/classification.md{frag_suffix})"
            if unquoted_plain == "doc/NIST-API-notes.pdf":
                clean_label = "`NIST api-notes.pdf`" if "doc/" in label else label
                return f"[{clean_label}]({NIST_API_NOTES_URL}{frag_suffix})"
            if unquoted_plain in published:
                return (
                    open_part + f"{PUBLIC_REPOSITORY}/blob/main/nist/{repository_path}"
                    + close_part
                )
            line_suffix = format_line_fragment(fragment)
            if "/submission/" in unquoted_plain:
                basename = Path(unquoted_plain).name
                if (
                    basename in label
                    or re.search(r"\.[a-zA-Z0-9]{1,6}(?::|`|$)", label)
                    or label.strip("`").startswith(":")
                ):
                    if label.startswith("`"):
                        return label
                    return f"`{label}{line_suffix}`"
                short_ref = f"{basename}{line_suffix}"
                if match.start() > 0 and chunk[match.start() - 1] == "(":
                    return f"{label}, `{short_ref}`"
                return f"{label} (`{short_ref}`)"
            display = unquoted_plain + line_suffix
            if label.strip("`") in {unquoted_plain, Path(unquoted_plain).name}:
                return f"`{display}`"
            return f"{label} (`{display}`)"

        return INLINE_CODE_OR_LINK.sub(replace, chunk)

    parts = FENCED_CODE.split(text)
    normalized = "".join(
        part if index % 2 == 1 else rewrite_chunk(part)
        for index, part in enumerate(parts)
    )
    if has_reproducer:
        harness_note = (
            "\n## Harness reproduction\n\n"
            "From the `ngcc-harness` checkout, run the pinned source script through "
            "the harness-side dispatcher:\n\n"
            "```sh\n"
            f"python3 nist/reproduce.py {identifier}\n"
            "```\n"
        )
        if identifier == "HAWK-1":
            harness_note += (
                "\nThe retained script's algebra and cost-model subchecks can pass, but "
                "the dispatcher returns SKIP (77) because it does not execute the "
                "claimed end-to-end SVP key-recovery pipeline.\n"
            )
    else:
        harness_note = (
            "\n## Harness reproduction\n\n"
            "This historical or withdrawn-claim report has no retained automated "
            "reproducer. `python3 nist/reproduce.py " + identifier +
            "` reports that limit explicitly.\n"
        )
    normalized = normalized.rstrip() + "\n" + harness_note
    return normalized if normalized.endswith("\n") else normalized + "\n"


def desired_outputs(source: Path) -> tuple[dict[str, bytes], list[dict[str, str]]]:
    validate_source(source)
    raw_submissions = (source / "data/submissions.json").read_bytes()
    submissions = json.loads(raw_submissions)
    public_submissions = [
        {key: value for key, value in item.items() if key != "retrieved_utc"}
        for item in submissions
    ]
    specs = {item["scheme"]: item["spec_url"] for item in submissions}
    findings, findings_csv, withheld = publishable_findings(source)
    published_paths = public_inputs(source)
    published = set(published_paths)
    reproducer_rows: list[dict[str, str]] = []
    reproducer_inputs: list[tuple[str, bytes]] = []
    for row in findings:
        path = row["Reproducer"]
        if not path:
            reproducer_rows.append({
                "ID": row["ID"], "ScriptPath": "", "ScriptSHA256": "",
                "NeedsOfficialSource": "no", "BuildDirectory": "", "BuildTarget": "",
                "Prerequisites": "",
            })
            continue
        script = source / path
        if not script.is_file():
            raise SystemExit(f"missing source reproducer: {script}")
        content = script.read_bytes()
        build_directory, build_target = BUILD.get(row["ID"], ("", ""))
        reproducer_rows.append({
            "ID": row["ID"], "ScriptPath": path, "ScriptSHA256": digest(content),
            "NeedsOfficialSource": "no" if row["ID"] in NO_OFFICIAL_SOURCE else "yes",
            "BuildDirectory": build_directory, "BuildTarget": build_target,
            "Prerequisites": PREREQUISITES.get(row["ID"], "Python 3"),
        })
        reproducer_inputs.append((path, content))
    outputs: dict[str, bytes] = {
        "candidates.csv": candidates(source),
        "data/submissions.json": (
            json.dumps(public_submissions, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8"),
        "findings.csv": findings_csv,
        "classification.md": classification(source),
        "classification-public.md": public_classification(source),
        "reproducers.csv": csv_bytes(REPRODUCER_FIELDS, reproducer_rows),
        "sources.json": (
            json.dumps(
                json.loads((source / "security/sources.json").read_text(encoding="utf-8")),
                indent=2,
                ensure_ascii=False,
            ) + "\n"
        ).encode("utf-8"),
    }
    manifest: list[dict[str, str]] = [
        {
            "SourcePath": "data/submissions.json",
            "SourceSHA256": digest(raw_submissions),
            "OutputPath": "candidates.csv",
            "OutputSHA256": digest(outputs["candidates.csv"]),
        },
        {
            "SourcePath": "data/submissions.json",
            "SourceSHA256": digest(raw_submissions),
            "OutputPath": "data/submissions.json",
            "OutputSHA256": digest(outputs["data/submissions.json"]),
        },
        {
            "SourcePath": "security/findings.csv",
            "SourceSHA256": digest(findings_csv),
            "OutputPath": "findings.csv",
            "OutputSHA256": digest(outputs["findings.csv"]),
        },
        {
            "SourcePath": "security/methodology.md",
            "SourceSHA256": digest((source / "security/methodology.md").read_bytes()),
            "OutputPath": "classification.md",
            "OutputSHA256": digest(outputs["classification.md"]),
        },
        {
            "SourcePath": "security/methodology.md",
            "SourceSHA256": digest((source / "security/methodology.md").read_bytes()),
            "OutputPath": "classification-public.md",
            "OutputSHA256": digest(outputs["classification-public.md"]),
        },
        {
            "SourcePath": "security/sources.json",
            "SourceSHA256": digest((source / "security/sources.json").read_bytes()),
            "OutputPath": "sources.json",
            "OutputSHA256": digest(outputs["sources.json"]),
        },
    ]
    for path, content in reproducer_inputs:
        manifest.append({
            "SourcePath": path,
            "SourceSHA256": digest(content),
            "OutputPath": "reproducers.csv",
            "OutputSHA256": digest(outputs["reproducers.csv"]),
        })
    for path in published_paths:
        source_content = (source / path).read_bytes()
        content = normalize_analysis_readme(path, source_content, published)
        if path == "security/reproduce_snova_upstream.py":
            old_agent = b"nist" + b"-sig3-pinned-reproducer"
            content = content.replace(old_agent, b"ngcc-nist-pinned-reproducer")
        if path == "security/harvest.py":
            old_agent = b"nist" + b"-sig3-research-harvester/1.0"
            content = content.replace(old_agent, b"ngcc-nist-research-harvester/1.0")
            old_log = b'LOG = ROOT / "security/harvests.jsonl"\n'
            new_log = (
                b'BUNDLED_LOG = ROOT / "security/harvests.jsonl"\n'
                b'LOG = ROOT / ".cache/security/harvests.jsonl"\n'
            )
            if old_log not in content:
                raise SystemExit("cannot separate the public runtime harvest log")
            content = content.replace(old_log, new_log)
            old_records = (
                b'    records = [json.loads(line) for line in LOG.read_text().splitlines() if line] if LOG.exists() else []\n'
            )
            new_records = (
                b'    records = []\n'
                b'    for log in (BUNDLED_LOG, LOG):\n'
                b'        if log.exists():\n'
                b'            records.extend(json.loads(line) for line in log.read_text().splitlines() if line)\n'
            )
            if old_records not in content:
                raise SystemExit("cannot update public harvest-log verification")
            content = content.replace(old_records, new_records)
        if path == "security/reproduce_hawk_1.py":
            old_evidence = (
                b'    path = ROOT / "security/harvests.jsonl"\n'
                b'    records = [json.loads(line) for line in path.read_text().splitlines() if line] if path.exists() else []\n'
            )
            new_evidence = (
                b'    records = []\n'
                b'    for path in (\n'
                b'        ROOT / "security/harvests.jsonl",\n'
                b'        ROOT / ".cache/security/harvests.jsonl",\n'
                b'    ):\n'
                b'        if path.exists():\n'
                b'            records.extend(json.loads(line) for line in path.read_text().splitlines() if line)\n'
            )
            if old_evidence not in content:
                raise SystemExit("cannot add runtime harvest log to the HAWK-1 witness")
            content = content.replace(old_evidence, new_evidence)
            old_status = (
                b'    result["status"] = "FAIL" if failed else "SKIP" if skipped and args.require_cache else "PASS"\n'
                b'    print(json.dumps(result, indent=2))\n'
                b'    return 1 if failed else 77 if skipped and args.require_cache else 0\n'
            )
            new_status = (
                b'    result["status"] = "FAIL" if failed else "SKIP"\n'
                b'    print(json.dumps(result, indent=2))\n'
                b'    return 1 if failed else 77\n'
            )
            if old_status not in content:
                raise SystemExit("cannot enforce complete-witness HAWK-1 status")
            content = content.replace(old_status, new_status)
        if path.endswith("/provenance.json"):
            provenance = json.loads(content.decode("utf-8"))
            provenance.pop("retrieved_utc", None)
            content = (json.dumps(provenance, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        content = publication_text(content)
        outputs[path] = content
        manifest.append({
            "SourcePath": path,
            "SourceSHA256": digest(source_content),
            "OutputPath": path,
            "OutputSHA256": digest(content),
        })
    for row in reproducer_rows:
        if row["ScriptPath"]:
            row["ScriptSHA256"] = digest(outputs[row["ScriptPath"]])
    outputs["reproducers.csv"] = csv_bytes(REPRODUCER_FIELDS, reproducer_rows)
    for item in manifest:
        if item["OutputPath"] == "reproducers.csv":
            item["OutputSHA256"] = digest(outputs["reproducers.csv"])
    for row in findings:
        report_source = source / row["Report"]
        if not report_source.is_file():
            raise SystemExit(f"missing source report: {report_source}")
        output_path = f"reports/{row['ID']}.md"
        report = normalize_report(
            report_source.read_text(encoding="utf-8"), row["Scheme"], specs[row["Scheme"]],
            row["ID"], bool(row["Reproducer"]), published,
        )
        outputs[output_path] = report.encode("utf-8")
        manifest.append({
            "SourcePath": row["Report"],
            "SourceSHA256": digest(report_source.read_bytes()),
            "OutputPath": output_path,
            "OutputSHA256": digest(outputs[output_path]),
        })
    input_digest = digest(csv_bytes(
        ("SourcePath", "SourceSHA256"),
        [
            {"SourcePath": row["SourcePath"], "SourceSHA256": row["SourceSHA256"]}
            for row in sorted(manifest, key=lambda item: (item["SourcePath"], item["OutputPath"]))
        ],
    ))
    outputs["snapshot.json"] = (
        json.dumps({
            "format": 1,
            "input_tree_sha256": input_digest,
            "candidates": len(SCHEMES),
            "findings": len(findings),
        }, indent=2) + "\n"
    ).encode("utf-8")
    manifest.append({
        "SourcePath": "content-digest:inputs",
        "SourceSHA256": input_digest,
        "OutputPath": "snapshot.json",
        "OutputSHA256": digest(outputs["snapshot.json"]),
    })
    outputs["source-manifest.csv"] = csv_bytes(MANIFEST_FIELDS, manifest)
    refuse_withheld_mentions(outputs, withheld)
    return outputs, manifest


def check_outputs(outputs: dict[str, bytes]) -> int:
    problems: list[str] = []
    managed = {"candidates.csv", "findings.csv", "classification.md", "classification-public.md", "reproducers.csv", "snapshot.json", "sources.json", "source-manifest.csv"}
    managed.update(path for path in outputs if path.startswith("reports/"))
    for relative, expected in sorted(outputs.items()):
        path = PACKAGE / relative
        if not path.is_file():
            problems.append(f"missing {relative}")
        elif path.read_bytes() != expected:
            problems.append(f"stale {relative}")
    report_dir = PACKAGE / "reports"
    if report_dir.is_dir():
        for path in report_dir.glob("*.md"):
            relative = path.relative_to(PACKAGE).as_posix()
            if relative not in managed:
                problems.append(f"unexpected managed report {relative}")
    for problem in problems:
        print(f"FAIL {problem}")
    report_count = sum(path.startswith("reports/") for path in outputs)
    print(f"NIST publication sync: {report_count} reports, {len(problems)} problem(s)")
    return int(bool(problems))


def write_outputs(outputs: dict[str, bytes]) -> None:
    legacy = PACKAGE / "source.json"
    if legacy.exists():
        legacy.unlink()
    (PACKAGE / "reports").mkdir(parents=True, exist_ok=True)
    expected_reports = {path for path in outputs if path.startswith("reports/")}
    for path in (PACKAGE / "reports").glob("*.md"):
        if path.relative_to(PACKAGE).as_posix() not in expected_reports:
            path.unlink()
    for relative, content in sorted(outputs.items()):
        path = PACKAGE / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path, help="private analysis checkout")
    parser.add_argument("--check", action="store_true", help="compare without writing")
    parser.add_argument(
        "--require-clean", action="store_true",
        help="refuse a source worktree with uncommitted or untracked changes",
    )
    # Uncommitted changes are published by default; the old opt-in is accepted and ignored.
    parser.add_argument("--allow-dirty", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    source = args.source.resolve()
    revision_before, status_before = source_state(source)
    if status_before:
        if args.require_clean:
            raise SystemExit(
                "source worktree or index is dirty; commit it first or omit --require-clean"
            )
        print(
            f"NIST publication sync: source has {len(status_before.splitlines())} uncommitted "
            "change(s); using the working tree as it stands"
        )
    outputs, manifest = desired_outputs(source)
    held = len(withheld_ids(source))
    if held:
        print(f"NIST publication sync: {held} registered report(s) withheld from publication")
    validate_tracked_inputs(source, manifest, args.require_clean)
    revision_after, status_after = source_state(source)
    if revision_after != revision_before or status_after != status_before:
        raise SystemExit("source Git state changed while the publication snapshot was generated")
    if args.check:
        return check_outputs(outputs)
    write_outputs(outputs)
    report_count = sum(path.startswith("reports/") for path in outputs)
    print(f"NIST publication sync: wrote {report_count} reports from local analysis inputs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
