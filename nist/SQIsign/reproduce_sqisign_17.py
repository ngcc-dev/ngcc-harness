#!/usr/bin/env python3
"""SQIsign-17: unbounded ball-sampling loop and four assert-only signing status checks time out or read uninitialized bases on Release helper failure.

What the script verifies on unmodified pinned sources (plus temporary-copy
injection and repaired controls):

1. checks Algorithm 4.83 (BoundIterationRBE), Table 9 (1490/2235/2979), and
   Eq. (20) in the pinned specification when pdftotext is available, and five
   pinned source files across all three trees (including ``lattice.c`` having
   no iteration bound);
2. preprocesses ``sign.c`` and ``protocol.c`` across ``p324_3``, ``p500_27``,
   and ``p664_17`` with ``-DNDEBUG`` (confirming all four helper statuses go
   unread) and ``-UNDEBUG`` (control);
3. tests ``quat_lattice_sample_from_ball`` directly on ``p324_3`` at a reduced
   even-minimum radius (unmodified ``lattice.c`` times out under ``SIGALRM``
   at >= 20x the timed normal-radius call, whereas normal radius returns ``1``
   and a ``BoundIterationRBE`` cap returns ``0``);
4. compiles unmodified ``sign.c`` and ``protocol.c`` under Release
   (``-O2 -DNDEBUG``) on ``p324_3`` with callee failure injection across all
   four sites, confirming Sites 1, 3 (``random_aux_norm = -2^196``), and 4
   return ``-1`` while Site 2 inflates ``sk_chall_ideal`` / ``prod`` to
   ~299 / ~470 bits and times out (``SIGALRM`` at >= 20x the timed healthy
   Release signing baseline), and that checking all four
   statuses plus ``BoundIterationRBE`` makes all four sites return ``-1``
   cleanly while healthy signing and verification pass.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"
SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"

SIGN = "signature/ref/lvlx/sign.c"
PROTOCOL = "quaternion/ref/lvlx/protocol.c"
LATTICE = "quaternion/ref/lvlx/lattice.c"
IDEAL = "quaternion/ref/lvlx/ideal.c"
CONVERSION = "id2iso/ref/lvlx/dim2id2iso.c"

PINNED = {
    SIGN: "bd85afe08014ce00bd2f839257735eb9c302bd2271044b644b06588474a21dd8",
    PROTOCOL: "ebe26e91ba2e7167787f320ac67fc3baad13dcdbb36d54b02a96b041e548dcb9",
    LATTICE: "c0b856a89743ee1db266960d487b10863bbde3bdf8c1518487b25c2e1261fb1b",
    IDEAL: "1cd3bbfd3d098fac7e061c3285705a53ea62b4625f125009d141df6e1560acc3",
    CONVERSION: "094a5446ecbcc684e2dc9bcd66430c7aa70cef2113851f3fdb18424c860673ee",
}
PARAMETERS = ("p324_3", "p500_27", "p664_17")
# SIGALRM timeouts are at least TIMEOUT_FACTOR x the slowest of three timed healthy
# calls (normal-radius ball sampling, or healthy Release signing); a timeout is an
# observation, not a proof of non-termination.
TIMEOUT_FACTOR = 20.0
COMMIT_CALL = "ret = commit(&Ecom_Eaux.E1, &Ecom_Eaux.B1, &ideal_commit, &prng_commit_domain);"
CONVERSION_CALL = "dim2id2iso_ideal_to_isogeny_qlapoty(&b1, &d1, &Ecom_Eaux.E2, &Ecom_Eaux.B2, &ideal_skchall_aux);"
EQUIVALENT_CALL = (
    "quat_ideal_small_equivalent_coprime( sk_chall_quat, sk_chall_ideal, sk_chall_ideal, "
    "&ibz_const_zero, &PRNG_default_domain);"
)
SAMPLING_CALL = "quat_lattice_sample_from_ball(resp_quat, norm, &prod, &bound, prng_domain);"

INJECT_DRIVER = r"""
#include <stdint.h>
#include <unistd.h>
#include <mp.h>
#include <quaternion.h>
#include <quaternion_data.h>
#include <internal.h>
#include <lll.h>
#include <prng.h>

int ibz_probab_prime(const ibz_t *n, int reps);

int sqisign_17_inject_site = 0;
int sqisign_17_in_sign = 0;
int sqisign_17_obs_fd = -1;
int sqisign_17_site2_skchall_bits = 0;
int sqisign_17_site2_prod_bits = 0;
int sqisign_17_site3_aux_sign = 0;
int sqisign_17_site3_aux_bits = 0;
int sqisign_17_site4_hit = 0;

void sqisign_17_configure(int site, int in_sign, int obs_fd)
{
    sqisign_17_inject_site = site;
    sqisign_17_in_sign = in_sign;
    sqisign_17_obs_fd = obs_fd;
    sqisign_17_site2_skchall_bits = 0;
    sqisign_17_site2_prod_bits = 0;
    sqisign_17_site3_aux_sign = 0;
    sqisign_17_site3_aux_bits = 0;
    sqisign_17_site4_hit = 0;
}

void sqisign_17_emit_site2_obs(void)
{
    if (sqisign_17_obs_fd >= 0) {
        int pair[2] = { sqisign_17_site2_skchall_bits, sqisign_17_site2_prod_bits };
        ssize_t unused = write(sqisign_17_obs_fd, pair, sizeof(pair));
        (void)unused;
    }
}

void sqisign_17_read_observations(int out[5])
{
    out[0] = sqisign_17_site2_skchall_bits;
    out[1] = sqisign_17_site2_prod_bits;
    out[2] = sqisign_17_site3_aux_sign;
    out[3] = sqisign_17_site3_aux_bits;
    out[4] = sqisign_17_site4_hit;
}

/* Construct a valid 340-bit ideal-product lattice whose shortest dual-reduced vector has even
   reduced norm m1 strictly below its second basis vector, then invoke quat_lattice_sample_from_ball
   at radius = m1 (use_normal_radius == 0) or normal radius = 2^195 - 1 (use_normal_radius == 1). */
int sqisign_17_direct_ball_test(int use_normal_radius, int *rad_bits_out)
{
    prng_seed();
    prng_domain_ctx_t dom;
    prng_domain_seed(&dom, DS_RESPONSE_DOMAIN);

    ibz_t N1, N2;
    ibz_init(&N1);
    ibz_init(&N2);
    ibz_mul_2exp(&N1, &ibz_const_one, 169);
    ibz_add(&N1, &N1, &ibz_const_one);

    quat_lattice_t prod;
    ibz_t even_rad;
    quat_lattice_init(&prod);
    ibz_init(&even_rad);
    int found_lat = 0;

    for (int attempt = 0; attempt < 40 && !found_lat; attempt++) {
        ibz_add(&N1, &N1, &ibz_const_two);
        while (!ibz_probab_prime(&N1, 15))
            ibz_add(&N1, &N1, &ibz_const_two);
        ibz_add(&N2, &N1, &ibz_const_two);
        while (!ibz_probab_prime(&N2, 15))
            ibz_add(&N2, &N2, &ibz_const_two);

        quat_ideal_t I1, I2;
        quat_ideal_init(&I1);
        quat_ideal_init(&I2);
        quat_random_ideal_O0_given_prime_norm(&I1, &N1, &dom);
        quat_random_ideal_O0_given_prime_norm(&I2, &N2, &dom);
        quat_ideal_mul_O0(&prod, &I1, &I2);

        ibz_mat_4x4_t G, U;
        quat_lattice_t red;
        ibz_t gd[4] = { 0 };
        ibz_mat_4x4_init(&G);
        ibz_mat_4x4_init(&U);
        quat_lattice_init(&red);
        quat_ideal_product_gram_matrix(&G, &prod);
        quat_lll_dual_reduce_ideal(&red, gd, &U, &prod, &QUATALG_PINFTY);

        ibz_vec_4_t e0, e1;
        ibz_vec_4_init(&e0);
        ibz_vec_4_init(&e1);
        for (int r = 0; r < 4; r++) {
            ibz_copy(&e0.v[r], &U.m[r][0]);
            ibz_copy(&e1.v[r], &U.m[r][1]);
        }
        ibz_t qf0, qf1;
        ibz_init(&qf0);
        ibz_init(&qf1);
        quat_qf_eval(&qf0, &G, &e0);
        quat_qf_eval(&qf1, &G, &e1);
        if ((ibz_get(&qf0) % 4) == 0 && ibz_cmp(&qf1, &qf0) > 0) {
            ibz_vec_4_t box;
            ibz_vec_4_init(&box);
            if (quat_lattice_bound_parallelogram(&box, &U, &prod, &qf0)) {
                ibz_div_2exp(&even_rad, &qf0, 1);
                found_lat = 1;
            }
        }
    }
    if (!found_lat)
        return -99;

    *rad_bits_out = ibz_bitsize(&even_rad);
    if (use_normal_radius) {
        ibz_mul_2exp(&even_rad, &ibz_const_one, 195);
        ibz_sub(&even_rad, &even_rad, &ibz_const_one);
    }

    quat_alg_elem_t res;
    ibz_t norm;
    quat_alg_elem_init(&res);
    ibz_init(&norm);
    return quat_lattice_sample_from_ball(&res, &norm, &prod, &even_rad, &dom);
}
"""


def squash(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def source_checks(texts: dict[str, str]) -> dict[str, bool]:
    sign = squash(texts[SIGN])
    protocol = squash(texts[PROTOCOL])
    conversion = squash(texts[CONVERSION])
    lattice = texts[LATTICE]
    callee = conversion[conversion.index("dim2id2iso_ideal_to_isogeny_qlapoty(quat_alg_elem_t *beta1,"):]
    early_return = 'if (!ret) { debug_print("id2iso HD chain failed\\n"); return ret; }'
    commit = sign[sign.index("commit(ec_curve_t *E_com,") : sign.index("compute_challenge_ideal_signature")]
    ball = lattice[lattice.index("quat_lattice_sample_from_ball("):]
    return {
        "source_commitment_status_is_only_asserted": (
            COMMIT_CALL + " prng_domain_clear(&prng_commit_domain); // should never fail assert(ret); // Hash the message"
            in sign
        ),
        "source_commitment_helper_returns_its_failure": (
            "found = quat_random_ideal_O0_given_prime_norm(ideal_com, &COM_DEGREE, prng_commit_domain); assert(found);"
            in commit
            and "return found;" in commit
        ),
        "source_conversion_status_is_only_asserted": (
            "int UNUSED qlapoty = " + CONVERSION_CALL + " assert(qlapoty); // apply matrix" in sign
        ),
        "source_equivalent_ideal_status_is_only_asserted": (
            "int UNUSED resp = " + EQUIVALENT_CALL + " assert(resp); // keeping track" in protocol
        ),
        "source_lattice_sampling_status_is_only_asserted": (
            "int ok UNUSED = " + SAMPLING_CALL + " assert(ok);" in protocol
        ),
        "source_lattice_ball_sampler_has_unbounded_do_while_loop": (
            "// int cnt = 0;" in ball
            and "} while ((ibz_get(&tmp) % 4 == 0) || (ibz_cmp(&tmp, &rad) > 0));" in ball
            and "BoundIterationRBE" not in ball
        ),
        "source_conversion_callee_returns_failure_before_writing_its_outputs": (
            early_return in callee
            and callee.index(early_return) < callee.index("ec_copy_curve(codomain, &theta_codomain.E2);")
            and callee.index(early_return) < callee.index("ec_copy_point(&basis->P, &push[0].P2);")
        ),
        "source_control_a_later_status_in_the_same_function_is_checked": (
            "ret = compute_dim2_isogeny_challenge(&Eaux2_Echall2, &Ecom_Eaux, &degree_resp_inv); assert(ret); if (!ret)"
            in sign
        ),
    }


def compile_tokens(parameter: str) -> list[str]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    return shlex.split(line)


def preprocess(parameter: str, name: str, release: bool) -> str:
    tokens = compile_tokens(parameter)
    flags = [token for token in tokens[1:] if token.startswith(("-D", "-I", "-std="))]
    if "-DNDEBUG" not in flags:
        raise RuntimeError("the reviewed compile command no longer defines NDEBUG")
    command = [tokens[0], "-E", "-P", *flags, *([] if release else ["-UNDEBUG"]), str(SOURCE / name)]
    completed = subprocess.run(command, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stderr)
    return squash(completed.stdout)


def uses(text: str, identifier: str) -> int:
    return len(re.findall(rf"(?<![A-Za-z0-9_]){identifier}(?![A-Za-z0-9_])", text))


def statement_after_commit(text: str) -> str | None:
    match = re.search(re.escape(COMMIT_CALL) + r" \w*prng_domain_clear\(&prng_commit_domain\); (.*?); ", text)
    return match.group(1) if match else None


def level_checks(parameter: str) -> tuple[dict[str, bool], dict]:
    sign = {release: preprocess(parameter, SIGN, release) for release in (True, False)}
    protocol = {release: preprocess(parameter, PROTOCOL, release) for release in (True, False)}
    sign_body = {k: v[v.index("protocols_sign(signature_t *sig") :] for k, v in sign.items()}
    protocol_body = {k: v[v.index("quat_response_element(quat_ideal_t *sk_chall_ideal") :] for k, v in protocol.items()}
    after = {release: statement_after_commit(sign_body[release]) for release in (True, False)}
    counts = {
        "qlapoty": {str(k): uses(v, "qlapoty") for k, v in sign_body.items()},
        "resp": {str(k): uses(v, "resp") for k, v in protocol_body.items()},
        "ok": {str(k): uses(v, "ok") for k, v in protocol_body.items()},
    }
    checks = {
        f"{parameter}_release_build_keeps_the_four_helper_calls": (
            COMMIT_CALL in sign_body[True]
            and re.search(r"qlapoty = \w*dim2id2iso_ideal_to_isogeny_qlapoty\(", sign_body[True]) is not None
            and re.search(r"resp = \w*quat_ideal_small_equivalent_coprime\(", protocol_body[True]) is not None
            and re.search(
                r"= \w*quat_lattice_sample_from_ball\(resp_quat, norm, &prod, &bound, prng_domain\);",
                protocol_body[True],
            )
            is not None
        ),
        f"{parameter}_release_build_never_reads_the_conversion_status": counts["qlapoty"]["True"] == 1,
        f"{parameter}_release_build_never_reads_the_equivalent_ideal_status": counts["resp"]["True"] == 1,
        f"{parameter}_release_build_never_reads_the_lattice_sampling_status": counts["ok"]["True"] == 1,
        f"{parameter}_release_build_does_not_test_the_commitment_status": (
            after[True] is not None and uses(after[True], "ret") == 0
        ),
        f"{parameter}_control_debug_build_reads_all_four_statuses": (
            counts["qlapoty"]["False"] > 1
            and counts["resp"]["False"] > 1
            and counts["ok"]["False"] > 1
            and after[False] is not None
            and uses(after[False], "ret") > 0
        ),
    }
    measurements = {
        "status_identifier_uses": {
            name: {"release": value["True"], "debug": value["False"]} for name, value in counts.items()
        },
        "statement_after_commitment_call_release": after[True],
    }
    return checks, measurements


def build_library(parameter: str, output: Path, driver: Path, replacements: dict[str, Path]) -> None:
    cmd = compile_tokens(parameter)
    cmd[cmd.index("-o") + 1] = str(output)
    for suffix, path in replacements.items():
        found = False
        for idx, tok in enumerate(cmd):
            if tok.endswith(suffix):
                cmd[idx] = str(path)
                found = True
                break
        if not found:
            raise RuntimeError(f"failed to replace {suffix}")
    cmd.insert(cmd.index("-lm"), str(driver))
    completed = subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def run_with_alarm(fn, timeout_sec: int = 2) -> tuple[bool, int, float]:
    """Run fn() in a forked child with SIGALRM; return (timed_out, exit_code, elapsed_s)."""
    r_fd, w_fd = os.pipe()
    started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 2)
        os.close(devnull)
        signal.alarm(timeout_sec)
        rc = int(fn())
        os.write(w_fd, str(rc).encode("ascii"))
        os.close(w_fd)
        os._exit(0)
    os.close(w_fd)
    payload = os.read(r_fd, 64)
    os.close(r_fd)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGALRM:
        return True, -1, time.monotonic() - started
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError(f"unexpected child status {status}")
    return False, int(payload.decode("ascii")), time.monotonic() - started


def prepare_injected_sources(texts: dict[str, str], tmpdir: Path, bounded_repair: bool) -> dict[str, Path]:
    extern_decl = (
        "extern int sqisign_17_inject_site;\n"
        "extern int sqisign_17_in_sign;\n"
        "extern int sqisign_17_site2_skchall_bits;\n"
        "extern int sqisign_17_site2_prod_bits;\n"
        "extern int sqisign_17_site3_aux_sign;\n"
        "extern int sqisign_17_site3_aux_bits;\n"
        "extern int sqisign_17_site4_hit;\n"
        "void sqisign_17_emit_site2_obs(void);\n"
    )

    # 1. dim2id2iso.c: inject Site 1 (inside arbitrary_isogeny_evaluation) or Site 4 (direct qlapoty call in sign.c)
    conv = extern_decl + "static int sqisign_17_in_arb = 0;\n" + texts[CONVERSION]
    conv = conv.replace(
        "dim2id2iso_ideal_to_isogeny_qlapoty(quat_alg_elem_t *beta1,\n"
        "                                    ibz_t *d1,\n"
        "                                    ec_curve_t *codomain,\n"
        "                                    ec_basis_t *basis,\n"
        "                                    const quat_ideal_t *ideal)\n\n{",
        "dim2id2iso_ideal_to_isogeny_qlapoty(quat_alg_elem_t *beta1,\n"
        "                                    ibz_t *d1,\n"
        "                                    ec_curve_t *codomain,\n"
        "                                    ec_basis_t *basis,\n"
        "                                    const quat_ideal_t *ideal)\n\n{\n"
        "    if (sqisign_17_in_sign && !sqisign_17_in_arb && sqisign_17_inject_site == 4) {\n"
        "        sqisign_17_site4_hit = 1;\n"
        "        return 0;\n"
        "    }",
        1,
    )
    conv = conv.replace(
        "ret = dim2id2iso_ideal_to_isogeny_qlapoty(&beta1, &d1, codomain, basis, ideal);",
        "if (sqisign_17_in_sign && sqisign_17_inject_site == 1) return 0;\n"
        "    sqisign_17_in_arb = 1;\n"
        "    ret = dim2id2iso_ideal_to_isogeny_qlapoty(&beta1, &d1, codomain, basis, ideal);\n"
        "    sqisign_17_in_arb = 0;",
        1,
    )

    # 2. ideal.c: inject Site 2 (when gen != NULL) and observe Site 3 random_aux_norm
    ideal = extern_decl + texts[IDEAL]
    ideal = ideal.replace(
        "quat_ideal_small_equivalent_coprime(quat_alg_elem_t *gen,\n"
        "                                    quat_ideal_t *equiv,\n"
        "                                    const quat_ideal_t *ideal,\n"
        "                                    const ibz_t *coprime_to,\n"
        "                                    prng_domain_ctx_t *prng_domain)\n{",
        "quat_ideal_small_equivalent_coprime(quat_alg_elem_t *gen,\n"
        "                                    quat_ideal_t *equiv,\n"
        "                                    const quat_ideal_t *ideal,\n"
        "                                    const ibz_t *coprime_to,\n"
        "                                    prng_domain_ctx_t *prng_domain)\n{\n"
        "    if (sqisign_17_in_sign && sqisign_17_inject_site == 2 && gen != NULL) {\n"
        "        sqisign_17_site2_skchall_bits = ibz_bitsize(&ideal->norm);\n"
        "        return 0;\n"
        "    }",
        1,
    )
    ideal = ideal.replace(
        "quat_random_ideal_O0_given_arbitrary_odd_norm(quat_ideal_t *ideal,\n"
        "                                              quat_alg_elem_t *split_gen,\n"
        "                                              const ibz_t *norm,\n"
        "                                              const quat_alg_elem_t *shift_gen,\n"
        "                                              prng_domain_ctx_t *prng_domain)\n{",
        "quat_random_ideal_O0_given_arbitrary_odd_norm(quat_ideal_t *ideal,\n"
        "                                              quat_alg_elem_t *split_gen,\n"
        "                                              const ibz_t *norm,\n"
        "                                              const quat_alg_elem_t *shift_gen,\n"
        "                                              prng_domain_ctx_t *prng_domain)\n{\n"
        "    if (sqisign_17_in_sign && sqisign_17_inject_site == 3) {\n"
        "        sqisign_17_site3_aux_sign = ibz_cmp(norm, &ibz_const_zero);\n"
        "        sqisign_17_site3_aux_bits = ibz_bitsize(norm);\n"
        "    }",
        1,
    )

    # 3. lattice.c: inject Site 3, record Site 2 prod bits, and optionally add BoundIterationRBE = 1490 cap
    lattice = extern_decl + texts[LATTICE]
    lattice = lattice.replace(
        "    assert(ibz_cmp(radius, &ibz_const_zero) > 0);",
        "    if (sqisign_17_in_sign && sqisign_17_inject_site == 2) {\n"
        "        sqisign_17_site2_prod_bits = ibz_bitsize(&lattice->basis.m[0][0]) - 1;\n"
        "        sqisign_17_emit_site2_obs();\n"
        "    }\n"
        "    if (sqisign_17_in_sign && sqisign_17_inject_site == 3)\n"
        "        return 0;\n"
        "    assert(ibz_cmp(radius, &ibz_const_zero) > 0);",
        1,
    )
    if bounded_repair:
        lattice = lattice.replace(
            "    do {",
            "    int rbe_iter = 0;\n    do {\n        if (rbe_iter++ >= 1490)\n            return 0;",
            1,
        )

    tag = "rep" if bounded_repair else "unmod"
    conv_p = tmpdir / f"dim2id2iso_{tag}.c"
    ideal_p = tmpdir / f"ideal_{tag}.c"
    lat_p = tmpdir / f"lattice_{tag}.c"
    conv_p.write_text(conv, encoding="utf-8")
    ideal_p.write_text(ideal, encoding="utf-8")
    lat_p.write_text(lattice, encoding="utf-8")

    replacements = {
        CONVERSION: conv_p,
        IDEAL: ideal_p,
        LATTICE: lat_p,
    }

    if bounded_repair:
        # Also propagate all four statuses cleanly in protocol.c and sign.c
        proto_rep = texts[PROTOCOL].replace(
            "    assert(resp);",
            "    if (!resp)\n        return;",
            1,
        ).replace(
            "        assert(ok);",
            "        if (!ok) {\n            ibz_set(norm, 0, 2);\n            return;\n        }",
            1,
        )
        # Check norm > 0 & odd and resp reduction in sign.c, plus ret and qlapoty
        sign_rep = texts[SIGN].replace(
            "    // should never fail\n    assert(ret);",
            "    if (!ret)\n        goto err;",
            1,
        ).replace(
            "        ibz_gcd(&tmp_int, &ideal_skchall.norm, &ideal_commit.norm);",
            "        if (ibz_is_zero(&deg_odd) || !ibz_is_odd(&ideal_skchall.norm)) {\n"
            "            ret = 0;\n"
            "            prng_domain_clear(&prng_resp_domain);\n"
            "            goto err;\n"
            "        }\n"
            "        ibz_gcd(&tmp_int, &ideal_skchall.norm, &ideal_commit.norm);",
            1,
        ).replace(
            "        assert(qlapoty);",
            "        if (!qlapoty) {\n            ret = 0;\n            goto err;\n        }",
            1,
        )
        proto_p = tmpdir / "protocol_rep.c"
        sign_p = tmpdir / "sign_rep.c"
        proto_p.write_text(proto_rep, encoding="utf-8")
        sign_p.write_text(sign_rep, encoding="utf-8")
        replacements[PROTOCOL] = proto_p
        replacements[SIGN] = sign_p

    return replacements


def runtime_checks(texts: dict[str, str], tmpdir: Path) -> tuple[dict[str, bool], dict]:
    driver = tmpdir / "inject_driver.c"
    driver.write_text(INJECT_DRIVER, encoding="utf-8")

    # Build A: unmodified sign.c, protocol.c, and unbounded lattice.c loop (only callee hooks)
    so_unmod = tmpdir / "p324_3_unmod.so"
    build_library("p324_3", so_unmod, driver, prepare_injected_sources(texts, tmpdir, bounded_repair=False))

    # Build B: repaired BoundIterationRBE cap + explicit status checks at all four sites
    so_rep = tmpdir / "p324_3_rep.so"
    build_library("p324_3", so_rep, driver, prepare_injected_sources(texts, tmpdir, bounded_repair=True))

    def bind(path: Path):
        lib = ctypes.CDLL(str(path))
        bytep = ctypes.POINTER(ctypes.c_ubyte)
        lib.nist_sig_seed.argtypes = [bytep]
        lib.nist_sig_seed.restype = ctypes.c_int
        lib.nist_sig_keypair.argtypes = [bytep, bytep]
        lib.nist_sig_keypair.restype = ctypes.c_int
        lib.nist_sig_sign.argtypes = [bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep]
        lib.nist_sig_sign.restype = ctypes.c_int
        lib.nist_sig_open.argtypes = [bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep]
        lib.nist_sig_open.restype = ctypes.c_int
        lib.sqisign_17_configure.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
        lib.sqisign_17_configure.restype = None
        lib.sqisign_17_read_observations.argtypes = [ctypes.POINTER(ctypes.c_int)]
        lib.sqisign_17_read_observations.restype = None
        lib.sqisign_17_direct_ball_test.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        lib.sqisign_17_direct_ball_test.restype = ctypes.c_int
        return lib

    lib_unmod = bind(so_unmod)
    lib_rep = bind(so_rep)

    # 1. Direct reduced-radius quat_lattice_sample_from_ball test
    seed0 = (ctypes.c_ubyte * 48)(*range(48))
    lib_unmod.nist_sig_seed(seed0)
    lib_unmod.sqisign_17_configure(0, 0, -1)
    rad_bits = ctypes.c_int()
    ball_times = []
    normal_ball_ok = 1
    for _ in range(3):
        lib_unmod.nist_sig_seed(seed0)
        lib_unmod.sqisign_17_configure(0, 0, -1)
        t0 = time.monotonic()
        rc_ball = lib_unmod.sqisign_17_direct_ball_test(1, ctypes.byref(rad_bits))
        ball_times.append(time.monotonic() - t0)
        if rc_ball != 1:
            normal_ball_ok = rc_ball
    ball_baseline_s = max(ball_times)
    ball_timeout_s = max(2, math.ceil(TIMEOUT_FACTOR * ball_baseline_s))

    ball_timed_out, _, ball_elapsed_s = run_with_alarm(
        lambda: (
            signal.signal(signal.SIGALRM, signal.SIG_DFL),
            lib_unmod.nist_sig_seed(seed0),
            lib_unmod.sqisign_17_configure(0, 0, -1),
            lib_unmod.sqisign_17_direct_ball_test(0, ctypes.byref(ctypes.c_int())),
        )[-1],
        timeout_sec=ball_timeout_s,
    )

    lib_rep.nist_sig_seed(seed0)
    lib_rep.sqisign_17_configure(0, 0, -1)
    rep_rad_bits = ctypes.c_int()
    repaired_reduced_ball_rc = lib_rep.sqisign_17_direct_ball_test(0, ctypes.byref(rep_rad_bits))
    lib_rep.nist_sig_seed(seed0)
    repaired_normal_ball_rc = lib_rep.sqisign_17_direct_ball_test(1, ctypes.byref(ctypes.c_int()))

    # 2. Four-site Release failure-injection tests on p324_3
    pk = (ctypes.c_ubyte * 83)()
    sk = (ctypes.c_ubyte * 270)()
    lib_unmod.nist_sig_seed(seed0)
    lib_unmod.sqisign_17_configure(0, 0, -1)
    if lib_unmod.nist_sig_keypair(pk, sk) != 0:
        raise RuntimeError("p324_3 keygen failed")

    msg = b"SQIsign-17 release failure injection witness"
    msg_buf = (ctypes.c_ubyte * len(msg)).from_buffer_copy(msg)
    sm = (ctypes.c_ubyte * (200 + len(msg)))()
    smlen = ctypes.c_uint64()
    out = (ctypes.c_ubyte * (200 + len(msg)))()
    outlen = ctypes.c_uint64()
    sign_seed = (ctypes.c_ubyte * 48)(*(i + 11 for i in range(48)))

    # Control: healthy signing on both builds, timed (slowest of 3) as the Site 2 timeout baseline
    sign_times = []
    rc_healthy_unmod = 0
    ok_open_unmod = True
    for _ in range(3):
        lib_unmod.nist_sig_seed(sign_seed)
        lib_unmod.sqisign_17_configure(0, 1, -1)
        t0 = time.monotonic()
        rc_h = lib_unmod.nist_sig_sign(sm, ctypes.byref(smlen), msg_buf, len(msg), sk)
        sign_times.append(time.monotonic() - t0)
        rc_healthy_unmod = rc_healthy_unmod or rc_h
        rc_open_h = lib_unmod.nist_sig_open(out, ctypes.byref(outlen), sm, smlen.value, pk)
        ok_open_unmod = ok_open_unmod and rc_h == 0 and rc_open_h == 0 and bytes(out[: outlen.value]) == msg
    sign_baseline_s = max(sign_times)
    sign_timeout_s = max(2, math.ceil(TIMEOUT_FACTOR * sign_baseline_s))

    # Sites 1, 3, 4 on unmodified sign.c/protocol.c
    site_rcs = {}
    site_obs = {}
    with open(os.devnull, "wb") as devnull:
        saved_stderr = os.dup(2)
        try:
            os.dup2(devnull.fileno(), 2)
            for site in (1, 3, 4):
                lib_unmod.nist_sig_seed(sign_seed)
                lib_unmod.sqisign_17_configure(site, 1, -1)
                site_rcs[site] = int(lib_unmod.nist_sig_sign(sm, ctypes.byref(smlen), msg_buf, len(msg), sk))
                obs = (ctypes.c_int * 5)()
                lib_unmod.sqisign_17_read_observations(obs)
                site_obs[site] = [int(v) for v in obs]
        finally:
            os.dup2(saved_stderr, 2)
            os.close(saved_stderr)

    # Site 2 on unmodified sign.c/protocol.c: C emits skchall_bits & prod_bits to obs_w right before the observed timeout,
    # and SIG_DFL SIGALRM terminates the child inside the unbounded loop; this is an observed SIGALRM timeout, not proof of non-termination.
    obs_r, obs_w = os.pipe()
    site2_started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.close(obs_r)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(sign_timeout_s)
        lib_unmod.nist_sig_seed(sign_seed)
        lib_unmod.sqisign_17_configure(2, 1, obs_w)
        lib_unmod.nist_sig_sign(sm, ctypes.byref(smlen), msg_buf, len(msg), sk)
        os.close(obs_w)
        os._exit(0)
    os.close(obs_w)
    raw_obs2 = os.read(obs_r, 8)
    os.close(obs_r)
    _, st2 = os.waitpid(pid, 0)
    site2_elapsed_s = time.monotonic() - site2_started
    site2_timed_out = os.WIFSIGNALED(st2) and os.WTERMSIG(st2) == signal.SIGALRM
    if len(raw_obs2) == 8:
        obs2_pair = ctypes.cast(ctypes.create_string_buffer(raw_obs2, 8), ctypes.POINTER(ctypes.c_int))
        obs2 = [int(obs2_pair[0]), int(obs2_pair[1])]
    else:
        obs2 = [0, 0]

    # Repaired build across all four sites + healthy signing
    rep_rcs = {}
    for site in (0, 1, 2, 3, 4):
        lib_rep.nist_sig_seed(sign_seed)
        lib_rep.sqisign_17_configure(site, 1, -1)
        rep_rcs[site] = int(lib_rep.nist_sig_sign(sm, ctypes.byref(smlen), msg_buf, len(msg), sk))
    rep_healthy_opens = (
        rep_rcs[0] == 0
        and (
            lib_rep.nist_sig_seed(sign_seed) == 0
            and (lib_rep.sqisign_17_configure(0, 1, -1) or True)
            and lib_rep.nist_sig_sign(sm, ctypes.byref(smlen), msg_buf, len(msg), sk) == 0
            and lib_rep.nist_sig_open(out, ctypes.byref(outlen), sm, smlen.value, pk) == 0
        )
    )

    checks = {
        "p324_3_direct_ball_sampler_times_out_at_20x_baseline_on_reduced_even_min_radius_and_succeeds_normally": (
            normal_ball_ok == 1 and ball_timed_out and ball_elapsed_s >= TIMEOUT_FACTOR * ball_baseline_s
        ),
        "p324_3_repaired_bound_iteration_rbe_returns_0_on_reduced_radius_and_1_normally": (
            repaired_reduced_ball_rc == 0 and repaired_normal_ball_rc == 1
        ),
        "p324_3_control_healthy_release_signing_succeeds": (rc_healthy_unmod == 0 and ok_open_unmod),
        "p324_3_site1_commit_failure_returns_minus1_fail_closed": site_rcs[1] == -1,
        "p324_3_site2_equiv_ideal_failure_inflates_prod_and_times_out_release_signing_at_20x_baseline": (
            site2_timed_out and site2_elapsed_s >= TIMEOUT_FACTOR * sign_baseline_s
            and 295 <= obs2[0] <= 302 and 465 <= obs2[1] <= 475
        ),
        "p324_3_site3_ball_failure_flips_aux_norm_to_neg_2pow196_and_returns_minus1": (
            site_rcs[3] == -1 and site_obs[3][2] == -1 and site_obs[3][3] == 197
        ),
        "p324_3_site4_qlapoty_failure_returns_minus1_fail_closed": (
            site_rcs[4] == -1 and site_obs[4][4] == 1
        ),
        "p324_3_repaired_status_checks_return_minus1_at_all_four_sites_without_timeout": (
            rep_healthy_opens and all(rep_rcs[s] == -1 for s in (1, 2, 3, 4))
        ),
    }
    measurements = {
        "direct_ball_sampler": {
            "reduced_even_min_radius_bits": int(rad_bits.value),
            "unmodified_normal_radius_rc": int(normal_ball_ok),
            "normal_radius_call_times_s": [round(t, 4) for t in ball_times],
            "reduced_radius_timeout_s": ball_timeout_s,
            "reduced_radius_elapsed_s": ball_elapsed_s,
            "unmodified_reduced_radius_timed_out": ball_timed_out,
            "repaired_bound_1490_reduced_radius_rc": int(repaired_reduced_ball_rc),
            "repaired_bound_1490_normal_radius_rc": int(repaired_normal_ball_rc),
        },
        "release_failure_injection": {
            "site1_commit_rc": site_rcs[1],
            "site2_unreduced_skchall_bits": obs2[0],
            "site2_inflated_prod_bits": obs2[1],
            "site2_timed_out": site2_timed_out,
            "healthy_sign_times_s": [round(t, 4) for t in sign_times],
            "site2_timeout_s": sign_timeout_s,
            "site2_elapsed_s": site2_elapsed_s,
            "site3_ball_rc": site_rcs[3],
            "site3_random_aux_norm_cmp_zero": site_obs[3][2],
            "site3_random_aux_norm_bitsize": site_obs[3][3],
            "site4_qlapoty_rc": site_rcs[4],
            "repaired_all_sites_rc": {f"site{s}": rep_rcs[s] for s in (1, 2, 3, 4)},
        },
    }
    return checks, measurements


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}
    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    result: dict = {"id": "SQIsign-17", "source_sha256": hashes}
    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(source_checks(texts))
    checks["additional_implementations_share_all_pinned_files"] = all(
        (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
        for tree in ("broadwell", "arm64")
        for name in PINNED
    )

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        def norm_page(page_num: int) -> str:
            out = subprocess.run(
                ["pdftotext", "-layout", "-f", str(page_num), "-l", str(page_num), str(SPEC), "-"],
                capture_output=True,
                text=True,
            ).stdout
            return re.sub(r"\s+", "", out)

        p52, p92, p117 = norm_page(52), norm_page(92), norm_page(117)
        checks["spec_pages_52_92_117_define_bound_iteration_rbe_1490_2235_2979"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "Algorithm4.83RandomBoundedElement" in p52
            and "forifrom1uptoBoundIterationRBEdo" in p52
            and "BoundIterationRBE149022352979" in p92
            and "BoundIterationRBE=−λ/log2(1−p4,o)" in p117
        )

    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        measurements: dict = {"specification_text_checked": spec_checked}
        for parameter in PARAMETERS:
            level, measurements[parameter] = level_checks(parameter)
            checks.update(level)
        with tempfile.TemporaryDirectory(prefix="sqisign-17-") as tmp:
            rt_checks, rt_meas = runtime_checks(texts, Path(tmp))
            checks.update(rt_checks)
            measurements["p324_3_runtime"] = rt_meas
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                "lattice.c omits Algorithm 4.83 / Table 9's BoundIterationRBE (1490/2235/2979) cap and sign.c / "
                "protocol.c check four signing helper statuses only with assert, which Release (-DNDEBUG) strips. "
                "Direct calls on reference p324_3 confirm that quat_lattice_sample_from_ball times out (>= 20x baseline) on a reduced even-minimum "
                "radius until BoundIterationRBE = 1490 is enforced, and Release failure injection confirms that "
                "Sites 1, 3 (flipping random_aux_norm to -2^196), and 4 fail closed (-1) while Site 2 inflates "
                "sk_chall_ideal / prod to 298 / 466 bits and times out (>= 20x healthy signing) until status checks and the "
                "iteration cap are added."
            ),
            limitations=[
                "Under honest operation, the four helpers fail only with heuristically negligible probability and no uninjected failure was observed.",
                "Live failure-injection binaries are built for reference p324_3 only; broadwell and arm64 share sign.c, protocol.c, lattice.c, ideal.c, and dim2id2iso.c byte-for-byte but were not executed.",
                "Every timed healthy baseline signature is verified outside the timed region; direct-ball and Site-2 checks use actual elapsed time as well as baseline-scaled SIGALRM deadlines.",
                "Timeout outcomes are SIGALRM kills at >= 20x a timed healthy baseline; the reduced-radius lattice has an even (0 mod 4) shortest reduced vector strictly below the second reduced vector, which is consistent with but does not by itself prove non-termination.",
            ],
        )
    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
