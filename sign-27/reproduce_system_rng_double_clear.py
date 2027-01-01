#!/usr/bin/env python3
"""Source witness for sign-27-16 (GitHub #602), without injecting an OS RNG failure."""
from pathlib import Path
import re

ID = "sign-27-16"
ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / "sign-27" / "Implementations"


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


def main() -> int:
    trees = sorted(BASE.glob("*_Implementation/SQIsignTriangle_lvl*"))
    assert len(trees) == 8, f"expected 8 trees, found {len(trees)}"
    cmake_trees = 0
    for tree in trees:
        wrapper_path = tree / "CMakeLists.txt"
        if wrapper_path.is_file():
            wrapper = text(wrapper_path)
            assert 'add_subdirectory("${SQISIGN_ROOT}"' in wrapper, tree
            assert "sqisign_lvl1_test_nistapi" in wrapper or re.search(
                r"sqisign_lvl\d+_test_nistapi", wrapper
            ), tree
            cmake_trees += 1

        sig_inst = text(tree / "SIG_AlgorithmInstance.c")
        assert re.search(
            r"int\s+randombytes\s*\(\s*unsigned char \*x,\s*unsigned long long xlen\s*\)",
            sig_inst,
        ), tree
        assert "return get_random_number(&drng_algorithm, x, xlen * 8);" in sig_inst, tree

        project = tree / "sqisigntriangle"
        src_cmake_path = project / "src" / "CMakeLists.txt"
        if src_cmake_path.is_file():
            src_cmake = text(src_cmake_path)
            assert "add_library(sqisign_${SVARIANT_LOWER} ${SOURCE_FILES_VARIANT})" in src_cmake
            assert "add_library(sqisign_${SVARIANT_LOWER}_test ${SOURCE_FILES_VARIANT})" in src_cmake
            assert "sqisign_common_sys" in src_cmake and "sqisign_common_test" in src_cmake
            assert (
                "target_link_libraries(sqisign_${SVARIANT_LOWER}_nistapi PUBLIC sqisign_${SVARIANT_LOWER})"
                in src_cmake
            )
            assert (
                "target_link_libraries(sqisign_${SVARIANT_LOWER}_test_nistapi PUBLIC sqisign_${SVARIANT_LOWER}_test)"
                in src_cmake
            )

        ref_cmake_path = project / "src" / "common" / "ref" / "CMakeLists.txt"
        if ref_cmake_path.is_file():
            ref_cmake = text(ref_cmake_path)
            assert "randombytes_ctrdrbg.c" in ref_cmake
            assert "RANDOMBYTES_C" in ref_cmake
            assert "target_compile_definitions(sqisign_common_sys PRIVATE RANDOMBYTES_SYSTEM)" in ref_cmake

        ctr_rng = text(project / "src" / "common" / "ref" / "randombytes_ctrdrbg.c")
        assert "#ifdef RANDOMBYTES_C" in ctr_rng, tree
        assert "int ret = randombytes_nist(random_array, nbytes);" in ctr_rng, tree

        system_rng = text(project / "src" / "common" / "generic" / "randombytes_system.c")
        assert "#ifdef RANDOMBYTES_SYSTEM" in system_rng, tree
        assert "int ret = randombytes_select(x, (size_t)xlen);" in system_rng
        assert re.search(r"return\s+ret\s*;", system_rng), tree

        intbig = text(project / "src" / "quaternion" / "ref" / "generic" / "intbig.c")
        start = intbig.index("ibz_rand_interval_bits(ibz_t *rand, uint32_t m)")
        body = intbig[start : intbig.index("ibz_bitsize", start)]
        assert body.count("mpz_clear(tmp);") == 2, tree
        assert body.count("mpz_clear(low);") == 2, tree
        assert re.search(
            r"ret\s*=\s*ibz_rand_interval\(rand, &low, &tmp\);\s*"
            r"mpz_clear\(tmp\);\s*mpz_clear\(low\);\s*"
            r"if \(ret != 1\)\s*goto err;.*?err:\s*"
            r"mpz_clear\(tmp\);\s*mpz_clear\(low\);",
            body,
            re.S,
        ), tree
        assert re.search(r"randret\s*=\s*randombytes\(", intbig), tree
        assert re.search(r"if \(randret != 0\).*?goto err;", intbig, re.S), tree

        sign = text(project / "src" / "signature" / "ref" / "lvlx" / "sign.c")
        dim2 = text(project / "src" / "id2iso" / "ref" / "lvlx" / "dim2id2iso.c")
        qlapoti = text(project / "src" / "quaternion" / "ref" / "generic" / "qlapoti.c")
        assert "new_protocols_sign" in text(project / "src" / "sqisign.c")
        assert "dim2id2iso_arbitrary_isogeny_evaluation" in sign
        assert "ret = quat_qlapoti" in dim2
        assert "quat_lideal_generator_small_coprime" in qlapoti
        assert "ibz_rand_interval_bits(&(coeffs[i]), sampling_bound_bits);" in qlapoti

    print(
        f"source: 8/8 trees verified (CMakeLists.txt checked in {cmake_trees}/8 trees): "
        "SIG_AlgorithmInstance.c overrides randombytes() with get_random_number(&drng_algorithm, x, xlen * 8) "
        "in the ICCS KAT executable (ahead of sqisign_common_test randombytes_ctrdrbg.c), while normal "
        "sqisign_common_sys (-DRANDOMBYTES_SYSTEM, randombytes_system.c) returns OS RNG status and "
        "signing reaches ibz_rand_interval_bits with duplicate clears of tmp and low on error"
    )
    print(
        f"PROBABLE {ID}: source-confirmed system-RNG error path and duplicate clears; "
        "no OS RNG failure or resulting crash was injected, and no forgery/key recovery is claimed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
