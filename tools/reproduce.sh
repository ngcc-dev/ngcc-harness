#!/bin/sh
# Reproduce every demonstrated defect reported in this repository.
#
#   make -C api harness          # once
#   make -C <candidate>          # build the candidate libraries you want
#   tools/reproduce.sh           # run every reproducer
#   tools/reproduce.sh hash-09   # just one candidate
#
# Each line is either
#   <report-id> ATTACK <check> <instance> CONFIRMED ...      the defect is present
#   <report-id> ATTACK <check> <instance> NOT-CONFIRMED ...  it is not
# Control rows are marked [control] and are EXPECTED to print NOT-CONFIRMED:
# they run the same check against an unaffected candidate to show the test
# itself is sound.
#
# Exit status: 0 if every selected finding reproduced, every selected control
# stayed clean, and no required library was missing.

set -u
cd "$(dirname "$0")/.." || exit 2
A=tools/ngcc_attack
S=security/ngcc_security
[ -x "$A" ] || { echo "build first: make -C tools" >&2; exit 2; }

only="${1:-}"
fail=0
skipped=0

# run <candidate> <label> <expect CONFIRMED|NOT-CONFIRMED> <args...>
run() {
    cand=$1; label=$2; expect=$3; shift 3
    [ -n "$only" ] && [ "$only" != "$cand" ] && return 0
    # the library argument is the first remaining one after the check name
    lib=$2
    if [ ! -f "$lib" ]; then
        echo "SKIP   $cand $label (build it: make -C $cand)"
        skipped=$((skipped + 1))
        return 0
    fi
    out=$("$A" "$@" 2>&1)
    rc=$?
    case "$out" in
        *CONFIRMED*) got=CONFIRMED ;;
        *) got=ERROR ;;
    esac
    case "$out" in *NOT-CONFIRMED*) got=NOT-CONFIRMED ;; esac
    if [ "$got" = "$expect" ]; then
        printf '%s  %s\n' "$label" "$out"
    else
        printf 'UNEXPECTED (%s, wanted %s) %s\n' "$got" "$expect" "$out"
        fail=$((fail + 1))
    fi
    return 0
}

# run_target <candidate> <report-id(s)> <command...>
run_target() {
    cand=$1; label=$2; shift 2
    [ -n "$only" ] && [ "$only" != "$cand" ] && return 0
    "$@"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "$label  REPRODUCER PASS"
    elif [ "$rc" -eq 77 ]; then
        echo "SKIP   $cand $label (dependency or pinned artifact unavailable)"
        skipped=$((skipped + 1))
    else
        echo "UNEXPECTED $label reproducer failure"
        fail=$((fail + 1))
    fi
}

# find_python <probe>
# Print a Python executable that satisfies the supplied import/version probe.
# NGCC_ESTIMATOR_PYTHON is intended for isolated estimator environments;
# NGCC_SAGE_PYTHON remains a compatibility fallback for existing setups.
find_python() {
    probe=$1
    configured=${NGCC_ESTIMATOR_PYTHON:-${NGCC_SAGE_PYTHON:-}}
    if [ -n "$configured" ] && "$configured" -c "$probe" >/dev/null 2>&1; then
        printf '%s\n' "$configured"
    elif python3 -c "$probe" >/dev/null 2>&1; then
        command -v python3
    elif command -v sage >/dev/null 2>&1 &&
         sage -python -c "$probe" >/dev/null 2>&1; then
        sage -python -c 'import sys; print(sys.executable)'
    elif command -v mamba >/dev/null 2>&1 &&
         mamba run -n sage python -c "$probe" >/dev/null 2>&1; then
        mamba run -n sage python -c 'import sys; print(sys.executable)'
    else
        return 1
    fi
}

# run_crash <candidate> <report-id> <library> <security-check>
# The listed malformed-input findings intentionally terminate their process.
run_crash() {
    cand=$1; label=$2; lib=$3; check=$4
    [ -n "$only" ] && [ "$only" != "$cand" ] && return 0
    if [ ! -x "$S" ]; then
        echo "SKIP   $cand $label (build it: make -C security)"
        skipped=$((skipped + 1))
        return 0
    fi
    if [ ! -f "$lib" ]; then
        echo "SKIP   $cand $label (build it: make -C $cand)"
        skipped=$((skipped + 1))
        return 0
    fi
    out=$( (ulimit -c 0; "$S" "$lib" "$check") 2>&1)
    rc=$?
    if [ "$rc" -gt 128 ]; then
        echo "$label  EXPECTED PROCESS TERMINATION rc=$rc"
    else
        echo "UNEXPECTED $label did not terminate by signal (rc=$rc): $out"
        fail=$((fail + 1))
    fi
}

echo "== hash-01-2 AFS-TrEDM: final-block replay distinguisher (High) =="
run_target hash-01 "hash-01-2" python3 hash-01/reproduce_final_block_replay.py

echo
echo "== hash-02-1 AXIS: allocation failure falsely reports success (Low) =="
run_target hash-02 "hash-02-1" make -C hash-02 exploit

echo
echo "== hash-02-3 AXIS: invertible state bounds second-preimage security (Critical) =="
run_target hash-02 "hash-02-3" make -C hash-02 reproduce-inverse

echo
echo "== hash-02-4 AXIS: digest alignment preimage bound (Critical Probable) =="
run_target hash-02 "hash-02-4" bash hash-02/reproduce_preimage_alignment.sh

echo
echo "== hash-03-1 C Hash: backward-tree second-preimage bound (Critical Probable) =="
run_target hash-03 "hash-03-1" python3 hash-03/reproduce_backward_tree.py

echo
echo "== hash-05-3 uHash: partial-byte padding collisions (Critical) =="
run_target hash-05 "hash-05-3" make -C hash-05 reproduce

echo
echo "== hash-10-1 FEILIAN: allocation failure falsely reports success (Low) =="
run_target hash-10 "hash-10-1" make -C hash-10 exploit

echo
echo "== hash-10-2 FEILIAN: RTL length-domain collisions (Critical) =="
if [ -z "$only" ] || [ "$only" = hash-10 ]; then
    if command -v verilator >/dev/null 2>&1; then
        run_target hash-10 "hash-10-2" make -C hash-10 rtl-exploit
    else
        echo "SKIP   hash-10-2 (install Verilator)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== hash-10-4 FEILIAN: unused partial-byte bits affect C hashes (Low) =="
run_target hash-10 "hash-10-4" make -C hash-10 unused-bits

echo
echo "== hash-12-1 Iphe: cross-profile output relation (Medium) =="
run_target hash-12 "hash-12-1" make -C hash-12 exploit

echo
echo "== hash-04-1 / hash-04-2 CHAMP: determinant-fiber bound and subgroup collision lead (Critical / Critical Lead) =="
run_target hash-04 "hash-04-1/hash-04-2" python3 hash-04/reproduce_structure.py
run_target hash-04 "hash-04-6" python3 hash-04/reproduce_full_collision.py
run_target hash-04 "hash-04-7" python3 hash-04/reproduce_palindrome_classes.py

echo "== hash-04-3 / hash-04-4 CHAMP: square-root preimages and full-size writes =="
run_target hash-04 "hash-04-3/hash-04-4" make -C hash-04 reproduce

echo "== hash-09-1 Eijen: trivial collisions (Critical) =="
for l in hash-09/lib/*.so; do
    run hash-09 "hash-09-1" CONFIRMED hash-collide-zeropad "$l"
done
run hash-04 "[control hash-09-1]" NOT-CONFIRMED hash-collide-zeropad hash-04/lib/libCHAMP-512.so
run hash-12 "[control hash-09-1]" NOT-CONFIRMED hash-collide-zeropad hash-12/lib/libIphe-1024.so

echo
echo "== hash-09-2 Eijen: cross-instance digest suffix (Medium) =="
run_target hash-09 "hash-09-2" python3 hash-09/reproduce_cross_instance_suffix.py

echo
echo "== hash-17-1 MasterCube: pad10*1 boundary collisions (Critical) =="
run hash-17 "hash-17-1" CONFIRMED hash-collide-rate hash-17/lib/libMasterCube-512.so  959
run hash-17 "hash-17-1" CONFIRMED hash-collide-rate hash-17/lib/libMasterCube-768.so  703
run hash-17 "hash-17-1" CONFIRMED hash-collide-rate hash-17/lib/libMasterCube-1024.so 447
run hash-17 "[control hash-17-1]" NOT-CONFIRMED hash-collide-rate hash-17/lib/libMasterCube-512.so 955

echo
echo "== hash-18-1 / hash-20-1: no domain separation between digest lengths (Medium) =="
run hash-18 "hash-18-1" CONFIRMED hash-prefix hash-18/lib/libMEGASCON-384.so hash-18/lib/libMEGASCON-512.so
run hash-20 "hash-20-1" CONFIRMED hash-prefix hash-20/lib/libMOZI-384.so     hash-20/lib/libMOZI-512.so
run hash-04 "[control hash-18-1/hash-20-1]" NOT-CONFIRMED hash-prefix hash-04/lib/libCHAMP-512.so hash-04/lib/libCHAMP-1024.so

echo
echo "== hash-14-1 Laurus: function-domain separation loss =="
run_target hash-14 "hash-14-1" make -C hash-14 reproduce

echo
echo "== hash-17-2 MasterCube: inverse-round mismatch =="
run_target hash-17 "hash-17-2" make -C hash-17 reproduce-inverse

echo
echo "== hash-19-1 MoFang: deterministic full-round collisions =="
run_target hash-19 "hash-19-1" make -C hash-19 reproduce

echo
echo "== hash-21-1 / hash-21-2 Neulaser: state-merger collisions =="
run_target hash-21 "hash-21-1/hash-21-2" make -C hash-21 reproduce

echo
echo "== hash-21-4 Neulaser: long-message second-preimage scan (Critical) =="
run_target hash-21 "hash-21-4" python3 hash-21/reproduce_long_second_preimage.py

echo
echo "== hash-24-1 QSH: invariant-subspace distinguisher =="
run_target hash-24 "hash-24-1" make -C hash-24 reproduce

echo
echo "== hash-24-3 QSH: free-start and semi-free-start collisions (Medium) =="
run_target hash-24 "hash-24-3" make -C hash-24 reproduce-free-start

echo
echo "== hash-25-1 TaiChi: allocation failure falsely reports success (Low) =="
run_target hash-25 "hash-25-1" make -C hash-25 exploit

echo
echo "== hash-34-1/-2 WChain: reset prefix and short-message relation (Critical Probable / Medium Confirmed) =="
run_target hash-34 "hash-34-1" python3 hash-34/reproduce_reset_prefix.py
run_target hash-34 "hash-34-2" python3 hash-34/reproduce_two_query_relation.py

echo
echo "== hash-26-1 CHIME: invariant-subspace collision bounds =="
run_target hash-26 "hash-26-1" make -C hash-26 reproduce
run_target hash-26 "hash-26-1-capacity" python3 hash-26/reproduce_capacity_match.py

echo
echo "== hash-11-2 Garnet: omitted rate-state feed-forward (Medium / Confirmed) =="
run_target hash-11 "hash-11-2" python3 hash-11/reproduce_dm_feedforward.py

echo
echo "== hash-31-1 ZC-DMC: cross-domain distinguisher =="
run_target hash-31 "hash-31-1" make -C hash-31 exploit

echo
echo "== hash-30-1 / hash-31-2 / hash-32-2 ZC: conditional iterative trail (Critical Lead) =="
if [ -z "$only" ] || [ "$only" = hash-30 ] ||
   [ "$only" = hash-31 ] || [ "$only" = hash-32 ]; then
    python3 security/zc_iterative_differential.py || fail=$((fail + 1))
    python3 security/zc_message_modification.py || fail=$((fail + 1))
fi

echo
echo "== kem-01-1 Aigis-Enc+: dead implicit rejection (Critical) =="
for l in kem-01/lib/*.so; do
    run kem-01 "kem-01-1" CONFIRMED kem-ct-flip "$l"
done

echo
echo "== kem-02-1 Amoeba-576: chosen-ciphertext full secret-key recovery (Critical) =="
if [ -z "$only" ] || [ "$only" = kem-02 ]; then
    if [ -n "${AMOEBA_PYTHON:-}" ] && "$AMOEBA_PYTHON" -c 'import numpy' >/dev/null 2>&1; then
        run_target kem-02 "kem-02-1" make -C kem-02 exploit-key-recovery PYTHON="$AMOEBA_PYTHON"
    elif [ -n "${NGCC_SAGE_PYTHON:-}" ] && "$NGCC_SAGE_PYTHON" -c 'import numpy' >/dev/null 2>&1; then
        run_target kem-02 "kem-02-1" make -C kem-02 exploit-key-recovery PYTHON="$NGCC_SAGE_PYTHON"
    elif python3 -c 'import numpy' >/dev/null 2>&1; then
        run_target kem-02 "kem-02-1" make -C kem-02 exploit-key-recovery PYTHON=python3
    elif command -v mamba >/dev/null 2>&1 && mamba run -n sage python -c 'import numpy' >/dev/null 2>&1; then
        run_target kem-02 "kem-02-1" mamba run -n sage make -C kem-02 exploit-key-recovery PYTHON=python
    else
        echo "SKIP   kem-02 kem-02-1 (set AMOEBA_PYTHON to a NumPy-enabled Python)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-02-3 Amoeba: two-error decryption-failure accounting (Medium) =="
run_target kem-02 "kem-02-3" python3 kem-02/reproduce_dfr_tail.py

echo
echo "== kem-02-4 Amoeba: Hamming correction stack write (High) =="
run_target kem-02 "kem-02-4" python3 kem-02/reproduce_ecc_stack_write.py

echo
echo "== kem-02-6 Amoeba: pre-FO decoder-oracle key recovery (Critical) =="
run_target kem-02 "kem-02-6" make -C kem-02 exploit-dfo-key-recovery

echo
echo "== kem-03-2 BAG-Loong: rejection key omits received ciphertext (Medium) =="
run_target kem-03 "kem-03-2" python3 kem-03/reproduce_rejection_key.py kem-03/lib/libBAG-Loong-128.so

echo
echo "== kem-03-3 BAG-Loong: public secret-support spaces (Critical) =="
run_target kem-03 "kem-03-3" python3 kem-03/reproduce_public_supports.py
run_target kem-03 "kem-03-3" make -C kem-03 reproduce-public-supports

echo
echo "== kem-04-2 BAG-Piglet: rejection key omits received ciphertext (Critical) =="
run_target kem-04 "kem-04-2" python3 kem-04/reproduce_rejection_key.py kem-04/lib/libbag_piglet_128.so

echo
echo "== kem-05-1 BIKE-MLThre: unseeded default key generation exposes the secret key (Critical) =="
run_target kem-05 "kem-05-1" python3 kem-05/reproduce_unseeded_drbg.py

echo
echo "== kem-19-1 Lore: ring-projection preflight (Lead; lattice cost unverified) =="
run_target kem-19 "kem-19-1" python3 kem-19/reproduce_ring_projection.py

echo
echo "== kem-20-1 MAMBA-Frost: fail-open key generation exposes shared secrets (High) =="
if [ -z "$only" ] || [ "$only" = kem-20 ]; then
    mamba_complete=1
    for mamba_set in 128 192 256 384 512 CC-128 CC-192 CC-256 CC-384 CC-512; do
        if [ ! -f "kem-20/lib/libMAMBA-Frost-$mamba_set.so" ]; then
            mamba_complete=0
        fi
    done
    if [ "$mamba_complete" = 1 ]; then
        python3 kem-20/reproduce_fail_open.py || fail=$((fail + 1))
        run_target kem-20 "kem-20-1-rlimit" python3 kem-20/reproduce_rlimit.py
    else
        echo "SKIP   kem-20 (build all ten instances: make -C kem-20)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-22-1 Mithril: honest shared-secret mismatch (Medium) =="
run_target kem-22 "kem-22-1" make -C kem-22 exploit-decoder

echo
echo "== kem-26-1 / kem-26-2 / kem-26-5 NSS-HQC: parity, failure oracle, and decoder timing (Medium / Critical Probable) =="
run_target kem-26 "kem-26-1" python3 kem-26/reproduce_parity.py
run_target kem-26 "kem-26-2" python3 kem-26/reproduce_failure.py
run_target kem-26 "kem-26-5" sh kem-26/reproduce_rs_decoder_iterations.sh

echo
echo "== kem-25-1/-2 NEV: rejection and Gaussian-shape proof gaps (Medium / Low) =="
run_target kem-25 "kem-25-1" python3 kem-25/reproduce_rejection_mismatch.py
run_target kem-25 "kem-25-2" python3 kem-25/reproduce_gaussian_shape_gap.py

echo
echo "== kem-28-1 OAEP-NTRU: noncanonical ciphertext aliases (Critical) =="
run_target kem-28 "kem-28-1" python3 kem-28/reproduce_noncanonical_ciphertext.py

echo
echo "== kem-09-1 / kem-18-1: rejection mask leaks the secret (Critical) =="
for l in kem-09/lib/*.so; do run kem-09 "kem-09-1" CONFIRMED kem-reject-mask "$l"; done
for l in kem-18/lib/*.so; do run kem-18 "kem-18-1" CONFIRMED kem-reject-mask "$l"; done
run kem-22 "[control kem-09-1/kem-18-1]" NOT-CONFIRMED kem-reject-mask kem-22/lib/libMithril-128.so

echo
echo "== kem-18-2 LoongKEM: reducible-ring quotient attacks (High lead) =="
if [ -z "$only" ] || [ "$only" = kem-18 ]; then
    if [ -n "${NGCC_SAGE_PYTHON:-}" ] && "$NGCC_SAGE_PYTHON" -c 'import sage.all' >/dev/null 2>&1; then
        run_target kem-18 "kem-18-2" "$NGCC_SAGE_PYTHON" kem-18/reproduce_reducible_ring.py
    elif command -v sage >/dev/null 2>&1 && sage -python -c 'import sage.all' >/dev/null 2>&1; then
        run_target kem-18 "kem-18-2" sage -python kem-18/reproduce_reducible_ring.py
    elif python3 -c 'import sage.all' >/dev/null 2>&1; then
        run_target kem-18 "kem-18-2" python3 kem-18/reproduce_reducible_ring.py
    elif command -v mamba >/dev/null 2>&1 && mamba run -n sage python -c 'import sage.all' >/dev/null 2>&1; then
        run_target kem-18 "kem-18-2" mamba run -n sage python kem-18/reproduce_reducible_ring.py
    else
        echo "SKIP   kem-18 kem-18-2 (set NGCC_SAGE_PYTHON to a Sage-enabled Python)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-18-3 Loong128: public-only shared-secret recovery (Critical; may take minutes) =="
if [ -z "$only" ] || [ "$only" = kem-18 ]; then
    loong_python=${NGCC_FPYLLL_PYTHON:-}
    if [ -z "$loong_python" ] && python3 -c 'import fpylll' >/dev/null 2>&1; then
        loong_python=python3
    elif [ -z "$loong_python" ] && command -v mamba >/dev/null 2>&1 &&
         mamba run -n sage python -c 'import fpylll' >/dev/null 2>&1; then
        loong_python=$(mamba run -n sage which python | tail -n 1)
    fi
    if [ -n "$loong_python" ] && "$loong_python" -c 'import fpylll' >/dev/null 2>&1; then
        run_target kem-18 "kem-18-3" env NGCC_FPYLLL_PYTHON="$loong_python" make -C kem-18 reproduce-public-recovery
    else
        echo "SKIP   kem-18-3 (install Python fpylll or set NGCC_FPYLLL_PYTHON)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-06-1 / kem-06-2 BRA: decoder and field out-of-bounds accesses =="
if [ -z "$only" ] || [ "$only" = kem-06 ]; then
    run_target kem-06 "kem-06-1" make -C kem-06 exploit
    run_target kem-06 "kem-06-2" make -C kem-06 exploit-field
    run_target kem-06 "kem-06-1 ciphertext extension" make -C kem-06 exploit-ciphertext-crash
fi

echo
echo "== kem-06-4 BRA: ignored ciphertext padding (Critical) =="
run_target kem-06 "kem-06-4" python3 kem-06/reproduce_padding_alias.py

echo
echo "== kem-07-2 BRQC: ignored ciphertext padding (Critical) =="
run_target kem-07 "kem-07-2" python3 kem-07/reproduce_padding_alias.py

echo
echo "== kem-10-1 C-Multi-UR-AG: malformed-ciphertext process crashes (High) =="
run_crash kem-10 "kem-10-1" kem-10/lib/libCMultiURAG-128.so kem-zero
run_crash kem-10 "kem-10-1" kem-10/lib/libCMultiURAG-256.so kem-ciphertext-flip
run_crash kem-10 "kem-10-1" kem-10/lib/libCMultiURAG-512.so kem-zero

echo
echo "== kem-10-3 C-Multi-UR-AG: ignored ciphertext padding (Critical) =="
run_target kem-10 "kem-10-3" python3 kem-10/reproduce_padding_alias.py

echo
echo "== kem-13-1 DKEM: rejection key omits c1 (Medium) =="
run_target kem-13 "kem-13-1" make -C kem-13 reproduce-rejection-binding

echo
echo "== kem-13-2 DKEM: malicious public key repeats the sender key (Medium) =="
run_target kem-13 "kem-13-2" make -C kem-13 reproduce-malicious-key

echo
echo "== kem-13-3 DKEM: int16 NTT overflow breaks honest DKEM-512 sessions (Medium) =="
run_target kem-13 "kem-13-3" make -C kem-13 reproduce-ntt-overflow

echo
echo "== kem-13-4 DKEM: ignored input lengths permit fixed-size over-reads (Low) =="
run_target kem-13 "kem-13-4" make -C kem-13 reproduce-truncated

echo
echo "== kem-14-1 DTRU: caller length causes stack overflow (High) =="
run_target kem-14 "kem-14-1" make -C kem-14 exploit

echo
echo "== kem-14-2/-3 DTRU: rejection oracle and missing public-key binding (Low) =="
run_target kem-14 "kem-14-2/kem-14-3" make -C kem-14 exploit-rejection-contract

echo
echo "== kem-14-4 DTRU: ring-paired DoubleE8 covariance (Medium Proof gap) =="
run_target kem-14 "kem-14-4" python3 kem-14/reproduce_dtru_covariance.py

echo
echo "== kem-11-2 COMPASS-KEM: concrete secret missing from Biased-MLWR reduction (Medium Proof gap) =="
run_target kem-11 "kem-11-2" python3 kem-11/reproduce_biased_mlwr_gap.py

echo
echo "== kem-15-1 FLIT512: reference/optimized interoperability failure (Low) =="
run_target kem-15 "kem-15-1" python3 kem-15/reproduce_interop.py

echo
echo "== kem-16-1 HARE: headline DFR claims require refined model (Medium Proof gap) =="
run_target kem-16 "kem-16-1" python3 kem-16/reproduce_model1_dfr.py

echo
echo "== kem-16-2 HARE: same-key multi-instance decoding (Critical) =="
run_target kem-16 "kem-16-2-e2e" make -C kem-16 reproduce-multi-instance
if [ -z "$only" ] || [ "$only" = kem-16 ]; then
    if ep=$(find_python 'import numpy, scipy'); then
        run_target kem-16 "kem-16-2-estimator" env NGCC_ESTIMATOR_PYTHON="$ep" python3 kem-16/reproduce_multi_instance.py
    else
        echo "SKIP   kem-16 kem-16-2 estimator (numpy/scipy unavailable)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-17-4 HEP-QC: public EPC-P column fingerprint =="
run_target kem-17 "kem-17-4" python3 kem-17/reproduce_epcp_fingerprint.py

echo
echo "== kem-17-3 HEP-QC: public salt is the next generator-state prefix (Critical) =="
run_target kem-17 "kem-17-3" sh kem-17/reproduce_prng_state_leak.sh

echo
echo "== kem-27-1 NTRE: scaled seed-ceiling witness (Critical) =="
run_target kem-27 "kem-27-1" make -C kem-27 exploit

echo
echo "== kem-31-1 QIMEN-PIKE: invalid-ciphertext assertion aborts (Low) =="
run_target kem-31 "kem-31-1" make -C kem-31 reproduce-hint
run_crash kem-31 "kem-31-1" kem-31/lib/libNGCC-1.so kem-zero
run_crash kem-31 "kem-31-1" kem-31/lib/libNGCC-2.so kem-zero
run_crash kem-31 "kem-31-1" kem-31/lib/libNGCC-3.so kem-zero

echo
echo "== kem-31-2 QIMEN-PIKE: non-canonical ciphertext aliases (Critical) =="
run_target kem-31 "kem-31-2" python3 kem-31/reproduce_ciphertext_alias.py

echo
echo "== kem-31-3 QIMEN-PIKE: malformed public-key denial of service (Low) =="
run_target kem-31 "kem-31-3" python3 kem-31/reproduce_malformed_public_key.py --timeout 10

echo
echo "== kem-31-4 QIMEN-PIKE: shared torsion mask leaks a square-coset constraint (Medium Confirmed) =="
run_target kem-31 "kem-31-4" python3 kem-31/reproduce_pairing_constraint.py

echo
echo "== kem-33-1 QUBE: secret sampler has variable work (Medium) =="
run_target kem-33 "kem-33-1" make -C kem-33 exploit

echo
echo "== kem-33-3 QUBE optimized API: never-seeded PRNG (Critical) =="
run_target kem-33 "kem-33-3-static" python3 kem-33/reproduce_unseeded_optimized.py
if [ "$only" = kem-33 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target kem-33 "kem-33-3-full" sh kem-33/reproduce_unseeded_optimized.sh
elif [ -z "$only" ]; then
    echo "SKIP   kem-33 kem-33-3 full replay (set NGCC_SLOW=1 or request kem-33)"
    skipped=$((skipped + 1))
fi

echo
echo "== kem-35-1 Scloud+: timing-based near-complete key extraction (High) =="
run_target kem-35 "kem-35-1" sh kem-35/reproduce_reencryption_timing.sh
run_target kem-35 "kem-35-1-recovery" sh kem-35/reproduce_partial_key_recovery.sh

echo
echo "== kem-37-1 TriQ-KEM: secret sampler has variable work (Medium) =="
run_target kem-37 "kem-37-1" make -C kem-37 exploit

echo
echo "== kem-36-1 TRIKE: specified maximum threshold rejects honest ciphertexts (High) =="
if [ -z "$only" ] || [ "$only" = kem-36 ]; then
    if [ -f kem-36/lib/libTRIKE-2.so ]; then
        out=$(python3 security/trike_threshold_differential.py --trials 32 2>&1)
        rc=$?
        case "$out" in
            *'"confirmed": true'*'"shipped_min_failures": 0'*'"specified_max_failures": 32'*)
                [ "$rc" -eq 0 ] && echo "kem-36-1  ATTACK trike-threshold       TRIKE-2 CONFIRMED shipped-min=32/32 specified-max=0/32" || fail=$((fail + 1))
                ;;
            *) echo "UNEXPECTED kem-36-1 output (rc=$rc): $out"; fail=$((fail + 1)) ;;
        esac
    else
        echo "SKIP   kem-36 (build it: make -C kem-36)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-38-2 UVW: stable list-decoding failure oracle (High) =="
if [ -z "$only" ] || [ "$only" = kem-38 ]; then
    if [ -f kem-38/lib/libUVW-KEM-128.so ]; then
        out=$(python3 security/kem_mutation_oracle.py kem-38/lib/libUVW-KEM-128.so --bits 0,846 2>&1)
        rc=$?
        case "$out" in
            *'"-1": 1'*'"-2": 1'*)
                [ "$rc" -eq 0 ] && echo "kem-38-2  ATTACK kem-failure-oracle     UVW-KEM-128 CONFIRMED mutations expose both -2 decoder and -1 validation failures" || fail=$((fail + 1))
                ;;
            *) echo "UNEXPECTED kem-38-2 output (rc=$rc): $out"; fail=$((fail + 1)) ;;
        esac
    else
        echo "SKIP   kem-38 (build it: make -C kem-38)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-38-4 UVW: ignored ciphertext bits (Critical) =="
run_target kem-38 "kem-38-4" python3 kem-38/reproduce_padding_alias.py

echo
echo "== kem-38-8 UVW: cubic-jet distinguisher and public-key structure recovery (Critical) =="
run_target kem-38 "kem-38-8" sh kem-38/reproduce_jet_distinguisher.sh
run_target kem-38 "kem-38-8" sh kem-38/reproduce_key_recovery.sh

echo
echo "== kem-29-1 Polar-KEM: public-key-only shared-secret recovery (Critical) =="
if [ -z "$only" ] || [ "$only" = kem-29 ]; then
    if [ -f kem-29/lib/libPolarKEM-128.so ]; then
        python3 kem-29/reproduce_public_recovery.py || fail=$((fail + 1))
    else
        echo "SKIP   kem-29 (build it: make -C kem-29)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-29-2 Polar-KEM: specified aligned basis exposes secret isometry (Critical) =="
run_target kem-29 "kem-29-2" python3 kem-29/reproduce_spec_alignment.py

echo
echo "== kem-29-3 / kem-29-4 Polar-KEM: radius failure and ciphertext aliases =="
run_target kem-29 "kem-29-3/kem-29-4" make -C kem-29 audit-spec

echo
echo "== kem-30-1/-2 PolarLAC: timing key recovery and secret-indexed LLR table (Critical / Medium) =="
run_target kem-30 "kem-30-1" make -C kem-30 reproduce-timing-leak
run_target kem-30 "kem-30-1-recovery" sh kem-30/reproduce_full_timing_recovery.sh
run_target kem-30 "kem-30-2" python3 kem-30/reproduce_llr_cache_lookup.py

echo
echo "== kex-06-2 MAMBA-NIKE: static-key reaction recovery (Critical) =="
run_target kex-06 "kex-06-2" make -C kex-06 exploit-reaction-recovery

echo
echo "== kex-06-3 MAMBA-NIKE: passive-security reconciliation proof gap (Medium) =="
run_target kex-06 "kex-06-3" python3 kex-06/reproduce_reconciliation_bound.py

echo
echo "== kex-02-1 AFS-KEX: completed-session key recovery after long-term compromise (Critical) =="
if [ -z "$only" ] || [ "$only" = kex-02 ]; then
    if [ -x kex-02/reproduce_pfs_break ] &&
       [ -x kex-02/reproduce_pfs_break_c256 ] &&
       [ -x kex-02/reproduce_pfs_break_c512 ]; then
        kex-02/reproduce_pfs_break || fail=$((fail + 1))
        kex-02/reproduce_pfs_break_c256 || fail=$((fail + 1))
        kex-02/reproduce_pfs_break_c512 || fail=$((fail + 1))
    else
        echo "SKIP   kex-02 (build it: make -C kex-02 exploit)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kex-05-1 LoomKEX-256: honest exchange aborts at pass 3 (Low) =="
if [ -z "$only" ] || [ "$only" = kex-05 ]; then
    if [ -x kex-05/reproduce_failure ]; then
        witness=$(mktemp)
        out=$(kex-05/reproduce_failure 136129 1 1 "$witness" 0 2>&1)
        rc=$?
        digest=$(sed '/^implementation=/d' "$witness" | sha256sum | awk '{print $1}')
        rm -f "$witness"
        if [ "$rc" -eq 0 ] && [ "$digest" = 609a6a22da51acd82856d7ed8f125b07373d9ac21af7ee663ac9a6604d4f7689 ]; then
            echo "kex-05-1  ATTACK honest-failure       LoomKEX-256 CONFIRMED pass3 returned -3; normalized witness sha256=$digest"
        else
            echo "UNEXPECTED LoomKEX-256 replay rc=$rc digest=$digest: $out"; fail=$((fail + 1))
        fi
    else
        echo "SKIP   kex-05 (build it: make -C kex-05 replay)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kex-01-2 / kex-01-3 ADKEX: honest mismatch and truncated-message read (Low) =="
if [ -z "$only" ] || [ "$only" = kex-01 ]; then
    make -C kex-01 reproduce-correctness || fail=$((fail + 1))
    make -C kex-01 reproduce-truncated || fail=$((fail + 1))
    make -C kex-01 clean-reproducers || fail=$((fail + 1))
fi
run_target kex-01 "kex-01-4" python3 kex-01/reproduce_identity_alias.py

echo
echo "== kex-03-2 / kex-03-3 CreTAKE: transcript and double-key KEM binding (Critical / High) =="
run_target kex-03 "kex-03-2/kex-03-3" python3 kex-03/reproduce_binding_attacks.py

echo
echo "== kex-04-1 DKEX-512: honest shared-secret mismatch (Low) =="
run_target kex-04 "kex-04-1" python3 kex-04/reproduce_correctness.py

echo
echo "== kex-04-2 DKEX: ignored input lengths permit fixed-size over-reads (Low) =="
run_target kex-04 "kex-04-2" make -C kex-04 reproduce-truncated
run_target kex-04 "kex-04-3" python3 kex-04/reproduce_signature_seed_cap.py

echo
echo "== kex-05-2 LoomKEX-256: ephemeral-key reuse recovery (High) =="
if [ -z "$only" ] || [ "$only" = kex-05 ]; then
    if [ -x kex-05/reproduce_state_rollback_key_recovery ]; then
        out=$(kex-05/reproduce_state_rollback_key_recovery 2>&1)
        rc=$?
        case "$out" in
            *"ATTACK kex-05-2"*"CONFIRMED"*"rollback_queries=4532"*"recovered_coefficients=1024"*"honest_passes=4"*"shared_secret_match=yes"*)
                [ "$rc" -eq 0 ] && printf '%s\n' "$out" || { echo "UNEXPECTED kex-05-2 exit status $rc"; fail=$((fail + 1)); }
                ;;
            *) echo "UNEXPECTED kex-05-2 output (rc=$rc): $out"; fail=$((fail + 1)) ;;
        esac
    else
        echo "SKIP   kex-05 kex-05-2 (build it: make -C kex-05 exploit)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kex-05-3 Loom: byte-identical Shuttle authentication module (Critical) =="
run_target kex-05 "kex-05-3" python3 kex-05/validate_shuttle_embedding.py

echo
echo "== kex-05-5 Loom: lossless shifted-MLWR reduction (Medium Proof gap) =="
run_target kex-05 "kex-05-5" python3 security/reproduce_shifted_mlwr_toy.py
run_target kex-05 "kex-05-6" python3 kex-05/reproduce_freshness_corruption.py

echo
echo "== kex-08-1 NIIKE: raw shared-invariant distinguisher (Critical) =="
if [ -z "$only" ] || [ "$only" = kex-08 ]; then
    if [ -n "${NIIKE_PYTHON:-}" ] && $NIIKE_PYTHON -c 'import sage.all' >/dev/null 2>&1; then
        run_target kex-08 "kex-08-1" make -C kex-08 exploit PYTHON="$NIIKE_PYTHON"
    elif [ -n "${NGCC_SAGE_PYTHON:-}" ] && "$NGCC_SAGE_PYTHON" -c 'import sage.all' >/dev/null 2>&1; then
        run_target kex-08 "kex-08-1" make -C kex-08 exploit PYTHON="$NGCC_SAGE_PYTHON"
    elif command -v sage >/dev/null 2>&1 && sage -python -c 'import sage.all' >/dev/null 2>&1; then
        run_target kex-08 "kex-08-1" make -C kex-08 exploit PYTHON="sage -python"
    elif python3 -c 'import sage.all' >/dev/null 2>&1; then
        run_target kex-08 "kex-08-1" make -C kex-08 exploit PYTHON=python3
    elif command -v mamba >/dev/null 2>&1 && mamba run -n sage python -c 'import sage.all' >/dev/null 2>&1; then
        run_target kex-08 "kex-08-1" make -C kex-08 exploit PYTHON="mamba run -n sage python"
    else
        echo "SKIP   kex-08 kex-08-1 (set NIIKE_PYTHON to a Sage-enabled Python command)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kex-08-2 NIIKE-lv512: two-key secret cycle (Critical) =="
run_target kex-08 "kex-08-2" make -C kex-08 exploit-lv512

echo
echo "== kex-08-3 NIIKE-lv128: crafted peer key forces the shared secret (Medium) =="
run_target kex-08 "kex-08-3" python3 kex-08/reproduce_malicious_peer_key.py

echo
echo "== kex-08-4 NIIKE-lv128: malformed peer key aborts derivation (Low) =="
run_target kex-08 "kex-08-4" python3 kex-08/reproduce_malformed_key_abort.py

echo
echo "== kem-39-2 WeaverKEM-256: omitted BCH correction (Medium) =="
run_target kem-39 "kem-39-2" make -C kem-39 exploit-bch

echo
echo "== kex-09-1 TriQ-KEX: secret sampler has variable work (Medium) =="
run_target kex-09 "kex-09-1" make -C kex-09 exploit

echo
echo "== sign-03-1/-2 CEDRUS+C: FORS forgeries (Critical / High) =="
if [ -z "$only" ] || [ "$only" = sign-03 ]; then
    if [ -x sign-03/reproduce_forgery ] && [ -f sign-03/lib/libCEDRUSC-160f.so ]; then
        sign-03/reproduce_forgery sign-03/lib/libCEDRUSC-160f.so || fail=$((fail + 1))
    else
        echo "SKIP   sign-03 (build it: make -C sign-03 exploit)"; skipped=$((skipped + 1))
    fi
    if [ "$only" = sign-03 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
        run_target sign-03 "sign-03-2" sh sign-03/reproduce_fors_accumulation.sh
    else
        echo "SKIP   sign-03 sign-03-2 full replay (request sign-03 or set NGCC_SLOW=1)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-22-3 Rhyme-SM3: missing doubled-width parity mask (Medium) =="
run_target sign-22 "sign-22-3 static" make -C sign-22 audit-parity
run_target sign-22 "sign-22-3 runtime" make -C sign-22 audit-parity-runtime

echo
echo "== sign-23-1 Shuttle: covariance key recovery and forgery (Critical) =="
run_target sign-23 "sign-23-1" make -C sign-23 reproduce

echo
echo "== sign-24-1 Sigurd: witness recovery and forgery (Critical) =="
run_target sign-24 "sign-24-1" make -C sign-24 reproduce

echo
echo "== sign-04-1/-2/-4 CEDRUS-alpha: WOTS and FORC forgeries (Critical / Critical Probable / High) =="
run_target sign-04 "sign-04-1/sign-04-2" make -C sign-04 exploit
run_target sign-04 "sign-04-2-q64" make -C sign-04 reproduce-q64-alias
if [ -z "$only" ] || [ "$only" = sign-04 ]; then
    if [ "$only" = sign-04 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
        run_target sign-04 "sign-04-4" sh sign-04/reproduce_forc_accumulation.sh
    else
        echo "SKIP   sign-04 sign-04-4 full replay (request sign-04 or set NGCC_SLOW=1)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-05-1 Chinith: public-key-only forgery in all 14 sets (Critical) =="
run_target sign-05 "sign-05-1" make -C sign-05 reproduce

echo
echo "== sign-05-3 Chinith: specified opening retry cannot progress (Low) =="
run_target sign-05 "sign-05-3" python3 sign-05/reproduce_open_retry.py

echo
echo "== sign-05-6 Chinith: specified SM4th-EM relation omits the public output (Low) =="
run_target sign-05 "sign-05-6" python3 sign-05/reproduce_sm4th_em_spec_relation.py

echo
echo "== sign-06-3 COMPASS-SIG: rejected signatures leak heap memory (Low) =="
run_target sign-06 "sign-06-3" make -C sign-06 reproduce-verify-leak

echo
echo "== sign-06-4 COMPASS-SIG: XOF replay duplicates high-level secrets (High) =="
if [ -z "$only" ] || [ "$only" = sign-06 ]; then
    if [ -f sign-06/lib/libCOMPASS-SIG-128.so ] &&
       [ -f sign-06/lib/libCOMPASS-SIG-256.so ] &&
       [ -f sign-06/lib/libCOMPASS-SIG-384.so ] &&
       [ -f sign-06/lib/libCOMPASS-SIG-512.so ]; then
        python3 sign-06/reproduce_xof_replay.py || fail=$((fail + 1))
    else
        echo "SKIP   sign-06 XOF replay (build it: make -C sign-06)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-06-5 COMPASS-SIG: narrow challenge sampler shrinks the 384/512 challenge space (Critical) =="
run_target sign-06 "sign-06-5" make -C sign-06 reproduce-challenge-image
run_target sign-06 "sign-06-5" python3 sign-06/reproduce_challenge_image.py

echo
echo "== sign-01-1 / sign-01-2: SUF-CMA malleability and malformed-hint stack write =="
run sign-01 "sign-01-1/sign-01-2" CONFIRMED sig-malleable sign-01/lib/libAigis-sig1.so
echo
echo "== sign-01-3 / sign-01-4: ASan key-length and signer-write witnesses =="
run_target sign-01 "sign-01-3/sign-01-4" make -C sign-01 exploit-memory
echo
echo "== sign-01-5 Aigis-Sig+: challenge signs collapse to one bit (Critical) =="
run_target sign-01 "sign-01-5" python3 sign-01/reproduce_challenge_entropy.py
echo
echo "== sign-01-6 Aigis-Sig+: printed abort bound outside the theorems' hypothesis (Low) =="
run_target sign-01 "sign-01-6" python3 sign-01/reproduce_abort_bound.py

echo
echo "== sign-01-8 Aigis-Sig+: short message-representative collision bounds (Critical) =="
run_target sign-01 "sign-01-8" python3 security/design_parameter_audit.py --report-id sign-01-8
echo "== sign-07-1: SUF-CMA malleability (High) =="
run sign-07 "sign-07-1" CONFIRMED sig-malleable sign-07/lib/libCS-128.so

echo
echo "== sign-07-2 CS: verifier challenge-sign blindness enables universal forgery (Critical) =="
if [ -z "$only" ] || [ "$only" = sign-07 ]; then
    if [ -x sign-07/forgery_CS-128-scaled-tau3 ] && [ -f sign-07/lib/libCS-128-scaled-tau3.so ]; then
        sign-07/forgery_CS-128-scaled-tau3 sign-07/lib/libCS-128-scaled-tau3.so --threads 4 || fail=$((fail + 1))
        for i in CS-128 CS-256 CS-512; do
            sign-07/forgery_$i sign-07/lib/lib$i.so --control --threads 4 --trials 200000 || fail=$((fail + 1))
        done
    else
        echo "SKIP   sign-07 sign-07-2 (build it: make -C sign-07 exploit)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-07-4 CS: omitted ExpandS nonce collapses the secret (Critical) =="
if [ -z "$only" ] || [ "$only" = sign-07 ]; then
    if [ -f sign-07/lib/libCS-128.so ] &&
       [ -f sign-07/lib/libCS-256.so ] &&
       [ -f sign-07/lib/libCS-512.so ]; then
        run_target sign-07 "sign-07-4" python3 sign-07/reproduce_expand_s_collapse.py
    else
        echo "SKIP   sign-07 sign-07-4 runtime collapse (build it: make -C sign-07 libs)"
        skipped=$((skipped + 1))
    fi
    estimator_path=${LATTICE_ESTIMATOR_PATH:-../lattice-estimator}
    if estimator_python=$(find_python 'import sage.all') && [ -d "$estimator_path" ]; then
        run_target sign-07 "sign-07-4" env LATTICE_ESTIMATOR_PATH="$estimator_path" \
            "$estimator_python" sign-07/reproduce_expand_s_estimate.py
    else
        echo "SKIP   sign-07 sign-07-4 estimator (Sage Python or pinned lattice-estimator unavailable)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-08-2 DARTS-128: compression restart leaks the signing key (Critical) =="
run_target sign-08 "sign-08-2" make -C sign-08 exploit-key-recovery

echo
echo "== sign-10-1 Facto-DSA: hidden-zero-subspace algebraic recovery lead (High) =="
if [ -z "$only" ] || [ "$only" = sign-10 ]; then
    # This directory is intentionally ignored. Rebuild so an executable left
    # by another x86-64 host cannot turn the check into a SIGILL.
    make -C sign-10/cryptanalysis clean >/dev/null
    make -C sign-10/cryptanalysis test || fail=$((fail + 1))
fi

echo
echo "== sign-10-2 Facto-DSA: public-key universal signing trapdoor =="
run_target sign-10 "sign-10-2" make -C sign-10 reproduce-forgery

echo
echo "== sign-13-1 GreatWall-512: SHAKE256 capacity forgery bound (Critical) =="
run_target sign-13 "sign-13-1" python3 sign-13/reproduce_shake_capacity.py

echo
echo "== sign-14-1 Lynxer: universal public-key-only forgery (Critical) =="
run_target sign-14 "sign-14-1" make -C sign-14 exploit-public-forgery

echo
echo "== sign-11-5 FlexTree: unchecked PORS padding is malleable (Medium) =="
run sign-11 "sign-11-5" CONFIRMED sig-pors-padding sign-11/lib/libFlextree-160f.so

echo
echo "== sign-09-1 DOVE: unauthenticated salt (Medium) =="
run_target sign-09 "sign-09-1" make -C sign-09 exploit

echo
echo "== sign-09-2 DOVE: search assumption used as key indistinguishability (Medium Proof gap) =="
run_target sign-09 "sign-09-2" python3 sign-09/reproduce_search_decision_gap.py

echo
echo "== sign-09-3 DOVE: out-of-bounds API reads (Low) =="
run_target sign-09 "sign-09-3" sh sign-09/reproduce_input_lengths.sh

echo
echo "== sign-09-4 DOVE: MQ-target and signing-simulation proof gaps (Medium) =="
run_target sign-09 "sign-09-4" python3 sign-09/reproduce_euf_simulation_gap.py

echo
echo "== sign-15-2 MORNING-ATLAS: ignored hint padding violates SUF-CMA (High) =="
for l in sign-15/lib/*.so; do
    run sign-15 "sign-15-2" CONFIRMED sig-hint-padding "$l"
done

echo
echo "== sign-15-4 MORNING-ATLAS: repeated-mask key recovery and forgery (Critical) =="
if [ -z "$only" ] || [ "$only" = sign-15 ]; then
    if [ -n "${NGCC_SAGE_PYTHON:-}" ]; then
        "$NGCC_SAGE_PYTHON" sign-15/reproduce_mask_key_recovery.py || fail=$((fail + 1))
    elif command -v sage >/dev/null 2>&1 && sage -python -c 'import sage.all' >/dev/null 2>&1; then
        sage -python sign-15/reproduce_mask_key_recovery.py || fail=$((fail + 1))
    elif python3 -c 'import sage.all' >/dev/null 2>&1; then
        python3 sign-15/reproduce_mask_key_recovery.py || fail=$((fail + 1))
    elif command -v mamba >/dev/null 2>&1 &&
         mamba run -n sage python -c 'import sage.all' >/dev/null 2>&1; then
        mamba run -n sage python sign-15/reproduce_mask_key_recovery.py || fail=$((fail + 1))
    else
        echo "SKIP   sign-15 sign-15-4 (set NGCC_SAGE_PYTHON to a Sage-enabled Python)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-15-5 MORNING-ATLAS: malformed-hint memory errors =="
run_target sign-15 "sign-15-5" make -C sign-15 exploit-memory-safety

echo
echo "== sign-15-7 MORNING-ATLAS: specified finite-support key recovery (Critical) =="
run_target sign-15 "sign-15-7" make -C sign-15 exploit-spec-key-recovery

echo
echo "== sign-25-1 SQIsign2D2: verifier verdict depends on stale stack state (Critical) =="
run sign-25 "sign-25-1" CONFIRMED sig-uninit-verdict sign-25/lib/libSQISign2Dsquare-Level2-eff_uncompressed.so
run sign-25 "[control sign-25-1]" NOT-CONFIRMED sig-uninit-verdict sign-25/lib/libSQISign2Dsquare-Level2-eff_compressed.so

echo
echo "== sign-25-3 SQIsign2D2: compact challenge retargeting (Critical) =="
run_target sign-25 "sign-25-3" make -C sign-25 exploit-compact-retarget

echo
echo "== sign-27-1 SQIsignTriangle: all-zero signature aborts (Low) =="
run_crash sign-27 "sign-27-1" sign-27/lib/libSQIsignTriangle_lvl1.so sig-zero

echo
echo "== sign-27-3/-4 SQIsignTriangle: modular challenge transfer and proof failure =="
run_target sign-27 "sign-27-3/sign-27-4" make -C sign-27 exploit-modular-challenge

echo
echo "== sign-27-5 SQIsignTriangle: response-rescaling fresh-message forgery (Critical) =="
run_target sign-27 "sign-27-5" make -C sign-27 exploit-response-rescaling

echo
echo "== sign-18-2 Origami: signature constraint-subspace recovery =="
run_target sign-18 "sign-18-2" python3 sign-18/reproduce_signature_subspace.py

echo
echo "== sign-18-5 Origami: public-key-only signature forgery (Critical) =="
run_target sign-18 "sign-18-5" python3 sign-18/reproduce_public_forgery.py

echo
echo "== sign-18-6 Origami: natural tail-zone signing aborts (Low) =="
run_target sign-18 "sign-18-6" python3 sign-18/reproduce_tail_abort.py

echo
echo "== sign-20-1 Qingluan-128: incomplete quantum-cost accounting (Info) =="
run_target sign-20 "sign-20-1" python3 sign-20/reproduce_quantum_accounting.py

echo
echo "== sign-20-5 Qing Luan: 256-bit random-generation state ceilings (Critical) =="
run_target sign-20 "sign-20-5-static" python3 sign-20/reproduce_state_ceiling.py

echo
echo "== sign-20-2/-5 Qing Luan: out-of-model DRBG-rollback replay and full state reconstruction (Info / Critical) =="
if [ "$only" = sign-20 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target sign-20 "sign-20-2/sign-20-5" sh sign-20/reproduce_rollback.sh
elif [ -z "$only" ]; then
    echo "SKIP   sign-20 sign-20-2/-5 full replay (set NGCC_SLOW=1 or request sign-20)"
    skipped=$((skipped + 1))
fi

echo
echo "== sign-20-3/-4 Qing Luan: hash shortcuts and secret-dependent sampler (Critical / Low) =="
if [ "$only" = sign-20 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target sign-20 "sign-20-3/sign-20-4" sh sign-20/reproduce_qing_hash_sampler.sh
elif [ -z "$only" ]; then
    echo "SKIP   sign-20 sign-20-3/-4 full replay (set NGCC_SLOW=1 or request sign-20)"
    skipped=$((skipped + 1))
fi

echo
echo "== sign-21-1 ReSolveD-alpha: shared-tweak multi-target key recovery (Critical) =="
run_target sign-21 "sign-21-1" sh sign-21/reproduce_tccr_multitarget.sh

echo
echo "== sign-21-2 ReSolveD-alpha: fixed-tweak leaf multi-target recovery (Critical) =="
run_target sign-21 "sign-21-2" python3 sign-21/reproduce_leaf_commitment_multitarget.py

echo
echo "== sign-21-3 ReSolveD-alpha: deterministic cross-profile witness recovery (Info) =="
run_target sign-21 "sign-21-3" sh sign-21/reproduce_cross_profile_recovery.sh

echo
echo "== sign-21-4 ReSolveD-alpha: quantum TCCR proof error (High Proof gap) =="
run_target sign-21 "sign-21-4" python3 sign-21/reproduce_quantum_tccr_bound.py

echo
echo "== sign-22-4 Rhyme-128: order-dependent secret-tail recovery and forgery (Critical) =="
run_target sign-22 "sign-22-4" sh sign-22/reproduce_order_dependent_forgery.sh

echo
echo "== sign-26-2 SQIsign2D-push: missing challenge grinding (Critical) =="
run_target sign-26 "sign-26-2" python3 sign-26/reproduce_grinding_shortfall.py

echo
echo "== sign-28-1 SYDO: grinding deficit (Critical) =="
run_target sign-28 "sign-28-1" sh sign-28/reproduce_forum_findings.sh

echo
echo "== sign-28-2 SYDO: padding malleability (Medium; slow) =="
if [ "$only" = sign-28 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target sign-28 "sign-28-2" env SETS=160f sh sign-28/reproduce_forum_findings.sh full
elif [ -z "$only" ]; then
    echo "SKIP   sign-28 sign-28-2 full replay (run tools/reproduce.sh sign-28 or set NGCC_SLOW=1)"
    skipped=$((skipped + 1))
fi

echo
echo "== sign-28-3 / sign-28-4 SYDO: Hash4 mismatch and stack over-read (Medium / Low) =="
run_target sign-28 "sign-28-3/sign-28-4" python3 sign-28/reproduce_static_findings.py

echo
echo "== sign-28-5 SYDO: undocumented helper uses a public RNG seed (Medium) =="
run_target sign-28 "sign-28-5" make -C sign-28 reproduce-fixed-rng

echo
echo "== sign-28-6 SYDO: secret-dependent witness-position writes (Low) =="
run_target sign-28 "sign-28-6" python3 sign-28/reproduce_secret_branch.py

echo
echo "== sign-19-1 Phoenix: reference/AVX2 signature interoperability failure (Low) =="
run_target sign-19 "sign-19-1" python3 sign-19/reproduce_interop.py

echo
echo "== sign-29-1 Tins: one-signature witness recovery =="
run_target sign-29 "sign-29-1" make -C sign-29 exploit

echo
echo "== sign-30-1 TRINE: unseeded normal build exposes the signing key (Critical) =="
run_target sign-30 "sign-30-1" python3 sign-30/reproduce_unseeded_forgery.py
if [ -z "$only" ] || [ "$only" = sign-30 ]; then
    if [ "$only" = sign-30 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
        run_target sign-30 "sign-30-2" sh sign-30/reproduce_seed_collision.sh
    else
        echo "SKIP   sign-30 sign-30-2 full replay (request sign-30 or set NGCC_SLOW=1)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== sign-02-2 BiT-128: shared-sign equivalent-key recovery (Critical Confirmed) =="
if [ -z "$only" ] && [ "${NGCC_SLOW:-0}" != 1 ]; then
    echo "SKIP   sign-02 sign-02-2 (set NGCC_SLOW=1 or request sign-02; about 3 minutes)"
    skipped=$((skipped + 1))
else
    run_target sign-02 "sign-02-2" sh sign-02/reproduce_bimodal_key_recovery.sh
fi

echo
echo "== sign-32-1 / sign-32-2 UVW: universal acceptance and verifier crashes =="
run sign-32 "sign-32-1/sign-32-2" CONFIRMED sig-accept-all sign-32/lib/libUVW-128.so
run sign-32 "sign-32-1/sign-32-2" CONFIRMED sig-accept-all sign-32/lib/libUVW-256.so

echo
echo "== sign-32-3 UVW-128: pair-leakage equivalent-key recovery (Critical Confirmed) =="
run_target sign-32 "sign-32-3" sh sign-32/reproduce_pair_leakage_forgery.sh

echo
echo "== sign-12-1 Galas: key generation ignores the seed (Critical) =="
run sign-12 "sign-12-1" CONFIRMED keygen-determinism sign-12/lib/libGalas-160S.so
run kem-01  "[control sign-12-1]" NOT-CONFIRMED keygen-determinism kem-01/lib/libAigis-enc1.so

echo
echo "== kem-17-1 / sign-33-1: identical key in every fresh process (Critical) =="
if { [ -z "$only" ] || [ "$only" = kem-17 ]; } && [ -f kem-17/lib/libhep-qc-1.so ]; then
    a=$("$A" keygen-fresh kem-17/lib/libhep-qc-1.so 0x01 | awk '{print $NF}')
    b=$("$A" keygen-fresh kem-17/lib/libhep-qc-1.so 0x99 | awk '{print $NF}')
    c=$("$A" keygen-fresh kem-01/lib/libAigis-enc1.so 0x01 | awk '{print $NF}')
    d=$("$A" keygen-fresh kem-01/lib/libAigis-enc1.so 0x99 | awk '{print $NF}')
    if [ "$a" = "$b" ]; then
        echo "kem-17-1  ATTACK keygen-fresh         hep-qc-1 CONFIRMED identical first key across two fresh processes with different seeds ($a)"
    else
        echo "UNEXPECTED hep-qc-1 keys differ across seeds"; fail=$((fail + 1))
    fi
    if [ "$c" != "$d" ]; then
        echo "[control kem-17-1] ATTACK keygen-fresh Aigis-enc1 NOT-CONFIRMED keys differ across seeds, as they should"
    else
        echo "UNEXPECTED control Aigis-enc1 keys identical"; fail=$((fail + 1))
    fi
elif [ -z "$only" ] || [ "$only" = kem-17 ]; then
    echo "SKIP   kem-17 (build it: make -C kem-17)"; skipped=$((skipped + 1))
fi

echo
echo "== kem-17-3 HEP-QC: first encapsulation repeats in every fresh process (Critical) =="
if { [ -z "$only" ] || [ "$only" = kem-17 ]; } && [ -f kem-17/lib/libhep-qc-1.so ]; then
    a=$("$A" kem-enc-fresh kem-17/lib/libhep-qc-1.so 0x01 | cut -d' ' -f4-)
    b=$("$A" kem-enc-fresh kem-17/lib/libhep-qc-1.so 0x99 | cut -d' ' -f4-)
    c=$("$A" kem-enc-fresh kem-01/lib/libAigis-enc1.so 0x01 | cut -d' ' -f4-)
    d=$("$A" kem-enc-fresh kem-01/lib/libAigis-enc1.so 0x99 | cut -d' ' -f4-)
    if [ "$a" = "$b" ]; then
        echo "kem-17-3  ATTACK kem-enc-fresh        hep-qc-1 CONFIRMED identical first pk, ciphertext and secret across different seeds ($a)"
    else
        echo "UNEXPECTED hep-qc-1 first encapsulations differ across seeds"; fail=$((fail + 1))
    fi
    if [ "$c" != "$d" ]; then
        echo "[control kem-17-3] ATTACK kem-enc-fresh Aigis-enc1 NOT-CONFIRMED first encapsulations differ across seeds, as they should"
    else
        echo "UNEXPECTED control Aigis-enc1 first encapsulations identical"; fail=$((fail + 1))
    fi
elif [ -z "$only" ] || [ "$only" = kem-17 ]; then
    echo "SKIP   kem-17 (build it: make -C kem-17)"; skipped=$((skipped + 1))
fi

# VDOO advances an unseeded counter within a process, so successive in-process
# keys differ; the defect shows as an identical FIRST key per fresh process.
if { [ -z "$only" ] || [ "$only" = sign-33 ]; } && [ -f sign-33/lib/libvdoo_128.so ]; then
    a=$("$A" keygen-fresh sign-33/lib/libvdoo_128.so 0x01 | awk '{print $NF}')
    b=$("$A" keygen-fresh sign-33/lib/libvdoo_128.so 0x99 | awk '{print $NF}')
    if [ "$a" = "$b" ]; then
        echo "sign-33-1 ATTACK keygen-fresh         VDOO-128 CONFIRMED identical first key across two fresh processes with different seeds ($a)"
    else
        echo "UNEXPECTED VDOO-128 keys differ across seeds"; fail=$((fail + 1))
    fi
elif [ -z "$only" ] || [ "$only" = sign-33 ]; then
    echo "SKIP   sign-33 (build it: make -C sign-33)"; skipped=$((skipped + 1))
fi

echo
echo "== sign-33-4 VDOO: signing salt repeats across fresh processes and messages (High) =="
if { [ -z "$only" ] || [ "$only" = sign-33 ]; } && [ -f sign-33/lib/libvdoo_128.so ]; then
    a=$("$A" sig-random-fresh sign-33/lib/libvdoo_128.so 0x01 0x10 | awk '{print $5, $6}')
    b=$("$A" sig-random-fresh sign-33/lib/libvdoo_128.so 0x99 0x12 | awk '{print $5, $6}')
    if [ "$a" = "$b" ]; then
        echo "sign-33-4 ATTACK sig-random-fresh     VDOO-128 CONFIRMED identical key and salt across different seeds and messages ($a)"
    else
        echo "UNEXPECTED VDOO-128 fresh-process key or salt differs"; fail=$((fail + 1))
    fi
elif [ -z "$only" ] || [ "$only" = sign-33 ]; then
    echo "SKIP   sign-33 (build it: make -C sign-33)"; skipped=$((skipped + 1))
fi

echo
echo "== sign-33-6 VDOO: public-key-only structural forgery (Critical Confirmed) =="
if [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target sign-33 "sign-33-6" env VDOO_FULL=1 sh sign-33/reproduce_public_structural_forgery.sh
else
    run_target sign-33 "sign-33-6" sh sign-33/reproduce_public_structural_forgery.sh
fi

echo
echo "== sign-34-1 / sign-34-2 YuanYang.DSA: transcript leakage and public-key aliases =="
if [ -z "$only" ] || [ "$only" = sign-34 ]; then
    if [ -x sign-34/reproduce_transcript_leak ] && [ -f sign-34/lib/libyuanyang-512.so ]; then
        sign-34/reproduce_transcript_leak sign-34/lib/libyuanyang-512.so 4000 || fail=$((fail + 1))
    else
        echo "SKIP   sign-34 (build it: make -C sign-34 exploit)"; skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-05-2 BIKE-MLThre: same-key multi-instance ISD estimates (Critical) =="
if [ -z "$only" ] || [ "$only" = kem-05 ]; then
    estimator_python=${NGCC_SAGE_PYTHON:-}
    if [ -z "$estimator_python" ] &&
       python3 -c 'import numpy, scipy' >/dev/null 2>&1; then
        estimator_python=python3
    elif [ -z "$estimator_python" ] && command -v sage >/dev/null 2>&1 &&
         sage -python -c 'import numpy, scipy' >/dev/null 2>&1; then
        estimator_python=$(sage -python -c 'import sys; print(sys.executable)')
    elif [ -z "$estimator_python" ] && command -v mamba >/dev/null 2>&1 &&
         mamba run -n sage python -c 'import numpy, scipy' >/dev/null 2>&1; then
        estimator_python=$(mamba run -n sage python -c 'import sys; print(sys.executable)')
    fi
    if [ -n "$estimator_python" ]; then
        run_target kem-05 "kem-05-2" "$estimator_python" kem-05/reproduce_multi_instance.py
    else
        echo "SKIP   kem-05 kem-05-2 (set NGCC_SAGE_PYTHON to Python with NumPy and SciPy)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-18-3 LoongKEM: Loong128 and Loong256 public recovery (Critical) =="
if [ -z "$only" ] || [ "$only" = kem-18 ]; then
    loong_python=${NGCC_FPYLLL_PYTHON:-}
    if [ -z "$loong_python" ] && python3 -c 'import fpylll' >/dev/null 2>&1; then
        loong_python=python3
    elif [ -z "$loong_python" ] && command -v mamba >/dev/null 2>&1 &&
         mamba run -n sage python -c 'import fpylll' >/dev/null 2>&1; then
        loong_python=$(mamba run -n sage which python | tail -n 1)
    fi
    if [ -n "$loong_python" ] && "$loong_python" -c 'import fpylll' >/dev/null 2>&1; then
        run_target kem-18 "kem-18-3 Loong256" env PYTHON="$loong_python" sh kem-18/reproduce_loong256.sh
    else
        echo "SKIP   kem-18-3 Loong256 (install Python fpylll or set NGCC_FPYLLL_PYTHON)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-21-1 Viper: 256-bit secret-seed ceiling (Critical) =="
run_target kem-21 "kem-21-1" python3 kem-21/reproduce_seed_ceiling.py

echo
echo "== kem-26-3 NSS-HQC: ephemeral ISD estimates (Critical) =="
if [ -z "$only" ] || [ "$only" = kem-26 ]; then
    estimator_python=$(find_python 'import importlib.metadata; assert importlib.metadata.version("cryptographic-estimators") == "2.1.1"')
    if [ -n "$estimator_python" ]; then
        run_target kem-26 "kem-26-3" "$estimator_python" kem-26/reproduce_isd_estimate.py
    else
        echo "SKIP   kem-26 kem-26-3 (set NGCC_ESTIMATOR_PYTHON to Python with cryptographic-estimators==2.1.1)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-32-2 QCTM: same-key multi-instance ISD estimates (Critical) =="
if [ -z "$only" ] || [ "$only" = kem-32 ]; then
    estimator_python=$(find_python 'import numpy, scipy')
    if [ -n "$estimator_python" ]; then
        run_target kem-32 "kem-32-2" "$estimator_python" kem-32/reproduce_multi_instance.py
    else
        echo "SKIP   kem-32 kem-32-2 (set NGCC_ESTIMATOR_PYTHON to Python with NumPy and SciPy)"
        skipped=$((skipped + 1))
    fi
fi

echo
echo "== kem-32-4 QCTM: folded ordinary-Goppa quotient (Medium) =="
if [ "$only" = kem-32 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target kem-32 "kem-32-4" sh kem-32/reproduce_folded_quotient.sh
else
    echo "SKIP   kem-32 kem-32-4 archive audit (request kem-32 or set NGCC_SLOW=1)"
fi

echo
echo "== kem-34-1 / kem-34-2 / kem-34-3 / kem-34-4 Rudraksh2 findings (Info / Low) =="
run_target kem-34 "kem-34-1" make -C kem-34 reproduce-message-space
run_target kem-34 "kem-34-2/kem-34-4" make -C kem-34 reproduce-parameters
run_target kem-34 "kem-34-3" make -C kem-34 reproduce-length-read

echo
echo "== kem-36-2 withdrawn / kem-36-3 / kem-36-4 / kem-36-5 / kem-36-6 TRIKE records =="
run_target kem-36 "kem-36-2" python3 kem-36/reproduce_weak_key_test.py
run_target kem-36 "kem-36-3/kem-36-6" python3 kem-36/reproduce_implementation_issues.py
run_target kem-36 "kem-36-4/kem-36-5" python3 kem-36/reproduce_spec_proof_gaps.py

echo
echo "== kem-36-7 TRIKE: generic unsalted-FO multi-ciphertext loss (Info) =="
run_target kem-36 "kem-36-7-scaled" make -C kem-36 reproduce-multitarget
run_target kem-36 "kem-36-7-bounds" python3 kem-36/reproduce_multitarget_bounds.py

echo
echo "== kem-37-2 / kex-09-2 re-encryption sampler timing leads (Medium) =="
run_target kem-37 "kem-37-2" python3 kem-37/reproduce_reencrypt_sampler.py
run_target kex-09 "kex-09-2" python3 kex-09/reproduce_reencrypt_sampler.py

echo
echo "== kem-38-5 / kem-38-6 UVW failure reaction and retry-matrix findings =="
run_target kem-38 "kem-38-5/kem-38-6" python3 kem-38/reproduce_dfr_reaction.py

echo
echo "== kem-39-3..6 WeaverKEM decoder, specification and proof findings =="
run_target kem-39 "kem-39-3" sh kem-39/reproduce_bch_decoder.sh
run_target kem-39 "kem-39-4/kem-39-5" python3 kem-39/reproduce_spec_mismatches.py
run_target kem-39 "kem-39-6" python3 kem-39/reproduce_adaptive_offset_gap.py

echo
echo "== kem-40-1 YuanYang.KEM: encryption discards the specified error (Medium) =="
run_target kem-40 "kem-40-1" python3 kem-40/reproduce_unused_error.py

echo
echo "== kem-40-4 YuanYang.KEM: dead even-rounding corrections (Medium Confirmed) =="
run_target kem-40 "kem-40-4" python3 kem-40/reproduce_bias_correction.py

echo
echo "== kem-41-1 ZEN: average-message DFR model versus worst-case proof (Medium Proof gap) =="
if [ "$only" = kem-41 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    if zen_python=$(find_python 'import numpy'); then
        run_target kem-41 "kem-41-1" "$zen_python" kem-41/reproduce_dfr_model.py
    else
        echo "SKIP   kem-41 kem-41-1 (set NGCC_ESTIMATOR_PYTHON to Python with NumPy)"
        skipped=$((skipped + 1))
    fi
elif [ -z "$only" ]; then
    echo "SKIP   kem-41 kem-41-1 slow model (run tools/reproduce.sh kem-41 or set NGCC_SLOW=1)"
    skipped=$((skipped + 1))
fi

echo
echo "== kem-41-2 ZEN: fail-open key generation under real memory exhaustion (Medium Confirmed) =="
run_target kem-41 "kem-41-2" sh kem-41/reproduce_keygen_fail_open.sh

echo
echo "== kem-41-4 ZEN: posted weak-key failure-search estimate for ZEN-512 (High Lead) =="
if [ "$only" = kem-41 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    if zen_python=$(find_python 'import numpy'); then
        run_target kem-41 "kem-41-4" "$zen_python" kem-41/reproduce_failure_search.py
    else
        echo "SKIP   kem-41 kem-41-4 (set NGCC_ESTIMATOR_PYTHON to Python with NumPy)"
        skipped=$((skipped + 1))
    fi
elif [ -z "$only" ]; then
    echo "SKIP   kem-41 kem-41-4 slow estimate (run tools/reproduce.sh kem-41 or set NGCC_SLOW=1)"
    skipped=$((skipped + 1))
fi

echo
echo "== kex-02-3..6 AFS-KEX protocol findings and informational QROM bound =="
run_target kex-02 "kex-02-3/kex-02-4/kex-02-5" make -C kex-02 reproduce-protocol-findings
run_target kex-02 "kex-02-6" python3 kex-02/reproduce_failure_bound.py

echo
echo "== sign-05-4 / sign-05-5 Chinith constraint-system findings =="
run_target sign-05 "sign-05-4/sign-05-5" sh sign-05/reproduce_em_constraints.sh

echo
echo "== sign-12-2 Galas: 32-bit message-length truncation (Critical) =="
run_target sign-12 "sign-12-2" make -C sign-12 reproduce-long-message

echo
echo "== sign-12-3 Galas: same-key cross-variant key recovery (Low) =="
run_target sign-12 "sign-12-3" sh sign-12/reproduce_cross_variant_key_recovery.sh

echo
echo "== sign-17-1 / sign-17-2 OPS specification findings =="
run_target sign-17 "sign-17-1/sign-17-2" make -C sign-17 reproduce-spec-findings

echo
echo "== sign-34-3 / sign-34-4 YuanYang.DSA sampler findings =="
run_target sign-34 "sign-34-4" python3 sign-34/reproduce_sampler_constants.py
run_target sign-34 "sign-34-3" sh sign-34/reproduce_sampler_mean.sh

echo
echo "== 2026-10-05 forum batch: pinned full witnesses =="
run_target sign-13 "sign-13-2" python3 sign-13/reproduce_malformed_pk_abort.py
run_target sign-14 "sign-14-2/sign-14-3" python3 sign-14/reproduce_tccr_image_bounds.py
run_target sign-14 "sign-14-4" python3 sign-14/reproduce_quantum_tccr_bound.py
run_target sign-15 "sign-15-11" python3 sign-15/reproduce_last_byte_alias.py
run_target kem-15 "kem-15-2" python3 kem-15/reproduce_random_compare.py
for forum_case in \
    "kem-03|kem-03-4/kem-03-5|kem-03/reproduce_spec_level.sh" \
    "kem-15|kem-15-2|kem-15/reproduce_fo_bypass.sh" \
    "kem-26|kem-26-4|kem-26/reproduce_seed_y_width.sh" \
    "kex-03|kex-03-4/kex-03-5|kex-03/reproduce_naxos_and_lengths.sh" \
    "sign-14|sign-14-2/sign-14-3|sign-14/reproduce_tccr_multitarget.sh" \
    "sign-15|sign-15-8/sign-15-9/sign-15-10/sign-15-11/sign-15-12|sign-15/reproduce_512_shortfalls.sh" \
    "sign-31|sign-31-3/sign-31-4/sign-31-5/sign-31-6|sign-31/reproduce_implementation_findings.sh"
do
    forum_candidate=${forum_case%%|*}
    forum_rest=${forum_case#*|}
    forum_ids=${forum_rest%%|*}
    forum_script=${forum_rest#*|}
    if [ "$only" = "$forum_candidate" ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
        run_target "$forum_candidate" "$forum_ids" sh "$forum_script"
    elif [ -z "$only" ]; then
        echo "SKIP   $forum_candidate $forum_ids pinned full witness (select $forum_candidate or set NGCC_SLOW=1)"
        skipped=$((skipped + 1))
    fi
done

echo
echo "== external DRBG used as a deterministic protocol expander (Low) =="
run_target kem-01 "kem-01-3" python3 security/rbg_protocol_dependency.py --report-id kem-01-3
run_target sign-01 "sign-01-7" python3 security/rbg_protocol_dependency.py --report-id sign-01-7
run_target kem-06 "kem-06-5" python3 security/rbg_protocol_dependency.py --report-id kem-06-5
echo
echo "== 2026-10-06 implementation findings =="
run_target kem-06 "kem-06-6" python3 kem-06/reproduce_short_ciphertext.py
run_target kem-07 "kem-07-4" python3 kem-07/reproduce_short_ciphertext.py
run_target kem-24 "kem-24-2" python3 kem-24/reproduce_implementation_findings.py --report-id kem-24-2
run_target kem-02 "kem-02-7" python3 kem-02/reproduce_ecc_tail.py
run_target kem-10 "kem-10-5" python3 kem-10/reproduce_implementation_findings.py --report-id kem-10-5
run_target kem-10 "kem-10-6" python3 kem-10/reproduce_implementation_findings.py --report-id kem-10-6
run_target sign-08 "sign-08-3" python3 sign-08/reproduce_expanda_mismatch.py
run_target kex-03 "kex-03-6" python3 kex-03/reproduce_kat_interop.py
run_target kex-03 "kex-03-7" python3 kex-03/reproduce_k2k_prefix.py
run_target kex-03 "kex-03-8" python3 kex-03/reproduce_proof_bound.py
run_target sign-08 "sign-08-4" python3 sign-08/reproduce_secret_seed_width.py
run_target sign-29 "sign-29-3" python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-3
run_target sign-29 "sign-29-3" sh sign-29/reproduce_path_overflow.sh
run_target sign-29 "sign-29-4" python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-4
run_target sign-29 "sign-29-5" python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-5
run_target sign-29 "sign-29-6" python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-6
run_target sign-22 "sign-22-5" sh sign-22/reproduce_encoder_bound.sh
run_target sign-19 "sign-19-2" python3 sign-19/reproduce_avx2_findings.py --report-id sign-19-2
run_target sign-19 "sign-19-3" python3 sign-19/reproduce_avx2_findings.py --report-id sign-19-3
run_target kem-30 "kem-30-3" python3 kem-30/reproduce_interop.py
run_target sign-26 "sign-26-3" python3 sign-26/reproduce_failed_split.py
echo
echo "== external DRBG used as a deterministic protocol expander (continued) =="
run_target kem-07 "kem-07-3" python3 security/rbg_protocol_dependency.py --report-id kem-07-3
run_target kem-10 "kem-10-4" python3 security/rbg_protocol_dependency.py --report-id kem-10-4
run_target sign-12 "sign-12-4" python3 security/rbg_protocol_dependency.py --report-id sign-12-4
run_target kem-23 "kem-23-1" python3 security/design_parameter_audit.py --report-id kem-23-1
run_target kem-23 "kem-23-2" python3 security/rbg_protocol_dependency.py --report-id kem-23-2
run_target kem-23 "kem-23-3" python3 kem-23/reproduce_short_ciphertext.py
run_target sign-23 "sign-23-2" python3 security/rbg_protocol_dependency.py --report-id sign-23-2
run_target kex-05 "kex-05-4" python3 security/rbg_protocol_dependency.py --report-id kex-05-4
run_target sign-29 "sign-29-2" python3 security/rbg_protocol_dependency.py --report-id sign-29-2
run_target sign-32 "sign-32-4" python3 security/rbg_protocol_dependency.py --report-id sign-32-4
run_target kem-36 "kem-36-8" python3 security/rbg_protocol_dependency.py --report-id kem-36-8
run_target kem-38 "kem-38-7" python3 security/rbg_protocol_dependency.py --report-id kem-38-7
run_target kem-40 "kem-40-3" python3 security/rbg_protocol_dependency.py --report-id kem-40-3
run_target kem-02 "kem-02-8" python3 kem-02/reproduce_sm3_cv_ceiling.py
run_target kem-15 "kem-15-3" python3 kem-15/reproduce_fips202_unseeded_rng.py
run_target kem-19 "kem-19-2" python3 kem-19/reproduce_seed_ceiling.py
run_target kem-32 "kem-32-3" python3 kem-32/reproduce_bridge_seed_ceiling.py
run_target kem-40 "kem-40-5" python3 kem-40/reproduce_truncated_encryption_seed.py
run_target sign-10 "sign-10-3" python3 sign-10/reproduce_target_width.py
run_target sign-15 "sign-15-13" bash sign-15/reproduce_512_nonce_overlap.sh
run_target sign-19 "sign-19-4" python3 sign-19/certify_sm3_prehash.py
run_target sign-19 "sign-19-5" python3 sign-19/reproduce_sm3_prf_disclosure.py
run_target sign-19 "sign-19-6" python3 sign-19/certify_sm3_digest_overread.py
run_target sign-22 "sign-22-6" sh sign-22/reproduce_long_message.sh
run_target sign-24 "sign-24-2" bash sign-24/reproduce_zero_zeta.sh
run_target sign-24 "sign-24-3" python3 sign-24/reproduce_secret_branch.py
if [ "$only" = sign-24 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target sign-24 "sign-24-2" python3 sign-24/reproduce_natural_zero.py
elif [ -z "$only" ]; then
    echo "SKIP   sign-24 sign-24-2 natural replay (run tools/reproduce.sh sign-24 or set NGCC_SLOW=1)"
    skipped=$((skipped + 1))
fi
run_target sign-29 "sign-29-7" python3 sign-29/certify_public_tree_source.py
run_target sign-29 "sign-29-7" sh sign-29/reproduce_public_tree_witness.sh
run_target sign-30 "sign-30-3" python3 sign-30/certify_shake_capacity.py
run_target sign-30 "sign-30-4" python3 sign-30/reproduce_invariant_estimate.py
run_target sign-31 "sign-31-7" python3 sign-31/certify_salt_bound.py
run_target sign-34 "sign-34-5" python3 sign-34/reproduce_prehash_ceiling.py

echo
echo "== 2026-10-17 systematic-review findings =="
run_target hash-04 "hash-04-2" python3 hash-04/reproduce_subgroup_certificates.py
run_target hash-05 "hash-05-4" python3 hash-05/reproduce_final_counter_extension.py
run_target hash-14 "hash-14-1" python3 hash-14/reproduce_named_xof_prefix.py
run_target hash-19 "hash-19-2" python3 hash-19/reproduce_768_1024_relation.py
run_target kem-01 "kem-01-1" sh kem-01/reproduce_avx2_retention.sh
run_target kem-09 "kem-09-4" python3 kem-09/reproduce_rejection_reencryption.py
run_target kem-09 "kem-09-4" sh kem-09/reproduce_pco_key_recovery.sh
run_target kem-18 "kem-18-4" python3 kem-18/reproduce_rejection_reencryption.py
run_target kem-18 "kem-18-4" sh kem-18/reproduce_pco_key_recovery.sh
run_target kem-21 "kem-21-2" sh kem-21/reproduce_sigma_ceiling.sh
run_target kem-33 "kem-33-4" sh kem-33/reproduce_opt_partial_compare.sh
run_target kex-03 "kex-03-1" sh kex-03/reproduce_k2k_wpfs.sh
run_target kex-03 "kex-03-10" python3 kex-03/reproduce_copied_key_alias.py
run_target kex-03 "kex-03-9" sh kex-03/reproduce_bit_oracle_recovery.sh
run_target kex-04 "kex-04-4/kex-04-5" python3 kex-04/reproduce_reflection_and_alias.py
run_target kex-05 "kex-05-7" python3 kex-05/reproduce_constant_identity_misbinding.py
run_target kex-05 "kex-05-8" python3 kex-05/reproduce_lifting_prf_reuse.py
run_target kex-06 "kex-06-1" sh kex-06/reproduce_ephemeral_seed.sh
run_target kex-07 "kex-07-1" python3 kex-07/reproduce_uks.py
run_target kex-08 "kex-08-5" python3 kex-08/reproduce_exponent_reaction_oracle.py
run_target kex-09 "kex-09-3" python3 kex-09/reproduce_copied_key_uks.py
run_target sign-01 "sign-01-9" python3 sign-01/reproduce_kdf_length_overflow.py
run_target sign-02 "sign-02-3" sh sign-02/reproduce_seed_collision.sh
run_target sign-06 "sign-06-2" sh sign-06/reproduce_signing_key_root.sh
run_target sign-06 "sign-06-6" sh sign-06/reproduce_absorb_compression.sh
run_target sign-06 "sign-06-7" python3 sign-06/reproduce_trivial_msis.py
run_target sign-07 "sign-07-5" python3 sign-07/reproduce_message_length_overflow.py
run_target sign-10 "sign-10-4" python3 sign-10/reproduce_signature_leak.py
run_target sign-13 "sign-13-3" python3 sign-13/reproduce_ggm_multitarget.py tree
run_target sign-13 "sign-13-4" python3 sign-13/reproduce_ggm_multitarget.py leaf
run_target sign-15 "sign-15-7" sh sign-15/reproduce_atlas192_mask_leak.sh
run_target sign-20 "sign-20-5-signing" sh sign-20/reproduce_signing_cv.sh
run_target sign-22 "sign-22-7" python3 sign-22/certify_smoothing_budget.py
run_target sign-23 "sign-23-3" sh sign-23/reproduce_seed_collision.sh
run_target sign-25 "sign-25-4" python3 sign-25/reproduce_encoding_aliases.py
run_target sign-26 "sign-26-4" python3 sign-26/reproduce_encoding_aliases.py
run_target sign-27 "sign-27-6" python3 sign-27/reproduce_coefficient_high_bits.py
run_target sign-29 "sign-29-3" python3 sign-29/reproduce_appended_bytes.py
run_target sign-30 "sign-30-5" python3 sign-30/reproduce_response_scaling.py
run_target sign-32 "sign-32-3 UVW-256" sh sign-32/reproduce_uvw256_pair_recovery.sh
run_target sign-33 "sign-33-7" python3 sign-33/reproduce_boundary_forgery.py
run_target sign-33 "sign-33-8" python3 sign-33/reproduce_padding_nibble.py
run_target sign-33 "sign-33-9" python3 sign-33/reproduce_wedge_estimate.py
run_target sign-34 "sign-34-4" sh sign-34/reproduce_delta2_selection.sh
run_target sign-34 "sign-34-6" python3 sign-34/certify_theta_constant.py

echo
echo "== 2026-10-20 implementation findings and TRIKE withdrawal =="
run_target kem-01 "kem-01-4" python3 kem-01/reproduce_mdkem_overflow.py
run_target hash-14 "hash-14-2-build" make -C hash-14 lib/libLaurus-XOF.so
run_target hash-14 "hash-14-2" python3 hash-14/reproduce_xof_output_length.py
run_target hash-15 "hash-15-1-build" make -C hash-15 lib/liblitchi_xof.so
run_target hash-15 "hash-15-1" python3 hash-15/reproduce_xof_output_length.py
run_target kex-02 "kex-02-7" python3 kex-02/reproduce_short_messages.py
run_target kex-07 "kex-07-2" python3 kex-07/reproduce_short_message.py

echo
echo "== 2026-10-30 Lore BCH decoder component check =="
run_target kem-19 "kem-19-3" sh kem-19/reproduce_bch_work.sh

echo
echo "== 2026-10-31 design-pass findings =="
run_target kem-04 "kem-04-2" sh kem-04/reproduce_key_recovery.sh
run_target kex-06 "kex-06-2" sh kex-06/reproduce_hashed_key_recovery.sh
run_target kem-09 "kem-09-5" sh kem-09/reproduce_failure_recovery.sh
if [ -z "$only" ] || [ "$only" = kem-09 ]; then
    if ep=$(find_python 'import numpy'); then
        run_target kem-09 "kem-09-5" "$ep" kem-09/reproduce_failure_rate.py
    else
        echo "SKIP   kem-09 kem-09-5 failure rate (numpy unavailable)"
        skipped=$((skipped + 1))
    fi
    if ep=$(find_python 'import numpy, scipy'); then
        run_target kem-09 "kem-09-5" "$ep" kem-09/reproduce_boost_cost.py
    else
        echo "SKIP   kem-09 kem-09-5 boosting cost (numpy or scipy unavailable)"
        skipped=$((skipped + 1))
    fi
fi
if [ -z "$only" ] || [ "$only" = kem-34 ]; then
    estimator_path=${LATTICE_ESTIMATOR_PATH:-../lattice-estimator}
    if ep=$(find_python 'import sage.all') && [ -d "$estimator_path" ]; then
        run_target kem-34 "kem-34-5" env LATTICE_ESTIMATOR_PATH="$estimator_path" \
            "$ep" kem-34/reproduce_dual_hybrid.py
    else
        echo "SKIP   kem-34 kem-34-5 estimator (Sage Python or pinned lattice-estimator unavailable)"
        skipped=$((skipped + 1))
    fi
fi
zc_cand=hash-30; [ "$only" = hash-31 ] && zc_cand=hash-31
run_target "$zc_cand" "hash-30-2/hash-31-3" sh security/zc_column_trail.sh
run_target "$zc_cand" "hash-30-2/hash-31-3 seven-round" python3 security/zc_seven_round_collisions.py
echo
echo "== 2026-11-03 ZC-1280-512 conditional collision leads =="
zc1280_cand=hash-30
case "$only" in hash-31|hash-32) zc1280_cand=$only ;; esac
run_target "$zc1280_cand" "hash-30-3/hash-31-4/hash-32-3" python3 security/zc1280_issue37.py

echo
echo "== 2026-11-02 code-based multi-instance estimates =="
if [ -z "$only" ] || [ "$only" = kem-26 ]; then
    if ep=$(find_python 'import importlib.metadata; assert importlib.metadata.version("cryptographic-estimators") == "2.1.1"'); then
        run_target kem-26 "kem-26-7" "$ep" kem-26/reproduce_key_isd_estimate.py
    else
        echo "SKIP   kem-26 kem-26-7 (set NGCC_ESTIMATOR_PYTHON to Python with cryptographic-estimators==2.1.1)"
        skipped=$((skipped + 1))
    fi
fi
if [ "$only" = kem-32 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target kem-32 "kem-32-5 scaled lift" python3 kem-32/reproduce_lift_toy.py
fi
case "$only" in
    ""|kem-26|kem-33|kem-36|kem-37)
        if ep=$(find_python 'import numpy, scipy'); then
            selected=${only:-kem-26}
            run_target "$selected" "kem-26-6/kem-33-5/kem-36-9/kem-37-3" \
                "$ep" security/reproduce_code_multi_instance.py "${only:-all}"
        else
            echo "SKIP   code-based multi-instance estimates (set NGCC_ESTIMATOR_PYTHON to Python with NumPy and SciPy)"
            skipped=$((skipped + 1))
        fi
        ;;
esac

echo
echo "== 2026-11-09 MORNING-ATLAS verification, BUFF and secret-sampler findings =="
run_target sign-15 "sign-15-14" sh sign-15/reproduce_verify_substitution.sh
run_target sign-15 "sign-15-15" sh sign-15/reproduce_buff_collision.sh
run_target sign-15 "sign-15-16" sh sign-15/reproduce_secret_range.sh
run_target sign-15 "sign-15-17" sh sign-15/reproduce_rej_eta_overflow.sh

echo
echo "== 2026-11-11 LoongKEM public-key s2 recovery and QILIN digest length =="
if [ -z "$only" ] || [ "$only" = kem-18 ]; then
    loong_python=${NGCC_FPYLLL_PYTHON:-}
    if [ -z "$loong_python" ] && python3 -c 'import fpylll' >/dev/null 2>&1; then
        loong_python=python3
    elif [ -z "$loong_python" ] && command -v mamba >/dev/null 2>&1 &&
         mamba run -n sage python -c 'import fpylll' >/dev/null 2>&1; then
        loong_python=$(mamba run -n sage which python | tail -n 1)
    fi
    if [ -n "$loong_python" ]; then
        run_target kem-18 "kem-18-5" "$loong_python" kem-18/reproduce_public_key_s2.py
    else
        echo "SKIP   kem-18-5 (install Python fpylll or set NGCC_FPYLLL_PYTHON)"
        skipped=$((skipped + 1))
    fi
fi
run_target hash-23 "hash-23-1" sh hash-23/reproduce_digest_length.sh

echo "== 2026-11-12 FLIT512 AVX2 inverse-NTT overflow and stack arrays =="
run_target kem-15 "kem-15-4" sh kem-15/reproduce_avx2_invntt.sh
run_target kem-15 "kem-15-5" sh kem-15/reproduce_avx2_stack_overflow.sh
echo "== 2026-11-14 MORNING-Scabbard zero-length secret, v-residual DFR and matrix truncation =="
run_target kem-24 "kem-24-2" sh kem-24/reproduce_zero_length_ss.sh
run_target kem-24 "kem-24-3" python3 kem-24/reproduce_dfr_vfloor.py
run_target kem-24 "kem-24-4" sh kem-24/reproduce_matrix_truncation.sh
echo "== 2026-11-15 sensitivity and entropy review: CTL, HEP-QC, Viper, Mito, OAEP-NTRU, QUBE, CreTAKE, Phoenix =="
run_target kem-12 "kem-12-3" sh kem-12/reproduce_s_branch.sh
run_target kem-17 "kem-17-6" sh kem-17/reproduce_xof_state_width.sh
run_target kem-21 "kem-21-4" sh kem-21/reproduce_mu_unchecked.sh
run_target kem-23 "kem-23-4" sh kem-23/reproduce_reject_key_stack.sh
run_target kem-28 "kem-28-2" sh kem-28/reproduce_tag_return.sh
run_target kem-33 "kem-33-6" sh kem-33/reproduce_optimized_seed_width.sh
run_target kex-03 "kex-03-11" sh kex-03/reproduce_reject_key_prefix.sh
run_target sign-19 "sign-19-7" sh sign-19/reproduce_h2_exhaustion.sh
echo "== 2026-11-15 forum follow-ups: HEP-QC parity, NSS-HQC Reed-Solomon claims, Rudraksh2 decoder representatives =="
run_target kem-17 "kem-17-7" python3 kem-17/reproduce_second_syndrome_parity.py
run_target kem-26 "kem-26-8" python3 kem-26/reproduce_rs_spec_claims.py --report-id kem-26-8
run_target kem-26 "kem-26-9" python3 kem-26/reproduce_rs_spec_claims.py --report-id kem-26-9
run_target kem-34 "kem-34-6" sh kem-34/reproduce_decoder_representatives.sh
echo "== 2026-11-16 forum follow-ups: OPS-SIG stale digest, BiT-512 hint aliases =="
run_target sign-17 "sign-17-3" sh sign-17/reproduce_stale_digest.sh
run_target sign-02 "sign-02-4" sh sign-02/reproduce_hint_aliases.sh

echo "== 2026-11-16 second pass: helper-failure key exposure and length checks =="
run_target kem-01 "kem-01-5" sh kem-01/reproduce_stale_encaps_key.sh
run_target kem-01 "kem-01-6 kem-01-7" sh kem-01/reproduce_short_ct.sh
run_target kem-06 "kem-06-7" sh kem-06/reproduce_zero_coins.sh
run_target kem-07 "kem-07-5" sh kem-07/reproduce_zero_coins.sh
run_target kem-10 "kem-10-7" sh kem-10/reproduce_zero_coins.sh
run_target kem-13 "kem-13-5" sh kem-13/reproduce_unwritten_kdf.sh
run_target kem-20 "kem-20-3" sh kem-20/reproduce_xof_zero_secret.sh
run_target kem-23 "kem-23-5" sh kem-23/reproduce_zero_encaps_key.sh
run_target kem-34 "kem-34-7" sh kem-34/reproduce_stale_encaps_key.sh
run_target kem-36 "kem-36-10" sh kem-36/reproduce_fail_open.sh
run_target kem-36 "kem-36-11" sh kem-36/reproduce_short_ciphertext.sh
run_target kem-40 "kem-40-6" sh kem-40/reproduce_public_coins.sh
run_target kem-40 "kem-40-7" sh kem-40/reproduce_short_pk.sh
run_target sign-01 "sign-01-10" sh sign-01/reproduce_challenge_fault.sh
run_target sign-01 "sign-01-11" sh sign-01/reproduce_verify_memory.sh
run_target sign-06 "sign-06-8" sh sign-06/reproduce_fault_key_recovery.sh
run_target sign-06 "sign-06-9" sh sign-06/reproduce_short_key_read.sh
run_target sign-31 "sign-31-8 keygen" sh sign-31/reproduce_stale_keygen.sh
run_target sign-31 "sign-31-8 vinegar" sh sign-31/reproduce_stale_vinegar.sh

echo "== 2026-11-17 hash in-depth review: ignored digest lengths, measured secret-dependent branches =="
run_target hash-07 "hash-07-2" sh hash-07/reproduce_digest_length.sh
run_target hash-33 "hash-33-2" sh hash-33/reproduce_digest_length.sh
run_target hash-07 "hash-07-1" sh hash-07/reproduce_xof_output_timing.sh
run_target hash-33 "hash-33-1" sh hash-33/reproduce_xof_output_timing.sh
run_target hash-01 "hash-01-1" sh hash-01/reproduce_secret_branch_timing.sh
run_target hash-02 "hash-02-2" sh hash-02/reproduce_secret_branch_timing.sh
run_target hash-22 "hash-22-1" sh hash-22/reproduce_secret_branch_timing.sh

echo "== 2026-11-17 hash in-depth review: Cuishen, Duet, LLH, XRH-1, XRH-2 =="
run_target hash-06 "hash-06-1" sh hash-06/reproduce_reduced_round_rk.sh
run_target hash-08 "hash-08-1" sh hash-08/reproduce_sigma_oob.sh
run_target hash-08 "hash-08-2" sh hash-08/reproduce_xof_rate.sh
run_target hash-16 "hash-16-1" sh hash-16/reproduce_asic_padder.sh
run_target hash-28 "hash-28-1" sh hash-28/reproduce_lenwrap.sh
run_target hash-28 "hash-28-2" sh hash-28/reproduce_spec_claims.sh
run_target hash-29 "hash-29-1" sh hash-29/reproduce_lenwrap.sh
run_target hash-29 "hash-29-2" sh hash-29/reproduce_spec_claims.sh

echo "== 2026-11-17 digest-length handling across hash wrappers =="
run_target hash-05 "hash-05-5" sh hash-05/reproduce_digest_length.sh
run_target hash-14 "hash-14-2 fixed-output" sh hash-14/reproduce_digest_length.sh
run_target hash-15 "hash-15-1 fixed-output" sh hash-15/reproduce_digest_length.sh
run_target hash-19 "hash-19-3" sh hash-19/reproduce_digest_length.sh
run_target hash-26 "hash-26-2" sh hash-26/reproduce_digest_length.sh
run_target hash-35 "hash-35-2 hash-35-3" sh hash-35/reproduce_digest_length.sh

echo "== 2026-11-17 second pass: Iphe final-block branch, reference memory leaks =="
run_target hash-12 "hash-12-2" sh hash-12/reproduce_secret_branch_timing.sh
run_target hash-18 "hash-18-3" sh hash-18/reproduce_leak.sh
run_target hash-20 "hash-20-3" sh hash-20/reproduce_leak.sh
run_target hash-25 "hash-25-2" sh hash-25/reproduce_leak.sh

echo "== 2026-11-19 second pass: allocation failures, length arithmetic, memory safety, specification conformance =="
run_target sign-02 "sign-02-5" sh sign-02/reproduce_stale_digest.sh
run_target sign-02 "sign-02-6" sh sign-02/reproduce_stale_mask.sh
run_target sign-16 "sign-16-3" sh sign-16/reproduce_stale_digest.sh
run_target sign-16 "sign-16-4" sh sign-16/reproduce_stale_mask.sh
run_target sign-16 "sign-16-5" sh sign-16/reproduce_stale_keygen.sh
run_target sign-22 "sign-22-8" sh sign-22/reproduce_challenge_space.sh
run_target sign-22 "sign-22-9" sh sign-22/reproduce_short_pk.sh
run_target sign-22 "sign-22-10" sh sign-22/reproduce_verify_leak.sh
run_target kem-39 "kem-39-8 kem-39-9" sh kem-39/reproduce_bch_bounds.sh
run_target kem-17 "kem-17-8" sh kem-17/reproduce_leak_short_ct.sh
run_target sign-07 "sign-07-9" sh sign-07/reproduce_verify_memory.sh
run_target sign-08 "sign-08-7 sign-08-8" sh sign-08/reproduce_pk_reads.sh
run_target sign-01 "sign-01-12" sh sign-01/reproduce_avx2_sk_overread.sh
run_target sign-23 "sign-23-4" sh sign-23/reproduce_short_pk.sh
run_target sign-25 "sign-25-5" sh sign-25/reproduce_leak.sh
run_target sign-25 "sign-25-1 static" sh sign-25/reproduce_stale_verdict.sh
run_target sign-28 "sign-28-7" sh sign-28/reproduce_vole_prg.sh
run_target hash-05 "hash-05-6" sh hash-05/reproduce_long_message_collision.sh
run_target hash-11 "hash-11-3" sh hash-11/reproduce_long_message_collision.sh
run_target hash-02 "hash-02-6" sh hash-02/reproduce_length_wrap.sh
run_target hash-02 "hash-02-7" sh hash-02/reproduce_avx2_shift.sh
run_target hash-21 "hash-21-5" sh hash-21/reproduce_length_wrap.sh
run_target hash-35 "hash-35-4" sh hash-35/reproduce_sse_alignment.sh
run_target hash-19 "hash-19-4" sh hash-19/reproduce_spec_mismatch.sh
run_target hash-30 "hash-30-4" sh hash-30/reproduce_spec_mismatch.sh
run_target hash-31 "hash-31-5" sh hash-31/reproduce_spec_mismatch.sh
run_target hash-32 "hash-32-4" sh hash-32/reproduce_spec_mismatch.sh
run_target hash-35 "hash-35-5" sh hash-35/reproduce_spec_mismatch.sh
run_target hash-11 "hash-11-4" sh hash-11/reproduce_spec_mismatch.sh
run_target hash-02 "hash-02-8" sh hash-02/reproduce_spec_mismatch.sh

echo "== 2026-11-20: allocation failure, input lengths, specification errata =="
run_target kem-11 "kem-11-3" sh kem-11/reproduce_stale_encaps_key.sh
run_target kem-11 "kem-11-4" sh kem-11/reproduce_short_inputs.sh
run_target sign-24 "sign-24-5" sh sign-24/reproduce_short_signature.sh
run_target sign-06 "sign-06-10 sign-06-11" python3 sign-06/reproduce_spec_errata.py

echo "== 2026-11-22: selector and input-length over-reads, allocation failure =="
run_target kem-30 "kem-30-4" sh kem-30/reproduce_light_selector.sh
run_target kem-28 "kem-28-3" sh kem-28/reproduce_short_inputs.sh
run_target sign-18 "sign-18-8" sh sign-18/reproduce_zero_target.sh

echo "== 2026-11-23: maximal-minors cost estimates, SM3 fixed points =="
run_target kem-03 "kem-03-6" python3 security/rank_mm_costs.py --report-id kem-03-6
run_target kem-04 "kem-04-3" python3 security/rank_mm_costs.py --report-id kem-04-3
run_target kem-06 "kem-06-8" python3 security/rank_mm_costs.py --report-id kem-06-8
run_target kem-06 "kem-06-8 transposition" python3 kem-06/reproduce_transposed_instance.py
run_target sign-19 "sign-19-8" python3 sign-19/reproduce_sm3_fixed_point.py

echo "== 2026-11-23: forum batch, input lengths, isogeny arrays, concurrent verification =="
run_target kem-15 "kem-15-7" sh kem-15/reproduce_short_ciphertext.sh
run_target kem-31 "kem-31-6" sh kem-31/reproduce_torsion_oob.sh
run_target kem-31 "kem-31-7" sh kem-31/reproduce_keygen_leak.sh
run_target sign-05 "sign-05-7" sh sign-05/reproduce_thread_race.sh
run_target sign-24 "sign-24-6" sh sign-24/reproduce_thread_race.sh
run_target sign-31 "sign-31-9" sh sign-31/reproduce_thread_race.sh
run_target kem-04 "kem-04-4" python3 kem-04/reproduce_failure_rate.py

echo "== 2026-11-28: MechCrypto follow-ups, runtime witnesses =="
run_target kem-04 "kem-04-5" sh kem-04/reproduce_short_ciphertext.sh
run_target sign-25 "sign-25-6" sh sign-25/reproduce_short_signature.sh
run_target sign-17 "sign-17-4" sh sign-17/reproduce_sign_alloc_false_success.sh
run_target sign-14 "sign-14-6" sh sign-14/reproduce_matrix_stride.sh
run_target sign-14 "sign-14-6 key recovery" sh sign-14/reproduce_lynx160_key_recovery.sh
if [ "$only" = sign-13 ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
    run_target sign-13 "sign-13-6" sh sign-13/reproduce_verify_leak.sh
elif [ -z "$only" ]; then
    echo "SKIP   sign-13 sign-13-6 slow leak measurement (run tools/reproduce.sh sign-13 or set NGCC_SLOW=1)"
    skipped=$((skipped + 1))
fi

echo "== 2026-11-30: QUBE optimized decoder overruns and hash status =="
run_target kem-33 "kem-33-7" sh kem-33/reproduce_opt_rs_decoder.sh
run_target kem-33 "kem-33-8" sh kem-33/reproduce_opt_zero_theta.sh

echo "== 2026-12-02: TRIKE near-codeword failure rate, DARTS sampler table, QIMEN-PIKE degree range =="
run_target kem-36 "kem-36-12" sh kem-36/reproduce_near_codeword_dfr.sh
run_target sign-08 "sign-08-9" sh sign-08/reproduce_hyperball_table.sh
run_target kem-31 "kem-31-8" python3 kem-31/reproduce_degree_range.py

echo
echo "== 2026-12-03: GitHub issues #41-#64 (Kr0emer and Chen Peng; PQC-X) =="
run_sage_estimate() { # <candidate> <report-id> <script>
    cand=$1; label=$2; script=$3
    [ -n "$only" ] && [ "$only" != "$cand" ] && return 0
    ep=${LATTICE_ESTIMATOR_PATH:-../lattice-estimator}
    if [ ! -d "$ep" ]; then
        echo "SKIP   $cand $label (pinned lattice-estimator checkout unavailable)"; skipped=$((skipped + 1)); return 0
    fi
    configured=${NGCC_ESTIMATOR_PYTHON:-${NGCC_SAGE_PYTHON:-}}
    if [ -n "$configured" ] && "$configured" -c 'import sage.all' >/dev/null 2>&1; then
        run_target "$cand" "$label" env LATTICE_ESTIMATOR_PATH="$ep" "$configured" "$script"
    elif python3 -c 'import sage.all' >/dev/null 2>&1; then
        run_target "$cand" "$label" env LATTICE_ESTIMATOR_PATH="$ep" python3 "$script"
    elif command -v sage >/dev/null 2>&1 && sage -python -c 'import sage.all' >/dev/null 2>&1; then
        run_target "$cand" "$label" env LATTICE_ESTIMATOR_PATH="$ep" sage -python "$script"
    elif command -v mamba >/dev/null 2>&1 && mamba run -n sage python -c 'import sage.all' >/dev/null 2>&1; then
        run_target "$cand" "$label" env LATTICE_ESTIMATOR_PATH="$ep" mamba run -n sage python "$script"
    else
        echo "SKIP   $cand $label (set NGCC_ESTIMATOR_PYTHON or NGCC_SAGE_PYTHON to a Sage-enabled Python)"; skipped=$((skipped + 1))
    fi
}
run_numpy() { # <candidate> <report-id> <script>
    cand=$1; label=$2; script=$3
    [ -n "$only" ] && [ "$only" != "$cand" ] && return 0
    if ep=$(find_python 'import numpy'); then
        run_target "$cand" "$label" "$ep" "$script"
    else
        echo "SKIP   $cand $label (Python with NumPy unavailable)"; skipped=$((skipped + 1))
    fi
}
run_slow_sage() { # <candidate> <report-id> <script>; minutes-long estimates
    if [ "$only" = "$1" ] || [ "${NGCC_SLOW:-0}" = 1 ]; then
        run_sage_estimate "$@"
    elif [ -z "$only" ]; then
        echo "SKIP   $1 $2 slow estimate (run tools/reproduce.sh $1 or set NGCC_SLOW=1)"; skipped=$((skipped + 1))
    fi
}
run_target hash-04 hash-04-3 python3 hash-04/reproduce_lift_window.py
run_target hash-16 hash-16-2 sh hash-16/reproduce_avx512_alignment.sh
run_target hash-19 hash-19-6 sh hash-19/reproduce_rotate_zero.sh
run_target hash-21 hash-21-6 sh hash-21/reproduce_feedback_second_preimage.sh
run_target hash-23 hash-23-2 sh hash-23/reproduce_rotate_zero.sh
run_target kem-09 kem-09-6 sh kem-09/reproduce_additional_avx2.sh
run_target kem-11 kem-11-1 sh kem-11/reproduce_encaps_message_search.sh
run_numpy kem-11 kem-11-5 kem-11/reproduce_failure_rate.py
run_slow_sage kem-11 kem-11-6 kem-11/reproduce_dual_hybrid_384.py
run_target kem-12 kem-12-4 sh kem-12/reproduce_sampler_acceptance.sh
run_numpy kem-12 kem-12-4 kem-12/reproduce_sampler_acceptance.py
run_target kem-13 kem-13-6 sh kem-13/reproduce_avx2_rej_uniform.sh
run_target kem-14 kem-14-6 sh kem-14/reproduce_avx2_overruns.sh
run_numpy kem-18 kem-18-7 kem-18/reproduce_failure_rate.py
run_target kem-18 kem-18-8 sh kem-18/reproduce_additional_pk_overread.sh
run_target kem-19 kem-19-2 sh kem-19/reproduce_message_hash_search.sh
run_sage_estimate kem-20 kem-20-2 kem-20/reproduce_sign_leak_estimate.py
run_numpy kem-25 kem-25-5 kem-25/reproduce_failure_rate.py
run_target kem-25 kem-25-6 sh kem-25/reproduce_short_inputs.sh
run_target kem-25 kem-25-7 sh kem-25/reproduce_avx2_sampler_alignment.sh
run_target kem-39 kem-39-10 sh kem-39/reproduce_avx2_stack.sh
run_target kem-40 kem-40-8 sh kem-40/reproduce_overflow_locator_code.sh
run_target kem-40 kem-40-8 python3 kem-40/reproduce_overflow_locator.py
run_target kem-41 kem-41-5 sh kem-41/reproduce_compress_rounding.sh
run_sage_estimate kem-41 kem-41-6 kem-41/reproduce_zshape_estimate.py
run_target kem-41 kem-41-7 sh kem-41/reproduce_avx2_alignment.sh
run_target kex-01 kex-01-5 sh kex-01/reproduce_avx2_rej_uniform.sh
run_target kex-02 kex-02-1 python3 kex-02/reproduce_natural_failures.py
run_target kex-03 kex-03-13 sh kex-03/reproduce_zen_avx2.sh
run_target kex-04 kex-04-6 sh kex-04/reproduce_avx2_rej_uniform.sh
run_target kex-05 kex-05-11 sh kex-05/reproduce_avx2_stack_overflow.sh
run_target kex-07 kex-07-4 sh kex-07/reproduce_avx2_sampler_alignment.sh
run_target kex-09 kex-09-5 sh kex-09/reproduce_hash_j_lengths.sh
run_target sign-01 sign-01-13 sh sign-01/reproduce_avx2_keygen_overflow.sh
run_target sign-03 sign-03-4 sh sign-03/reproduce_digit_sum_512s.sh
run_target sign-03 sign-03-5 python3 sign-03/reproduce_ots_forgery_cost.py
run_slow_sage sign-07 sign-07-10 sign-07/reproduce_mlwe_dual_hybrid.py
run_target sign-07 sign-07-11 sh sign-07/reproduce_rans_count_overread.sh
run_target sign-08 sign-08-4 sh sign-08/reproduce_seed_width_runtime.sh
run_target sign-08 sign-08-10 sh sign-08/reproduce_verify_norm.sh
run_target sign-15 sign-15-19 sh sign-15/reproduce_sign_leak.sh
run_target sign-22 sign-22-5 sh sign-22/reproduce_honest_encoder_failures.sh
echo
echo "== 2026-12-04: GitHub issues #65-#71 (Kr0emer and Chen Peng) =="
run_target sign-12 sign-12-6 sh sign-12/reproduce_opt_stack_frame.sh
run_target sign-13 sign-13-7 sh sign-13/reproduce_opt512_prg_alignment.sh
run_target sign-13 sign-13-8 sh sign-13/reproduce_opt128_block137_overrun.sh
run_target sign-24 sign-24-7 sh sign-24/reproduce_unjoined_threads.sh
run_target sign-26 sign-26-5 sh sign-26/reproduce_secret_key_registry.sh
run_target sign-32 sign-32-2 sh sign-32/reproduce_header_overread.sh
run_target kem-06 kem-06-1 sh kem-06/reproduce_decoder_crash.sh
run_target kem-07 kem-07-6 sh kem-07/reproduce_decoder_crash.sh
run_target kem-10 kem-10-1 sh kem-10/reproduce_decoder_crash.sh
run_target kex-03 kex-03-14 sh kex-03/reproduce_twopke_reduction.sh
run_target sign-19 sign-19-9 python3 sign-19/reproduce_gwots_checksum_w.py
echo
echo "== 2026-12-05: GitHub issues #75-#90 and forum posts =="
run_target hash-07 hash-07-3 sh hash-07/reproduce_xof_squeeze_bound.sh
run_target kem-08 kem-08-4 sh kem-08/reproduce_e1_distribution.sh
run_target kem-09 kem-09-7 sh kem-09/reproduce_short_inputs.sh
run_target kem-09 kem-09-8 sh kem-09/reproduce_stale_encaps_key.sh
run_target kem-20 kem-20-4 sh kem-20/reproduce_matrix_order.sh
run_target kem-22 kem-22-2 sh kem-22/reproduce_sampler_map.sh
run_target kem-23 kem-23-3 sh kem-23/reproduce_short_public_key.sh
run_target kem-23 kem-23-5 sh kem-23/reproduce_public_keygen_key.sh
run_target kem-35 kem-35-2 sh kem-35/reproduce_sm3_alloc_failure.sh
run_target kem-41 kem-41-8 sh kem-41/reproduce_intt_overflow.sh
run_target kex-01 kex-01-6 sh kex-01/reproduce_kdf_alloc_failure.sh
run_target kex-01 kex-01-7 sh kex-01/reproduce_state_erasure.sh
run_target kex-03 kex-03-15 sh kex-03/reproduce_zen256_intt.sh
run_target kex-07 kex-07-6 sh kex-07/reproduce_owkem_overflow.sh
run_target kex-09 kex-09-6 sh kex-09/reproduce_self_reflection.sh
run_target kex-09 kex-09-7 sh kex-09/reproduce_keygen_alloc_failure.sh
run_target sign-10 sign-10-4 sh sign-10/reproduce_signing_timing.sh
run_target sign-10 sign-10-6 sh sign-10/reproduce_concurrent_keygen.sh
run_target sign-16 sign-16-7 sh sign-16/reproduce_sampler_map.sh
run_numpy kex-07 kex-07-5 kex-07/reproduce_failure_rate.py

echo "== 2026-12-06: GitHub issues #91-#137 =="
run_target hash-07 hash-07-4 sh hash-07/reproduce_one_round_linear.sh
run_target hash-11 hash-11-6 sh hash-11/reproduce_asm_padding.sh
run_target hash-18 hash-18-4 sh hash-18/reproduce_long_message_index.sh
run_target hash-18 hash-18-5 sh hash-18/reproduce_length_wrap.sh
run_target hash-19 hash-19-7 sh hash-19/reproduce_length_wrap.sh
run_target hash-20 hash-20-5 sh hash-20/reproduce_long_message_index.sh
run_target hash-20 hash-20-6 sh hash-20/reproduce_length_wrap.sh
run_target hash-33 hash-33-3 sh hash-33/reproduce_xof_squeeze_bound.sh
run_target kem-02 kem-02-9 sh kem-02/reproduce_alloc_failure.sh
run_target kem-04 kem-04-7 sh kem-04/reproduce_xof_alloc_failure.sh
run_target kem-08 kem-08-5 sh kem-08/reproduce_hash_alloc_failure.sh
run_target kem-12 kem-12-5 sh kem-12/reproduce_unwritten_secret.sh
run_target kem-14 kem-14-7 sh kem-14/reproduce_stale_encaps_key.sh
run_target kem-15 kem-15-9 sh kem-15/reproduce_hash_alloc_failure.sh
run_target kem-16 kem-16-3 sh kem-16/reproduce_keygen_alloc_failure.sh
run_target kem-17 kem-17-9 sh kem-17/reproduce_helper_status_dropped.sh
run_target kem-20 kem-20-5 sh kem-20/reproduce_e8_coset_branch.sh
run_target kem-20 kem-20-6 sh kem-20/reproduce_lto_alias.sh
run_target kem-21 kem-21-6 sh kem-21/reproduce_hash_alloc_failure.sh
run_target kem-24 kem-24-5 sh kem-24/reproduce_rank1_keygen.sh
run_sage_estimate kem-24 kem-24-5 kem-24/reproduce_rank1_estimate.py
run_target kem-27 kem-27-4 sh kem-27/reproduce_keygen_alloc_failure.sh
run_target kem-28 kem-28-5 sh kem-28/reproduce_hash_alloc_failure.sh
run_target kem-28 kem-28-6 sh kem-28/reproduce_cbd1_order.sh
run_target kem-32 kem-32-6 sh kem-32/reproduce_opt_decode_fallback.sh
run_target kem-34 kem-34-7 sh kem-34/reproduce_noiseless_keygen.sh
run_target kem-34 kem-34-9 sh kem-34/reproduce_reject_key_branch.sh
run_target kem-37 kem-37-4 sh kem-37/reproduce_secret_weight.sh
run_target kem-37 kem-37-5 sh kem-37/reproduce_rm_peak_width.sh
run_target kem-38 kem-38-9 sh kem-38/reproduce_enc_alloc_failure.sh
run_target kem-38 kem-38-10 sh kem-38/reproduce_short_pk.sh
run_target kem-39 kem-39-11 sh kem-39/reproduce_rank1_keygen.sh
run_sage_estimate kem-39 kem-39-11 kem-39/reproduce_rank1_estimate.py
run_target kem-41 kem-41-9 sh kem-41/reproduce_key_select_address.sh
run_target kex-02 kex-02-8 sh kex-02/reproduce_hash_alloc_failure.sh
run_target kex-02 kex-02-9 sh kex-02/reproduce_e1_distribution.sh
run_target kex-03 kex-03-16 sh kex-03/reproduce_kdf_alloc_failure.sh
run_target kex-03 kex-03-17 sh kex-03/reproduce_bit_alloc_failure.sh
run_target kex-03 kex-03-18 sh kex-03/reproduce_zen_key_select_address.sh
run_target kex-04 kex-04-7 sh kex-04/reproduce_kdf_alloc_failure.sh
run_target kex-05 kex-05-12 sh kex-05/reproduce_xof_alloc_failure.sh
run_target kex-05 kex-05-13 sh kex-05/reproduce_short_messages.sh
run_target kex-09 kex-09-8 sh kex-09/reproduce_secret_weight.sh
run_target kex-09 kex-09-9 sh kex-09/reproduce_rm_peak_width.sh
run_target sign-02 sign-02-3 sh sign-02/reproduce_seed_search.sh
run_target sign-02 sign-02-6 sh sign-02/reproduce_stale_sampler.sh
run_target sign-07 sign-07-6 sh sign-07/reproduce_mask_seed_collision.sh
run_target sign-07 sign-07-12 sh sign-07/reproduce_stale_mask_seed.sh
run_target sign-08 sign-08-11 sh sign-08/reproduce_xof_alloc_failure.sh
run_target sign-11 sign-11-10 sh sign-11/reproduce_short_key.sh
run_target sign-14 sign-14-7 sh sign-14/reproduce_dropped_message.sh
run_target sign-15 sign-15-20 sh sign-15/reproduce_pseudoxof_status.sh
run_target sign-17 sign-17-5 sh sign-17/reproduce_stale_mask.sh
run_target sign-20 sign-20-6 sh sign-20/reproduce_short_key.sh
run_target sign-21 sign-21-5 sh sign-21/reproduce_dropped_message.sh
run_target sign-23 sign-23-5 sh sign-23/reproduce_approxlog_branch.sh
run_target sign-23 sign-23-6 sh sign-23/reproduce_drbg_alloc_failure.sh
run_target sign-23 sign-23-7 sh sign-23/reproduce_gauss_accept_branch.sh
run_target sign-26 sign-26-6 sh sign-26/reproduce_chain_leak.sh
run_target sign-26 sign-26-7 sh sign-26/reproduce_nrsp_chain_length.sh
run_target sign-29 sign-29-10 sh sign-29/reproduce_pk_pad_bits.sh
run_target sign-29 sign-29-11 sh sign-29/reproduce_hash2_int_size.sh
run_target sign-29 sign-29-12 sh sign-29/reproduce_hash2_int_size.sh
run_target sign-32 sign-32-5 sh sign-32/reproduce_trit_aliases.sh

echo "== 2026-12-07: GitHub issues #138-#150 and forum posts =="
run_target kem-05 kem-05-3 sh kem-05/reproduce_concurrent_drbg.sh
run_target kem-06 kem-06-9 sh kem-06/reproduce_concurrent_modulus.sh
run_target kem-07 kem-07-7 sh kem-07/reproduce_concurrent_modulus.sh
run_target kem-16 kem-16-4 sh kem-16/reproduce_rejection_status.sh
run_target kem-18 kem-18-9 sh kem-18/reproduce_short_inputs.sh
run_target kem-18 kem-18-10 sh kem-18/reproduce_stale_encaps_key.sh
run_target kem-19 kem-19-4 sh kem-19/reproduce_bch_init_failure.sh
run_target kem-20 kem-20-7 sh kem-20/reproduce_concurrent_aes.sh
run_target kem-25 kem-25-8 sh kem-25/reproduce_d3_karatsuba_wrap.sh
run_target kem-26 kem-26-10 sh kem-26/reproduce_cold_decode.sh
run_target kem-32 kem-32-7 sh kem-32/reproduce_roots_scratch_uaf.sh
run_target kem-32 kem-32-8 sh kem-32/reproduce_drbg_reseed_race.sh
run_target kem-32 kem-32-9 sh kem-32/reproduce_opt_shared_state_race.sh
run_target kem-33 kem-33-9 sh kem-33/reproduce_concurrent_state.sh
run_target kem-37 kem-37-6 sh kem-37/reproduce_concurrent_state.sh
run_target kem-38 kem-38-11 sh kem-38/reproduce_comb_table_race.sh
run_target kex-08 kex-08-7 sh kex-08/reproduce_concurrent_kps.sh
run_target kex-09 kex-09-10 sh kex-09/reproduce_concurrent_state.sh
run_target sign-03 sign-03-6 sh sign-03/reproduce_short_key.sh
run_target sign-04 sign-04-6 sh sign-04/reproduce_short_key.sh
run_target sign-05 sign-05-8 sh sign-05/reproduce_dropped_message.sh
run_target sign-12 sign-12-7 sh sign-12/reproduce_cold_start_race.sh
run_target sign-14 sign-14-8 sh sign-14/reproduce_thread_race.sh
run_target sign-21 sign-21-6 sh sign-21/reproduce_thread_race.sh
run_target sign-22 sign-22-11 sh sign-22/reproduce_concurrent_signing.sh

echo "== 2026-12-08: GitHub issues #151-#153 =="
run_target kem-25 kem-25-8 sh kem-25/reproduce_d3_wrap_recovery.sh
run_target kem-34 kem-34-10 sh kem-34/reproduce_reject_key_constant.sh
run_target sign-34 sign-34-7 sh sign-34/reproduce_sampler_zero_sign.sh

echo "== 2026-12-09: GitHub issues #154-#157 and forum posts =="
run_target kem-33 kem-33-1 sh kem-33/reproduce_opt_ct_sampler.sh
run_target kem-33 kem-33-8 sh kem-33/reproduce_opt_zero_kbar.sh
run_target kem-33 kem-33-10 sh kem-33/reproduce_opt_tail_leak.sh
run_target kem-39 kem-39-12 sh kem-39/reproduce_weaver512_acc_wrap.sh
run_target kem-41 kem-41-10 sh kem-41/reproduce_m4_hm_length.sh
run_target sign-08 sign-08-3 sh sign-08/reproduce_fips202_expanda.sh
run_target sign-19 sign-19-3 sh sign-19/reproduce_sm3_avx2_seedless.sh
run_target sign-19 sign-19-6 sh sign-19/reproduce_sm3_clang_selfverify.sh
run_target sign-19 sign-19-10 python3 -B sign-19/reproduce_gwots_counter_tweak.py
run_target sign-19 sign-19-11 sh sign-19/reproduce_avx2_alloc_graft.sh
run_target sign-34 sign-34-8 sh sign-34/reproduce_theta_cosine.sh

echo "== 2026-12-09 second pass: GitHub issues #158-#161 =="
run_target kem-14 kem-14-8 sh kem-14/reproduce_short_pk.sh

echo "== 2026-12-11: GitHub issues #162-#177 =="
run_target sign-33 sign-33-10 sh sign-33/reproduce_concurrent_keygen.sh
run_target sign-33 sign-33-11 sh sign-33/reproduce_diagonal_bias.sh
run_target sign-33 sign-33-12 sh sign-33/reproduce_keygen_residue.sh
run_target sign-31 sign-31-10 sh sign-31/reproduce_negation_alias.sh
run_target sign-31 sign-31-11 sh sign-31/reproduce_avx2_hsum_sign.sh
run_target sign-31 sign-31-12 sh sign-31/reproduce_multiply_e_tables.sh
run_target sign-09 sign-09-5 sh sign-09/reproduce_pseudoxof_status.sh
run_target sign-09 sign-09-6 sh sign-09/reproduce_message_length_wrap.sh
run_target sign-18 "sign-18-9 sign-18-10" sh sign-18/reproduce_bad_set_density.sh
run_target sign-18 "sign-18-8 signer" sh sign-18/reproduce_zero_vinegar.sh
run_target sign-21 sign-21-7 sh sign-21/reproduce_noise_sampling_ct.sh
run_target sign-21 sign-21-8 sh sign-21/reproduce_reference_aes_sbox.sh
run_target sign-21 sign-21-9 sh sign-21/reproduce_chall3_degree.sh
run_target sign-14 sign-14-9 sh sign-14/reproduce_chall3_degree.sh
run_target sign-05 sign-05-9 sh sign-05/reproduce_chall3_degree.sh
run_target sign-12 sign-12-9 sh sign-12/reproduce_chall3_degree.sh
run_target sign-13 sign-13-9 sh sign-13/reproduce_chall3_degree.sh
run_target sign-12 sign-12-8 sh sign-12/reproduce_fixed_key_bits.sh
run_target sign-12 "sign-12-5 optimized" sh sign-12/reproduce_opt_zero_tests.sh
run_target sign-24 sign-24-8 sh sign-24/reproduce_regularity_planting.sh
run_target sign-03 "sign-03-2 all sets" python3 -B sign-03/reproduce_fors_qsig.py

echo "== 2026-12-11: GitHub issues #178-#185 =="
run_target sign-05 sign-05-10 sh sign-05/reproduce_volehash_pad.sh
run_target sign-24 sign-24-9 sh sign-24/reproduce_tail_deficit.sh
run_target sign-02 "sign-02-2 higher sets" sh sign-02/reproduce_bimodal_higher_sets.sh
run_target sign-08 "sign-08-2 all sets" sh sign-08/reproduce_restart_bias_all_sets.sh
run_target sign-07 "sign-07-3 higher sets" sh sign-07/reproduce_compressed_leak_higher_sets.sh
run_target sign-22 "sign-22-4 all levels" sh sign-22/reproduce_closed_form_all_levels.sh
run_target sign-15 "sign-15-7 ATLAS-256 and -512" sh sign-15/reproduce_atlas256_mask_leak.sh

echo "== 2026-12-11: GitHub issues #186-#189 and the SQIsign variants =="
run_target sign-10 "sign-10-3 sign-10-7" sh sign-10/reproduce_projective_targets.sh
run_target sign-14 sign-14-10 sh sign-14/reproduce_lynx160_null_branch.sh
run_target sign-25 sign-25-7 sh sign-25/reproduce_secret_norm_arith.sh
run_target sign-26 sign-26-8 sh sign-26/reproduce_secret_ideal_hnf.sh
run_target sign-27 sign-27-8 python3 -B sign-27/reproduce_commitment_replacement_bound.py
run_target sign-27 sign-27-9 sh sign-27/reproduce_aux_basis_aliases.sh
run_target sign-27 sign-27-10 sh sign-27/reproduce_secret_norm_inverse.sh
run_target sign-25 sign-25-8 python3 -B sign-25/reproduce_public_key_loop.py
run_target sign-25 sign-25-9 sh sign-25/reproduce_hint_fallback.sh
run_target sign-27 "sign-27-1 crafted curves" sh sign-27/reproduce_crafted_curve_hang.sh
run_target sign-26 sign-26-9 sh sign-26/reproduce_condition_a.sh
run_target sign-26 sign-26-10 sh sign-26/reproduce_kernel_rule.sh
run_target sign-26 sign-26-11 sh sign-26/reproduce_signing_sigfpe.sh

echo "== 2026-12-12: GitHub issues #191-#249 and other sources =="
run_target hash-03 hash-03-2 sh hash-03/reproduce_length_wrap.sh
run_target hash-17 hash-17-3 sh hash-17/reproduce_length_wrap.sh
run_target hash-20 hash-20-7 sh hash-20/reproduce_xof_int_overflow.sh
run_target hash-24 hash-24-4 sh hash-24/reproduce_length_wrap.sh
run_target hash-25 hash-25-3 sh hash-25/reproduce_length_wrap.sh
run_target hash-27 hash-27-2 sh hash-27/reproduce_length_wrap.sh
run_target hash-31 "hash-31-1 all pairs" make -C hash-31 exploit-all
run_target hash-17 hash-17-4 sh hash-17/reproduce_round_constant_order.sh
run_target hash-19 "hash-19-5 short requests" sh hash-19/reproduce_xof_short_output.sh
run_target sign-27 sign-27-11 sh sign-27/reproduce_aux_reroute.sh
run_target kem-03 kem-03-7 sh kem-03/reproduce_rejection_status.sh
run_target kem-26 kem-26-11 sh kem-26/reproduce_rejection_status.sh
run_target kem-19 "kem-19-5 kem-19-6 kem-19-7" sh kem-19/reproduce_sparse_secret_ct.sh
run_target kem-40 kem-40-9 sh kem-40/reproduce_sign_branch.sh
run_target kem-24 "kem-24-6 kem-24-7" sh kem-24/reproduce_message_coding.sh
run_target kem-22 kem-22-3 sh kem-22/reproduce_component_order.sh
run_target kex-07 kex-07-7 sh kex-07/reproduce_pt2noise_parity.sh
run_target kem-25 kem-25-9 sh kem-25/reproduce_pt2noise_parity.sh
run_target kem-19 "kem-19-8 kem-19-9" sh kem-19/reproduce_sm3_alloc_failure.sh
run_target kem-22 kem-22-4 sh kem-22/reproduce_stale_encaps_key.sh
run_target kem-30 kem-30-5 sh kem-30/reproduce_xof_status.sh
run_target kem-40 kem-40-10 sh kem-40/reproduce_encrypt_drng_init.sh
run_target sign-01 sign-01-14 sh sign-01/reproduce_keygen_kdf_fault.sh
run_target sign-11 sign-11-11 sh sign-11/reproduce_thash_alloc_graft.sh
run_target sign-12 sign-12-10 sh sign-12/reproduce_h3_stale_rootkey.sh
run_target sign-19 sign-19-12 sh sign-19/reproduce_ref_mgf1_status.sh
run_target sign-32 sign-32-6 sh sign-32/reproduce_matrix_drbg_fault.sh
run_target kem-01 "kem-01-5 keygen" sh kem-01/reproduce_keygen_noise_kdf.sh
run_target kem-11 "kem-11-3 keygen" sh kem-11/reproduce_keygen_stale_seed.sh
run_target kem-13 "kem-13-5 keygen" sh kem-13/reproduce_keygen_hash_g.sh
run_target kex-01 "kex-01-6 keygen" sh kex-01/reproduce_keygen_hash_g.sh
run_target kex-04 "kex-04-7 keygen" sh kex-04/reproduce_keygen_hash_g.sh
run_target kem-40 "kem-40-6 decapsulation" sh kem-40/reproduce_decaps_final_hash.sh
run_target sign-07 "sign-07-12 verification" sh sign-07/reproduce_verify_challenge_fault.sh
run_target sign-08 "sign-08-11 verification" sh sign-08/reproduce_verify_challenge_fault.sh
run_target kex-05 kex-05-14 sh kex-05/reproduce_mask_seed.sh
run_target kex-03 kex-03-19 sh kex-03/reproduce_bit_seed_search.sh
run_target kex-03 "kex-03-9 higher sets" sh kex-03/reproduce_bit_higher_sets.sh
run_target sign-25 sign-25-10 sh sign-25/reproduce_aux_reroute.sh
run_target hash-17 hash-17-5 sh hash-17/reproduce_inverse_constants.sh
run_target hash-05 hash-05-7 sh hash-05/reproduce_final_tweak.sh
run_target hash-04 hash-04-8 sh hash-04/reproduce_digest_byte_order.sh
run_target hash-19 hash-19-8 sh hash-19/reproduce_xof256_continuation.sh
run_target hash-18 hash-18-6 sh hash-18/reproduce_round_count.sh
run_target hash-27 hash-27-3 sh hash-27/reproduce_psi_direction.sh
if [ -z "$only" ] || [ "$only" = kex-09 ]; then
    if ep=$(find_python 'import numpy, scipy'); then
        run_target kex-09 kex-09-11 env NGCC_ESTIMATOR_PYTHON="$ep" sh kex-09/reproduce_multi_instance.sh
    else
        echo "SKIP   kex-09 kex-09-11 estimator (numpy/scipy unavailable)"
        skipped=$((skipped + 1))
    fi
fi
run_sage_estimate kex-03 kex-03-20 kex-03/reproduce_zen512_zshape.py
run_target kem-02 kem-02-10 sh kem-02/reproduce_short_inputs.sh
run_target kem-41 kem-41-11 sh kem-41/reproduce_short_inputs.sh
run_target sign-23 sign-23-8 sh sign-23/reproduce_message_cap.sh
run_target kem-06 "kem-06-6 kem_enc" sh kem-06/reproduce_short_public_key.sh
run_target kem-07 "kem-07-4 kem_enc" sh kem-07/reproduce_short_public_key.sh
run_target kem-10 "kem-10-5 kem_enc" sh kem-10/reproduce_short_public_key.sh
run_target kem-24 "kem-24-2 kem_enc" sh kem-24/reproduce_short_public_key.sh
run_target kem-39 "kem-39-9 kem_enc" sh kem-39/reproduce_short_public_key.sh
run_target kex-07 "kex-07-2 responder" sh kex-07/reproduce_short_messages.sh
run_target hash-02 "hash-02-3 hash-02-4 AXIS-768" sh hash-02/reproduce_message_window.sh
run_target hash-12 hash-12-3 sh hash-12/reproduce_final_block_replay.sh
run_target hash-13 hash-13-2 sh hash-13/reproduce_final_block_replay.sh
run_target kem-35 kem-35-3 sh kem-35/reproduce_dfr_ball.sh
run_target sign-01 "sign-01-1 sign-01-2 AVX2" sh sign-01/reproduce_hint_trees.sh
run_target sign-15 "sign-15-2 position order" sh sign-15/reproduce_hint_order.sh
run_target sign-29 "sign-29-3 inserted nodes" sh sign-29/reproduce_path_insert.sh
run_target sign-08 "sign-08-5 NEON" sh sign-08/reproduce_sign_byte_neon.sh
run_target sign-05 sign-05-11 sh sign-05/reproduce_sign_race.sh
run_target sign-22 sign-22-12 sh sign-22/reproduce_first_verify_race.sh
run_target sign-24 "sign-24-6 signing" sh sign-24/reproduce_sign_race.sh
run_target kex-02 "kex-02-1 peer seed" sh kex-02/reproduce_peer_seed.sh
run_target sign-04 "sign-04-2 instance rebuild" sh sign-04/reproduce_forc_rebuild.sh
run_target sign-04 "sign-04-2 higher-set cost" python3 -B sign-04/reproduce_forc_rebuild_cost.py
run_target sign-19 sign-19-13 python3 -B sign-19/reproduce_tfors_itsr.py
run_target sign-01 sign-01-15 sh sign-01/reproduce_avx2_stack_tails.sh
run_target kem-19 kem-19-10 python3 -B kem-19/reproduce_cpa_hybrid_gap.py
run_target hash-13 hash-13-3 sh hash-13/reproduce_mds_dimension.sh
run_target sign-19 "sign-19-12 graft" sh sign-19/reproduce_ref_mgf1_graft.sh
run_target sign-11 sign-11-9 sh sign-11/reproduce_digest_alloc.sh

echo "== 2026-12-16: the inner-decoder tie rule and other sources =="
run_target kem-17 kem-17-10 python3 -B kem-17/reproduce_dfr_union_bound.py
run_target kem-26 "kem-26-8 tie rule" sh kem-26/reproduce_tie_rule.sh
run_target kem-23 kem-23-7 sh kem-23/reproduce_mito_tie_dfr.sh
run_target kem-33 kem-33-11 sh kem-33/reproduce_tie_dfr.sh
run_target kem-37 kem-37-7 sh kem-37/reproduce_tie_dfr.sh

echo "== 2026-12-20: GitHub issues #295-#314 =="
run_target kem-37 kem-37-8 sh kem-37/reproduce_alloc_failure.sh
run_target kem-33 kem-33-12 sh kem-33/reproduce_opt_short_inputs.sh
run_target sign-26 sign-26-12 sh sign-26/reproduce_concurrent_verify.sh
run_target kem-02 kem-02-11 sh kem-02/reproduce_parse_bias.sh
run_target hash-11 hash-11-7 sh hash-11/reproduce_additional_reversal.sh
run_target sign-03 sign-03-7 sh sign-03/reproduce_thash_alloc_graft.sh
run_target sign-03 sign-03-8 sh sign-03/reproduce_randomizer_alloc.sh
run_target sign-04 sign-04-7 sh sign-04/reproduce_thash_alloc_graft.sh
run_target sign-04 "sign-04-5 randomizer" sh sign-04/reproduce_randomizer_alloc.sh
run_target sign-17 sign-17-6 sh sign-17/reproduce_use_hint_avx.sh
run_target sign-16 sign-16-8 sh sign-16/reproduce_pack5_overrun.sh
run_target sign-15 sign-15-21 sh sign-15/reproduce_chknorm_boundary.sh
run_target kem-04 kem-04-8 sh kem-04/reproduce_nth_root_hang.sh
run_target kex-08 kex-08-8 sh kex-08/reproduce_lv512_fp2_im.sh
run_target kex-03 "kex-03-7 pk digest" sh kex-03/reproduce_k2k_pk_digest.sh
run_target kex-03 kex-03-21 sh kex-03/reproduce_polarlac_rejection_timing.sh
run_target kex-03 kex-03-22 sh kex-03/reproduce_polarlac_llr_lookup.sh
run_target kex-03 kex-03-23 sh kex-03/reproduce_polarlac_xof_status.sh
run_target kex-05 kex-05-15 sh kex-05/reproduce_kem_prf_alloc_failure.sh
run_target kem-24 "kem-24-1 h1 DFR" sh kem-24/reproduce_dfr_h1.sh

echo "== 2026-12-21: GitHub issues #315-#338 =="
run_target hash-18 hash-18-7 sh hash-18/reproduce_xof_int_overflow.sh
run_target hash-19 hash-19-9 sh hash-19/reproduce_xof_int_overflow.sh
run_target kem-04 kem-04-9 sh kem-04/reproduce_message_mask_bug.sh
run_target kem-09 kem-09-9 sh kem-09/reproduce_sample_vector_endian.sh
run_target kem-12 kem-12-6 sh kem-12/reproduce_max_v1_latch.sh
run_target kem-13 kem-13-7 sh kem-13/reproduce_dkem512_acc_wrap.sh
run_target kem-14 kem-14-9 sh kem-14/reproduce_prime_cbd_oob.sh
run_target kem-17 kem-17-11 sh kem-17/reproduce_rejection_threshold.sh
run_target kem-19 kem-19-11 sh kem-19/reproduce_gen_matrix_reuse.sh
run_target kem-41 "kem-41-3 kem-41-9 platform" sh kem-41/reproduce_platform_sidechannels.sh
run_target kem-41 kem-41-12 sh kem-41/reproduce_avx2_inv_check.sh
run_target kem-41 kem-41-13 sh kem-41/reproduce_m4_simpledecoding_f2.sh
run_target kex-03 kex-03-24 sh kex-03/reproduce_bit256_triangular13.sh
run_target kex-04 kex-04-8 sh kex-04/reproduce_concurrent_coin_hook.sh
run_target kex-05 kex-05-16 sh kex-05/reproduce_loom512_acc_wrap.sh
run_target sign-01 sign-01-16 sh sign-01/reproduce_reject_uniform_pos13.sh
run_target sign-02 sign-02-7 sh sign-02/reproduce_bit256_triangular13.sh
run_target sign-05 sign-05-12 sh sign-05/reproduce_h3_zero_rootkey.sh
run_target sign-05 sign-05-13 sh sign-05/reproduce_em_uninit_witness.sh
run_target sign-13 sign-13-10 python3 -B sign-13/reproduce_eps_sim_budget.py
run_target sign-13 sign-13-11 sh sign-13/reproduce_sign_error_discard.sh
run_target sign-16 sign-16-9 sh sign-16/reproduce_awin_acc_overflow.sh
run_target sign-25 sign-25-11 sh sign-25/reproduce_q_search_restarts.sh
run_target hash-17 hash-17-6 python3 -B hash-17/reproduce_table67_arithmetic.py
run_target hash-27 hash-27-4 sh hash-27/reproduce_set_bit_branch_timing.sh
run_target kem-12 kem-12-7 sh kem-12/reproduce_crt_parity_lift.sh
run_target kem-14 kem-14-10 sh kem-14/reproduce_prime_avx2_ntt_race.sh
run_target kem-14 kem-14-11 sh kem-14/reproduce_avx2_baseinv_testz.sh
run_target kem-19 kem-19-12 sh kem-19/reproduce_rej_uniform_q_cast.sh
run_target kem-25 kem-25-10 sh kem-25/reproduce_hashkdf_oom.sh
run_target kex-01 kex-01-8 sh kex-01/reproduce_adkex512_acc_wrap.sh
run_target kex-03 kex-03-25 sh kex-03/reproduce_opt_polarlac512_psi9.sh
run_target kex-04 kex-04-9 sh kex-04/reproduce_dkex512_acc_wrap.sh
run_target kex-07 kex-07-8 sh kex-07/reproduce_ake_hashkdf_oom.sh
run_target kex-08 kex-08-9 sh kex-08/reproduce_fp_decode_noncanonical.sh
run_target sign-22 sign-22-13 sh sign-22/reproduce_sm3_xof_realloc_oom.sh
run_target sign-27 sign-27-12 sh sign-27/reproduce_fips202_oom.sh
run_target sign-28 sign-28-8 sh sign-28/reproduce_opt_pseudoxof_oom.sh
run_target sign-28 sign-28-9 sh sign-28/reproduce_ref_vole_calloc_oom.sh
run_target sign-28 sign-28-10 sh sign-28/reproduce_ref_aes_tables.sh
run_target sign-29 sign-29-13 sh sign-29/reproduce_bavc_calloc_oom.sh
run_target sign-33 sign-33-13 sh sign-33/reproduce_hash_msg_oom.sh
run_target hash-34 hash-34-3 sh hash-34/reproduce_v1_simd_20rounds.sh
run_target kem-06 kem-06-10 sh kem-06/reproduce_rbc_vec_support_timing.sh
run_target kem-10 kem-10-8 sh kem-10/reproduce_rbc_mat_support_timing.sh
run_target kem-21 kem-21-7 sh kem-21/reproduce_native_kem_cmov.sh
run_target kem-30 kem-30-6 sh kem-30/reproduce_opt_llr_table.sh
run_target kem-31 kem-31-9 sh kem-31/reproduce_kps_global_race.sh
run_target sign-04 sign-04-8 sh sign-04/reproduce_wots_dp_race.sh
run_target sign-32 sign-32-7 sh sign-32/reproduce_uvw_drng_race.sh
run_target sign-34 sign-34-9 sh sign-34/reproduce_pairgen_rng_fail.sh
run_target kem-11 kem-11-7 sh kem-11/reproduce_xof_oom_sbo_and_rkprf.sh
run_target kem-12 kem-12-8 sh kem-12/reproduce_ctl3329_calloc_oom.sh
run_target kem-16 kem-16-5 sh kem-16/reproduce_encrypt_sample_order.sh
run_target kem-25 kem-25-11 sh kem-25/reproduce_poly_tomsg_boundary.sh
run_target kem-28 kem-28-7 sh kem-28/reproduce_2592_basemul_branch.sh
run_target kem-32 kem-32-10 sh kem-32/reproduce_gf_init_race.sh
run_target kex-06 kex-06-4 sh kex-06/reproduce_poly_uniform_13bit.sh
run_target kex-07 kex-07-9 sh kex-07/reproduce_poly_tomsg_boundary.sh
run_target sign-02 sign-02-8 sh sign-02/reproduce_bit_y2_reuse.sh
run_target sign-03 sign-03-9 sh sign-03/reproduce_sm3_padding_adrs.sh
run_target sign-03 sign-03-10 sh sign-03/reproduce_ctr_ots_layout.sh
run_target sign-32 sign-32-8 sh sign-32/reproduce_uvw_hash_oom.sh
run_target hash-17 hash-17-7 python3 -B hash-17/reproduce_zip_qrom_proof_gap.py
run_target sign-05 sign-05-14 python3 -B sign-05/reproduce_faest_proof_gaps.py
run_target sign-05 sign-05-15 sh sign-05/reproduce_wrong_pk_key_recovery.sh
run_target sign-12 sign-12-11 python3 -B sign-12/reproduce_faest_proof_gaps.py
run_target sign-14 sign-14-11 python3 -B sign-14/reproduce_faest_proof_gaps.py
run_target sign-14 sign-14-12 sh sign-14/reproduce_sf_deterministic_reuse.sh
run_target sign-21 sign-21-10 python3 -B sign-21/reproduce_faest_proof_gaps.py
run_target sign-28 sign-28-11 python3 -B sign-28/reproduce_faest_proof_gaps.py
run_target sign-29 sign-29-14 python3 -B sign-29/reproduce_thm1_proof_gaps.py
run_target hash-06 hash-06-2 sh hash-06/reproduce_xof_ctr_issues.sh
run_target hash-35 hash-35-7 python3 -B hash-35/reproduce_rt_lbd_structure.py
run_target kem-37 "kem-37-1 opt" sh kem-37/reproduce_opt_support_sampler.sh
run_target kex-09 "kex-09-1 opt" sh kex-09/reproduce_opt_support_sampler.sh
run_target kem-37 kem-37-9 sh kem-37/reproduce_rm_find_peaks_branch.sh
run_target kex-09 kex-09-12 sh kex-09/reproduce_rm_find_peaks_branch.sh
run_target kem-33 kem-33-13 sh kem-33/reproduce_rm_find_peaks_branch.sh
run_target kem-05 kem-05-4 sh kem-05/reproduce_mlthre_argmax.sh
run_target sign-27 "sign-27-14 sign-27-15" sh sign-27/reproduce_broadwell_field_carries.sh
run_target sign-34 sign-34-10 sh sign-34/reproduce_delta2_dot_branch.sh
run_target sign-11 sign-11-12 python3 -B sign-11/reproduce_adrs_table_errata.py
run_target sign-23 sign-23-9 python3 -B sign-23/reproduce_sec4_proof_bounds.py

# 2026-12-26: GitHub issues #389-#475
run_target sign-24 sign-24-10 sh sign-24/reproduce_zero_gamma_recovery.sh
run_target kex-03 kex-03-26 sh kex-03/reproduce_opt_zen_stack_overflow.sh
run_target kex-03 kex-03-27 sh kex-03/reproduce_s2s_decrypt_before_verify.sh
run_target kex-03 kex-03-28 sh kex-03/reproduce_opt_polarlac_reject_seed.sh
run_target kex-03 kex-03-29 sh kex-03/reproduce_k2k_plac512star_intt_wrap.sh
run_target kem-30 kem-30-7 sh kem-30/reproduce_polarlac512star_intt_wrap.sh
run_target kem-04 kem-04-10 sh kem-04/reproduce_cold_init_passive_recovery.sh
run_target kem-17 kem-17-12 sh kem-17/reproduce_codegen_init_race.sh
run_target kem-25 kem-25-12 sh kem-25/reproduce_nevd2_mont_mul_overflow.sh
run_target kem-25 kem-25-13 sh kem-25/reproduce_nevr3_mont_mul_overflow.sh
run_target kex-07 kex-07-10 sh kex-07/reproduce_nevaker3_mont_mul_overflow.sh
run_target sign-07 sign-07-13 python3 -B sign-07/reproduce_table4_msis_2b_gap.py
run_target sign-07 sign-07-14 sh sign-07/reproduce_rans_advance_oob_read.sh
run_target sign-07 "sign-07-9 keys" sh sign-07/reproduce_short_key_oob_read.sh
run_target kem-33 kem-33-14 sh kem-33/reproduce_opt_fo_hash_truncation.sh
run_target kem-33 kem-33-15 sh kem-33/reproduce_opt_salt_truncation.sh
run_target kex-01 kex-01-9 sh kex-01/reproduce_dkecca_oom_impersonation.sh
run_target kex-04 kex-04-10 sh kex-04/reproduce_transcript_nul_labels.sh
run_target kex-05 kex-05-17 sh kex-05/reproduce_prf_derive_swap.sh
run_target hash-19 hash-19-10 sh hash-19/reproduce_mdp_domain_collision.sh
run_target hash-11 hash-11-8 sh hash-11/reproduce_msg_bits_wrap_underflow.sh
run_target kem-01 kem-01-8 sh kem-01/reproduce_poly_tomsg_boundary.sh
run_target kem-01 kem-01-9 sh kem-01/reproduce_gen_a_refill_drop.sh
run_target kem-31 kem-31-11 sh kem-31/reproduce_keygen_gmp_leak.sh
run_target kem-31 kem-31-12 sh kem-31/reproduce_dec_sqrt_mod_2e_leak.sh
run_target sign-25 sign-25-13 sh sign-25/reproduce_hash_to_challenge_oom.sh
run_target sign-05 sign-05-16 sh sign-05/reproduce_sm4_norm_global_race.sh
run_target sign-05 sign-05-17 sh sign-05/reproduce_h1_batch_scratch_race.sh
run_target sign-06 sign-06-13 sh sign-06/reproduce_fill_squeeze_oob_keygen.sh
run_target kem-40 kem-40-11 sh kem-40/reproduce_keygen_mod_inv_sigfpe.sh
run_target sign-13 "sign-13-5 opt" sh sign-13/reproduce_opt_reduce_clmul_branches.sh
run_target sign-14 sign-14-13 sh sign-14/reproduce_ref_aes_sbox_leak.sh
run_target sign-02 sign-02-9 sh sign-02/reproduce_avx2_reject_sample_leak.sh
run_target kem-16 kem-16-6 sh kem-16/reproduce_opt_parsing_branch_leak.sh

# 2026-12-28: NICCS forums and GitHub issues #476-#529
run_target hash-01 hash-01-3 sh hash-01/reproduce_ref_digest_len_rounds.sh
run_target kex-01 "kex-01-3 pkb" sh kex-01/reproduce_short_pkb_oob_read.sh
run_target kex-02 "kex-02-7 pkb" sh kex-02/reproduce_short_pkb_oob_read.sh
run_target kex-08 kex-08-11 sh kex-08/reproduce_ignored_lengths.sh
run_target hash-02 hash-02-9 sh hash-02/reproduce_reserve_bits_wrap.sh
run_target hash-18 hash-18-8 sh hash-18/reproduce_sec55_domain_constant.sh
run_target hash-19 hash-19-11 python3 -B hash-19/reproduce_sbox_parallel_spec.py
run_target hash-20 hash-20-8 python3 -B hash-20/reproduce_sbox_anf_y2.py
run_target hash-30 hash-30-5 sh hash-30/reproduce_zc1536_inverse_degree.sh
run_target hash-31 hash-31-6 sh hash-31/reproduce_zc1536_inverse_degree.sh
run_target hash-32 hash-32-5 sh hash-32/reproduce_zc1536_inverse_degree.sh
run_target kem-04 kem-04-11 sh kem-04/reproduce_support_sampler_bias.sh
run_target kem-18 kem-18-11 sh kem-18/reproduce_sample_vector_endian.sh
run_target kem-18 kem-18-12 sh kem-18/reproduce_sample_matrix_flat_slices.sh
run_target kem-29 kem-29-5 sh kem-29/reproduce_explicit_reject_return.sh
run_target kem-17 kem-17-13 sh kem-17/reproduce_encode_matrix_timing.sh
run_target kem-36 kem-36-13 sh kem-36/reproduce_sample_secret_indexing.sh
run_target kem-12 kem-12-9 sh kem-12/reproduce_ctl3329_decrypt_branches.sh
run_target kem-31 kem-31-13 sh kem-31/reproduce_dec_nongmp_branches.sh
run_target kem-32 kem-32-11 sh kem-32/reproduce_dec_goppa_table_leaks.sh
run_target kem-38 kem-38-12 sh kem-38/reproduce_dec_reject_sk_leak.sh
run_target kem-38 kem-38-13 sh kem-38/reproduce_gf_inv_table_leak.sh
run_target kem-39 "kem-39-7 mod8" sh kem-39/reproduce_bch_mod8_table_leak.sh
run_target kem-40 kem-40-12 sh kem-40/reproduce_clang_blindmessage_branch.sh
run_target kem-33 kem-33-16 sh kem-33/reproduce_clang_rs_decode_branches.sh
run_target sign-28 "sign-28-6 keygen" sh sign-28/reproduce_keygen_combinadic_branches.sh
run_target sign-28 sign-28-12 sh sign-28/reproduce_ref_rank_table_race.sh
run_target sign-32 sign-32-9 sh sign-32/reproduce_gauss_heap_leaks.sh
run_target sign-32 sign-32-10 sh sign-32/reproduce_dp_perm_sidechannel.sh
run_target sign-33 sign-33-14 sh sign-33/reproduce_opt_gf256_table_leak.sh
run_target sign-01 sign-01-17 sh sign-01/reproduce_avx2_emulate_norm_branch.sh
run_target sign-01 sign-01-18 sh sign-01/reproduce_keygen_eta_table_branch.sh
run_target sign-07 sign-07-15 sh sign-07/reproduce_clang_multiplypoly_branch.sh
run_target sign-15 sign-15-22 sh sign-15/reproduce_sign_ct0_challenge_leak.sh
run_target sign-22 sign-22-14 sh sign-22/reproduce_keygen_solver_sidechannel.sh
run_target sign-22 sign-22-15 sh sign-22/reproduce_sign_creduce_zpntt_branches.sh
run_target sign-34 sign-34-11 sh sign-34/reproduce_ref_ntt_norm_branches.sh
run_target sign-34 sign-34-12 sh sign-34/reproduce_gcc_fpr_berexp_branches.sh
run_target sign-23 sign-23-10 sh sign-23/reproduce_nway_drbg_carry_branch.sh
run_target sign-25 sign-25-14 sh sign-25/reproduce_xdblmul3_memcmp_branch.sh
run_target sign-26 sign-26-14 sh sign-26/reproduce_gcc_fiat_sub_branch.sh
run_target sign-02 sign-02-10 sh sign-02/reproduce_avx2_keygen_s1_tables.sh
run_target kex-03 kex-03-30 sh kex-03/reproduce_zen_pke_qinv_sidechannel.sh

# 2026-12-29: NICCS forums (Galas, AFS-TrEDM, ZC-EDMC) and arXiv quantum-sponge audit (QILIN, Vedak)
run_target sign-12 sign-12-12 python3 -B sign-12/reproduce_bam_low_degree.py
run_target hash-01 hash-01-4 sh hash-01/reproduce_sbox_hull_midstate.sh
run_target hash-01 hash-01-5 sh hash-01/reproduce_rebound_lbd_structure.sh
run_target hash-23 hash-23-3 python3 -B hash-23/reproduce_quantum_sponge_proof_gap.py
run_target hash-27 hash-27-5 python3 -B hash-27/reproduce_quantum_sponge_proof_gap.py
run_target hash-32 hash-32-6 sh hash-32/reproduce_edmc_midpoint_zerosum.sh
run_target hash-32 hash-32-7 python3 -B hash-32/reproduce_edmc_freestart_cf_collision.py

# 2026-12-30 batch 2: GitHub issues #530, #539-#546
run_target kem-38 kem-38-14 sh kem-38/reproduce_rs_row_max_oob_crash.sh
run_target kem-19 kem-19-13 sh kem-19/reproduce_t2_onesided_dfr.sh
run_target kex-02 kex-02-10 python3 -B kex-02/reproduce_composite_dfr_table1.py
run_target kem-31 kem-31-14 sh kem-31/reproduce_split_assert_ratio_oracle.sh
run_target sign-34 sign-34-13 sh sign-34/reproduce_table4_cs_norm_budget.sh
run_target kem-08 kem-08-6 sh kem-08/reproduce_bw32_xi_labeling.sh
run_target kem-29 kem-29-6 python3 -B kem-29/reproduce_qrom_proof_gaps.py
run_target hash-18 hash-18-9 python3 -B hash-18/reproduce_active_sbox_proof_gap.py
run_target hash-19 hash-19-12 python3 -B hash-19/reproduce_active_sbox_proof_gap.py

# 2026-12-31: Freeman Slaughter submission, PKC Forum (NIIKE), and GitHub issues #548-#580
run_target kem-22 kem-22-5 sh kem-22/reproduce_mithril256_linear_failure_lead.sh
run_target kem-22 kem-22-6 python3 -B kem-22/reproduce_wrapped_y2_variance.py
run_target kex-07 kex-07-11 sh kex-07/reproduce_nevaker3_reaction_recovery_lead.sh
run_target kem-13 kem-13-8 sh kem-13/reproduce_dkem512_octuple_pinning_lead.sh
run_target kex-08 kex-08-12 sh kex-08/reproduce_alg4_alg5_decrement_clamp.sh
run_target hash-03 hash-03-3 sh hash-03/reproduce_sbox24_ddt_max_bound.sh
run_target kem-21 kem-21-8 python3 -B kem-21/reproduce_biased_e8_dfr_coupling.py
run_target kem-27 kem-27-5 python3 -B kem-27/reproduce_foac_qrom_thm33_gap.py
run_target kem-31 kem-31-15 sh kem-31/reproduce_kem_dec_implicit_reject_rc.sh
run_target sign-22 sign-22-16 python3 -B sign-22/reproduce_thm42_lossy_pigeonhole.py
run_target sign-19 sign-19-14 python3 -B sign-19/reproduce_sec7_itsr_leaf_union_gap.py
run_target sign-07 sign-07-16 python3 -B sign-07/reproduce_thm32_amgm_reversal.py
run_target sign-34 sign-34-14 sh sign-34/reproduce_clang_fpr_clamp01_branch.sh
run_target kem-03 kem-03-8 sh kem-03/reproduce_clang_ct_select_cmov.sh
run_target kem-03 kem-03-9 sh kem-03/reproduce_enc_calloc_fail_open.sh
run_target kem-03 kem-03-10 python3 -B kem-03/reproduce_lemma31_32_cca_qrom_gap.py
run_target kem-07 kem-07-8 sh kem-07/reproduce_clang_rbc_ur_mul_branch.sh
run_target kex-05 kex-05-18 sh kex-05/reproduce_gcc_o3_ntt_ref_branch.sh
run_target kex-05 kex-05-19 sh kex-05/reproduce_clang_shuttle_approx_log_branch.sh
run_target kex-05 kex-05-20 python3 -B kex-05/reproduce_lemma48_thm410_cpaf_gap.py
run_target kex-05 kex-05-21 python3 -B kex-05/reproduce_lemma47_rigidity_dfr_gap.py
run_target kem-16 kem-16-7 python3 -B kem-16/reproduce_thm8_3qcsd_reduction_gap.py
run_target kem-04 kem-04-12 python3 -B kem-04/reproduce_lemma31_32_cca_qrom_gap.py
run_target kem-04 kem-04-13 sh kem-04/reproduce_rank_calloc_fail_open.sh
run_target sign-24 sign-24-11 python3 -B sign-24/reproduce_lemma42_deep_soundness_gap.py
run_target kem-36 kem-36-14 sh kem-36/reproduce_decode_calloc_fail_open.sh
run_target sign-05 sign-05-18 sh sign-05/reproduce_ndebug_malloc_oom_sign.sh
run_target hash-21 hash-21-7 python3 -B hash-21/reproduce_sec54_qrom_lifting_gap.py
run_target hash-01 hash-01-6 python3 -B hash-01/reproduce_appe14_dual_qrpm_gap.py
run_target kem-06 kem-06-12 sh kem-06/reproduce_clang_rbc_ur_mul_branch.sh
run_target kem-10 kem-10-10 sh kem-10/reproduce_clang_rbc_ur_mul_branch.sh
run_target kem-12 kem-12-10 sh kem-12/reproduce_clang_fo_select_sidechannel.sh
run_target sign-01 sign-01-19 sh sign-01/reproduce_make_hint_rejected_branch.sh

# 2027-01-01: GitHub issues #581-#641
run_target kem-01 kem-01-10 sh kem-01/reproduce_kdf_init_oom_fail_open.sh
run_target kem-03 kem-03-11 sh kem-03/reproduce_rbc_elt_mul_reduce_branch.sh
run_target kem-03 kem-03-12 sh kem-03/reproduce_support_comb_sampler_sidechannel.sh
run_target kem-04 kem-04-14 sh kem-04/reproduce_rbc_elt_reduce_mul_branch.sh
run_target kem-04 kem-04-15 sh kem-04/reproduce_rbc_vec_get_rank_sidechannel.sh
run_target kem-07 kem-07-9 sh kem-07/reproduce_dec_support_sampler_timing.sh
run_target kem-12 kem-12-11 python3 -B kem-12/reproduce_sec61_qrom_explicit_reject_gap.py
run_target kem-13 kem-13-9 sh kem-13/reproduce_enc_derand_xof_oom.sh
run_target kem-16 kem-16-8 sh kem-16/reproduce_dec_support_regen_timing.sh
run_target kem-16 kem-16-9 sh kem-16/reproduce_clang_rs_locator_branch.sh
run_target kem-17 kem-17-5 sh kem-17/reproduce_msg_matrix_mul_branch.sh
run_target kem-17 kem-17-14 sh kem-17/reproduce_clang_rs_zpoly_errval_branch.sh
run_target kem-19 kem-19-14 sh kem-19/reproduce_poly_encode_msg_branch.sh
run_target kem-19 kem-19-15 sh kem-19/reproduce_poly_decode_msg_crt_branch.sh
run_target kem-19 kem-19-16 sh kem-19/reproduce_poly_pack_q_split_branch.sh
run_target kem-21 kem-21-9 sh kem-21/reproduce_ds_xof_malloc_oom_drop_label.sh
run_target kem-21 kem-21-10 sh kem-21/reproduce_cbd2_lut_secret_index.sh
run_target kem-23 kem-23-8 sh kem-23/reproduce_clang_rs_zpoly_errval_branch.sh
run_target kem-23 kem-23-9 sh kem-23/reproduce_dec_support_regen_sidechannel.sh
run_target kem-23 kem-23-10 sh kem-23/reproduce_rm_find_peaks_erasure_branch.sh
run_target kem-28 kem-28-8 python3 -B kem-28/reproduce_oaep_dagger_qrom_thm15_16_gap.py
run_target kem-31 kem-31-16 sh kem-31/reproduce_decrypt_gmp_invmod_sidechannel.sh
run_target kem-33 kem-33-17 sh kem-33/reproduce_clang_ref_vect_select_cmov.sh
run_target kem-33 kem-33-18 python3 -B kem-33/reproduce_thm3_kem_i_qrom_tightness_claim.py
run_target kem-38 kem-38-15 sh kem-38/reproduce_keygen_dperm_gauss_sidechannel.sh
run_target kem-38 kem-38-16 sh kem-38/reproduce_dec_rs_list_decode_sidechannel.sh
run_target kem-40 kem-40-13 sh kem-40/reproduce_keygen_mod_inv_idiv_branch.sh
run_target kem-41 kem-41-14 sh kem-41/reproduce_wrapper_hash_xof_oom.sh
run_target kex-03 kex-03-31 sh kex-03/reproduce_keygen_pseudohash_oom.sh
run_target kex-03 kex-03-32 sh kex-03/reproduce_twokem_xof_enc_oom.sh
run_target kex-05 kex-05-22 sh kex-05/reproduce_iccs_xof_oom_unchecked.sh
run_target sign-02 sign-02-11 sh sign-02/reproduce_gcc_unpack_bits_signext_branch.sh
run_target sign-07 sign-07-17 sh sign-07/reproduce_samplesign_cdt_checknorm_sidechannel.sh
run_target sign-07 sign-07-18 sh sign-07/reproduce_sampling_rng_oom_forgery_keyrec.sh
run_target sign-11 sign-11-13 sh sign-11/reproduce_pors_build_tree_oom_forgery.sh
run_target sign-11 sign-11-14 sh sign-11/reproduce_ref_wots_pk_stack_uninit.sh
run_target sign-22 sign-22-17 sh sign-22/reproduce_sample_z_explut_sidechannel.sh
run_target sign-22 sign-22-18 sh sign-22/reproduce_zp_fwd_div_sign_branch.sh
run_target sign-27 sign-27-16 python3 -B sign-27/reproduce_system_rng_double_clear.py
run_target sign-28 sign-28-13 sh sign-28/reproduce_ref_field_uhash_table_branch.sh
run_target sign-28 sign-28-14 sh sign-28/reproduce_ref_quicksilver_witness_branch.sh
run_target sign-29 sign-29-15 sh sign-29/reproduce_keygen_rng_oom_fixed_key.sh
run_target sign-30 sign-30-7 sh sign-30/reproduce_rref_inv_matrix_sidechannel.sh
run_target sign-32 sign-32-11 sh sign-32/reproduce_gauss_jordan_sidechannel.sh

echo
if [ "$fail" -eq 0 ] && [ "$skipped" -eq 0 ]; then
    echo "all reproducers behaved as reported"
else
    echo "$fail reproducer(s) did NOT behave as reported ($skipped skipped)"
fi
exit $((fail > 0 || skipped > 0))
