#!/bin/sh
# hash-02-3 / hash-02-4 (AXIS-768 scope extension): message bits absorbed in the last 33 beats are
# not read by any beat in that window, so the state after the window is F(s) ^ L*m with a fixed,
# state-independent matrix L of rank k (49 or 50 bits at AXIS-768, 33 at AXIS-1024, 66 at
# AXIS-512). Placing the window at the junction of hash-02-3's meet-in-the-middle matches on
# 1536 - k bits: 2^743.0-2^743.5 per side at AXIS-768 (claim 768), 2^751.5 at AXIS-1024.
# The script checks the cited tap and read positions, builds the submitted reference axis_core.c
# into a temporary directory and runs reproduce_message_window.c: the window test against the
# submitted axis_step (K = 34 control), the rank, and the AXIS-768 digest-start control used by
# the preimage route (99 bits). It then runs the sequential digest-bit solver of
# preimage_alignment/e3_output_alignment.py at AXIS-768 (196-199 bits fixed in three trials).
# It does not run either 2^743 search or the 2^569-2^572 digest-state search. About 4 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-02-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }
src=hash-02/AXIS/Implementations/Reference_Implementation/AXIS-768
drv=$here/reproduce_message_window.c
[ -f "$drv" ] || drv=$(pwd)/hash-02/reproduce_message_window.c
[ -f "$drv" ] || { echo "SKIP $id: reproduce_message_window.c missing"; exit 77; }
e3=$here/preimage_alignment/e3_output_alignment.py
[ -f "$e3" ] || e3=$(pwd)/hash-02/preimage_alignment/e3_output_alignment.py
[ -f "$e3" ] || { echo "SKIP $id: e3_output_alignment.py missing"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
for v in 512 768 1024; do
    cmp -s "$src/axis_core.c" "hash-02/AXIS/Implementations/Reference_Implementation/AXIS-$v/axis_core.c" ||
        bad "axis_core.c of AXIS-$v differs from AXIS-768"
done
for l in '#define AXIS_UPL_0 66U' '#define AXIS_UPL_5 188U' '#define AXIS_EXL_2 32U' '#define AXIS_EXL_5 125U' '#define AXIS_EXL_6 11U'; do
    n=$(grep -nF "$l" "$src/def.h" | cut -d: -f1)
    [ -n "$n" ] || bad "def.h no longer contains '$l'"
    echo "def.h:$n: $l"
done
for l in 'axis_get_bit(ctx->regs[next5], config->exl[2]),' 'axis_shift_right_one(old_reg, ctx->regs[j]);' 'axis_step(ctx, high, low);'; do
    n=$(grep -nF "$l" "$src/axis_core.c" | cut -d: -f1 | paste -sd, -)
    [ -n "$n" ] || bad "axis_core.c no longer contains '$l'"
    echo "axis_core.c:$n: $l"
done
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
gcc -O2 -w -I"$src" "$drv" -o "$tmp/window" || bad "build failed"
"$tmp/window" 2000 > "$tmp/out"; rc=$?
cat "$tmp/out"
[ $rc = 0 ] || bad "window or digest-start check failed (status $rc)"
echo "ATTACK hash-02-3 AXIS-768 CONFIRMED: 33-beat state-independent message window of rank 49/50 lowers the invertible-state meet-in-the-middle to 2^743.0-2^743.5 per side (claim 768); AXIS-1024 2^751.5"
PYTHONDONTWRITEBYTECODE=1 python3 -B "$e3" 768 4 > "$tmp/e3"; rc=$?
cat "$tmp/e3"
[ $rc = 0 ] || bad "AXIS-768 sequential solver failed (status $rc)"
grep -q '^STRUCTURAL hash-02-4 CONFIRMED: 199 structurally available positions; 196–199 fixed' "$tmp/e3" ||
    bad "AXIS-768 sequential solver did not fix 196-199 digest bits"
echo "ATTACK hash-02-4 AXIS-768 PROBABLE: 99 digest bits set directly from the digest-start state and 196-199 by the sequential solver, leaving about 2^569-2^572 trials, then the windowed meet-in-the-middle at about 2^743 (claim 768); neither search is run"
exit 0
