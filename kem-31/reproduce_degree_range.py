#!/usr/bin/env python3
"""kem-31-8: QIMEN-PIKE key generation samples q from a quarter of the specified range.

Algorithms 7 and 16 of the specification draw q from {0, ..., 2^(a-2) - 1}.
The three key-generation paths in the code draw q from [0, 2^a/16]. The script
checks both texts, then generates keys with the submitted library at each
level that has been built (make -C kem-31) and reads q from the first field of
each secret key (sk_encode writes q first, little-endian, in (a+5)/8 bytes).
Under the specified range, all N keys of a level fall below 2^(a-4) with
probability about 4^-N; under the code's range they always do.
"""
import ctypes
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
REF = 'kem-31/Implementations/Implementations/src'
OPT = 'kem-31/Implementations/Optimized_Implementation/src'
PATHS = [f'{REF}/pike/ref/pikex_compressed/pike_compressed.c',
         f'{OPT}/pike/ref/pikex_compressed/pike_compressed.c',
         f'{REF}/pike/ref/pikex/pike.c']
LINES = ['ibz_div_2exp(&A, &TORSION_PLUS_2POWER, 2);',
         'ibz_div_2exp(&q_bound, &TORSION_PLUS_2POWER, 4);',
         'ibz_rand_interval(&q, &ibz_const_zero, &q_bound);']
KEYS = {1: 32, 2: 24, 3: 16}


def bad(msg):
    print(f'NOT CONFIRMED kem-31-8: {msg}')
    sys.exit(1)


def read(path):
    return open(os.path.join(ROOT, path), encoding='utf-8', errors='replace').read().replace('\r', '')


def main():
    if shutil.which('pdftotext') is None:
        print('SKIP kem-31-8: pdftotext unavailable')
        return 77
    spec = subprocess.run(['pdftotext', '-layout', os.path.join(ROOT, 'kem-31/kem-31-spec.pdf'), '-'],
                          capture_output=True, text=True, check=True).stdout
    algs = [m.group(1) for m in re.finditer(r'Algorithm (\d+) QIMEN-PIKE\.\w*CoreKeyGenIso', spec)]
    draws = spec.count('q ← {0, . . . , 2a−2 − 1}')
    if algs != ['7', '16'] or draws != 2:
        bad(f'specification text differs (algorithms {algs}, draws {draws})')
    print('specification: Algorithms 7 and 16 draw q from {0, ..., 2^(a-2) - 1}')
    for p in PATHS:
        src = [l.strip() for l in read(p).splitlines()]
        for l in LINES:
            if l not in src:
                bad(f'{p} lacks `{l}`')
    print('source: A = 2^a/4, but q is drawn from [0, 2^a/16] in all three key-generation paths')

    ran = 0
    for level, n in KEYS.items():
        a = int(re.search(r'#define POWER_OF_2 (\d+)', read(f'{REF}/precomp/ref/NGCC_{level}/include/ec_params.h')).group(1))
        lib_path = os.path.join(ROOT, f'kem-31/lib/libNGCC-{level}.so')
        if not os.path.exists(lib_path):
            print(f'SKIP kem-31-8 NGCC-{level}: build it with make -C kem-31')
            continue
        lib = ctypes.CDLL(lib_path)
        u8, ull = ctypes.c_ubyte, ctypes.c_ulonglong
        for f in ('pk', 'sk'):
            getattr(lib, f'kem_get_{f}_len_bytes').restype = ull
        npk, nsk = lib.kem_get_pk_len_bytes(), lib.kem_get_sk_len_bytes()
        lib.ngcc_seed.argtypes = [ctypes.POINTER(u8), ull]
        seed = hashlib.sha512(b'kem-31-8 degree range %d' % level).digest()
        if lib.ngcc_seed((u8 * 64)(*seed), 64) != 0:
            bad('ngcc_seed failed')
        qs = []
        for _ in range(n):
            pk, sk, pl, sl = (u8 * npk)(), (u8 * nsk)(), ull(npk), ull(nsk)
            if lib.kem_keygen(pk, ctypes.byref(pl), sk, ctypes.byref(sl)) != 0:
                bad('kem_keygen failed')
            qs.append(int.from_bytes(bytes(sk)[:(a + 5) // 8], 'little'))
        if not all(q & 1 for q in qs):
            bad(f'NGCC-{level}: an even q, so the first secret-key field is not q')
        top = max(q.bit_length() for q in qs)
        ok = all(q < 1 << (a - 4) for q in qs)
        print(f'ATTACK kem-31-8 NGCC-{level} {"CONFIRMED" if ok else "NOT-CONFIRMED"}: a = {a}; '
              f'{n} keys, every q odd and below 2^{a - 4} (largest {top} bits); the specified range allows '
              f'q up to 2^{a - 2} and would put all {n} below 2^{a - 4} with probability about 2^-{2 * n}')
        if not ok:
            return 1
        ran += 1
    return 0 if ran else 77


if __name__ == '__main__':
    sys.exit(main())
