"""reproduce_pt2noise_parity.py <sample.c> <out.c>

Writes a copy of the submitted NEV-AKE sample.c whose Pt2noise follows Fig. 6
(Section 4.1): the KDF output fills blocks s_0 .. s_{2k*eta-2} in order and the
parity s_{2k*eta-1} = M xor s_0 xor ... xor s_{2k*eta-2} goes in the last block.
The bit-to-coefficient layout is not touched (with the Section 6.1 storage
order it already is Fig. 6's). Exactly ten samplers must change."""
import re
import sys

src = open(sys.argv[1]).read()
src, n_kdf = re.subn(r'KDF\(buf \+ SEED_BYTES,', 'KDF(buf,', src)
pat = re.compile(r'buf\[i\] = msg\[i\];(\s*)for \(j = 1; j < (\d+); j\+\+\)(\s*)buf\[i\] \^= buf\[SEED_BYTES \* j \+ i\];')


def last(m):
    b = int(m.group(2))
    return ('buf[%d * SEED_BYTES + i] = msg[i];%sfor (j = 0; j < %d; j++)%sbuf[%d * SEED_BYTES + i] ^= buf[SEED_BYTES * j + i];'
            % (b - 1, m.group(1), b - 1, m.group(3), b - 1))


src, n_par = pat.subn(last, src)
if n_kdf != 10 or n_par != 10:
    sys.exit('expected 10 samplers, changed %d KDF calls and %d parity loops' % (n_kdf, n_par))
open(sys.argv[2], 'w').write(src)
