<!-- PDF page 1 -->

# OAEP-NTRU Algorithm Specifications (PKCKEM-197296-V2)

Shengli Liu 刘胜利, You Lyu 吕优, Shuai Han 韩帅, Bohang Chen 陈博航

Shanghai Jiao Tong University 上海交通大学

{slliu,vergil,dalen17,bohang0918}@sjtu.edu.cn

1 Overview 2

2 Written Specification 4

2.1 Preliminary 4

2.2 Algorithm Specification 5

2.2.1 Polynomial Encoding 9

2.2.2 NTT & InvNTT Implementations 13

2.3 Parameter Sets 15

3 Design Rationale 16

3.1 Hardness Assumptions 16

3.2 ATIF and SOTP 16

3.3 The OAEP<sup>†</sup> Transform 17

3.3.1 OAEP, OAEP+, Q-OAEP: common structure and its dilemma 18

3.3.2 Our OAEP<sup>†</sup>: new structure for flexible pre-image distribution 19

3.4 Decapsulation Failure Probability 21

3.5 Parameter Choices 22

4 Security Analysis 23

4.1 Properties of NTRU-based ATIF 23

4.2 Properties of SOTP 24

4.3 Security of OAEP<sup>†</sup> Transform 25

4.4 Expected Security 26

5 Performance Analysis 28

5.1 Efficiency Analysis of OAEP-NTRU 28

5.2 Performance of OAEP-NTRU Implementation 28

5.3 Performance Comparison with Other KEMs 29

<!-- PDF page 2 -->

6 Advantages and Limitations 30

6.1 Advantages 30

6.2 Comparison to OAEP, OAEP+ and Q-OAEP 31

6.3 Comparison to FO-based schemes 32

6.4 Limitations 33

A Security Proofs for OAEP<sup>†</sup> 38

A.1 Lemmas for Quantum Random Oracles 38

A.2 Proof of IND-CCA Security 40

A.3 Proofs of Additional Properties 47

## 1 Overview

OAEP-NTRU is a post-quantum Key Encapsulation Mechanism (KEM) based on a novel transform called OAEP<sup>†</sup>, a new post-quantum variant of the OAEP transform, and instantiated from the NTRU lattice problems. It is designed to be a strongly secure and highly efficient KEM, achieving strong security like ANO-CCA (anonymity), PR-CCA (ciphertext pseudo-randomness) and ROB-CCA (robustness) beyond the standard IND-CCA security in the quantum random oracle model (QROM), and supporting an efficient partial message recovery mode where the encapsulation algorithm can also encrypt a short message.

Below we highlight the key features of OAEP-NTRU and OAEP<sup>†</sup> transform.

**Novel OAEP<sup>†</sup> Transform beyond FO.** The most notable feature of OAEP-NTRU is that it is based on the new transform OAEP<sup>†</sup>. This is in contrast to many other existing KEM schemes, most of which rely on the Fujisaki-Okamoto (FO) transform [23], including the NIST PQC standardized algorithms ML-KEM/Kyber [8] and HQC [24], and the Korean PQC competition finalized algorithm NTRU+ [28].

We note that it is risky to rely on a single paradigm to build cryptographic schemes. Once some weaknesses were found in the paradigm, the security of all schemes based on that paradigm will be affected. It is vital to explore new paradigms in cryptography. From this perspective, the new OAEP<sup>†</sup> enriches the design paradigm for post-quantum KEM, and thus is of significant theoretical and practical importance.

As a new transform, OAEP<sup>†</sup> admits many instantiations. In this document, for better efficiency, we instantiate OAEP<sup>†</sup> from NTRU lattice problems under 128, 256, 512-bit security levels, yielding OAEP-NTRU-648, OAEP-NTRU-1296, OAEP-NTRU-2592, respectively. It is also possible to instantiate OAEP<sup>†</sup> from other lattice problems or isogenies.

**Advantages over FO Transform.** The new OAEP<sup>†</sup> transform and the NTRU-based instantiation OAEP-NTRU have several advantages over FO:

(1) **No Re-Encryption & Stronger Security than FO:** OAEP<sup>†</sup> is more side-channel secure than FO, since unlike FO, OAEP<sup>†</sup> does not need re-encryption check in the decapsulation algorithm, which avoids potential

<!-- PDF page 3 -->

side-channel attacks due to re-encryption and improves the decryption efficiency of OAEP-NTRU. See Subsect. 6.3 for more explanations.

Moreover, OAEP<sup>†</sup> achieves stronger security including ANO-CCA, PR-CCA and ROB-CCA simultaneously, while FO can hardly achieve ROB-CCA (robustness) as noted in [40] (cf. Table 7 in Subsect. 6.3).

(2) **Comparable Efficiency to FO & New Mode of Partial Message Recovery:** OAEP-NTRU has comparable efficiency to the FO-based KEM schemes like Kyber [8] and NTRU+ [28]. We refer to Table 5 in Subsect. 5.3 for a detailed comparison.

Moreover, OAEP-NTRU supports a more efficient partial message recovery mode, where the encapsulation algorithm can also encrypt a short message besides encapsulating a key, thus achieving more compact ciphertext. See Subsect. 6.1 for more explanations.

(3) **Lower Decapsulation Failure Probability:** OAEP-NTRU provides strong correctness guarantee. Our parameter analysis shows that the probability of generating a potentially bad key pair is at most \(2^{-159}\). For the remaining key pairs, decapsulation is perfectly correct: every honestly generated ciphertext can be decapsulated successfully. This is in contrast to many lattice-based KEMs obtained via the FO transform like Kyber [8] and NTRU+ [28], where the decryption-failure probability is averaged over both the randomness of key generation and the randomness used in encapsulation/encryption. Thus, OAEP-NTRU yields a more robust correctness guarantee.

**Advantages over other OAEP variants.** OAEP-NTRU and the OAEP<sup>†</sup> transform also achieve stronger security & better efficiency than the original OAEP [10] and its variants, like OAEP+ [35] and Q-OAEP [36].

More precisely, the OAEP<sup>†</sup> transform makes use of two novel building blocks, an Almost Trapdoor Injective Function (ATIF) and a Semi-Generalized One-Time Pad (SOTP). This is different from OAEP and OAEP+, which rely on trapdoor permutations over uniform distributions and are thus hard to instantiate post-quantumly, and is also unlike Q-OAEP which requires perfect injectivity of its trapdoor function and are thus hard to instantiate efficiently. We refer to Subsect. 6.2 for a detailed comparison to OAEP variants.

(1) **Stronger Security than other OAEP variants:** OAEP<sup>†</sup> achieves ANO-CCA, PR-CCA and ROB-CCA simultaneously. In particular, OAEP<sup>†</sup> is the first OAEP variant achieving anonymity and robustness in the QROM (cf. Table 6 in Subsect. 6.2).

Moreover, OAEP<sup>†</sup> has a tighter security with security decay only \(\epsilon^{1/2}\) from the property of ATIF, while Q-OAEP has security decay \(\epsilon^{1/8}\) (and OAEP and OAEP+ can hardly support post-quantum instantiations).

(2) **Better Efficiency than other OAEP variants:** OAEP-NTRU has better efficiency than other OAEP variants. This is because the new OAEP<sup>†</sup>

<!-- PDF page 4 -->

transform allows the building block ATIF to be over more flexible non-uniform pre-image distributions and have overwhelming injectivity with negligible error, making it particularly suited for lattice-based instantiations from NTRU, which use centered binomial distributions for efficiency.

**Roadmap.** The rest of this document is organized as follows.

- In Sect. 2: Written Specification, we specify the algorithms of OAEP-NTRU and present parameter sets targeting different bit-security levels.
- In Sect. 3: Design Rationale, we discuss the design rationale behind OAEP-NTRU, including the underlying hardness assumptions and the OAEP<sup>†</sup> transform instantiated in our construction. We also analyze the decapsulation failure probability and describe the criteria used for parameter selection.
- In Sect. 4: Security Analysis, we present the security theorems of OAEP-NTRU. These include the required IND-CCA security, as well as additional properties such as anonymity, ciphertext pseudorandomness, and robustness. The proofs of these theorems are provided in Appendix A.
- In Sect. 5: Performance Analysis, we experimentally evaluate the performance of OAEP-NTRU using both a reference implementation and an optimized implementation based on the AVX2 instruction set, and compare our performance results with implementations of ML-KEM/Kyber [8] and NTRU+ [28].
- In Sect. 6: Advantages and Limitations, we discuss the advantages and limitations of OAEP-NTRU. We also compare the OAEP<sup>†</sup> transform with existing variants of OAEP, and we compare OAEP-NTRU with widely deployed post-quantum KEMs, which are commonly constructed via the FO transform.

## 2 Written Specification

### 2.1 Preliminary

**Bytes and arrays.** Let \(\mathcal{B} = \{0, 1, \cdots, 255\}\) be the set of all possible bytes and \(\mathcal{I} = \{0, 1, \cdots, 65535\}\) be the set of all possible 16-bit integers. For an array \(b\) in \(\mathcal{B}^l\) or \(\mathcal{I}^l\) of length \(l\), we use the bracket notation \(b[i]\) to represent the \(i\)-th entry of \(b\). We further use bracket notation \(b[i : r]\) to represent a slice of the array with \(r - i + 1\) entries, from the \(i\)-th entry to the \(r\)-th entry.

**Bitwise Operations.** For two bytes (or integers of the same bit-length) \(a\) and \(b\), we denote \(\&\) for bit-wise 'and' operation, \(\mid\) for bit-wise 'or' operation, and \(\oplus\) for bit-wise 'xor' operation. We also denote \(<<\) and \(>>\) for arithmetic left shift and arithmetic right shift, respectively.

<!-- PDF page 5 -->

**Vectors and Polynomials.** We use bold lower-case letters to represent a vector over \(\mathbb{Z}_q\), like \(\mathbf{v} = (\mathbf{v}[0], \mathbf{v}[1], \ldots, \mathbf{v}[n-1]) \in \mathbb{Z}_q^n\). Here we use the bracket notation \(\mathbf{v}[i]\) to represent the \(i\)-th entry of \(\mathbf{v}\). We denote by \(\mathcal{R}\) the polynomial ring \(\mathbb{Z}_q[X]/(f(X))\), where \(f(X)\) is a \(n\)-degree cyclotomic polynomial and \(q\) is a prime integer. We use a vector \(\mathbf{g} = (\mathbf{g}[0], \mathbf{g}[1], \ldots, \mathbf{g}[n-1]) \in \mathbb{Z}_q^n\) to represent a polynomial \(\mathbf{g}[0] + \mathbf{g}[1]X + \ldots + \mathbf{g}[n-1]X^{n-1} \in \mathcal{R} = \mathbb{Z}_q[X]/(f(X))\), where \(\mathbf{g}[i]\) is the \(i\)-th coefficient of the polynomial. We let \(\mathsf{plen} = \lceil \log_2 q \rceil n/8\) denote the byte-length of a serialized polynomial. More details about the serialization are discussed in Subsect.2.2.1.

**Number Theoretic Transform (NTT).** The Number Theoretic Transform (NTT) is an analogue of the discrete Fourier transform (DFT) defined over a finite field. Let \(f(X) = \prod_{i=0}^{n/d-1} f_i(X)\) be the irreducible factorization of the cyclotomic polynomial \(f(X)\), where each \(f_i(X)\) has degree \(d\). The equality of the degrees follows from a standard property of the cyclotomic polynomial. The NTT defines the following isomorphism:

\[
\mathcal{R} = \mathbb{Z}_q[X]/(f(X)) \;\to\; \mathbb{Z}_q[X]/(f_0(X)) \times \mathbb{Z}_q[X]/(f_1(X)) \times \cdots \times \mathbb{Z}_q[X]/(f_{n/d-1}(X)),
\]

where \(\times\) is the direct product operation of rings, and for all \(i \in \{0, 1, \ldots, n/d-1\}\), \(\mathbb{Z}_q[X]/(f_i(X))\) is a finite field. We use bold lower-case letters with hat to represent the image of a polynomial under the NTT, like \(\hat{\mathbf{g}} = \mathsf{NTT}(\mathbf{g})\). We use \(\odot\) to represent the product operation in the direct product ring \(\mathbb{Z}_q[X]/(f_0(X)) \times \cdots \times \mathbb{Z}_q[X]/(f_{n/d-1}(X))\). We use \(\mathsf{InvNTT}\) to represent the inverse NTT operation, like \(\mathsf{InvNTT}(\hat{\mathbf{g}}) = \mathbf{g}\). We also view \(\hat{\mathbf{g}}\) as a vector in \(\mathbb{Z}_q^n\), where the \((id+j)\)-th entry is the \(j\)-th coefficient of the polynomial in the \(i\)-th field of the direct-product ring, for all \(i \in \{0, 1, \ldots, n/d-1\}\) and \(j \in \{0, 1, \ldots, d-1\}\).

**Centered Binomial Distribution (CBD).** Let \(\mathsf{CBD}_1^n\) be a distribution over \(\{-1, 0, 1\}^n\), where each element has independently identical distribution that takes 0 with probability 1/2, takes 1 with probability 1/4 and takes \(-1\) with probability 1/4.

**Hash functions.** The hash functions in our scheme are instantiated with either a hash function with a fixed output length of 32 bytes (denoted by \(\mathsf{HASH}(m)\), where \(m\) is the input), or an eXtensible Output Function (XOF) (denoted by \(\mathsf{XOF}(m, l)\), where \(m\) is the input and \(l\) is the output length in bytes) .

**Collision Entropy.** For a distribution \(\psi\), we define its collision entropy as \(-\log_2 \Pr[x = x' : x, x' \leftarrow \psi]\).

### 2.2 Algorithm Specification

We specify the algorithms of OAEP-NTRU as follows.

<!-- PDF page 6 -->

- **Main algorithms.** Algs. 1 to 3 show OAEP-NTRU's key generation algorithm \((pk, sk) \leftarrow \mathsf{KeyGen}\), encapsulation algorithm \((ct, k) \leftarrow \mathsf{Encap}(pk)\), and decapsulation algorithm \(k'/\bot \leftarrow \mathsf{Decap}(sk, ct)\), respectively.
- **Sub-algorithms.** Algs. 4 to 10 and Subsubsects. 2.2.1, 2.2.2 show the sub-algorithms used in KeyGen, Encap, Decap. More precisely, Alg. 4: SOTPEncode and Alg. 5: SOTPDecodeCheck specify the encoding and decoding algorithms of the building block SOTP (Semi-Generalized One-Time Pad), Alg. 6: \(\mathsf{CBD}_1\) is used to sample centered binomial distribution (CBD), Alg. 7: BytesToBits is used to convert bytes to bits, Alg. 8: pkDigest is used to compress public keys as digests, and Alg. 9: G and Alg. 10: H are the hash functions.

  Besides, in Subsubsect. 2.2.1, we specify the sub-algorithms EncodePoly and DecodePoly in more detail, which are used to convert between polynomials and bytearrays, and in Subsubsect. 2.2.2, we show the sub-algorithms NTT and InvNTT in more detail.

**Algorithm 1** KeyGen

**Ensure:** Public key \(pk\), secret key \(sk\). \
1: **repeat** \
2: &emsp;\(f' \xleftarrow{\$} \mathcal{B}^{n/4}\) \
3: &emsp;\(\mathbf{f}' := \mathsf{CBD}_1(f')\) \
4: &emsp;\(\mathbf{f} := 3 \cdot \mathbf{f}' + 1\) \
5: &emsp;\(\hat{\mathbf{f}} := \mathsf{NTT}(\mathbf{f})\) \
6: **until** \(\mathbf{f}\) is invertible in \(\mathcal{R}\) \
7: **repeat** \
8: &emsp;\(g' \xleftarrow{\$} \mathcal{B}^{n/4}\) \
9: &emsp;\(\mathbf{g}' := \mathsf{CBD}_1(g')\) \
10: &emsp;\(\mathbf{g} := 3 \cdot \mathbf{g}'\) \
11: &emsp;\(\hat{\mathbf{g}} := \mathsf{NTT}(\mathbf{g})\) \
12: **until** \(\mathbf{g}\) is invertible in \(\mathcal{R}\) \
13: \(\hat{\mathbf{h}} := \hat{\mathbf{g}} \odot \hat{f}^{-1}\) \
14: \(pk := \mathsf{EncodePoly}(\hat{\mathbf{h}})\) \
15: \(sk := \mathsf{EncodePoly}(\hat{\mathbf{f}}) \Vert \mathsf{EncodePoly}(\hat{\mathbf{h}}^{-1}) \Vert \mathsf{pkDigest}(pk)\) \
16: **return** \((pk, sk)\)

<!-- PDF page 7 -->

**Algorithm 2** Encap

**Require:** Public key \(pk\). \
**Ensure:** Ciphertext \(ct\), key \(k\). \
1: \(m := 0^{n/8} \in \mathcal{B}^{n/8}\) \
2: \(e' \xleftarrow{\$} \mathcal{B}^{n/4}\) \
3: \(\mathbf{e} := \mathsf{CBD}_1(e')\) \
4: \(\hat{\mathbf{h}} := \mathsf{DecodePoly}(pk)\) \
5: \(e := \mathsf{EncodePolyShort}(\mathbf{e})\) \
6: \(r := \mathsf{G}(e)\) \
7: \(\mathbf{s} := \mathsf{SOTPEncode}(m, r)\) \
8: \(s := \mathsf{EncodePolyShort}(\mathbf{s})\) \
9: \(\hat{\mathbf{s}} := \mathsf{NTT}(\mathbf{s})\) \
10: \(\hat{\mathbf{e}} := \mathsf{NTT}(\mathbf{e})\) \
11: \(\mathbf{c} := \hat{\mathbf{h}} \odot \hat{\mathbf{s}} - \hat{\mathbf{e}}\) \
12: \((\sigma, k) := H(\mathsf{pkDigest}(pk) \Vert s \Vert e)\) \
13: \(ct := \mathsf{EncodePoly}(\mathbf{c}) \Vert \sigma\) \
14: **return** \((ct, k)\)

**Algorithm 3** Decap

**Require:** Secret key \(sk\), ciphertext \(ct\). \
**Ensure:** Key \(k\). \
1: \(\hat{\mathbf{c}} := \mathsf{DecodePoly}(ct[0 : \mathsf{plen} - 1])\) \
2: \(\hat{\mathbf{f}} := \mathsf{DecodePoly}(sk[0 : \mathsf{plen} - 1])\) \
3: \(\hat{\mathbf{h}}_{\mathrm{inv}} := \mathsf{DecodePoly}(sk[\mathsf{plen} : 2 \cdot \mathsf{plen} - 1])\) \
4: \(\mathbf{e} := \mathsf{InvNTT}(\hat{\mathbf{c}} \odot \hat{\mathbf{f}}) \bmod 3\) \
5: \(\hat{\mathbf{e}} := \mathsf{NTT}(\mathbf{e})\) \
6: \(\hat{\mathbf{s}} := \hat{\mathbf{h}}_{\mathrm{inv}} \odot (\hat{\mathbf{c}} - \hat{\mathbf{e}})\) \
7: \(\mathbf{s} := \mathsf{InvNTT}(\hat{\mathbf{s}})\) \
8: **if** \(\mathbf{s} \notin \{-1, 0, 1\}^n\) **then** \
9: &emsp;**return** \(\bot\) \
10: **end if** \
11: \(d := sk[2 \cdot \mathsf{plen} : 2 \cdot \mathsf{plen} + \lambda/4 - 1]\) \
12: \(s := \mathsf{EncodePolyShort}(\mathbf{s})\) \
13: \(e := \mathsf{EncodePolyShort}(\mathbf{e})\) \
14: \((\sigma', k') := H(d \Vert s \Vert e)\) \
15: **if** \(\sigma' \neq \sigma\) or \(\mathsf{SOTPDecodeCheck}(\mathbf{s}, \mathsf{G}(e)) = \bot\) **then** \
16: &emsp;**return** \(\bot\) \
17: **else** \
18: &emsp;**return** \(k'\) \
19: **end if**

<!-- PDF page 8 -->

**Algorithm 4** SOTPEncode

**Require:** message \(m \in \mathcal{B}^{n/8}\), mask \(r \in \mathcal{B}^{n/4}\). \
**Ensure:** Short polynomial \(\mathbf{s} \in \{-1, 0, 1\}^n\). \
1: \(\mathsf{tmp} := (r[0 : n/8 - 1] \oplus m[0 : n/8 - 1]) \Vert r[n/8 : n/4 - 1]\) \
2: \(\mathbf{s} := \mathsf{CBD}_1^n(\mathsf{tmp})\) \
3: **return** \(\mathbf{s}\)

**Algorithm 5** SOTPDecodeCheck

**Require:** \(\mathbf{y} \in \mathbb{Z}^n\) and mask bytes \(r \in \mathcal{B}^{n/4}\). \
**Ensure:** Recovered bitstring \(m \in \{0, 1\}^n\) and validity bit \(\mathsf{fail}\). \
1: \(t := \mathsf{BytesToBits}(r)\) \
2: **for** \(i = 0\) to \(n - 1\) **do** \
3: &emsp;\(u[i] := \mathbf{y}[i] + t[i + n]\) \
4: **end for** \
5: **if** \(\mathbf{u} \notin \{0, 1\}^n\) **then** \
6: &emsp;**return** \(\bot\) \
7: **else** \
8: &emsp;**return** \(\top\) \
9: **end if**

**Algorithm 6** \(\mathsf{CBD}_1\)

**Require:** Randomness \(\mathsf{buf} \in \mathcal{B}^{n/4}\). \
**Ensure:** Short polynomial \(\mathbf{s} \in \{-1, 0, 1\}^n\). \
1: \(t := \mathsf{BytesToBits}(\mathsf{buf})\) \
2: **for** \(i = 0\) to \(n - 1\) **do** \
3: &emsp;\(\mathbf{s}[i] := (t[i] \& 1) - (t[i + n] \& 1)\) \
4: **end for** \
5: **return** \(\mathbf{s}\)

**Algorithm 7** BytesToBits

**Require:** Bytearray \(\mathsf{buf} \in \mathcal{B}^l\) \
**Ensure:** Bitarray \(b \in \{0, 1\}^{8l}\). \
1: **for** \(i = 0\) to \(l - 1\) **do** \
2: &emsp;\(t_0 := \mathsf{buf}[i]\) \
3: &emsp;**for** \(j = 0\) to \(7\) **do** \
4: &emsp;&emsp;\(b[8i + j] := t_0 \& 1\) \
5: &emsp;&emsp;\(t_0 := t_0 >> 1\) \
6: &emsp;**end for** \
7: **end for** \
8: **return** \(b\)

<!-- PDF page 9 -->

**Algorithm 8** pkDigest

**Require:** Bytearray \(\mathsf{data}\). \
**Ensure:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{\lambda/4}\). \
1: \(\mathsf{buf} := \mathsf{HASH}(\mathsf{0x00} \Vert \mathsf{data})\) \
2: **return** \(\mathsf{buf}\)

**Algorithm 9** G

**Require:** Bytearray \(\mathsf{data}\). \
**Ensure:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{n/4}\). \
1: \(\mathsf{buf} := \mathsf{XOF}(\mathsf{0x01} \Vert \mathsf{data}, n/4)\) \
2: **return** \(\mathsf{buf}\)

**Algorithm 10** H

**Require:** Bytearray \(\mathsf{data}\). \
**Ensure:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{\lambda/4+\lvert k \rvert}\). \
1: \(\mathsf{buf} := \mathsf{XOF}(\mathsf{0x05} \Vert \mathsf{data}, \lambda/4 + \lvert k \rvert)\) \
2: **return** \(\mathsf{buf}\)

#### 2.2.1 Polynomial Encoding

To encode polynomials to bytearrays, we need to specify the EncodePoly and DecodePoly procedures. They convert between a polynomial and a byte array of length plen, which depends on the selected parameter set. Our three different parameter sets correspond to polynomial coefficients of different bit lengths, resulting in different encoding procedures and different plen accross the parameter sets.

Below are the specifications of EncodePoly and DecodePoly procedures for different parameter sets. Alg. 11 and Alg. 12 are EncodePoly and DecodePoly for the scheme OAEP-NTRU-648. Alg. 13 and Alg. 14 are for the scheme OAEP-NTRU-1296 and OAEP-NTRU-2592.

<!-- PDF page 10 -->

**Algorithm 11** \(\mathsf{EncodePoly}_{13}\) for OAEP-NTRU-648

**Require:** Polynomial \(\mathbf{s} \in \mathbb{Z}_q^n\) \
**Ensure:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{13n/8}\). \
1: Prepare array \(t \in \mathcal{I}^8\) \
2: **for** \(i = 0\) to \(n/8 - 1\) **do** \
3: &emsp;**for** \(j = 0\) to \(7\) **do** \
4: &emsp;&emsp;\(t[j] := \mathbf{s}[8i + j]\) \
5: &emsp;&emsp;**if** \(t[j] < 0\) **then** \
6: &emsp;&emsp;&emsp;\(\mathrm{t[j] := t[j] + q}\) \
7: &emsp;&emsp;**end if** \
8: &emsp;**end for** \
9: &emsp;\(\mathsf{buf}[13i] := t[0]\) \
10: &emsp;\(\mathsf{buf}[13i + 1] := (t[0] >> 8) \mid (t[1] << 5)\) \
11: &emsp;\(\mathsf{buf}[13i + 2] := (t[1] >> 3)\) \
12: &emsp;\(\mathsf{buf}[13i + 3] := (t[1] >> 11) \mid (t[2] << 2)\) \
13: &emsp;\(\mathsf{buf}[13i + 4] := (t[2] >> 6) \mid (t[3] << 7)\) \
14: &emsp;\(\mathsf{buf}[13i + 5] := (t[3] >> 1)\) \
15: &emsp;\(\mathsf{buf}[13i + 6] := (t[3] >> 9) \mid (t[4] << 4)\) \
16: &emsp;\(\mathsf{buf}[13i + 7] := (t[4] >> 4)\) \
17: &emsp;\(\mathsf{buf}[13i + 8] := (t[4] >> 12) \mid (t[5] << 1)\) \
18: &emsp;\(\mathsf{buf}[13i + 9] := (t[5] >> 7) \mid (t[6] << 6)\) \
19: &emsp;\(\mathsf{buf}[13i + 10] := (t[6] >> 2)\) \
20: &emsp;\(\mathsf{buf}[13i + 11] := (t[6] >> 10) \mid (t[7] << 3)\) \
21: &emsp;\(\mathsf{buf}[13i + 12] := (t[7] >> 5)\) \
22: **end for** \
23: **return** \(\mathsf{buf}\)

<!-- PDF page 11 -->

**Algorithm 12** \(\mathsf{DecodePoly}_{13}\) for OAEP-NTRU-648

**Require:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{13n/8}\). \
**Ensure:** Polynomial \(\mathbf{s} \in \mathbb{Z}_q^n\). \
1: Prepare array \(t \in \mathcal{I}^{13}\) \
2: **for** \(i = 0\) **to** \(n/8 - 1\) **do** \
3: &emsp;**for** \(j = 0\) **to** \(12\) **do** \
4: &emsp;&emsp;\(t[j] := \mathsf{buf}[13i + j]\) \
5: &emsp;**end for** \
6: &emsp;\(\mathbf{s}[8i] := t[0] \mid ((t[1] \mathbin{\&} 0x1f) << 8)\) \
7: &emsp;\(\mathbf{s}[8i + 1] := (t[1] >> 5) \mid (t[2] << 3) \mid ((t[3] \mathbin{\&} 0x3) << 11)\) \
8: &emsp;\(\mathbf{s}[8i + 2] := (t[3] >> 2) \mid ((t[4] \mathbin{\&} 0x7f) << 6)\) \
9: &emsp;\(\mathbf{s}[8i + 3] := (t[4] >> 7) \mid (t[5] << 1) \mid ((t[6] \mathbin{\&} 0xf) << 9)\) \
10: &emsp;\(\mathbf{s}[8i + 4] := (t[6] >> 4) \mid (t[7] << 4) \mid ((t[8] \mathbin{\&} 0x1) << 12)\) \
11: &emsp;\(\mathbf{s}[8i + 5] := (t[8] >> 1) \mid ((t[9] \mathbin{\&} 0x3f) << 7)\) \
12: &emsp;\(\mathbf{s}[8i + 6] := (t[9] >> 6) \mid (t[10] << 2) \mid ((t[11] \mathbin{\&} 0x7) << 10)\) \
13: &emsp;\(\mathbf{s}[8i + 7] := (t[11] >> 3) \mid (t[12] << 5)\) \
14: **end for** \
15: **return** \(\mathbf{s}\)

<!-- PDF page 12 -->

**Algorithm 13** \(\mathsf{EncodePoly}_{15}\) for OAEP-NTRU-1296/2592

**Require:** Polynomial \(\mathbf{s} \in \mathbb{Z}_q^n\). \
**Ensure:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{15n/8}\). \
1: Prepare array \(t \in \mathcal{I}^{8}\) \
2: **for** \(i = 0\) **to** \(n/8 - 1\) **do** \
3: &emsp;**for** \(j = 0\) **to** \(7\) **do** \
4: &emsp;&emsp;\(t[j] := \mathbf{s}[8i + j]\) \
5: &emsp;&emsp;**if** \(t[j] < 0\) **then** \
6: &emsp;&emsp;&emsp;\(t[j] := t[j] + q\) \
7: &emsp;&emsp;**end if** \
8: &emsp;**end for** \
9: &emsp;\(\mathsf{buf}[15i] := t[0]\) \
10: &emsp;\(\mathsf{buf}[15i + 1] := (t[0] >> 8) \mid (t[1] << 7)\) \
11: &emsp;\(\mathsf{buf}[15i + 2] := (t[1] >> 1)\) \
12: &emsp;\(\mathsf{buf}[15i + 3] := (t[1] >> 9) \mid (t[2] << 6)\) \
13: &emsp;\(\mathsf{buf}[15i + 4] := (t[2] >> 2)\) \
14: &emsp;\(\mathsf{buf}[15i + 5] := (t[2] >> 10) \mid (t[3] << 5)\) \
15: &emsp;\(\mathsf{buf}[15i + 6] := (t[3] >> 3)\) \
16: &emsp;\(\mathsf{buf}[15i + 7] := (t[3] >> 11) \mid (t[4] << 4)\) \
17: &emsp;\(\mathsf{buf}[15i + 8] := (t[4] >> 4)\) \
18: &emsp;\(\mathsf{buf}[15i + 9] := (t[4] >> 12) \mid (t[5] << 3)\) \
19: &emsp;\(\mathsf{buf}[15i + 10] := (t[5] >> 5)\) \
20: &emsp;\(\mathsf{buf}[15i + 11] := (t[5] >> 13) \mid (t[6] << 2)\) \
21: &emsp;\(\mathsf{buf}[15i + 12] := (t[6] >> 6)\) \
22: &emsp;\(\mathsf{buf}[15i + 13] := (t[6] >> 14) \mid (t[7] << 1)\) \
23: &emsp;\(\mathsf{buf}[15i + 14] := (t[7] >> 7)\) \
24: **end for** \
25: **return** \(\mathsf{buf}\)

<!-- PDF page 13 -->

**Algorithm 14** \(\mathsf{DecodePoly}_{15}\) for OAEP-NTRU-1296/2592

**Require:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{15n/8}\). \
**Ensure:** Polynomial \(\mathbf{s} \in \mathbb{Z}_q^n\). \
1: Prepare array \(t \in \mathcal{I}^{15}\) \
2: **for** \(i = 0\) **to** \(n/8 - 1\) **do** \
3: &emsp;**for** \(j = 0\) **to** \(14\) **do** \
4: &emsp;&emsp;\(t[j] := \mathsf{buf}[15i + j]\) \
5: &emsp;**end for** \
6: &emsp;\(\mathbf{s}[8i] := t[0] \mid ((t[1] \mathbin{\&} 0x7f) << 8)\) \
7: &emsp;\(\mathbf{s}[8i + 1] := (t[1] >> 7) \mid (t[2] << 1) \mid ((t[3] \mathbin{\&} 0x3f) << 9)\) \
8: &emsp;\(\mathbf{s}[8i + 2] := (t[3] >> 6) \mid (t[4] << 2) \mid ((t[5] \mathbin{\&} 0x1f) << 10)\) \
9: &emsp;\(\mathbf{s}[8i + 3] := (t[5] >> 5) \mid (t[6] << 3) \mid ((t[7] \mathbin{\&} 0xf) << 11)\) \
10: &emsp;\(\mathbf{s}[8i + 4] := (t[7] >> 4) \mid (t[8] << 4) \mid ((t[9] \mathbin{\&} 0x7) << 12)\) \
11: &emsp;\(\mathbf{s}[8i + 5] := (t[9] >> 3) \mid (t[10] << 5) \mid ((t[11] \mathbin{\&} 0x3) << 13)\) \
12: &emsp;\(\mathbf{s}[8i + 6] := (t[11] >> 2) \mid (t[12] << 6) \mid ((t[13] \mathbin{\&} 0x1) << 14)\) \
13: &emsp;\(\mathbf{s}[8i + 7] := (t[13] >> 1) \mid (t[14] << 7)\) \
14: **end for** \
15: **return** \(\mathbf{s}\)

We also use the encoding of short polynomials (i.e., polynomials with coefficients in \(\{-1, 0, 1\}\)). The procedure is provided below.

**Algorithm 15** \(\mathsf{EncodePolyShort}\)

**Require:** Short Polynomial \(\mathbf{s} \in \{-1, 0, 1\}^n\) \
**Ensure:** Bytearray \(\mathsf{buf} \in \mathcal{B}^{n/8}\). \
1: **for** \(i = 0\) **to** \(n/4 - 1\) **do** \
2: &emsp;\(\mathsf{buf}[i] := 0\) \
3: &emsp;**for** \(j = 0\) **to** \(3\) **do** \
4: &emsp;&emsp;\(\mathsf{buf}[i] := \mathsf{buf}[i] + ((\mathbf{s}[4i + j] + 1) << (2 * j))\) \
5: &emsp;**end for** \
6: **end for** \
7: **return** \(\mathsf{buf}\)

### 2.2.2 NTT & InvNTT Implementations

We choose the ring \(\mathcal{R} = \mathbb{Z}_q/(f(X))\) with \(f(X) = X^n - X^{n/2} + 1\). For \(n = 2^i 3^j\) where \(i, j > 0\), \(f(X)\) is the \(3n\)-th cyclotomic polynomial. With the strategy established by Lyubashevsky and Seiler in [31], we can construct fast implementation of NTT over such ring. Same strategy is also used in the parameter choice and NTT implementation of NTRU+[28]. Below we state the procedure of the NTT algorithm.

Let \(\zeta_6\) be a primitive 6-th root in \(\mathbb{Z}_q\). The fast implementation of such NTT consists of a combination of three types of layers, the initial radix-2 layers, the standard radix-3 layers and the standard radix-2 layers. Denote \(L_3\) the number

<!-- PDF page 14 -->

of standard radix-3 layers and \(L_2\) the number of standard radix-2 layers. The input polynomial \(\mathbf{p} \in \mathcal{R}\) to our algorithm goes through one initial Radix-2 Layer first, then \(L_3\) standard radix-3 layers, and finally \(L_2\) standard radix-2 layers. After that, the algorithm will output the decomposed polynomial

\[
\hat{\mathbf{p}} \in \mathbb{Z}_q[X]/(f_0(X)) \times \mathbb{Z}_q[X]/(f_1(X)) \times \cdots \times \mathbb{Z}_q[X]/(f_{n/d-1}(X)).
\]

The followings are detailed description of the layers.

**Initial Radix-2 Layer:** This layer computes the isomorphism

\[
\mathcal{R} = \mathbb{Z}_q/(X^n - X^{n/2} + 1) \cong \mathbb{Z}_q/(X^{n/2} - \zeta_6) \times \mathbb{Z}_q/(X^{n/2} - \zeta_6^5).
\]

Concretely, on input a polynomial \(\mathbf{p} \in \mathcal{R}\), the algorithm computes \(p_1 := p \bmod (X^n - \zeta_6)\) and \(p_2 := p \bmod (X^n - \zeta_6^5)\) and outputs

\[
(p_{11}, p_{12}) \in \mathbb{Z}_q/(X^n - \zeta_6) \times \mathbb{Z}_q/(X^n - \zeta_6^5).
\]

**Standard Radix-3 Layer:** The \(i\)-th such layer will have a tuple of \(2 \cdot 3^{i-1}\) polynomials as input (which is the output of the previous layer), in which the \(j\)-th polynomial \(p_i\) for \(j \in \{0, 1, \cdots, 2 \cdot 3^{i-1} - 1\}\) is in a quotient ring of the form \(\mathbb{Z}_q/(x^{3m} - \alpha_{ij}^3)\), where \(\alpha_{ij} \in \mathbb{Z}_q\) and \(m = \frac{n}{2 \cdot 3^i}\).

For the \(j\)-th polynomial, the layer computes the isomorphism

\[
\mathbb{Z}_q/(x^{3m} - \alpha_{ij}^3) \cong \prod_{k=0}^{2} \mathbb{Z}_q/(X^m - \alpha_{ij} \zeta_6^{2k}).
\]

Concretely, for each polynomial \(p_{ij}\), it computes

\[
p_{(i+1)(3j+k)} := p_{ij} \bmod (X^m - \alpha_{ij} \zeta_6^{2k}),
\]

for \(k \in \{0, 1, 2\}\) and outputs the tuple \((p_{(i+1)0}, p_{(i+1)1}, \cdots, p_{(i+1)(2 \cdot 3^i - 1)})\).

**Standard Radix-2 Layer:** The \(i\)-th such layer will have a tuple of \(2^i \cdot 3^{L_3}\) polynomials, as input (which is the output of the previous layer), in which the \(j\)-th polynomial \(p_i\) for \(j \in \{0, 1, \cdots, 2^i \cdot 3^{L_3} - 1\}\) is in a quotient ring of the form \(\mathbb{Z}_q/(x^{2m} - \alpha_{ij}^2)\), where \(\alpha_{ij} \in \mathbb{Z}_q\) and \(m = \frac{n}{2^{i+1} \cdot 3^{L_3}}\).

For the \(j\)-th polynomial, the layer computes the isomorphism

\[
\mathbb{Z}_q/(x^{2m} - \alpha_{ij}^2) \cong \mathbb{Z}_q/(X^m - \alpha_{ij}) \times \mathbb{Z}_q/(X^m - \alpha_{ij} \zeta_6^3)
\]

Concretely, for each polynomial \(p_{ij}\), it computes

\[
p_{(i+1)(2j+k)} := p_{ij} \bmod (X^m - \alpha_{ij} \zeta_6^{3k}),
\]

for \(k \in \{0, 1\}\) and outputs the tuple \((p_{(i+1)0}, p_{(i+1)1}, \cdots, p_{(i+1)(2^{i+1} \cdot 3^{L_3} - 1)})\)

The output of the last standard radix-2 layer is the final output of the NTT algorithm.

<!-- PDF page 15 -->

As for InvNTT, it is a full inversion of the NTT algorithm. It performs the inverse of each standard radix-2 layers first, then the inverse of each standard radix-3 layers, and finally the inverse of the initial radix-2 layer.

With the butterfly paradigm of NTT and following the analysis in [31], we can implement each layer of NTT and InvNTT in time linear to \(n\), thus obtain an implementation of both algorithm in time \(O(n \log n)\) for constant \(d\).

For each parameter set of OAEP-NTRU, the concrete layer configuration \((d, L_3, L_2)\) for NTT is listed in Table 1 in Subsect. 2.3.

### 2.3 Parameter Sets

We state our choice of the algebraic structure and the parameter sets corresponding to all security levels. The polynomials in our scheme are elements of the polynomial ring \(\mathcal{R} = \mathbb{Z}_q/(f(X))\), where \(f(X) = X^n - X^{n/2} + 1\). We will choose parameters such that \(f(X)\) can be decomposed to \(n/d\) irreducible polynomials of degree \(d\). Besides, we decide the length in bytes \(\lvert k \rvert\) of the encapsulated key in our algorithms.

Table 1 shows the parameter choices of \((n, q, \lvert k \rvert)\) for the three required security levels, targeting at least \(\lambda = 128/256/512\)-bit classical security levels and 80/128/256-bit quantum security levels, respectively. (The concrete classical and quantum security levels of OAEP-NTRU are presented in Table 5 in Subsect. 5.3.) Besides, Table 1 also shows the layer configuration \((d, L_3, L_2)\) of the NTT implementation discussed in Subsubsect.2.2.2, whose value is determined by \((n, q)\). We also show in Table 1 the correctness error of OAEP-NTRU (measured by the decapsulation failure probability) under the parameter configurations, whose computation is refereed to Subsect. 3.4.

**Table 1:** Parameter Sets.

| Algorithm Name | \(n\) | \(q\) | \(\lvert k \rvert\) | \(d\) | \(L_3\) | \(L_2\) | Correctness Error | Security Level (in bits) / Classical | Security Level (in bits) / Quantum |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OAEP-NTRU-648 | 648 | 7129 | 32 | 3 | 3 | 2 | \(2^{-159}\) | \(\ge 128\) | \(\ge 80\) |
| OAEP-NTRU-1296 | 1296 | 17497 | 32 | 2 | 4 | 2 | \(2^{-978}\) | \(\ge 256\) | \(\ge 128\) |
| OAEP-NTRU-2592 | 2592 | 28513 | 64 | 3 | 3 | 4 | \(2^{-652}\) | \(\ge 512\) | \(\ge 256\) |

<!-- PDF page 16 -->

## 3 Design Rationale

### 3.1 Hardness Assumptions

Our scheme OAEP-NTRU relies on the NTRU assumption and Ring-LWE assumptions. We present the definition of the assumptions as follows.

Given a polynomial ring \(\mathcal{R}\) and a distribution \(\psi\) over \(\mathcal{R}^2\), the \(\mathsf{NTRU}_{\mathcal{R},\psi}\) assumption is a widely-used post-quantum assumption, which assumes that \(\mathbf{h} := \mathbf{g}(p\mathbf{f}' + 1)^{-1} \in \mathcal{R}\) for \((\mathbf{f}', \mathbf{g}) \leftarrow \psi\) is indistinguishable from a random element \(\mathbf{u} \leftarrow_{\$} \mathcal{R}\). Here we parse \(\psi = (\psi_1, \psi_2)\), so \(\mathbf{f}' \leftarrow \psi_1\) and \(\mathbf{g} \leftarrow \psi_2\). We also require that for any \(\mathbf{w} \in \mathcal{R}\), it holds that \(\Pr\left[\mathbf{g} = \mathbf{w} : \mathbf{g} \leftarrow \psi_2\right] \le \mathsf{negl}(\lambda)\). This requirement is naturally satisfied by the NTRU assumption.

**Definition 1 (The \(\mathsf{NTRU}_{\mathcal{R},\psi}\) Assumption [26, 19]).** Let \(q\) be a positive integer, and \(p\) be an integer co-prime to \(q\). Let \(\mathcal{R} := \mathbb{Z}_q[X]/(f(X))\) for some polynomial \(f(X) \in \mathbb{Z}_q[x]\) and \(\psi\) be a distribution over \(\mathcal{R}^2\). The advantage function of an adversary \(\mathcal{A}\) is defined as \(\mathsf{Adv}^{\mathsf{NTRU}}_{\mathcal{R},\psi}(\mathcal{A}) := \lvert\Pr\left[\mathcal{A}(\mathbf{h}) \Rightarrow 1\right] - \Pr\left[\mathcal{A}(\mathbf{u}) \Rightarrow 1\right]\rvert\), where \((\mathbf{f}', \mathbf{g}) \leftarrow \psi\) , \(\mathbf{h} := \mathbf{g}(p\mathbf{f}' + 1)^{-1}\), and \(\mathbf{u} \leftarrow_{\$} \mathcal{R}\). The \(\mathsf{NTRU}_{\mathcal{R},\psi}\) assumption holds if \(\mathsf{Adv}^{\mathsf{NTRU}}_{\mathcal{R},\psi}(\mathcal{A}) = \mathsf{negl}(\lambda)\) for all quantum polynomial-time algorithm \(\mathcal{A}\).

**Definition 2 (The Computation \(\mathsf{RLWE}_{\mathcal{R},\psi}\) Assumption).** Let \(\psi\) be a distribution over \(\mathcal{R}^2\). The computation Ring-LWE (\(\mathsf{RLWE}_{\mathcal{R},\psi}\)) assumption states that \(\mathsf{Adv}^{c\mathsf{RLWE}}_{\mathcal{R},\psi}(\mathcal{A}) := \Pr\left[\mathbf{e} = \mathbf{e}' \ : \ (\mathbf{s}, \mathbf{e}) \leftarrow \psi, \ \mathbf{h} \leftarrow_{\$} \mathcal{R}, \ \mathbf{e}' \leftarrow \mathcal{A}(\mathbf{h}, \mathbf{hs} + \mathbf{e})\right] = \mathsf{negl}(\lambda)\) for all quantum polynomial-time algorithm \(\mathcal{A}\).

**Definition 3 (The Decision \(\mathsf{RLWE}_{\mathcal{R},\psi}\) Assumption).** Let \(\psi\) be a distribution over \(\mathcal{R}^2\). The decision Ring-LWE (\(\mathsf{RLWE}_{\mathcal{R},\psi}\)) assumption states that \(\mathsf{Adv}^{d\mathsf{RLWE}}_{\mathcal{R},\psi}(\mathcal{A}) := \lvert\Pr\left[\mathcal{A}(\mathbf{h}, \mathbf{hs} + \mathbf{e}) \Rightarrow 1\right] - \Pr\left[\mathcal{A}(\mathbf{h}, \mathbf{u}) \Rightarrow 1\right]\rvert = \mathsf{negl}(\lambda)\) for all quantum polynomial-time algorithm \(\mathcal{A}\), where \((\mathbf{s}, \mathbf{e}) \leftarrow \psi\) and \(\mathbf{h}, \mathbf{u} \leftarrow_{\$} \mathcal{R}\).

### 3.2 ATIF and SOTP

We define almost trapdoor injective function (ATIF) family and a primitive called semi-generalized one-time pad (SOTP). These are the building blocks for our OAEP<sup>†</sup> transform. We also introduce our instantiation of ATIF and SOTP.

**Definition 4 (ATIF).** An almost trapdoor injective function (ATIF) family \(\mathcal{F} : \mathcal{X} \to \mathcal{Y}\) consists of the following three algorithms:

- \(\mathsf{Gen}\) : It outputs (descriptions of) two algorithms \(\mathsf{F}\) and \(\mathsf{F}^{-1}\).
- \(\mathsf{F}(x)\) : It is a deterministic algorithm, which takes as input \(x\) and outputs the evaluated value \(y := \mathsf{F}(x)\).
- \(\mathsf{F}^{-1}(y)\) : It is a deterministic algorithm which takes as input \(y\) and outputs a pre-image \(x\) or a special symbol \(\bot\).

In addition, we say an ATIF family \(\mathcal{F}\) has \(\eta\)-injectivity error, denoted by \(\eta\)-ATIF, if \(\Pr\left[\exists x \in \mathcal{X}, \mathsf{F}^{-1}(\mathsf{F}(x)) \ne x : (\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\right] \le \eta\).

<!-- PDF page 17 -->

**Gen :**

\((\mathbf{f}', \mathbf{g}) \leftarrow \psi, \mathbf{f} := 3\mathbf{f}' + 1\) \
If \(\mathbf{f}\) or \(\mathbf{g}\) is not invertible in \(\mathcal{R}\): \
&emsp;re-sample \(\mathbf{f}', \mathbf{g}\) \
\(\mathbf{h} := 3\mathbf{g}\mathbf{f}^{-1}\) \
Return \((\mathsf{F}, \mathsf{F}^{-1}) := (\mathbf{h}, (\mathbf{f}, \mathbf{h}^{-1}))\)

**\(\mathsf{F}(\mathbf{s}, \mathbf{e})\) :**

If \(\mathbf{s}, \mathbf{e} \notin \{-1, 0, 1\}^n\): \
&emsp;Return \(\bot\) \
Parse \(\mathsf{F} = \mathbf{h}\) \
\(\mathbf{c} := \mathbf{h}\mathbf{s} + \mathbf{e}\) \
Return \(\mathbf{c}\)

**\(\mathsf{F}^{-1}(\mathbf{c} \in \mathcal{R})\) :**

Parse \(\mathsf{F}^{-1} = (\mathbf{f}, \mathbf{h}^{-1})\) \
\(\mathbf{e} := (\mathbf{c}\mathbf{f} \bmod q) \bmod 3\) \
\(\mathbf{s} := \mathbf{h}^{-1}(\mathbf{c} - \mathbf{e})\) \
If \(\mathbf{s} \notin \{-1, 0, 1\}^n\): Return \(\bot\) \
Return \((\mathbf{s}, \mathbf{e})\)

**Figure 1:** Almost trapdoor injective function family \(\mathcal{F}_{\mathsf{ntru}} = (\mathsf{Gen}, \mathsf{F}, \mathsf{F}^{-1})\) from NTRU.

We instantiate our ATIF family \(\mathcal{F}_{\mathsf{ntru}}\) from NTRU as shown in Fig. 1. To obtain secure KEM from \(\mathcal{F}_{\mathsf{ntru}}\), we require the injectivity error of \(\mathcal{F}_{\mathsf{ntru}}\) to be negligible. This requires a careful choice of the parameters, and is discussed in Subsect. 2.3.

Next, we present the primitive called Semi-Generalized One-Time Pad (SOTP), which was introduced in [28]. SOTP can be regarded as a generalized one-time pad. It uses Encode and Decode algorithms, rather than the simple "\(\oplus\)" over binary strings in one-time pad. More importantly, SOTP requires that different codewords encoded from different plaintexts share the same distribution \(\psi'\), rather than the uniform distribution as asked by the one-time pad.

**Definition 5 (Semi-Generalized One-Time Pad [28]).** A semi-generalized one-time pad \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \mathcal{X}, \mathcal{U}, \mathcal{Y}, \psi')\) with message space \(\mathcal{X}\), randomness space \(\mathcal{U}\), and a code space \(\mathcal{Y}\) with corresponding distribution \(\psi'\) consists of the following two algorithms and satisfies correctness and \(\psi'\)-message hiding.

- \(\mathsf{Encode}(x, r)\): It is a deterministic algorithm which takes as input \((x, r) \in \mathcal{X} \times \mathcal{U}\) and outputs a codeword \(y \in \mathcal{Y}\).
- \(\mathsf{Decode}(y, r)\): It is a deterministic algorithm which takes as input \((y, r) \in \mathcal{Y} \times \mathcal{U}\) and outputs \(x \in \mathcal{X}\).

A SOTP scheme should satisfy the following properties:

**Correctness of SOTP.** \(\forall (x, r) \in \mathcal{X} \times \mathcal{U}\), we have \(\mathsf{Decode}(\mathsf{Encode}(x, r), r) = x\).

**\(\psi'\)-Message Hiding of SOTP.** For a fixed \(x \in \mathcal{X}\), suppose that the random variable \(y \leftarrow \mathsf{Encode}(x, r)\) for \(r \leftarrow_{\$} \mathcal{U}\) follows distribution \(\psi_x\) over \(\mathcal{Y}\). If \(\psi_x = \psi'\) for all \(x \in \mathcal{X}\), then SOTP has the property of \(\psi'\)-message hiding.

We instantiate SOTP as shown in Fig. 2.

### 3.3 The OAEP<sup>†</sup> Transform

In this subsection, we first recall the common structure of the existing OAEP variants (i.e., OAEP [10], OAEP+ [35] and Q-OAEP [36]) and explain why they are not friendly to post-quantum instantiations. Then we introduce our OAEP<sup>†</sup> transform and present its construction

<!-- PDF page 18 -->

**\(\mathsf{Encode}(\mathbf{m}, \mathbf{r})\) :**

Parse \(\mathbf{r} = (\mathbf{r}_1, \mathbf{r}_2) \in \{0, 1\}^n \times \{0, 1\}^n\) \
\(\mathbf{y} := (\mathbf{m} \oplus \mathbf{r}_1) - \mathbf{r}_2\) \
Return \(\mathbf{y}\)

**\(\mathsf{Decode}(\mathbf{y}, \mathbf{r})\) :**

Parse \(\mathbf{r} = (\mathbf{r}_1, \mathbf{r}_2) \in \{0, 1\}^n \times \{0, 1\}^n\) \
If \((\mathbf{y} + \mathbf{r}_2) \notin \{0, 1\}^n\): Return \(\bot\) \
\(\mathbf{m} := (\mathbf{y} + \mathbf{r}_2) \oplus \mathbf{r}_1\) \
Return \(m\)

**Figure 2:** Instantiation for \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \{0, 1\}^n, \{0, 1\}^{2n}, \mathcal{R}, \mathsf{CBD}_1^n)\), where "\(-\)" denote the bit-wise subtraction over \(\mathbb{Z}\).

#### 3.3.1 OAEP, OAEP+, Q-OAEP: common structure and its dilemma

The OAEP [10] and its variants [35, 36] have a core trapdoor permutation or injective function \((\mathsf{F}, \mathsf{F}^{-1})\) and two hash functions \(G, H'\) (and additional hash function \(H''\) for Q-OAEP [36]) as building blocks, and they all adopt two-round Feistel network to couple \((\mathsf{F}, \mathsf{F}^{-1})\) with \(G, H'\). See Fig. 3 for the common structure of OAEP [10], OAEP+ [35] and Q-OAEP [36] for constructing PKE.<sup>1</sup>

> **[Figure description]** Two block diagrams side by side (encryption left, decryption right). White boxes are operations, light-gray boxes are the functions \(G\) and \(H'\), dark-gray wide boxes are \(\mathsf{F}\) and \(\mathsf{F}^{-1}\).
>
> Left (encryption), connections in order:
>
> 1. Input \(m\) (arrow down) enters the top-left box "+" (call it \(+_1\)).
> 2. Input \(r\) (top right) runs down a vertical line. At the height of \(+_1\) a branch goes left into the box \(G\) (arrow into \(G\)); the output of \(G\) goes left into \(+_1\) (second input of \(+_1\)).
> 3. The output of \(+_1\) runs down as the line labelled \(x_1\) and enters \(\mathsf{F}\) (left input, arrow down).
> 4. A branch of the \(x_1\) line, taken below \(+_1\), goes right into the box \(H'\).
> 5. The output of \(H'\) goes right into the box "+" (call it \(+_2\), middle row, right).
> 6. The \(r\) line continues down (arrow) into \(+_2\) from above (its second input).
> 7. The output of \(+_2\) runs down as the line labelled \(x_2\) and enters \(\mathsf{F}\) (right input, arrow down).
> 8. \(\mathsf{F}\) outputs \(c\) (arrow down from the middle of the \(\mathsf{F}\) box).
>
> So \(x_1 = G(r) + m\), \(x_2 = H'(x_1) + r\), \(c = \mathsf{F}(x_1, x_2)\).
>
> Right (decryption), connections in order:
>
> 1. Input \(c\) (arrow up from below) enters the wide box \(\mathsf{F}^{-1}\).
> 2. \(\mathsf{F}^{-1}\) outputs \(x_1\) (left, arrow up) into the top-left box "\(-\)" (call it \(-_1\)), and \(x_2\) (right, arrow up) into the box "\(-\)" (call it \(-_2\), middle row, right).
> 3. A branch of the \(x_1\) line goes right into the box \(H'\); the output of \(H'\) goes right into \(-_2\).
> 4. The output of \(-_2\) goes up as \(r\) (arrow up at top right).
> 5. A branch of the \(r\) line, at the height of \(-_1\), goes left into the box \(G\); the output of \(G\) goes left into \(-_1\).
> 6. \(-_1\) outputs \(m\) (arrow up at top).
>
> So \(r = x_2 - H'(x_1)\), \(m = x_1 - G(r)\).

**Figure 3:** Overview of the common structure of OAEP [10] and its variants [35, 36]: encryption (left) & decryption (right). The ciphertext is \(ct := c\).

For example, let \(m\) be the plaintext and \(r\) be the randomness. Then the ciphertext \(ct\) is given by

\[
ct := c = \mathsf{F}(x_1, x_2) \text{ where } x_1 := G(r) + m \text{ and } x_2 := H'(x_1) + r,
\]

and its security heavily relies on the one-wayness of \(\mathsf{F}\).

To support decryption, \(G(r)\) and \(H'(x_1)\) must take some groups \((\mathbb{G}_1, +), (\mathbb{G}_2, +)\) as their co-domains. When \(G, H'\) are modeled as random oracles, \(G(r)\) and \(H'(x_1)\) are uniform over \(\mathbb{G}_1, \mathbb{G}_2\). Consequently, OAEP [10] (and its variants [35, 36]) needs one-wayness of \(\mathsf{F} : \mathcal{X}_1 \times \mathcal{X}_2 \to \mathcal{Y}\) supported by the uniform distribution over \(\mathcal{X}_1 \times \mathcal{X}_2 = \mathbb{G}_1 \times \mathbb{G}_2\).

The two hash functions impose a strict restriction on the distribution of \(\mathsf{F}\)'s pre-image. This is not very friendly to the current post-quantum trapdoor injective functions. For example, the injective one-way function \(\mathbf{y} = \mathsf{F}(\mathbf{s}, \mathbf{e}) = \mathbf{A}\mathbf{s} + \mathbf{e}\)

<sup>1</sup>Fig. 3 is just a rough demonstration, neglecting the padding of \(m\) in OAEP [10] and OAEP+ [35], and the additional hash in Q-OAEP [36].

<!-- PDF page 19 -->

over lattices always requires that \(\mathbf{e}\) (even \(\mathbf{s}\)) satisfy discrete Gaussian, centered binomial, or sparse ternary distributions to accommodate to practical applications. Such distributions are far from uniform distribution and do not work well with OAEP [10]. This partially explains why the existing post-quantum PKE/KEM candidate/final constructions in NIST and Korean PQC competitions all resort to the FO transform [23], rather than OAEP [10], to achieve both efficiency and CCA security.

#### 3.3.2 Our OAEP<sup>†</sup>: new structure for flexible pre-image distribution

To avoid the limitations from the two hash functions, we design new structure for our OAEP<sup>†</sup> to construct PKE. See Fig. 4 for details.

This new transform results in a KEM with partial message recovery [13], where Encap is also able to encrypt a message \(m\) in the encapsulation \(ct\) besides encapsulating a key \(k\). Accordingly, Decap can not only recover the key \(k\) but also the message \(m\).

> **[Figure description]** Two block diagrams side by side (encryption left, decryption right). White boxes are \(\mathsf{Encode}\) / \(\mathsf{Decode}\), light-gray boxes are \(G\), \(H_{pk}\), dark-gray boxes are \(\mathsf{F}\) / \(\mathsf{F}^{-1}\).
>
> Left (encryption), connections in order:
>
> 1. Input \(m\) (arrow down) enters the box \(\mathsf{Encode}\).
> 2. Input \(x_2\) (top right) runs down a vertical line. At the height of \(G\) a branch goes left into the box \(G\) (arrow into \(G\)); the output of \(G\) goes left into \(\mathsf{Encode}\).
> 3. The output of \(\mathsf{Encode}\) is the line labelled \(x_1\), going down with an arrow into the box \(\mathsf{F}\) (left).
> 4. Crossing arrow 1: from the \(x_1\) line just below \(\mathsf{Encode}\), a diagonal arrow goes down-right into the box \(H_{pk}\).
> 5. The \(x_2\) line continues straight down (labelled \(x_2\)) with an arrow into \(H_{pk}\) (right).
> 6. Crossing arrow 2: from the \(x_2\) line (below the branch to \(G\)), a diagonal arrow goes down-left into the box \(\mathsf{F}\).
> 7. \(\mathsf{F}\) outputs \(c\) (arrow down); \(H_{pk}\) outputs \(\sigma\) (arrow down).
>
> So \(\mathsf{F}\) takes \((x_1, x_2)\) and \(H_{pk}\) takes \((x_1, x_2)\).
>
> Right (decryption), connections in order:
>
> 1. Input \(c\) (arrow up from below) enters the box \(\mathsf{F}^{-1}\).
> 2. \(\mathsf{F}^{-1}\) outputs \(x_1\) (arrow up, labelled \(x_1\)) into the box \(\mathsf{Decode}\).
> 3. Crossing arrow 1: from \(\mathsf{F}^{-1}\) (right of its top edge), a diagonal arrow goes up-right to the vertical \(x_2\) line.
> 4. The vertical \(x_2\) line has an arrow up at the top (output labelled \(x_2\)) and an arrow down (labelled \(x_2\)) into the box \(H_{pk}\) (right).
> 5. A branch of the \(x_2\) line goes left into the box \(G\); the output of \(G\) goes left into \(\mathsf{Decode}\).
> 6. Crossing arrow 2: from the \(x_1\) line just below \(\mathsf{Decode}\), a diagonal arrow goes down-right into \(H_{pk}\).
> 7. \(\mathsf{Decode}\) outputs \(m\) (arrow up at top left); \(H_{pk}\) outputs \(\sigma\) (arrow down).

**Figure 4:** Overview of our OAEP<sup>†</sup>: encryption (left) & decryption (right). The ciphertext is \(ct = (c, \sigma)\), where \(c := F(x_1, x_2)\) for \(x_1 := \mathsf{Encode}(m, G(x_2))\) and \(\sigma := H_{pk}(x_1, x_2)\).

Firstly, we remove the hash function \(H'(\cdot)\) and let \(r = x_2\) directly serve as the second input of \(\mathsf{F}\). Therefore, \(x_2\) gets rid of the limitation from \(H'\), and it can freely take any distribution \(\psi_2\) over \(\mathcal{X}_2\).

Secondly, we replace the group operation "+" (in encryption) and "\(-\)" (in decryption) with the \(\mathsf{Encode}\) and \(\mathsf{Decode}\) algorithms of a so-called semi-generalized one-time pad (SOTP) scheme [28]. Consequently, \(x_1 := \mathsf{Encode}(m, G(x_2))\) serves as the first input of \(\mathsf{F}\), and \(m := \mathsf{Decode}(x_1, G(x_2))\) can be correctly recovered. We require that \(\mathsf{Encode}(m, r)\) has a same distribution \(\psi_1\) for any \(m\) when \(r\) is uniform. This is captured by the \(\psi_1\)-message hiding property of SOTP. If \(G\) is a random oracle and \(G(x_2)\) is uniform, then \(x_1 := \mathsf{Encode}(m, G(x_2))\) follows the distribution \(\psi_1\). We stress that \(\psi_1\) is not necessarily a uniform distribution.

Now the pre-image distribution is \(\psi = (\psi_1, \psi_2)\) for the core function \(\mathsf{F}\), so we only require one-wayness of \(\mathsf{F}\) for \(\psi = (\psi_1, \psi_2)\), admitting more flexible choices for the pre-image distribution .

Finally, to support CCA security, there must be a mechanism to reject invalid ciphertexts in decryption. Different from OAEP and OAEP+, our OAEP<sup>†</sup>

<!-- PDF page 20 -->

does not have padding in \(m\), so we have to explore a new way of rejecting invalid ciphertexts. To this end, we introduce a hash function \(H(pk, x_1, x_2) = H_{pk}(x_1, x_2)\) to compute an authenticator, and add it in the ciphertext. Now the ciphertext is \(ct = (c, \sigma)\). During decryption, \(x_1, x_2\) can be recovered from \(\mathsf{F}^{-1}(c)\) and the validity of \(ct\) can be checked with \(\sigma \stackrel{?}{=} H(pk, x_1, x_2)\).

We now describe the OAEP<sup>†</sup> transformation in detail. Below are the building blocks needed in our OAEP<sup>†</sup> transform.

- An ATIF family \(\mathcal{F} : \mathcal{X}_1 \times \mathcal{X}_2 \to \mathcal{Y}\).
- A SOTP scheme \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \mathcal{M}, \mathcal{U}, \mathcal{X}_1, \psi_1)\)
- Two hash functions \(G : \mathcal{X}_2 \to \mathcal{U}\) and \(H : \{0, 1\}^* \to \{0, 1\}^{2\lambda}\).
- Let \(\psi_2\) be a distribution on \(\mathcal{X}_2\) with collision entropy \(\kappa\).

The generic construction of \(\mathsf{KEM} = (\mathsf{KeyGen}, \mathsf{Encap}, \mathsf{Decap})\) via our OAEP<sup>†</sup> transform is shown in Fig. 5.

**\(\mathsf{KeyGen}\) :**

\((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\) \
\(pk := \mathsf{F}\) \
\(sk := \mathsf{F}^{-1}\) \
Return \((pk, sk)\)

**\(\mathsf{Encap}(pk = \mathsf{F}, m)\) :**

\(x_2 \leftarrow \psi_2\) \
\(x_1 := \mathsf{Encode}(m, G(x_2))\) \
\(c := \mathsf{F}(x_1, x_2)\) \
\((\sigma, k) := H(pk, x_1, x_2)\) \
Return \((ct = (c, \sigma), k)\)

**\(\mathsf{Decap}(sk = \mathsf{F}^{-1}, ct = (c, \sigma))\)**

\((x_1, x_2) := \mathsf{F}^{-1}(c)\) \
If \((x_1, x_2) = \bot\): Return \(\bot\) \
\((\sigma', k) := H(pk, x_1, x_2)\) \
If \(\sigma' \ne \sigma\): Return \(\bot\) \
\(m := \mathsf{Decode}(x_1, G(x_2))\) \
Return \((m, k)\)

**Figure 5:** Scheme KEM with partial message recovery constructed from ATIF family \(\mathcal{F}\) and SOTP via OAEP<sup>†</sup>.

As we have discussed, this transformation turns an ATIF family \(\mathcal{F}\) and a SOTP scheme into a CCA-secure KEM supporting partial message recovery. To obtain an ordinary KEM scheme, we modify Encap to sample uniform \(m \leftarrow_{\$} \mathcal{M}\) instead of requiring \(m\) to be an input and modify Decap accordingly. This gives us the scheme shown in Fig. 6.

**\(\mathsf{KeyGen}\) :**

\((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\) \
\(pk := \mathsf{F}\) \
\(sk := \mathsf{F}^{-1}\) \
Return \((pk, sk)\)

**\(\mathsf{Encap}(pk = \mathsf{F})\) :**

\(x_2 \leftarrow \psi_2\) \
\(m \leftarrow_{\$} \mathcal{M}\) \
\(x_1 := \mathsf{Encode}(m, G(x_2))\) \
\(c := \mathsf{F}(x_1, x_2)\) \
\((\sigma, k) := H(pk, x_1, x_2)\) \
Return \((ct = (c, \sigma), k)\)

**\(\mathsf{Decap}(sk = \mathsf{F}^{-1}, ct = (c, \sigma))\)**

\((x_1, x_2) := \mathsf{F}^{-1}(c)\) \
If \((x_1, x_2) = \bot\): Return \(\bot\) \
\((\sigma', k) := H(pk, x_1, x_2)\) \
If \(\sigma' \ne \sigma\): Return \(\bot\) \
If \(\mathsf{Decode}(x_1, G(x_2)) = \bot\): \
&emsp;Return \(\bot\) \
Return \(k\)

**Figure 6:** Scheme \(\mathsf{KEM}_{\mathsf{plain}}\) constructed from ATIF family \(\mathcal{F}\) and SOTP via OAEP<sup>†</sup>.

<!-- PDF page 21 -->

In our scheme, we use the \(\mathcal{F}_{\mathsf{ntru}}\) family shown in Fig. 1, the SOTP scheme \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \{0,1\}^n, \{0,1\}^{2n}, \mathcal{R}, \mathsf{CBD}_1^n)\) shown in Fig. 2, and the distribution \(\psi_2 = \mathsf{CBD}_1^n\) as building blocks to obtain a KEM with the OAEP<sup>†</sup> transform.

### 3.4 Decapsulation Failure Probability

We say that KEM has a (worst-case) correctness error \(\delta\) if

\[
\mathop{\mathbb{E}}_{pk,sk} \left[ \Pr \left[ \begin{array}{l} (c, K) \leftarrow \mathsf{Encap}(pk) \\ K' \leftarrow \mathsf{Decap}(sk, c) \end{array} : K \neq K' \right] \right] \le \delta,
\]

where the expectation is taken over \((pk, sk) \leftarrow \mathsf{KeyGen}\) and the choice of the random oracles involved (if any).

Suppose the underlying ATIF has \(\eta\)-injectivity, we have

\[
\begin{aligned}
&\mathop{\mathbb{E}}_{pk,sk} \left[ \Pr \left[ \begin{array}{l} (c, K) \leftarrow \mathsf{Encap}(pk) \\ K' \leftarrow \mathsf{Decap}(sk, c) \end{array} : K \neq K' \right] \right] \\
&\le \mathop{\mathbb{E}}_{pk,sk} \left[ \exists x_1, x_2, \mathsf{F}^{-1}(\mathsf{F}(x_1, x_2)) \neq (x_1, x_2) \right] \\
&\le \mathop{\Pr}_{pk,sk} \left[ \exists x_1, x_2, \mathsf{F}^{-1}(\mathsf{F}(x_1, x_2)) \neq (x_1, x_2) \right] \le \eta.
\end{aligned}
\]

Recall the algorithm \(\mathsf{F}\) and \(\mathsf{F}^{-1}\) in Fig. 1. For any \(\mathbf{s} \in \{-1,0,1\}^n\), \(\mathbf{e} \in \{-1,0,1\}^n\) and \(\mathbf{c} := \mathbf{hs} + \mathbf{e}\), if \(\mathsf{F}^{-1}\) can recover \(\mathbf{e}\) correctly, then \(\mathbf{s}\) can also be correctly recovered with \(\mathbf{s} := \mathbf{h}^{-1}(\mathbf{c} - \mathbf{e})\).

Therefore, for any \(\mathbf{s} \in \{-1,0,1\}^n\), \(\mathbf{e} \in \{-1,0,1\}^n\) and \(\mathbf{c} := \mathbf{hs} + \mathbf{e}\), if \((\mathbf{g}, \mathbf{f}') \leftarrow \mathsf{CBD}_1^n\), we have

\[
\begin{aligned}
\Pr\left[\mathsf{F}^{-1}(\mathsf{F}(\mathbf{s}, \mathbf{e})) \neq (\mathbf{s}, \mathbf{e})\right] &\le \Pr\left[(3(\mathbf{gs} + \mathbf{f}'\mathbf{e}) + \mathbf{e} \bmod q) \bmod 3 \neq \mathbf{e}\right] \\
&\le \Pr\left[\lvert 3(\mathbf{gs} + \mathbf{f}'\mathbf{e}) + \mathbf{e} \rvert_\infty > (q-1)/2\right] \le \Pr\left[\lvert \mathbf{gs} + \mathbf{f}'\mathbf{e} \rvert_\infty \ge (q-1)/6\right].
\end{aligned}
\]

Recall that the polynomial multiplication is over \(\mathcal{R} = \mathbb{Z}_q/(X^n - X^{n/2} + 1)\). Following the analysis in Subsect. 3.2 in [31], the degree-\(i\) coefficient of \(\mathbf{gs} + \mathbf{f}'\mathbf{e}\) is the sum of (at worst) \(n\) independent random variables \(ba + b'(a + a')\), where \(b\) and \(b'\) are fixed number in \(\{-1, 0, 1\}\) from \((\mathbf{s}, \mathbf{e})\), and \(a, a' \leftarrow \mathsf{CBD}_1\) from \((\mathbf{g}, \mathbf{f}')\). Since the injectivity error considers the worst case, we consider the degree-\(i\) coefficient of \(\mathbf{gs} + \mathbf{f}'\mathbf{e}\) as the sum of \(n\) independent random variables \(c = \lvert a \rvert + \lvert a + a' \rvert\), where \(a, a' \leftarrow \mathsf{CBD}_1\). The random variable \(c\) equals to \(\{0, 1, 2, 3\}\) with probability \(\{2/8, 3/8, 2/8, 1/8\}\), respectively. Let \(\rho(i, j)\) be the probability that the sum of \(i\) independent random variables is \(j\). Then we have

\[
\rho(i, j) = \frac{2}{8}\rho(i-1, j) + \frac{3}{8}\rho(i-1, j-1) + \frac{2}{8}\rho(i-1, j-2) + \frac{1}{8}\rho(i-1, j-3).
\]

With initial values \(\rho(1, 0), \rho(1, 1), \rho(1, 2)\),and \(\rho(1, 3)\), we can compute \(\rho(n, j)\) efficiently. Finally, applying union bound to all \(n\) coefficients, we have

\[
\eta = \Pr\left[\mathsf{F}^{-1}(\mathsf{F}(\mathbf{s}, \mathbf{e})) \neq (\mathbf{s}, \mathbf{e}) : (\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\right] \le n \cdot \sum_{j=(q-1)/6}^{3n} \rho(n, j).
\]

<!-- PDF page 22 -->

The concrete parameters and its correctness error are shown in Table 1.

### 3.5 Parameter Choices

Our parameters are chosen to ensure the security, correctness and efficiency of OAEP-NTRU simultaneously. More precisely, the security of OAEP-NTRU requires the hardness of the underlying NTRU and RLWE assumptions and the collision entropy of \(\psi = (\mathsf{CBD}_1^n, \mathsf{CBD}_1^n)\); the correctness of OAEP-NTRU depends on the injectivity error of \(\mathcal{F}_{\mathsf{ntru}}\); the efficiency of OAEP-NTRU needs an NTT-friendly implementation. Below we elaborate these considerations:

**The concrete hardness of NTRU and RLWE assumptions.** We rely on the hardness of NTRU and RLWE assumptions. The concrete hardness of NTRU and RLWE under our choice of parameters, with respect to the given distribution \(\psi_1 = \psi_2 = \mathsf{CBD}_1^n\), must satisfy the requirement of the given security parameter. We refer to Subsect. 4.4 for more details.

**Collision entropy of the distribution \(\psi = (\mathsf{CBD}_1^n, \mathsf{CBD}_1^n)\).** We require the collision entropy of the distribution to be larger than \(4\lambda\) to ensure that the adversary is unable to exploit the collision of this distribution to break security of our KEM scheme. This bound corresponds to the requirement in our security proof of OAEP<sup>†</sup>.

For any two random variable \(\mathbf{a}, \mathbf{b} \leftarrow \mathsf{CBD}_1^n\), it holds that \(\Pr[\mathbf{a} = \mathbf{b}] \le 2^{-n}\). So the collision entropy of \(\mathsf{CBD}_1^n\) is at least \(n\) bits. Therefore, we require that \(n > 4\lambda\).

**Injectivity error of \(\mathcal{F}_{\mathsf{ntru}}\).** The security proof of our scheme relies on an injective \(\mathsf{F}\) output by \(\mathsf{Gen}\) in \(\mathcal{F}_{\mathsf{ntru}}\). To rule out the case of non-injective \(\mathsf{F}\), we require that \(\mathcal{F}_{\mathsf{ntru}}\) is instantiated such that the injectivity error \(\eta\) is negligible. This also affects the correctness error of the resulting KEM. We have discussed this in detaill in Subsect. 3.4.

**NTT-friendliness.** To utilize NTT for better efficiency, we need to pick an NTT-friendly ring \(\mathcal{R}\). By NTT-friendly, we mean that the NTT isomorphism

\[
\mathcal{R} \to \mathbb{Z}_q[X]/(f_0(X)) \times \mathbb{Z}_q[X]/(f_1(X)) \times \cdots \times \mathbb{Z}_q[X]/(f_{n/d-1}(X)),
\]

must satisfy that (1) it is efficient to compute; (2) the degree of each irreducible polynomial \(f_i(X)\) for \(i \in \{0, 1, \cdots, n/d - 1\}\) is small. Furthermore, to obtain a scheme that exactly meets a desired security level, it is desirable to have sufficient flexibility in the choice of the polynomial degree.

Therefore, we follow the technique from [31] and use \(\mathcal{R} = \mathbb{Z}_q[X]/(X^n - X^{n/2} + 1)\), where \(n = 2^i 3^j\) and \(q \equiv 1 \pmod 3\). An appropriate choice of \(q\) and \(n\) will allow decomposing the ring into direct product of quotient fields of irreducible polynomials with degree 2 or 3, using only Radix-2 and Radix-3

<!-- PDF page 23 -->

NTT layers. This optimizes both the cost of operations in the NTT domain and the cost of invoking the NTT transform and its inverse.

## 4 Security Analysis

Our OAEP-NTRU achieves the required IND-CCA security. In addition, it enjoys anonymity and robustness under chosen-ciphertext attacks. The security is invested by first providing a reduction from the hardness assumptions \(\mathsf{NTRU}_{\mathcal{R},\psi}\) and \(\mathsf{RLWE}_{\mathcal{R},\psi}\) to breaking the security notions of KEM, and then discussing the concrete expected security of the two underlying assumptions given the corresponding distribution \(\psi = \mathsf{CBD}_1^n\)

The theoretical security analysis of our scheme is in two folds. First, we introduce some crucial properties of ATIF and SOTP, and show that our instantiation satisfies these properties assuming the NTRU assumption and the RLWE assumption. Then, we show the CCA security of the KEM obtained from OAEP<sup>†</sup> transform assuming the properties of the ATIF and SOTP primitives. The proof is provided in the Quantum Random Oracle Model (QROM).

### 4.1 Properties of NTRU-based ATIF

We require the following properties for the ATIF family to obtain CCA security of the KEM obtained from OAEP<sup>†</sup> transform.

**Definition 6 (\(\delta\) correctness error).** We say an almost injective function family has \(\delta\) correctness error if the following holds:

\[
\Pr\left[(\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}, (x_1, x_2) \leftarrow_{\$} \mathcal{X}_1 \times \mathcal{X}_2 : \mathsf{F}^{-1}(\mathsf{F}(x_1, x_2)) \neq (x_1, x_2)\right] \le \delta.
\]

**Definition 7 (Partial injectivity).** We say an almost injective function family has partial injectivity if for all \((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\), it holds that

\[
\max_{x_1, c} \lvert\{x_2 : \mathsf{F}(x_1, x_2) = c\}\rvert = 1.
\]

**Definition 8 (Rigidity of ATIF [12]).** An ATIF family \(\mathcal{F}\) has rigidity if for all \((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\) and all \(y \in \mathcal{Y}\) with \(x := \mathsf{F}^{-1}(y) \neq \perp\), it holds that \(\mathsf{F}(x) = y\).

**Definition 9 (Partial Domain One-Wayness of ATIF w.r.t. Distribution \(\psi\)).** Let \(\mathcal{F} : \mathcal{X}_1 \times \mathcal{X}_2 \to \mathcal{Y}\) be an ATIF family, and \(\psi = (\psi_1, \psi_2)\) be a distribution over \(\mathcal{X}_1 \times \mathcal{X}_2\). The advantage function of an adversary \(\mathcal{A}\) against partial domain one-wayness (PDOW) of \(\mathcal{F}\) w.r.t. distribution \(\psi\) is defined by

\[
\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathcal{F},\psi}(\mathcal{A}) := \Pr\left[x_2' = x_2^* : \begin{array}{l} (\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}, (x_1^*, x_2^*) \leftarrow \psi \\ c^* := \mathsf{F}(x_1^*, x_2^*), x_2' \leftarrow \mathcal{A}(\mathsf{F}, c^*) \end{array}\right].
\]

Similarly, we define \(\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{A})\) as the advantage of \(\mathcal{A}\) against partial domain one-wayness for a fixed pair \((\mathsf{F}, \mathsf{F}^{-1})\). Then \(\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathcal{F},\psi}(\mathcal{A}) = \mathop{\mathbb{E}}_{\mathsf{F},\mathsf{F}^{-1}} \left[\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{A})\right]\).

<!-- PDF page 24 -->

**Definition 10 (Pseudo-Randomness of ATIF w.r.t. Distribution \(\psi\)).** Let \(\mathcal{F} : \mathcal{X}_1 \times \mathcal{X}_2 \to \mathcal{Y}\) be an almost injective function (ATIF) family, and \(\psi\) be a distribution over \(\mathcal{X}_1 \times \mathcal{X}_2\). The advantage function of an adversary \(\mathcal{A}\) against pseudo-randomness of \(\mathcal{F}\) w.r.t. distribution \(\psi\) is defined by

\[
\mathsf{Adv}^{\mathsf{PR}}_{\mathcal{F},\psi}(\mathcal{A}) := \left\lvert \Pr\left[b = b' : b' \leftarrow \mathcal{A}(\mathsf{F}, c_b)\right] - \frac{1}{2} \right\rvert,
\]

where \((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\), \(b \leftarrow_{\$} \{0,1\}\), \((x_1^*, x_2^*) \leftarrow \psi\), \(c_0 := \mathsf{F}(x_1^*, x_2^*)\), and \(c_1 \leftarrow_{\$} \mathcal{Y}\).

**Definition 11 (Collision Resistance of ATIF).** Let \(\mathcal{F}\) be an almost injective function (ATIF) family. \(\mathcal{F}\) has collision resistance if

\[
\Pr\left[\mathsf{F}_0 = \mathsf{F}_1 : (\mathsf{F}_0, \mathsf{F}_0^{-1}) \leftarrow \mathsf{Gen}, (\mathsf{F}_1, \mathsf{F}_1^{-1}) \leftarrow \mathsf{Gen}\right] = \mathsf{negl}(\lambda).
\]

Now, we show the properties of the ATIF family \(\mathcal{F}_{\mathsf{ntru}}\) we use in our construction of KEM.

**Theorem 12.** The ATIF family \(\mathcal{F}_{\mathsf{ntru}} : \{-1, 0, 1\}^n \times \{-1, 0, 1\}^n \to \mathcal{R}\) in Fig.1 has partial one-wayness, pseudo-randomness, collision resistance, and rigidity, if the \(\mathsf{NTRU}_{\mathcal{R},\psi}\) assumption, the computation \(\mathsf{RLWE}_{\mathcal{R},\psi}\), and the decision \(\mathsf{RLWE}_{\mathcal{R},\psi}\) hold.

*Proof.* We prove these properties for \(\mathcal{F}_{\mathsf{ntru}}\) as follows.

**Partial One-Wayness w.r.t. \(\psi\).** We show this property follows from the \(\mathsf{NTRU}_{\mathcal{R},\psi}\) and \(\mathsf{RLWE}_{\mathcal{R},\psi}\) assumptions.

First, we change the generation of \(\mathsf{F} = \mathbf{h}\) from \(\mathbf{h} := \mathbf{g}(p\mathbf{f}' + 1)^{-1}\) to \(\mathbf{h} \leftarrow_{\$} \mathcal{R}\). This change is indistinguishable due to the NTRU assumption. Next, the computational RLWE assumption implies the hardness of recovering \(\mathbf{e}\) from \(\mathbf{h}\) and \(\mathbf{c} := \mathbf{hs} + \mathbf{e}\). Therefore, \(\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathcal{F}_{\mathsf{NTRU}},\psi}(\mathcal{A}) \le \mathsf{Adv}^{\mathsf{NTRU}}_{\mathcal{R},\psi}(\mathcal{A}_1) + \mathsf{Adv}^{c\mathsf{RLWE}}_{\mathcal{R},\psi}(\mathcal{A}_2)\) for any quantum algorithm \(\mathcal{A}_1\) and \(\mathcal{A}_2\). So the partial one-wayness of \(\mathcal{F}_{\mathsf{ntru}}\) follows from the NTRU and RLWE assumptions.

**Pseudo-Randomness w.r.t. \(\psi\) & Collision Resistance.** The pseudo-randomness of \(\mathcal{F}_{\mathsf{ntru}}\) also follows the NTRU and RLWE assumptions. We first make an indistinguishable change of \(\mathbf{h}\) from \(\mathbf{h} := \mathbf{g}(p\mathbf{f}' + 1)^{-1}\) to \(\mathbf{h} \leftarrow_{\$} \mathcal{R}\), where the indistinguishability is justified by the NTRU assumption. Next, the decision RLWE assumption implies the pseudo-randomness of \(\mathcal{F}_{\mathsf{ntru}}\), so \(\mathsf{Adv}^{\mathsf{PR}}_{\mathcal{F}_{\mathsf{NTRU}},\psi}(\mathcal{A}) \le \mathsf{Adv}^{\mathsf{NTRU}}_{\mathcal{R},\psi}(\mathcal{A}_1) + \mathsf{Adv}^{d\mathsf{RLWE}}_{\mathcal{R},\psi}(\mathcal{A}_2)\).

\(\mathcal{F}_{\mathsf{ntru}}\) has collision resistance since \(\Pr[\mathbf{h}_1 = \mathbf{h}_2] = \Pr\left[3\mathbf{g}_1\mathbf{f}_1^{-1} = 3\mathbf{g}_2\mathbf{f}_2^{-1}\right] = \Pr\left[\mathbf{g}_1 = \mathbf{g}_2\mathbf{f}_2^{-1}\mathbf{f}_1 : \mathbf{g}_1 \leftarrow \psi_2\right] = \mathsf{negl}(\lambda)\).

**Rigidity.** For any \(\mathbf{c} \in \mathcal{R}\), if \((\mathbf{s}, \mathbf{e}) := \mathsf{F}^{-1}(c) \neq \perp\), then we have \(\mathbf{s} = \mathbf{h}^{-1}(\mathbf{c} - \mathbf{e})\). So \(\mathbf{c} = \mathbf{hs} + \mathbf{e} = \mathsf{F}(\mathbf{s}, \mathbf{e})\) always holds. \(\square\)

### 4.2 Properties of SOTP

We show that the SOTP scheme \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \{0,1\}^n, \{0,1\}^{2n}, \mathcal{R}, \mathsf{CBD}_1^n)\) satisfy the required properties, i.e., correctness and \(\mathsf{CBD}_1^n\)-message hiding, as defined in Subsect. 3.2.

<!-- PDF page 25 -->

**Theorem 13.** The scheme \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \{0,1\}^n, \{0,1\}^{2n}, \mathcal{R}, \mathsf{CBD}_1^n)\) in Fig.2 hash correctness and \(\mathsf{CBD}_1^n\)-Message hiding of \(\mathsf{SOTP}\).

*Proof.* We prove these properties of SOTP as follows.

**Correctness of SOTP.** For all \(\mathbf{m} \in \{0,1\}^n\) and \(\mathbf{r} \in \{0,1\}^{2n}\), we have

\[
\mathsf{Decode}(\mathsf{Encode}(\mathbf{m}, \mathbf{r}), \mathbf{r}) = ((\mathbf{m} \oplus \mathbf{r}_1) - \mathbf{r}_2 + \mathbf{r}_2) \oplus \mathbf{r}_1 = \mathbf{m}.
\]

**\(\mathsf{CBD}_1^n\)-Message hiding of SOTP.** For any \(\mathbf{m} \in \{0,1\}^n\), if \(\mathbf{r}_1, \mathbf{r}_1 \leftarrow_{\$} \{0,1\}^n\), then \(\mathbf{m} \oplus \mathbf{r}_1\) is uniform over \(\{0,1\}^n\) and \(\mathbf{y} := (\mathbf{m} \oplus \mathbf{r}_1) - \mathbf{r}_2\) follows the distribution of \(\mathsf{CBD}_1^n\). \(\square\)

### 4.3 Security of OAEP<sup>†</sup> Transform

We prove the security of the OAEP<sup>†</sup> transform that obtains a KEM with partial message recovery. This implies the security of the version yielding an ordinary KEM scheme.

In this section, we first provide the security definition of a KEM with partial message recovery. Then, we discuss the security of our KEM with partial message recovery from ATIF and SOTP via OAEP<sup>†</sup>, showing that our scheme is secure when the required properties of ATIF and SOTP are satisfied.

Below we define for KEM its indistinguishable security, anonymity, and robustness under chosen-ciphertext attacks. These security notions are denoted by IND-CCA, ANO-CCA, and ROB-CCA, respectively. In addition, we also define a security notion PR-CCA for its pseudo-randomness that is stronger than ANO-CCA (i.e., PR-CCA implies ANO-CCA).

**Definition 14 (Security Notions for KEM).** For any adversary \(\mathcal{A}\) and attack \(\mathsf{ATK} \in \{\mathsf{IND}, \mathsf{PR}, \mathsf{ANO}\}\) and ROB-CCA, the advantage function against ATK-CCA security for KEM is defined as

\[
\mathsf{Adv}^{\mathsf{ATK\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) := \left\lvert \Pr\left[\mathsf{Exp}^{\mathsf{ATK\text{-}CCA}}_{\mathsf{KEM}} \Rightarrow 1\right] - \frac{1}{2} \right\rvert, \; \mathsf{Adv}^{\mathsf{ROB\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) := \Pr\left[\mathsf{Exp}^{\mathsf{ROB\text{-}CCA}}_{\mathsf{KEM}} \Rightarrow 1\right],
\]

where \(\mathsf{Exp}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}\), \(\mathsf{Exp}^{\mathsf{PR\text{-}CCA}}_{\mathsf{KEM}}\), \(\mathsf{Exp}^{\mathsf{ANO\text{-}CCA}}_{\mathsf{KEM}}\), and \(\mathsf{Exp}^{\mathsf{ROB\text{-}CCA}}_{\mathsf{KEM}}\) are given in Fig. 7.

With these security notions, we can state the theorem of the security of our KEMscheme (with partial message recovery) obtained from the OAEP<sup>†</sup> as follows.

**Theorem 15 (IND-CCA Security of OAEP<sup>†</sup>).** Suppose that \(\mathcal{F}\) is an \(\eta\)-ATIF family with rigidity and partial domain one-wayness w.r.t. \(\psi = (\psi_1, \psi_2)\), \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \mathcal{M}, \mathcal{U}, \mathcal{X}_1, \psi_1)\) is a semi-generalized one-time pad scheme, and \(\psi_2\) is a distribution with collision entropy \(\kappa\). Then scheme KEM from OAEP<sup>†</sup> in Fig. 5 has IND-CCA security. More precisely, for any adversary \(\mathcal{A}\) issuing \(q_G\) and \(q_H\) (quantum) random oracle queries to \(G\) and \(H\), and \(q_d\) decryption queries, if \(q = q_G + q_H + q_d + 2\), then we have

\[
\mathsf{Adv}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) \le 16q^2 \sqrt{\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathcal{F},\psi}(\mathcal{B})} + 4q \sqrt{\frac{300q^3}{2^{\lambda}} + \frac{16\sqrt{2}q^2}{2^{\lambda/2}}} + \frac{6\sqrt{q}}{2^{\kappa/4}} + \eta.
\]

<!-- PDF page 26 -->

**\(\mathsf{Exp}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}\):**

\(b \leftarrow_{\$} \{0,1\}\) \
\((pk, sk) \leftarrow \mathsf{KeyGen}\) \
\((m_0, m_1, st) \leftarrow \mathcal{A}^{\mathrm{DECAP}_\perp(\cdot)}(pk)\) \
\((ct^*, k^*) \leftarrow \mathsf{Encap}(pk, m_b)\) \
\(k_0^* := k^*,\ k_1^* \leftarrow_{\$} \mathcal{K}\) \
\(b' \leftarrow \mathcal{A}^{\mathrm{DECAP}_{ct^*}(sk,\cdot)}(st, ct^*, k_b^*)\) \
Return \(b = b'\)

**\(\mathsf{Exp}^{\mathsf{PR\text{-}CCA}}_{\mathsf{KEM}}\):**

\(b \leftarrow_{\$} \{0,1\}\) \
\((pk, sk) \leftarrow \mathsf{KeyGen}\) \
\((m, st) \leftarrow \mathcal{A}^{\mathrm{DECAP}_\perp(\cdot)}(pk)\) \
\((ct_0^*, k_0^*) \leftarrow \mathsf{Encap}(pk, m)\) \
\(ct_1^* \leftarrow_{\$} \mathcal{CT},\ k_1^* \leftarrow_{\$} \mathcal{K}\) \
\(b' \leftarrow \mathcal{A}^{\mathrm{DECAP}_{ct_b^*}(sk,\cdot)}(st, ct_b^*, k_b^*)\) \
Return \(b = b'\)

**\(\mathrm{DECAP}_{ct^*}(ct)\):**

If \(ct = ct^*\): Return \(\perp\) \
\((m, k) \leftarrow \mathsf{Decap}(sk, ct)\) \
Return \((m, k)\)

**\(\mathsf{Exp}^{\mathsf{ANO\text{-}CCA}}_{\mathsf{KEM}}\):**

\(b \leftarrow_{\$} \{0,1\}\) \
\((pk_0, sk_0) \leftarrow \mathsf{KeyGen}\) \
\((pk_1, sk_1) \leftarrow \mathsf{KeyGen}\) \
\((m, st) \leftarrow \mathcal{A}^{\mathrm{DECAP}'_\perp(\cdot,\cdot)}(pk_0, pk_1)\) \
\((ct^*, k^*) \leftarrow \mathsf{Encap}(pk_b, m)\) \
\(b' \leftarrow \mathcal{A}^{\mathrm{DECAP}'_{ct^*}(\cdot,\cdot)}(st, ct^*, k^*)\) \
Return \(b = b'\)

**\(\mathsf{Exp}^{\mathsf{ROB\text{-}CCA}}_{\mathsf{KEM}}\):**

\((pk_0, sk_0) \leftarrow \mathsf{KeyGen}\) \
\((pk_1, sk_1) \leftarrow \mathsf{KeyGen}\) \
\(ct \leftarrow \mathcal{A}^{\mathrm{DECAP}'_\perp(\cdot,\cdot)}(pk_0, pk_1)\) \
\((m_0, k_0) \leftarrow \mathsf{Decap}(sk_0, ct)\) \
\((m_1, k_1) \leftarrow \mathsf{Decap}(sk_1, ct)\) \
Return \((m_0, k_0) \neq \perp \land\) \
&emsp;&emsp;&emsp;\((m_1, k_1) \neq \perp\)

**\(\mathrm{DECAP}'_{ct^*}(\beta, ct)\):**

If \(ct = ct^*\): Return \(\perp\) \
If \(\beta \notin \{0,1\}\): Return \(\perp\) \
\((m, k) \leftarrow \mathsf{Decap}(sk_\beta, ct)\) \
Return \((m, k)\)

**Figure 7:** Experiments \(\mathsf{Exp}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}\), \(\mathsf{Exp}^{\mathsf{PR\text{-}CCA}}_{\mathsf{KEM}}\), \(\mathsf{Exp}^{\mathsf{ANO\text{-}CCA}}_{\mathsf{KEM}}\), and \(\mathsf{Exp}^{\mathsf{ROB\text{-}CCA}}_{\mathsf{KEM}}\).

**Theorem 16 (PR-CCA Security of OAEP<sup>†</sup>).** Suppose that \(\mathcal{F}\) is an \(\eta\)-almost injective function (\(\eta\)-ATIF) family and has rigidity, \(\mathsf{SOTP} = (\mathsf{Encode}, \mathsf{Decode}, \mathcal{M}, \mathcal{U}, \mathcal{X}_1, \psi_1)\) is a semi-generalized one-time pad, and \(\psi_2\) is a distribution with collision entropy \(\kappa\). Then scheme KEM from OAEP<sup>†</sup> in Fig. 5 has PR-CCA security. More precisely, for any PR-CCA adversary \(\mathcal{A}\) issuing \(q_G\) and \(q_H\) (quantum) random oracle queries to \(G\) and \(H\), and \(q_d\) decryption queries, if \(q = q_G + q_H + q_d + 2\), then we have

\[
\mathsf{Adv}^{\mathsf{PR\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) \le \mathsf{Adv}^{\mathsf{PR}}_{\mathcal{F},\psi}(\mathcal{B}) + 16q^2 \sqrt{\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathcal{F},\psi}(\mathcal{B})} + 4q \sqrt{\frac{300q^3}{2^{\lambda}} + \frac{16\sqrt{2}q^2}{2^{\lambda/2}}} + \frac{6\sqrt{q}}{2^{\kappa/4}} + \eta.
\]

**Theorem 17 (ROB-CCA Security of OAEP<sup>†</sup>).** If the ATIF family \(\mathcal{F}\) and the hash function \(H\) are both collision resistant, then scheme KEM from OAEP<sup>†</sup> in Fig. 5 has ROB-CCA security. More precisely, for any ROB-CCA adversary \(\mathcal{A}\) issuing \(q_H\) (quantum) random oracle queries to \(H\), we have \(\mathsf{Adv}^{\mathsf{ROB\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) \le \frac{648(q_H+1)^3}{2^{\lambda}} + \mathsf{negl}(\lambda)\).

The proofs of the security notions above are provided in Appendix A.

### 4.4 Expected Security

In this subsection, we discuss the expected bit security of OAEP-NTRU. The security proof in Subsect. 4.1 and 4.3 reduces the security of the scheme to the \(\mathsf{NTRU}_{\mathcal{R},\psi}\) assumption and the computational and decisional \(\mathsf{RLWE}_{\mathcal{R},\psi}\) assumptions, where \(\mathcal{R} = \mathbb{Z}_q[X]/(X^n - X^{n/2} + 1)\) and \(\psi = (\mathsf{CBD}_1^n, \mathsf{CBD}_1^n)\). We estimate the concrete security of both the NTRU instance

\[
h = g(3f' + 1)^{-1}, \qquad f', g \leftarrow \mathsf{CBD}_1^n,
\]

<!-- PDF page 27 -->

and the Ring-LWE instance

\[
(a, b = as + e), \qquad a \leftarrow U(\mathcal{R}), \quad s, e \leftarrow \mathsf{CBD}_1^n,
\]

for each parameter set. The estimates are obtained with the Lattice Estimator [5], using the reported \(\log_2(\mathrm{rop})\) value as the bit-security estimate. The Lattice Estimator evaluates the best known attacks on LWE/RLWE, including primal, dual, combinatorial, and algebraic attacks, and also provides dedicated estimators for NTRU public-key recovery attacks.

- **Ring-LWE attacks.** For the Ring-LWE assumption we expand the ring instance into the corresponding LWE instance of dimension \(n\) with \(m = n\) samples and secret/error distribution \(\mathsf{CBD}_1\). We consider the attack families implemented by the Lattice Estimator. The primal attacks include the uSVP embedding attack based on BKZ reduction [15, 6, 4, 16, 32], the BDD attack based on BKZ preprocessing followed by an SVP/CVP step [30], and the primal hybrid attack that guesses part of the secret before solving the remaining BDD instance [9, 27]. We also consider dual attacks, including the plain dual attack and dual-hybrid variants [3, 22].
- **NTRU attacks.** For the \(\mathsf{NTRU}_{\mathcal{R},\psi}\) assumption we evaluate attacks on the NTRU lattice associated with the public key \(h\). The relevant attacks are primal attacks: the uSVP attack on the NTRU lattice, the BDD attack [30], and the hybrid Howgrave-Graham style attack that combines lattice reduction with guessing of a subset of secret coordinates [27]. We also consider the meet-in-the-middle hybrid variant implemented by the estimator and the dense-sublattice attack for overstretched NTRU parameters [29, 18]. The latter does not improve the attack cost for our moduli.

The concrete security of our scheme is shown in Table 2. The concrete security of a parameter set is the minimum of the NTRU and Ring-LWE estimates, together with the independent requirements from the collision entropy of \(\mathsf{CBD}_1^n\), the injectivity error of \(\mathcal{F}_{\mathsf{ntru}}\), and the output length of the hash function \(H : \{0,1\}^* \to \{0,1\}^{2\lambda}\).

**Table 2:** Bit security of the underlying NTRU and Ring-LWE assumptions.

| Scheme | Type of Security | Bit Security of NTRU | Bit Security of Ring-LWE |
| --- | --- | --- | --- |
| OAEP-NTRU-648 \((n = 648, q = 7129)\) | classical security | 144 | 141 |
| OAEP-NTRU-648 \((n = 648, q = 7129)\) | quantum security | 138 | 135 |
| OAEP-NTRU-1296 \((n = 1296, q = 17497)\) | classical security | 273 | 262 |
| OAEP-NTRU-1296 \((n = 1296, q = 17497)\) | quantum security | 254 | 246 |
| OAEP-NTRU-2592 \((n = 2592, q = 28513)\) | classical security | 512 | 513 |
| OAEP-NTRU-2592 \((n = 2592, q = 28513)\) | quantum security | 468 | 469 |

<!-- PDF page 28 -->

## 5 Performance Analysis

### 5.1 Efficiency Analysis of OAEP-NTRU

The main time consumption in OAEP-NTRU lies in the computation of hash functions and some polynomial arithmetic. The latter mainly includes performing NTT, InvNTT, and the polynomial operations of multiplication and inverse. Some simple operations, such as addition, subtract and multiply by constant numbers, contribute much smaller to the time consumption, so we omit it in this analysis. We always use the polynomial's image under NTT as its representation when computing multiplication and inverse of polynomials.

Table 3 shows the (expected) number of these operations performed in each algorithms. The "MUL" column shows the number of polynomial multiplication and the "INV" column shows the number of polynomial inversion.

**Table 3:** Number of operations in OAEP-NTRU.

| Algorithm | Hash | NTT | InvNTT | MUL | INV |
| --- | --- | --- | --- | --- | --- |
| KeyGen | 1 | \(T_{\mathbf{f}} + T_{\mathbf{g}} \approx 2\) | 0 | 1 | 1 |
| Encap | 3 | 2 | 0 | 1 | 0 |
| Decap | 2 | 1 | 2 | 2 | 0 |

Here \(T_{\mathbf{f}}\) and \(T_{\mathbf{g}}\) are the expected number of iterations of generating \(\mathbf{f}\) and \(\mathbf{g}\) in KeyGen, respectively. Our experimental results show that \(T_{\mathbf{f}} \approx T_{\mathbf{g}} \approx 1\), with probability \(1 - 2^{-18}\).

### 5.2 Performance of OAEP-NTRU Implementation

We provide a reference implementation and an optimized implementation with the AVX2 instruction set in our submission package. Table 4 shows the performance evaluation of the two implementations of OAEP-NTRU. \(\lvert pk \rvert\), \(\lvert ct \rvert\), \(\lvert sk \rvert\), \(\lvert k \rvert\) represent the byte size of public key, ciphertext, secret key and the encapsulated key, respectively. \(\mathrm{T}(\mathsf{Alg})\) represents the (average) kilo-cycles of the corresponding algorithm of KEM schemes. The column of "Ref" evaluates the running time of the reference implementation in the submission package, and the column of "AVX2" evaluates that of the optimized implementation. Both implementations directly use the provided libraries for DRNG and hash functions, and share the same known answer tests (KAT) outputs.

The performance evaluations are obtained by experiments on a computer with Intel(R) Core(TM) i7-11700F CPU. The machine has 16GB memory and is running Debian GNU/Linux with Linux kernel version 6.12.90. We compile our implementations with gcc 16.1.1 compiler. The compiler flags are provided in the Makefiles included in the submission package.

For reproducibility of the known answer tests (KAT), both our reference and optimized implementations in the submission package are sticking to the

<!-- PDF page 29 -->

**Table 4:** Performance evaluation results (size in bytes and time in kilo-cycles).

| Algorithm Name | \(\lvert pk \rvert\) | \(\lvert sk \rvert\) | \(\lvert ct \rvert\) | \(\lvert k \rvert\) | T(KeyGen) / Ref | T(KeyGen) / AVX2 | T(Encap) / Ref | T(Encap) / AVX2 | T(Decap) / Ref | T(Decap) / AVX2 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OAEP-NTRU-648 | 1053 | 2138 | 1085 | 32 | 104 | 40 | 66 | 48 | 53 | 30 |
| OAEP-NTRU-1296 | 2430 | 4924 | 2494 | 32 | 272 | 111 | 215 | 167 | 146 | 95 |
| OAEP-NTRU-2592 | 4860 | 9848 | 4988 | 64 | 711 | 256 | 634 | 488 | 500 | 350 |

provided library for hash functions and DRNG. Therefore, the optimized implementation only use AVX2 instruction sets on polynomial operations (including, NTT, InvNTT, the polynomial arithmetics and the polynomial encoding/decoding) to improve the efficiency. The implementation of hash functions stays untouched, thus the time consumed by the hash function evaluations is similar to that in the reference implementation. In real-world deployment, the hash function can still be optimized using AVX2 or other SIMD instruction sets, further improving the performance of our algorithm.

### 5.3 Performance Comparison with Other KEMs

We ran experiments to compare the performance of the reference implementation between Kyber [8], NTRU+ [28] and our OAEP-NTRU. We perform the experiment on the same platform as speficied in Subsect. 5.2. Table 5 compares the performance of OAEP-NTRU with Kyber and NTRU+ . T(Alg) represents the (average) kilo-cycles of the corresponding algorithm of KEM schemes.

**Table 5:** Performance comparison with Kyber and NTRU+ (size in bytes and time in kilo-cycles).

| Algorithm Name | Target Classical Security | Security Level (bits) / Classical | Security Level (bits) / Quantum | \(\lvert pk \rvert\) | \(\lvert sk \rvert\) | \(\lvert ct \rvert\) | \(\lvert k \rvert\) | T (KeyGen) | T (Encap) | T (Decap) | Correct. Error \(\delta\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Kyber512 | 128 | 118 | 107 | 800 | 1632 | 768 | 32 | 61 | 71 | 94 | \(2^{-139}\) |
| NTRU+768 | 128 | 156 | 139 | 1152 | 2336 | 1152 | 32 | 83 | 35 | 39 | \(2^{-379}\) |
| OAEP-NTRU-648 | 128 | 141 | 135 | 1053 | 2138 | 1085 | 32 | 92 | 59 | 53 | \(2^{-159}\) |
| Kyber1024 | 256 | 256 | 232 | 1568 | 3168 | 1568 | 32 | 149 | 152 | 188 | \(2^{-174}\) |
| NTRU+1152 | 256 | 248 | 222 | 1728 | 3488 | 1728 | 32 | 158 | 60 | 69 | \(2^{-260}\) |
| OAEP-NTRU-1296 | 256 | 262 | 246 | 2430 | 4924 | 2494 | 32 | 241 | 200 | 142 | \(2^{-978}\) |
| OAEP-NTRU-2592 | 512 | 512 | 468 | 4860 | 9848 | 4988 | 64 | 678 | 618 | 500 | \(2^{-652}\) |

For our OAEP-NTRU, we note that the implementation for the known answer tests (KAT) generation requires using the provided DRNG for all random numbers. However, the provided DRNG are implemented using hash chain. This causes a dramatic drawback in its efficiency compared to using the random function provided by the operating system directly, as Kyber and NTRU+

<!-- PDF page 30 -->

did in their implementation. So for fairness, during this experiment for comparison, we replace the provided pseudorandom generator with `/dev/urandom` on Linux when running performance evaluation for comparison. This approach aligns with the real-world case, where the user decides which random number source to use, and a common decision is to use the system-provided RNG. This version of our implementation is provided as additional implementations in the submission package.

Regarding the correctness error, we note that our notion is stronger than those used for NTRU+ and Kyber. In our case, the correctness error implies that, except for a \(\delta\) fraction of key pairs, every generated key pair achieves perfect correctness. In contrast, the correctness errors of NTRU+ and Kyber are average-case measures: their decapsulation failure probability is \(\delta\) when averaged over the randomness of both KeyGen and Encap.

## 6 Advantages and Limitations

### 6.1 Advantages

In addition to the efficiency and the security properties, our OAEP-NTRU enjoys unique advantages as follows.

**(1) New OAEP<sup>†</sup> Transform.** OAEP-NTRU is built from the novel OAEP<sup>†</sup> transform. This is in contrast to many other existing KEM schemes like ML-KEM/Kyber, HQC, NTRU+, which rely on the FO transform. The new OAEP<sup>†</sup> enriches the design paradigm for KEM, and reduces the security risk associated with relying on a single paradigm to construct post-quantum KEMs.

Moreover, OAEP<sup>†</sup> is a generic and flexible transform, admitting many instantiations from various assumptions. In this document, we instantiate OAEP<sup>†</sup> from NTRU lattice problems for better efficiency, yielding the strongly secure and highly efficient OAEP-NTRU.

**(2) No Re-Encryption in Decapsulation.** OAEP-NTRU does not require a costly and side-channel-vulnerable re-encryption check during decapsulation, which improves both performance and security against side-channel attacks. In contrast, FO-based schemes require a re-encryption step involving multiple complex operations, which makes them more expensive to use for protection against side-channel attacks (cf. Subsect. 6.3 for more explanations).

**(3) Security beyond IND-CCA.** OAEP-NTRU achieves strong security including ANO-CCA (anonymity), PR-CCA (ciphertext pseudo-randomness) and ROB-CCA (robustness) simultaneously. In comparison, FO-based schemes can hardly achieve robustness as noted in [40] (cf. Table 7 in Subsect. 6.3), and the original OAEP and its variants like OAEP+, Q-OAEP are not known to achieve anonymity and robustness in the QROM (cf. Table 6 in Subsect. 6.2).

**(4) Low Decapsulation Failure Probability.** OAEP-NTRU provides strong correctness guarantee. For all but a \(2^{-159}\) fraction of key pairs, the decapsu-

<!-- PDF page 31 -->

lation is perfectly correct: every honestly generated ciphertext can be decapsulated successfully. This is in contrast to many FO-based KEMs like Kyber and NTRU+, where the decryption-failure probability is averaged over both the randomness of key generation and the randomness used in encapsulation/encryption.

**(5) New Mode of Partial Message Recovery.** Our OAEP-NTRU supports a mode with partial message recovery. In this mode, Encap not only encapsulate the key \(k\), but also takes an extra message \(m\) as input and encrypt it in the encapsulation \(ct\). With this mode, we can obtain a PKE scheme with a more compact ciphertext using a modified KEM-DEM paradigm.

Specifically, when we are encrypting a long message, say \(m = m_1\Vert m_2 \in \{0,1\}^{l_m}\) with \(\gamma\)-bit \(m_1\) and \((l_m - \gamma)\)-bit \(m_2\). We can invoke the Encap of the KEM with partial message recovery with \(m_1\) as the extra message, and use the encapsulated key \(k\) to encrypt \(m_2\) with the DEM. Compared to using the ordinary KEM-DEM paradigm, this approach saves up to \(n\) bits of space, as we can encrypt at most \(n\) bits of extra message into the ciphertext.

### 6.2 Comparison to OAEP, OAEP+ and Q-OAEP

**Table 6:** Comparison to OAEP and its variants. "type of \(\mathsf{F}\), \(\mathsf{F}\)'s one-wayness, \(\mathsf{F}\)'s pre-image distribution" denote the requirements for the function \(\mathsf{F}\) underlying the OAEP variant. "TDP" means trapdoor permutation, "TIF" means trapdoor injective function, and "ATIF" means almost trapdoor injective function. "OW" denotes one-wayness and "PDOW" denotes partial domain one-wayness. "ciphertext overhead" represents the increased ciphertext size compared to the output size of the underlying function \(\mathsf{F}\). "CCA", "ANO", and "ROB" represent the indistinguishablity, anonymity, and robustness under CCA attacks of the PKE schemes from OAEP (and its variants). "inst" denotes whether there exists any instantiation from post-quantum assumptions. "?" denotes unknown.

| Transform | type of \(\mathsf{F}\) | \(\mathsf{F}\)'s one-wayness | \(\mathsf{F}\)'s pre-image distribution | ciphertext overhead | CCA | ANO | ROB | inst |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OAEP[20] | TDP | PDOW | uniform | 0 | ✓ | ? | ? | ? |
| OAEP+[21] | TDP | OW | uniform | 0 | ✓ | ? | ? | ? |
| Q-OAEP[36] | TIF | PDOW | uniform | \(\ge\) 126 bytes | ✓ | ? | ? | ✓ |
| Our OAEP<sup>†</sup> | ATIF | PDOW | flexible | 32 bytes | ✓ | ✓ | ✓ | ✓ |

Compared to OAEP variants, including OAEP, OAEP+ and Q-OAEP, our new OAEP<sup>†</sup> transform enjoys the following advantages:

(1) OAEP<sup>†</sup> *admits efficient post-quantum instantiations from NTRU.* Compared to the OAEP and OAEP+ transforms, whose building block is a trapdoor permutation (TDP) that has hardly any instantiation from isogenies and lattices, our OAEP<sup>†</sup> admits ATIF which has instantiation from NTRU, allowing post-quantum security of the obtained scheme.

<!-- PDF page 32 -->

Compared to Q-OAEP, which uses trapdoor injective function (TIF) as building blocks and requires perfect injectivity of TIF, our OAEP<sup>†</sup> requires only overwhelming injectivity for ATIF and support more flexible pre-image distributions for ATIF.

In particular, this allows our OAEP<sup>†</sup> transform to accommodate the trapdoor injective function \(\mathsf{F}_{\mathsf{NTRU}}\) contained in NTRU-HPS-2048677 (a third-round KEM candidate submitted to NIST) [14] and keeps its optimized advantage keeps its optimized advantage while helping it to achieve CCA security, pseudo-randomness, anonymity and robustness.

(2) OAEP<sup>†</sup> *achieves CCA security with security decay only* \(\epsilon^{1/2}\) *from* \(\epsilon\)*-PDOW of* ATIF *in the QRO model.* The security decay \(\epsilon^{1/2}\) is much better than \(\epsilon^{1/8}\) in Q-OAEP.

(3) OAEP<sup>†</sup> *avoids an additional hash function and supports flexible pre-image distribution of* ATIF. Our OAEP<sup>†</sup> makes use of only two hash functions for levering CCA security (no additional hash function involved). Notably, our OAEP<sup>†</sup> is structured with two hash functions in a way differently from OAEP and admits more flexible pre-image distributions for ATIF.

### 6.3 Comparison to FO-based schemes

**Table 7:** Comparison to schemes from FO transform

| Scheme | IND-CCA | ANO-CCA | PR-CCA | ROB-CCA |
| --- | --- | --- | --- | --- |
| Kyber [8] | ✓ | ✓ | ✓ | × |
| NTRU+ [28] | ✓ | ✓ | ✓ | ? |
| NTRU-HPS [14] | ✓ | ✓ | ✓ | × |
| Our OAEP-NTRU | ✓ | ✓ | ✓ | ✓ |

Our \(\mathsf{KEM}\) is based on the OAEP<sup>†</sup> transform, which differs from the commonly used FO transform in the construction of CCA-secure KEMs. This choice gives us advantages as follows:

(1) OAEP<sup>†</sup> *is more side-channel secure.* Unlike FO transform, OAEP<sup>†</sup> does not need re-encryption check in the decapsulation algorithm, which improves the decapsulation efficiency and avoids potential side-channel attacks due to re-encryption [38].

More precisely, recall than in the FO transform, its re-encryption step involves multiple complex operations (re-generating error vectors, polynomial arithmetic, and NTT transformations), making it more vulnerable to side-channel attacks (like [25, 33]). Accordingly, it is expensive to protect the re-encryption step in FO against side-channel attacks.

In contrast, in OAEP<sup>†</sup>, the key confirmation step only performs a hash comparison (which checks whether the hash value of \(H\) begins with

<!-- PDF page 33 -->

\(\sigma'\)). Therefore, it is easier to resist side-channel attacks in this step, e.g., by using a side-channel secure hash function [34, 37] and a constant-time string comparison.

(2) Compared to the NIST standardized KEM scheme Kyber512 [8], our \(\mathsf{KEM}^1_{\mathsf{NTRU}}\) is faster. \(\mathsf{KEM}^2_{\mathsf{NTRU}}\) shares a same basic underlying NTRU as NTRU-hps2048677, keeps optimized parameters of the basic NTRU and is comparable to the FO-variant NTRU-hps2048677.

(3) Compared to NTRU+KEM576 and NTRU+PKE576, the final scheme of Korean PQC competition [2], our \(\mathsf{KEM}^1_{\mathsf{NTRU}}\) and \(\mathsf{KEM}^2_{\mathsf{NTRU}}\) are a little bit slower. However, the security proofs of NTRU+KEM576 and NTRU+PKE576 rely on computational injectivity of \(\mathsf{F}\), and has a security gap as pointed out in [11] (See Sect. 3.4.2 in [11]). This gap was admitted by its submitter [1].

### 6.4 Limitations

A limitation of our OAEP-NTRU is that its strong correctness guarantee pays a price of slightly fast growing parameters. Our design needs every honestly generated ciphertext decrypts correctly except for a negligible fraction of key pairs. This results in strong correctness, which is better than the usual average-case correctness, but makes parameter selection more conservative. In particular, as the target security level increases, the lattice dimension and modulus need to grow faster in order to simultaneously guarantee hardness and strong correctness. This leads to larger public keys and ciphertexts than those schemes with average-case correctness. One possible way to relax this limitation is to adopt the average-case correctness notion. In this way, one can gain better efficiency for OAEP-NTRU with smaller parameters while preserving the same security levels.

## References

[1] Kpqc-bulletin (2024), `https://groups.google.com/g/kpqc-bulletin/c/LC9IpjasXac`

[2] Kpqc competition (2025), `https://www.kpqc.or.kr/competition_02.html`

[3] Albrecht, M.R.: On dual lattice attacks against small-secret LWE and parameter choices in HElib and SEAL. In: Coron, J.S., Nielsen, J.B. (eds.) EUROCRYPT 2017, Part II. LNCS, vol. 10211, pp. 103–129. Springer, Cham (Apr / May 2017). `https://doi.org/10.1007/978-3-319-56614-6_4`

[4] Albrecht, M.R., Göpfert, F., Virdia, F., Wunderer, T.: Revisiting the expected cost of solving uSVP and applications to LWE. In: Takagi,

<!-- PDF page 34 -->

T., Peyrin, T. (eds.) ASIACRYPT 2017, Part I. LNCS, vol. 10624, pp. 297–322. Springer, Cham (Dec 2017). `https://doi.org/10.1007/978-3-319-70694-8_11`

[5] Albrecht, M.R., Player, R., Scott, S.: On the concrete hardness of learning with errors. J. Math. Cryptol. **9**(3), 169–203 (2015), `http://www.degruyter.com/view/j/jmc.2015.9.issue-3/jmc-2015-0016/jmc-2015-0016.xml`

[6] Alkim, E., Ducas, L., Pöppelmann, T., Schwabe, P.: Post-quantum key exchange - A new hope. In: Holz, T., Savage, S. (eds.) USENIX Security 2016. pp. 327–343. USENIX Association (Aug 2016)

[7] Ambainis, A., Hamburg, M., Unruh, D.: Quantum security proofs using semi-classical oracles. In: Boldyreva, A., Micciancio, D. (eds.) CRYPTO 2019, Part II. LNCS, vol. 11693, pp. 269–295. Springer, Cham (Aug 2019). `https://doi.org/10.1007/978-3-030-26951-7_10`

[8] Avanzi, R., Bos, J., Ducas, L., Kiltz, E., Lepoint, T., Lyubashevsky, V., Schanck, J.M., Schwabe, P., Seiler, G., Stehlé, D.: CRYSTALS-Kyber algorithm specifications and supporting documentation `https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf`

[9] Bai, S., Galbraith, S.D.: Lattice decoding attacks on binary LWE. In: Susilo, W., Mu, Y. (eds.) ACISP 14. LNCS, vol. 8544, pp. 322–337. Springer, Cham (Jul 2014). `https://doi.org/10.1007/978-3-319-08344-5_21`

[10] Bellare, M., Rogaway, P.: Optimal asymmetric encryption. In: Santis, A.D. (ed.) EUROCRYPT'94. LNCS, vol. 950, pp. 92–111. Springer, Berlin, Heidelberg (May 1995). `https://doi.org/10.1007/BFb0053428`

[11] Bernstein, D.J., Cottaar, J., Giandomenico, E.D., Hövelmanns, K., Hülsing, A., Kudinov, M., Lange, T., Mahzoun, M., Meijers, M., Pellegrini, A., Ravagnani, A., Ritsch, S., Schäge, S., Tang, T., Trimoska, M., Vorstermans, M., Weber, F.J.: Report on evaluation of KpqC round-2 candidates. Cryptology ePrint Archive, Paper 2024/2077 (2024), `https://eprint.iacr.org/2024/2077`

[12] Bernstein, D.J., Persichetti, E.: Towards KEM unification. Cryptology ePrint Archive, Report 2018/526 (2018), `https://eprint.iacr.org/2018/526`

[13] Bjørstad, T.E., Dent, A.W., Smart, N.P.: Efficient kems with partial message recovery. In: Galbraith, S.D. (ed.) Cryptography and Coding, 11th IMA International Conference, Cirencester, UK, December 18-20, 2007, Proceedings. Lecture Notes in Computer Science, vol. 4887, pp. 233–256. Springer (2007). `https://doi.org/10.1007/978-3-540-77272-9_15`, `https://doi.org/10.1007/978-3-540-77272-9_15`

<!-- PDF page 35 -->

[14] Chen, C., Danba, O., Hoffstein, J., Hülsing, A., Rijneveld, J., Schanck, J.M., Schwabe, P., Whyte, W., Zhang, Z.: Algorithm specifications and supporting documentation. Brown University and Onboard security company, Wilmington USA (2019), `https://ntru.org.`

[15] Chen, Y., Nguyen, P.Q.: BKZ 2.0: Better lattice security estimates. In: Lee, D.H., Wang, X. (eds.) ASIACRYPT 2011. LNCS, vol. 7073, pp. 1–20. Springer, Berlin, Heidelberg (Dec 2011). `https://doi.org/10.1007/978-3-642-25385-0_1`

[16] Dachman-Soled, D., Ducas, L., Gong, H., Rossi, M.: LWE with side information: Attacks and concrete security estimation. In: Micciancio, D., Ristenpart, T. (eds.) CRYPTO 2020, Part II. LNCS, vol. 12171, pp. 329–358. Springer, Cham (Aug 2020). `https://doi.org/10.1007/978-3-030-56880-1_12`

[17] Don, J., Fehr, S., Majenz, C., Schaffner, C.: Online-extractability in the quantum random-oracle model. In: Dunkelman, O., Dziembowski, S. (eds.) EUROCRYPT 2022, Part III. LNCS, vol. 13277, pp. 677–706. Springer, Cham (May / Jun 2022). `https://doi.org/10.1007/978-3-031-07082-2_24`

[18] Ducas, L., van Woerden, W.P.J.: NTRU fatigue: How stretched is overstretched? In: Tibouchi, M., Wang, H. (eds.) ASIACRYPT 2021, Part IV. LNCS, vol. 13093, pp. 3–32. Springer (2021). `https://doi.org/10.1007/978-3-030-92068-5_1`

[19] Duman, J., Hövelmanns, K., Kiltz, E., Lyubashevsky, V., Seiler, G., Unruh, D.: A thorough treatment of highly-efficient NTRU instantiations. In: Boldyreva, A., Kolesnikov, V. (eds.) PKC 2023, Part I. LNCS, vol. 13940, pp. 65–94. Springer, Cham (May 2023). `https://doi.org/10.1007/978-3-031-31368-4_3`

[20] Ebrahimi, E.: Post-quantum security of plain OAEP transform. In: Hanaoka, G., Shikata, J., Watanabe, Y. (eds.) PKC 2022, Part I. LNCS, vol. 13177, pp. 34–51. Springer, Cham (Mar 2022). `https://doi.org/10.1007/978-3-030-97121-2_2`

[21] Ebrahimi, E.: From plaintext-extractability to IND-CCA security. In: Smith, B., Wu, H. (eds.) SAC 2022. LNCS, vol. 13742, pp. 419–436. Springer, Cham (Aug 2024). `https://doi.org/10.1007/978-3-031-58411-4_19`

[22] Espitau, T., Joux, A., Kharchenko, N.: On a dual/hybrid approach to small secret LWE - A dual/enumeration technique for learning with errors and application to security estimates of FHE schemes. In: Bhargavan, K., Oswald, E., Prabhakaran, M. (eds.) INDOCRYPT 2020. LNCS, vol. 12578, pp. 440–462. Springer, Cham (Dec 2020). `https://doi.org/10.1007/978-3-030-65277-7_20`

<!-- PDF page 36 -->

[23] Fujisaki, E., Okamoto, T.: Secure integration of asymmetric and symmetric encryption schemes. In: Wiener, M.J. (ed.) CRYPTO'99. LNCS, vol. 1666, pp. 537–554. Springer, Berlin, Heidelberg (Aug 1999). `https://doi.org/10.1007/3-540-48405-1_34`

[24] Gaborit, P., Aguilar-Melchor, C., Aragon, N., Bettaieb, S., Bidoux, L., Blazy, O., Deneuville, J.C., Persichetti, E., Zémor, G., Bos, J., et al.: Hamming quasi-cyclic (HQC) (2025)

[25] Guo, Q., Johansson, T., Nilsson, A.: A key-recovery timing attack on post-quantum primitives using the Fujisaki-Okamoto transformation and its application on FrodoKEM. In: Micciancio, D., Ristenpart, T. (eds.) CRYPTO 2020, Part II. LNCS, vol. 12171, pp. 359–386. Springer, Cham (Aug 2020). `https://doi.org/10.1007/978-3-030-56880-1_13`

[26] Hoffstein, J., Pipher, J., Silverman, J.H.: NTRU: A ring-based public key cryptosystem. In: Buhler, J. (ed.) Algorithmic Number Theory, Third International Symposium, ANTS-III, Portland, Oregon, USA, June 21-25, 1998, Proceedings. Lecture Notes in Computer Science, vol. 1423, pp. 267–288. Springer (1998). `https://doi.org/10.1007/BFB0054868`, `https://doi.org/10.1007/BFb0054868`

[27] Howgrave-Graham, N.: A hybrid lattice-reduction and meet-in-the-middle attack against NTRU. In: Menezes, A. (ed.) CRYPTO 2007. LNCS, vol. 4622, pp. 150–169. Springer, Berlin, Heidelberg (Aug 2007). `https://doi.org/10.1007/978-3-540-74143-5_9`

[28] Kim, J., Park, J.H.: NTRU+: Compact construction of ntru using simple encoding method (2022), `https://sites.google.com/view/ntruplus`

[29] Kirchner, P., Fouque, P.A.: Revisiting lattice attacks on overstretched NTRU parameters. In: Coron, J.S., Nielsen, J.B. (eds.) EUROCRYPT 2017, Part I. LNCS, vol. 10210, pp. 3–26. Springer, Cham (Apr / May 2017). `https://doi.org/10.1007/978-3-319-56620-7_1`

[30] Liu, M., Nguyen, P.Q.: Solving BDD by enumeration: An update. In: Dawson, E. (ed.) CT-RSA 2013. LNCS, vol. 7779, pp. 293–309. Springer, Berlin, Heidelberg (Feb / Mar 2013). `https://doi.org/10.1007/978-3-642-36095-4_19`

[31] Lyubashevsky, V., Seiler, G.: NTTRU: Truly fast NTRU using NTT. IACR TCHES **2019**(3), 180–201 (2019). `https://doi.org/10.13154/tches.v2019.i3.180-201`, `https://tches.iacr.org/index.php/TCHES/article/view/8293`

[32] Postlethwaite, E.W., Virdia, F.: On the success probability of solving unique SVP via BKZ. In: Garay, J. (ed.) PKC 2021, Part I. LNCS, vol. 12710, pp. 68–98. Springer, Cham (May 2021). `https://doi.org/10.1007/978-3-030-75245-3_4`

<!-- PDF page 37 -->

[33] Ravi, P., Roy, S.S., Chattopadhyay, A., Bhasin, S.: Generic side-channel attacks on CCA-secure lattice-based PKE and KEMs. IACR TCHES **2020**(3), 307–335 (2020). `https://doi.org/10.13154/tches.v2020.i3.307-335`, `https://tches.iacr.org/index.php/TCHES/article/view/8592`

[34] Schwabe, P., Stoffelen, K.: All the AES you need on Cortex-M3 and M4. In: Avanzi, R., Heys, H.M. (eds.) SAC 2016. LNCS, vol. 10532, pp. 180–194. Springer, Cham (Aug 2016). `https://doi.org/10.1007/978-3-319-69453-5_10`

[35] Shoup, V.: OAEP reconsidered. In: Kilian, J. (ed.) CRYPTO 2001. LNCS, vol. 2139, pp. 239–259. Springer, Berlin, Heidelberg (Aug 2001). `https://doi.org/10.1007/3-540-44647-8_15`

[36] Targhi, E.E., Unruh, D.: Post-quantum security of the Fujisaki-Okamoto and OAEP transforms. In: Hirt, M., Smith, A.D. (eds.) TCC 2016-B, Part II. LNCS, vol. 9986, pp. 192–216. Springer, Berlin, Heidelberg (Oct / Nov 2016). `https://doi.org/10.1007/978-3-662-53644-5_8`

[37] Ueno, R., Homma, N., Aoki, T.: Toward more efficient DPA-resistant AES hardware architecture based on threshold implementation. In: Guilley, S. (ed.) COSADE 2017. LNCS, vol. 10348, pp. 50–64. Springer, Cham (Apr 2017). `https://doi.org/10.1007/978-3-319-64647-3_4`

[38] Ueno, R., Xagawa, K., Tanaka, Y., Ito, A., Takahashi, J., Homma, N.: Curse of re-encryption: A generic power/EM analysis on post-quantum KEMs. IACR TCHES **2022**(1), 296–322 (2022). `https://doi.org/10.46586/tches.v2022.i1.296-322`

[39] Unruh, D.: Non-interactive zero-knowledge proofs in the quantum random oracle model. In: Oswald, E., Fischlin, M. (eds.) EUROCRYPT 2015, Part II. LNCS, vol. 9057, pp. 755–784. Springer, Berlin, Heidelberg (Apr 2015). `https://doi.org/10.1007/978-3-662-46803-6_25`

[40] Xagawa, K.: Anonymity of NIST PQC round 3 KEMs. In: Dunkelman, O., Dziembowski, S. (eds.) EUROCRYPT 2022, Part III. LNCS, vol. 13277, pp. 551–581. Springer, Cham (May / Jun 2022). `https://doi.org/10.1007/978-3-031-07082-2_20`

[41] Zhandry, M.: A note on the quantum collision and set equality problems. Quantum Inf. Comput. **15**(7&8), 557–567 (2015). `https://doi.org/10.26421/QIC15.7-8-2`, `https://doi.org/10.26421/QIC15.7-8-2`

<!-- PDF page 38 -->

## A Security Proofs for OAEP<sup>†</sup>

In this appendix, we provide security proofs of the security properties of the OAEP<sup>†</sup> transform in QROM.

### A.1 Lemmas for Quantum Random Oracles

In the quantum world, a quantum algorithm \(\mathcal{A}\) can perform superposition queries to the random oracle \(H\), and then oracle \(H\) behaves as a unitary operation \(|x\rangle|y\rangle \mapsto |x\rangle|y \oplus H(x)\rangle\). In this case, \(H\) becomes a quantum random oracle.

We recall the online-extractable technique [17]. First, we define \(\Gamma(f)\) and \(\Gamma'(f)\) which are associated with a function \(f\).

**Definition 18 ([17]).** Let \(f : \mathcal{X} \times \{0,1\}^n \to \mathcal{C}\) be an arbitrary fixed function. Define \(\Gamma(f) := \max_{x,c} \lvert\{y \mid f(x,y) = c\}\rvert\), \(\Gamma'(f) := \max_{x \ne x', y'} \lvert\{y \mid f(x,y) = f(x',y')\}\rvert\).

Roughly speaking, the online-extractable technique in [17] suggests that a random oracle \(H(\cdot)\) can be successfully simulated and the pre-image \(x\) can be successfully extracted from the image \(c = f(x, H(x))\) by an efficient extractable random oracle simulator \(\mathsf{eRO} = (\mathsf{eRO.RO}, \mathsf{eRO.E})\). The following theorem makes the statement formal.

**Theorem 19 (Theorem 4.3 in [17]).** Let \(H\) be a random oracle, and \(\Gamma(\cdot)\) and \(\Gamma'(\cdot)\) be defined as per Def. 18. There exists an efficient extractable random oracle simulator \(\mathsf{eRO} = (\mathsf{eRO.RO}, \mathsf{eRO.E})\) satisfying the following properties.

(1) If \(\mathsf{eRO.E}\) is unused, \(\mathsf{eRO.RO}\) is perfectly indistinguishable from the random oracle \(H \colon \mathcal{X} \to \{0,1\}^n\).

(2.a) Any two subsequent independent queries to \(\mathsf{eRO.RO}\) commute. We refer two subsequent queries as being independent if the input to one query does not depend on the output of the other.

(2.b) Any two subsequent independent queries to \(\mathsf{eRO.E}\) commute.

(2.c) Any two subsequent independent queries to \(\mathsf{eRO.E}\) and \(\mathsf{eRO.RO}\) are \(8\sqrt{2\Gamma(f)/2^n}\)-almost-commute.

(3) (Proposition 4.5 in [17].) Consider a query algorithm \(\mathcal{A}\) that makes \(q\) queries to \(\mathsf{eRO.RO}\) but no query to \(\mathsf{eRO.E}\), outputting some \((c_1, \ldots, c_\ell) \in \mathcal{C}^\ell\) and \((x_1, \ldots, x_\ell) \in \mathcal{X}^\ell\). Suppose that \((y_1, \ldots, y_\ell)\) is obtained by making \(\ell\) additional queries to \(\mathsf{eRO.RO}\) on input \((x_1, \ldots, x_\ell)\), and \((\hat{x}_1, \ldots, \hat{x}_\ell)\) obtained by making \(\ell\) additional queries to \(\mathsf{eRO.E}(f, c_i)\) for each \(i \in [\ell]\). Then

\[
\Pr_{\substack{(c_1,x_1,\ldots,c_\ell,x_\ell) \leftarrow \mathcal{A}^{\mathsf{eRO.RO}}, \\ y_i \leftarrow \mathsf{eRO.RO}(x_i), \\ \hat{x}_i \leftarrow \mathsf{eRO.E}(f,c_i)}} \left[ \exists i : \hat{x}_i \ne x_i \wedge f(x_i, y_i) = c_i \right] \le \frac{300(q+\ell+1)^3 \Gamma'(f) + 2}{2^n} . \tag{1}
\]

<!-- PDF page 39 -->

Furthermore, according to (2.c), the above \(\ell\) queries to \(\mathsf{eRO.RO}\) and the \(\ell\) independent queries to \(\mathsf{eRO.E}\) can be arbitrarily interleaved, resulting in \(8\ell^2\sqrt{\frac{2\Gamma(f)}{2^n}}\) augument in the right-side of (1).

Next, let us recall the semi-classical oracle and the punctured oracle, and then recall the semi-classical O2H lemma proposed in [7].

**Definition 20 (Semi-Classical Oracle and Punctured Oracle).** Let \(f_{\mathcal{S}}(x)\) be an indicator function for a set \(\mathcal{S}\), which outputs 1 if \(x \in \mathcal{S}\) and 0 otherwise. A semi-classical oracle \(\mathcal{O}_{\mathcal{S}}^{SC}\) for a set \(\mathcal{S}\) is defined as follows: on input \(|x\rangle\), it computes and measures \(f_{\mathcal{S}}(x)\) in an auxiliary qubit \(|f_{\mathcal{S}}(x)\rangle\) indicating whether \(x \in \mathcal{S}\) or not. For an oracle \(H\), the punctured oracle \(H \backslash \mathcal{S}\) is oracle \(H\) punctured on \(\mathcal{S}\), which upon an input \(x\) first queries \(\mathcal{O}_{\mathcal{S}}^{SC}(x)\) and then queries \(H(x)\).

**Lemma 21 (Semi-Classical O2H Lemma, Part of Theorem 1 in [7]).** Let \(\mathcal{S}\) be a random subset of \(\mathcal{X}\). Let \(G, H : \mathcal{X} \to \mathcal{Y}\) be random oracles satisfying \(G(x) = H(x)\) for all \(x \notin \mathcal{S}\). Let \(z\) be a random bit-string such that \(\mathcal{S}, G, H, z\) may have arbitrary joint distribution. Let \(\mathcal{A}^{\mathcal{O}}\) be a quantum oracle algorithm which makes at most \(q\) queries to oracle \(\mathcal{O}\). In the execution of \(\mathcal{A}^{G \backslash \mathcal{S}}\), let \(\mathsf{Find}\) be the event that any of measurements of \(|f_{\mathcal{S}}(x)\rangle\) returns 1. Define

\[
\begin{aligned}
P_{left} &:= \Pr\left[b = 1 : b \leftarrow \mathcal{A}^{H}(z)\right], \\
P_{right} &:= \Pr\left[b = 1 \wedge \neg\mathsf{Find} : b \leftarrow \mathcal{A}^{G \backslash \mathcal{S}}(z)\right], \quad P'_{right} := \Pr\left[b = 1 : b \leftarrow \mathcal{A}^{G}(z)\right], \\
P_{find} &:= \Pr\left[\mathsf{Find} : \mathcal{A}^{G \backslash \mathcal{S}}(z)\right].
\end{aligned}
\]

Then \(\lvert P_{left} - P_{right} \rvert \le 2\sqrt{(q+1) \cdot P_{find}}\), \(\lvert P_{left} - P'_{right} \rvert \le 2\sqrt{(q+1) \cdot P_{find}}\) and \(\left\lvert \sqrt{P_{left}} - \sqrt{P_{right}} \right\rvert \le 2\sqrt{(q+1) \cdot P_{find}}\), \(\left\lvert \sqrt{P_{left}} - \sqrt{P'_{right}} \right\rvert \le 2\sqrt{(q+1) \cdot P_{find}}\).

**Lemma 22 (Search in Semi-Classical Oracle, Theorem 2 in [7]).** Let \(\mathcal{O}_{\mathcal{S}}^{SC}\) be a semi-classical oracle with domain \(\mathcal{X}\). Then \(\mathcal{O}_{\emptyset}^{SC}\) is just a quantum oracle. Let \(\mathcal{S} \subseteq \mathcal{X}\) and \(z \in \{0,1\}^*\) such that \(\mathcal{S}, z\) may have arbitrary joint distribution. Let \(\mathcal{A}^{\mathcal{O}_{\mathcal{S}}^{SC}}(z)\) be any quantum oracle algorithm making at most \(q\) queries to \(\mathcal{O}_{\mathcal{S}}^{SC}\).

Let \(\mathcal{B}\) be an algorithm that, on input \(z\), chooses \(i \xleftarrow{\$} [q]\), runs \(\mathcal{A}^{\mathcal{O}_{\emptyset}^{SC}}(z)\) until (just before) the \(i\)-th query, and then measures all query input registers in the computational basis and outputs the set \(T\) of measurement outcomes. Then

\[
\Pr\left[\mathsf{Find} : \mathcal{A}^{\mathcal{O}_{\mathcal{S}}^{SC}}(z)\right] \le 4q \cdot \Pr\left[\mathcal{S} \cap \mathcal{T} \ne \emptyset : \mathcal{T} \leftarrow \mathcal{B}(z)\right].
\]

Next we recall the adaptive version of O2H lemma. Compared to the semi-classical O2H lemma where the punctured set \(S\) is fixed beforehand, the quantum adversary may have interactions with a classical algorithm \(\mathcal{C}\), so it can adaptively choose a punctured point \(\bar{x}\) based on what it has learned from the interactions. This adaptive O2H lemma was originally proposed for the design of non-interactive zero-knowledge proof and signature schemes in QROM [39].

<!-- PDF page 40 -->

**Lemma 23 (Adaptive O2H Lemma, Lemma 9 in [39]).** Let \(H : \{0,1\}^* \to \{0,1\}^n\) be a random oracle. Consider the following algorithms:

- The oracle algorithm \(\mathcal{C}_0^H\), that makes at most \(q_0\) (quantum) queries to \(H\).
- The classical algorithm \(\bar{\mathcal{C}}\), that may access the classical part of the final state of \(\mathcal{C}_0^H\), and has output of collision entropy at least \(k\) for every initial state.
- The oracle algorithm \(\mathcal{C}_1^H\), that may access the final states of \(\mathcal{C}_0^H\) and \(\bar{C}\) and makes at most \(q_1\) (quantum) queries to \(H\).
- Let \(\mathcal{C}'^H\) be an oracle algorithm, that on input \((j, B, \bar{x})\) does the following: run \(\mathcal{C}_1^H(st, \bar{x}, B)\) until (just before) the \(j\)-th query, measure the argument of the query in the computational basis, output the measurement outcome. (When \(\mathcal{C}_1^H(st, \bar{x}, B)\) makes less than \(j\) queries, \(\mathcal{C}'^H\) outputs \(\bot\).)

Let
\[
\begin{aligned}
P_A^1 &:= \Pr\left[\beta = 1 : (\bar{m}, st) \leftarrow \mathcal{C}_0^H, \bar{x} \leftarrow \bar{\mathcal{C}}(\bar{m}), \beta \leftarrow \mathcal{C}_1^H(st, \bar{x}, H(\bar{x}))\right],\\
P_A^2 &:= \Pr\left[\beta = 1 : (\bar{m}, st) \leftarrow \mathcal{C}_0^H, \bar{x} \leftarrow \bar{\mathcal{C}}(\bar{m}), B \leftarrow_{\$} \{0,1\}^n, \beta \leftarrow \mathcal{C}_1^H(st, \bar{x}, B)\right],\\
P_C &:= \Pr\left[\bar{x} = \bar{x}' : (\bar{m}, st) \leftarrow \mathcal{C}_0^H, \bar{x} \leftarrow_{\$} \bar{\mathcal{C}}(\bar{m}), B \leftarrow_{\$} \{0,1\}^n, j \leftarrow_{\$} [q_1], \bar{x}' \leftarrow \mathcal{C}'^H(j, B, \bar{x})\right].
\end{aligned}
\]

Then \(\left\lvert P_A^1 - P_A^2 \right\rvert \le 2 q_1 \sqrt{P_C} + (4 + \sqrt{2}) \sqrt{q_0} 2^{-k/4}\).

**Lemma 24 (Theorem 3.1 in [41]).** Let \(\mathcal{X}\) and \(\mathcal{Y}\) be finite sets. Let \(H : \mathcal{X} \to \mathcal{Y}\) be a random oracle. If an unbounded-time quantum adversary \(\mathcal{A}\) makes a (quantum) query to \(H\) at most \(q\) times, then we have

\[
\Pr\left[H(x_0) = H(x_1) \wedge x_0 \neq x_1 : (x_0, x_1) \leftarrow \mathcal{A}^H\right] \le \frac{648(q+1)^3}{\lvert \mathcal{Y} \rvert} .
\]

### A.2 Proof of IND-CCA Security

*Proof of Theorem 15.* We now consider a sequence of games for a *fixed* key pair \((\mathsf{F}, \mathsf{F}^{-1})\) and analyze \(\mathcal{A}\)'s advantages in these games. Define \(\mathsf{G}_i \Rightarrow 1\) as the event \(b = b'\) in \(\mathsf{G}_i\).

Let \(\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A})\) be \(\mathcal{A}\)'s advantage for the key pair \((\mathsf{F}, \mathsf{F}^{-1})\). We know that \(\mathsf{Adv}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) = \underset{\mathsf{F},\mathsf{F}^{-1}}{\mathbb{E}}\left[\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A})\right]\). Note that \(\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A}) \le 1\) for all \((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\). Due to the \(\eta\)-injective error of \(\mathcal{F}\), we have

\[
\mathsf{Adv}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) \le \underset{\text{injective } \mathsf{F},\mathsf{F}^{-1}}{\mathbb{E}}\left[\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A})\right] + \eta .
\]

In the following games we focus on \(\mathcal{A}\)'s advantage on those injective pairs \((\mathsf{F}, \mathsf{F}^{-1})\), which satisfies \(\mathsf{F}^{-1}(\mathsf{F}(x_1, x_2)) = (x_1, x_2)\) for all \((x_1, x_2) \in \mathcal{X}_1 \times \mathcal{X}_2\).

The proof of Theorem 15 proceeds via games \(\mathsf{G}_0\)-\(\mathsf{G}_6\) and showing \(\lvert\Pr[\mathsf{G}_i \Rightarrow 1] - \Pr[\mathsf{G}_{i-1} \Rightarrow 1]\rvert \le \mathsf{negl}(\lambda)\) for \(i \in [6]\). The pseudo-codes of \(\mathsf{G}_0\)-\(\mathsf{G}_6\) are shown in Fig. 8. To prove \(\lvert\Pr[\mathsf{G}_3 \Rightarrow 1] - \Pr[\mathsf{G}_2 \Rightarrow 1]\rvert \le \mathsf{negl}(\lambda)\), we further consider games from \(\mathsf{G}_3 = \mathsf{G}_{3.1}\) to \(\mathsf{G}_{3.8}\) whose pseudo-codes are shown in Fig. 9.

<!-- PDF page 41 -->

**Game Setup \(\mathsf{G}_0\)-\(\mathsf{G}_6\)**

01: \((pk, sk) := (\mathsf{F}, \mathsf{F}^{-1})\) \
02: \(b \leftarrow_{\$} \{0,1\}\) \
03: \(x_1^* \leftarrow \psi_1\) //\(\mathsf{G}_6\) \
04: \(x_2^* \leftarrow \psi_2\) \
05: \((m_0, m_1, st) \leftarrow \mathcal{A}^{G,H,\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_0\)-\(\mathsf{G}_3\) \
06: \((m_0, m_1, st) \leftarrow \mathcal{A}^{G,\mathsf{eRO.RO},\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_4\) \
07: \((m_0, m_1, st) \leftarrow \mathcal{A}^{\overline{G}\setminus\{x_2^*\},\mathsf{eRO.RO},\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_5\)-\(\mathsf{G}_6\) \
08: \(x_1^* := \mathsf{Encode}(m_b, G(x_2^*))\) //\(\mathsf{G}_0\)-\(\mathsf{G}_5\) \
09: \(c^* := \mathsf{F}(x_1^*, x_2^*)\) \
10: \((\sigma^*, k^*) := H(pk, x_1^*, x_2^*)\) //\(\mathsf{G}_0\)-\(\mathsf{G}_2\) \
11: \(\sigma^* \leftarrow_{\$} \{0,1\}^{\lambda}, k^* \leftarrow_{\$} \{0,1\}^{\lambda}\) //\(\mathsf{G}_3\)-\(\mathsf{G}_6\) \
12: \(ct^* := (c^*, \sigma^*), k_0^* := k^*, k_1^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
13: \(b' \leftarrow \mathcal{A}^{G,H,\mathrm{Decap}_{ct^*}}(st, ct^*, k_b^*)\) //\(\mathsf{G}_0\)-\(\mathsf{G}_3\) \
14: \(b' \leftarrow \mathcal{A}^{G,\mathsf{eRO.RO},\mathrm{Decap}_{ct^*}}(st, ct^*, k_b^*)\) //\(\mathsf{G}_4\) \
15: \(b' \leftarrow \mathcal{A}^{\overline{G}\setminus\{x_2^*\},\mathsf{eRO.RO},\mathrm{Decap}_{ct^*}}(st, ct^*, k_b^*)\) //\(\mathsf{G}_5\)-\(\mathsf{G}_6\) \
16: Return \(b = b'\)

**\(\mathrm{Dec}_{ct^*}(ct)\) \(\mathsf{G}_0\)-\(\mathsf{G}_6\)**

17: If \(ct = ct^*\): Return \(\bot\) \
18: Parse \(ct^* := (c^*, \sigma^*)\) \
19: Parse \(ct := (c, \sigma)\) \
20: If \(c = c^*\): Return \(\bot\) //\(\mathsf{G}_1\)-\(\mathsf{G}_6\) \
21: \((x_1, x_2) := \mathsf{F}^{-1}(c)\) //\(\mathsf{G}_0\)-\(\mathsf{G}_3\) \
22: \((pk', x_1, x_2) := \mathsf{eRO.E}(f, \sigma)\) //\(\mathsf{G}_4\)-\(\mathsf{G}_6\) \
23: If \(pk' \neq pk\): Return \(\bot\) //\(\mathsf{G}_4\)-\(\mathsf{G}_6\) \
24: If \((x_1, x_2) = \bot\): Return\(\bot\) //\(\mathsf{G}_0\)-\(\mathsf{G}_1\) \
25: If \(\mathsf{F}(x_1, x_2) \neq c\) : Return \(\bot\) //\(\mathsf{G}_2\)-\(\mathsf{G}_6\) \
26: \((\sigma', k) := H(pk, x_1, x_2)\) //\(\mathsf{G}_0\)-\(\mathsf{G}_3\) \
27: \((\sigma', k) := \mathsf{eRO.RO}(pk, x_1, x_2)\) //\(\mathsf{G}_4\)-\(\mathsf{G}_6\) \
28: If \(\sigma' \neq \sigma\): Return \(\bot\) \
29: \(r := G(x_2)\) //\(\mathsf{G}_0\)-\(\mathsf{G}_4\) \
30: \(r := \overline{G}(x_2)\) //\(\mathsf{G}_5\)-\(\mathsf{G}_6\) \
31: If \(x_2 = x_2^*\): \(\mathsf{Find} := 1\) //\(\mathsf{G}_5\)-\(\mathsf{G}_6\) \
32: \(m := \mathsf{Decode}(x_1, r)\) \
33: Return \((m, k)\)

**Figure 8:** \(\mathsf{G}_0\)-\(\mathsf{G}_6\) for the proof of Theorem 15. If a code line has no "//", this line occurs in all games \(\mathsf{G}_0\)-\(\mathsf{G}_6\).

**Game \(\mathsf{G}_0\).** This is the original IND-CCA experiment for a fixed \((\mathsf{F}, \mathsf{F}^{-1})\), denoted by \(\mathsf{Exp}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}(\mathsf{F}, \mathsf{F}^{-1})\), except that the challenger \(\mathcal{C}\) chooses \(x_2^* \leftarrow \psi_2\) at the beginning of the game. This is a conceptual change, so we have

\[
\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A}) = \left\lvert \Pr\left[\mathsf{Exp}^{\mathsf{IND\text{-}CCA}}_{\mathsf{KEM}}(\mathsf{F}, \mathsf{F}^{-1}) \Rightarrow 1\right] - 1/2 \right\rvert = \lvert \Pr[\mathsf{G}_0 \Rightarrow 1] - 1/2 \rvert .
\]

**Game \(\mathsf{G}_1\).** \(\mathsf{G}_1\) is the same as \(\mathsf{G}_0\), except that the challenger \(\mathcal{C}\) adds a new rejection rule in Decap oracle after \(\mathcal{A}\) obtains the challenge ciphertext \(ct^* = (c^*, \sigma^*)\). In \(\mathsf{G}_1\), the new rejection rule in Decap is as follows.

- **Rejection rule:** Decap\((ct = (c, \sigma))\) will return \(\bot\) if \(c = c^*\).

\(\mathsf{G}_1\) and \(\mathsf{G}_0\) differs only when \(\mathcal{A}\) makes a decryption query \(ct = (c, \sigma)\) such that \(c = c^*\) and \(\sigma \neq \sigma^*\), but Decap\((ct = (c^*, \sigma))\) in \(\mathsf{G}_0\) does not return \(\bot\). This is impossible due to the injectivity of \(\mathsf{F}\), since \((x_1^*, x_2^*) = \mathsf{F}^{-1}(c^*) = \mathsf{F}^{-1}(c) = (x_1, x_2)\) implies \((\sigma, k) = H(pk, x_1, x_2) = H(pk, x_1^*, x_2^*) = (\sigma^*, k^*)\). So we have

\[
\Pr[\mathsf{G}_1 \Rightarrow 1] = \Pr[\mathsf{G}_0 \Rightarrow 1].
\]

**Game \(\mathsf{G}_2\).** \(\mathsf{G}_2\) is the same as \(\mathsf{G}_1\), except that the challenger \(\mathcal{C}\) changes the check rule in Decap oracle. In \(\mathsf{G}_2\), for \(\mathcal{A}\)'s decryption query Decap\((ct = (c, \sigma))\), after \(\mathcal{C}\) computes \((x_1, x_2) := \mathsf{F}^{-1}(c)\), \(\mathcal{C}\) will check whether \(c = \mathsf{F}(x_1, x_2)\) rather than check whether \((x_1, x_2) = \bot\) as did in \(\mathsf{G}_1\). Note that if \((x_1, x_2) = \bot\), it must hold \(c \neq \mathsf{F}(x_1, x_2)\). So \(\mathsf{G}_2\) and \(\mathsf{G}_1\) differ only when \((x_1, x_2) := \mathsf{F}^{-1}(c) \neq \bot\) but \(\mathsf{F}(x_1, x_2) \neq c\). By the rigidity of the underlying \(\mathsf{F}\), this event does not happen. So we have \(\Pr[\mathsf{G}_2 \Rightarrow 1] = \Pr[\mathsf{G}_1 \Rightarrow 1]\).

**Game \(\mathsf{G}_3\).** \(\mathsf{G}_3\) is the same as \(\mathsf{G}_2\), except for the generation of \((\sigma^*, k^*)\) in the challenge phase. In \(\mathsf{G}_3\), after \(\mathcal{A}\) submits \((m_0, m_1)\), \(\mathcal{C}\) samples \((\sigma^*, k^*) \leftarrow_{\$} \{0,1\}^{2\lambda}\), rather than computes \((\sigma^*, k^*) := H(pk, x_1^*, x_2^*)\) as in \(\mathsf{G}_2\).

<!-- PDF page 42 -->

Now we bound the distinguishing advantage of \(\mathsf{G}_3\) and \(\mathsf{G}_2\) using the adaptive O2H lemma (cf. Lemma 23).

Let \(\mathcal{C}_0^H\) be the challenger algorithm \(\mathcal{C}\) in the pre-challenge phase in \(\mathsf{G}_2/\mathsf{G}_3\). That is, \(\mathcal{C}_0^H\) samples \(x_2^* \leftarrow \psi_2\), samples \(b \leftarrow \{0,1\}\), invokes \((m_0, m_1, st) \leftarrow \mathcal{A}(pk = \mathsf{F})\), and returns \(\bar{m} := (x_2^*, m_b)\). Let \(\bar{\mathcal{C}}\) be a part of the challenger algorithm in the challenge phase. That is, \(\bar{\mathcal{C}}(x_2^*, m_b)\) computes \(x_1^* = \mathsf{Encode}(m_b, G(x_2^*))\), \(c^* = \mathsf{F}(x_1^*, x_2^*)\) and outputs \(\bar{x} := (pk, x_1^*, x_2^*)\). Define \(\mathcal{C}_1^H(st, \bar{x} = (pk, x_1^*, x_2^*), (\sigma^*, k^*) = H(pk, x_1^*, x_2^*)\) or \((\sigma^*, k^*) \leftarrow_{\$} \{0,1\}^{2\lambda})\) as the rest of \(\mathcal{C}\) in \(\mathsf{G}_2/\mathsf{G}_3\): \(\mathcal{C}_1^H\) takes \((\sigma^*, k^*)\) as input, obtains \(ct^* = (c^*, \sigma^*)\) and \(k_0^* := k^*\), and then \(\mathcal{C}_1^H\) behaves like the part of \(\mathcal{C}\) in the after-challenge phase in \(\mathsf{G}_2\). That is, \(\mathcal{C}_1^H\) invokes \(b' \leftarrow \mathcal{A}(ct^* = (c^*, \sigma^*), k_b^*)\) and outputs \(\beta := 1\) if \(b = b'\) and \(\beta := 0\) if \(b \neq b'\).

It is easy to see that \((\mathcal{C}_0^H, \bar{\mathcal{C}}, \mathcal{C}_1^H)\) is just \(\mathsf{G}_2\) if \((\sigma^*, k^*) = H(pk, x_1^*, x_2^*)\) and it is just \(\mathsf{G}_3\) if \((\sigma^*, k^*) \leftarrow_{\$} \{0,1\}^{2\lambda}\). Here \(\mathcal{C}_0^H, \mathcal{C}_1^H\) use oracle \(H\) to answer all the \(H\) queries from \(\mathcal{A}\) and the decryption oracle. Suppose \(\mathcal{A}\) makes \(q_H'\) (so \(q_H' \le q_H\)) queries to \(H\) after it obtains \(ct^*\). Let \(P_A^1 := \Pr[\mathsf{G}_2 \Rightarrow 1]\) and \(P_A^2 := \Pr[\mathsf{G}_3 \Rightarrow 1]\). By Lemma 23, we have \(\lvert\Pr[\mathsf{G}_3 \Rightarrow 1] - \Pr[\mathsf{G}_2 \Rightarrow 1]\rvert\)

\[
\le 2 q_H' \sqrt{\Pr\left[(\hat{x}_1, \hat{x}_2) = (x_1^*, x_2^*) : (\hat{x}_1, \hat{x}_2) \leftarrow \mathcal{C}' \text{ in } \mathsf{G}_3\right]} + \frac{6\sqrt{q_H - q_H'}}{2^{\kappa/4}}, \tag{2}
\]

where \(\mathcal{C}'\) behaves just like \(\mathcal{C}\) in \(\mathsf{G}_3\) but measures \(\mathcal{A}\)'s \(j\)-th (post-challenge) query to \(H\) after \(\mathcal{A}\) obtains \((ct^*, k^*)\) and outputs the measurement outcome for \(j \leftarrow_{\$} [q_H']\).

Note that beyond \(\mathcal{A}\)'s direct hash queries to \(H\), there are also Decap oracle's queries to \(H(pk, x_1, x_2)\) resulting from \(\mathcal{A}\)'s Decap\((c, \sigma)\) queries and the intermediate values \((x_1, x_2) \leftarrow \mathsf{F}^{-1}(c)\) from Decap\((ct = (c, \sigma))\). However, hash query to \(H(pk, x_1^*, x_2^*)\) never occurs in Decap oracle in \(\mathsf{G}_3\), since Decap\((ct = (c, \sigma))\) returns \(\bot\) if \(c = c^*\) (which is equivalent to \((x_1, x_2) = (x_1^*, x_2^*)\) due to the injectivity of \(\mathsf{F}\)). Therefore, \(\mathcal{C}'\) only has to count \(j\) in \(\mathcal{A}\)'s hash queries to \(H\) after the challenge ciphertext generation, and hence (2) follows smoothly from Lemma 23.

Define \(\mathsf{Ext}\) as the event that \((\hat{x}_1, \hat{x}_2) = (x_1^*, x_2^*)\). To bound \(\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_3]\), we further hybrid \(\mathsf{G}_3\) from \(\mathsf{G}_{3.1}\) to \(\mathsf{G}_{3.8}\). We will show \(\lvert\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.i}] - \Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.(i-1)}]\rvert = \mathsf{negl}(\lambda)\) and \(\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.8}] = \mathsf{negl}(\lambda)\). Games \(\mathsf{G}_{3.1}\)-\(\mathsf{G}_{3.8}\) are shown in Fig. 9.

**Game \(\mathsf{G}_{3.1}\).** \(\mathsf{G}_{3.1}\) is the same as \(\mathsf{G}_3\), except that \(\mathcal{C}\) samples \(j \leftarrow_{\$} [q_H']\) and measures \(\mathcal{A}\)'s \(j\)-th post-challenge query to \(H\) to obtain \((\hat{x}_1, \hat{x}_2)\). It is easy to see that \(\mathcal{C}\) in \(\mathsf{G}_{3.1}\) is just \(\mathcal{C}'\) in \(\mathsf{G}_3\). Therefore, \(\mathsf{G}_{3.1}\) is identical to \(\mathsf{G}_3\). So (2) becomes

\[
\lvert\Pr[\mathsf{G}_3 \Rightarrow 1] - \Pr[\mathsf{G}_2 \Rightarrow 1]\rvert \le 2 q_H' \cdot \sqrt{\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.1}]} + \frac{6\sqrt{q_H - q_H'}}{2^{\kappa/4}} .
\]

**Game \(\mathsf{G}_{3.2}\).** \(\mathsf{G}_{3.2}\) is the same as \(\mathsf{G}_{3.1}\), except that challenger \(\mathcal{C}\) uses extractable random oracle simulator \(\mathsf{eRO} = (\mathsf{eRO.RO}, \mathsf{eRO.E})\) to simulate random oracle \(H\). More precisely, \(\mathcal{C}\) uses \(\mathsf{eRO.RO}\) to simulate \(H\) both for the hash evaluations in the Decap oracle and for \(\mathcal{A}\)'s hash query to \(H\). \(\mathcal{C}\) also main-

<!-- PDF page 43 -->

**Game Setup \(\mathsf{G}_{3.1}\)-\(\mathsf{G}_{3.8}\)**

01: \((pk, sk) := (\mathsf{F}, \mathsf{F}^{-1})\) \
02: \(b \leftarrow_{\$} \{0,1\}\), \(\mathsf{Ext} := 0, \mathsf{Find} := 0\) \
03: \(x_1^* \leftarrow \psi_1, i \leftarrow_{\$} [q_G + q_d + 1]\) //\(\mathsf{G}_{3.8}\) \
04: \(x_2^* \leftarrow \psi_2\) \
05: \((m_0, m_1, st) \leftarrow \mathcal{A}^{G,H,\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_{3.1}\) \
06: \((m_0, m_1, st) \leftarrow \mathcal{A}^{G,\mathsf{eRO.RO},\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_{3.2}\)-\(\mathsf{G}_{3.6}\) \
&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;//\(H\) is replaced with \(\mathsf{eRO.RO}\) \
07: \((m_0, m_1, st) \leftarrow \mathcal{A}^{\overline{G}\setminus\{x_2^*\},\mathsf{eRO.RO},\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_{3.7}\) \
&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;//\(G\) is replaced with \(\overline{G}\setminus\{x_2^*\}\) \
08: \((m_0, m_1, st) \leftarrow \mathcal{A}^{\overline{G},\mathsf{eRO.RO},\mathrm{Decap}_{\perp}}(pk)\) //\(\mathsf{G}_{3.8}\) \
09: \(x_1^* := \mathsf{Encode}(m_b, G(x_2^*))\) //\(\mathsf{G}_{3.1}\)-\(\mathsf{G}_{3.6}\) \
10: \(u \leftarrow_{\$} \mathcal{U}, x_1^* := \mathsf{Encode}(m_b, u)\) //\(\mathsf{G}_{3.7}\) \
11: \(c^* := \mathsf{F}(x_1^*, x_2^*)\) \
12: \(\sigma^* \leftarrow_{\$} \{0,1\}^{\lambda}, k^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
13: \(ct^* := (c^*, \sigma^*), k_0^* := k^*, k_1^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
14: \(j \leftarrow_{\$} [q_H']\) \
15: \(b' \leftarrow \mathcal{A}^{G,H,\mathrm{Decap}_{ct^*}}(st, ct^*, k^*)\) //\(\mathsf{G}_{3.1}\) \
16: \(b' \leftarrow \mathcal{A}^{G,\mathsf{eRO.RO},\mathrm{Decap}_{ct^*}}(st, ct^*, k^*)\) //\(\mathsf{G}_{3.2}\)-\(\mathsf{G}_{3.6}\) \
&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;//\(H\) is replaced with \(\mathsf{eRO.RO}\) \
17: \(b' \leftarrow \mathcal{A}^{\overline{G}\setminus\{x_2^*\},\mathsf{eRO.RO},\mathrm{Decap}_{ct^*}}(st, ct^*, k^*)\) //\(\mathsf{G}_{3.7}\) \
&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;//\(G\) is replaced with \(\overline{G}\setminus\{x_2^*\}\) \
18: \(b' \leftarrow \mathcal{A}^{\overline{G},\mathsf{eRO.RO},\mathrm{Decap}_{ct^*}}(st, ct^*, k^*)\) //\(\mathsf{G}_{3.8}\) \
19: Measure \(\mathcal{A}\)'s \(j\)-th query to \(H\) to obtain \((\hat{x}_1, \hat{x}_2)\) \
20: If \((\hat{x}_1, \hat{x}_2) = (x_1^*, x_2^*)\): \(\mathsf{Ext} := 1\) \
21: \(\hat{\sigma} := G(\hat{x}_2)\) //\(\mathsf{G}_{3.6}\) \
22: \(\hat{\sigma} := \overline{G}\setminus\{x_2^*\}(\hat{x}_2)\) //\(\mathsf{G}_{3.7}\) \
23: If \(\hat{x}_2 = x_2^*\): \(\mathsf{Find} := 1\) //\(\mathsf{G}_{3.7}\) \
24: \(\hat{\sigma} := \overline{G}(\hat{x}_2)\) //\(\mathsf{G}_{3.8}\) \
25: For all \((x_1, x_2, \sigma) \in \mathcal{L}\) : \
&emsp;&emsp;\((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\) //\(\mathsf{G}_{3.2}\) \
26: Define event \(\mathsf{Bad}\) : \(\exists (x_1, x_2, \sigma) \in \mathcal{L}\) s.t. //\(\mathsf{G}_{3.2}\)-\(\mathsf{G}_{3.4}\) \
&emsp;&emsp;\((pk, x_1, x_2) \neq (pk', x_1', x_2') \wedge \mathsf{eRO.RO}(pk, x_1, x_2) = \sigma\) \
27: Measure \(\mathcal{A}\)'s \(i\)-th query to \(\overline{G}\) to obtain \(\hat{x}_2\) //\(\mathsf{G}_{3.8}\) \
28: Return \(\mathsf{Ext}\)

**\(\mathrm{Dec}_{ct^*}(ct)\) \(\mathsf{G}_{3.1}\)-\(\mathsf{G}_{3.3}\)**

29: If \(ct = ct^*\): Return \(\bot\) \
30: Parse \(ct^* := (c^*, \sigma^*)\) \
31: Parse \(ct := (c, \sigma)\) \
32: If \(c = c^*\): Return \(\bot\) \
33: \((x_1, x_2) := \mathsf{F}^{-1}(c)\) \
34: \(\mathcal{L} := \mathcal{L} \cup \{(x_1, x_2, \sigma)\}\) //\(\mathsf{G}_{3.2}\)-\(\mathsf{G}_{3.3}\) \
35: \((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\) //\(\mathsf{G}_{3.3}\) \
36: If \(\mathsf{F}(x_1, x_2) \neq c\) : Return \(\bot\) \
37: \((\sigma', k) := H(pk, x_1, x_2)\) //\(\mathsf{G}_{3.1}\) \
38: \((\sigma', k) := \mathsf{eRO.RO}(pk, x_1, x_2)\) //\(\mathsf{G}_{3.2}\)-\(\mathsf{G}_{3.3}\) \
39: If \(\sigma' \neq \sigma\): Return \(\bot\) \
40: \(r := G(x_2)\) \
41: \(m := \mathsf{Decode}(x_1, r)\) \
42: Return \((m, k)\)

**\(\mathrm{Dec}_{ct^*}(ct)\) \(\mathsf{G}_{3.4}\)-\(\mathsf{G}_{3.7}\)**

43: If \(ct = ct^*\): Return \(\bot\) \
44: Parse \(ct^* := (c^*, \sigma^*)\) \
45: Parse \(ct := (c, \sigma)\) \
46: If \(c = c^*\): Return \(\bot\) \
47: \((x_1, x_2) := \mathsf{F}^{-1}(c)\) //\(\mathsf{G}_{3.4}\) \
48: \(\mathcal{L} := \mathcal{L} \cup \{(x_1, x_2, \sigma)\}\) //\(\mathsf{G}_{3.4}\) \
49: \((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\) \
50: If \((pk, x_1, x_2) \neq (pk', x_1', x_2')\): //\(\mathsf{G}_{3.4}\) \
&emsp;&emsp;Return \(\bot\) \
51: If \(pk \neq pk'\): Return \(\bot\) //\(\mathsf{G}_{3.5}\)-\(\mathsf{G}_{3.8}\) \
52: If \(\mathsf{F}(x_1', x_2') \neq c\) : Return \(\bot\) \
53: \((\sigma', k) := \mathsf{eRO.RO}(pk, x_1', x_2')\) \
54: If \(\sigma' \neq \sigma\): Return \(\bot\) \
55: \(r := G(x_2')\) //\(\mathsf{G}_{3.4}\)-\(\mathsf{G}_{3.6}\) \
56: \(r := \overline{G}\setminus\{x_2^*\}(x_2')\) //\(\mathsf{G}_{3.7}\) \
57: If \(x_2' = x_2^*\): \(\mathsf{Find} := 1\) //\(\mathsf{G}_{3.7}\) \
58: \(r := \overline{G}(x_2')\) //\(\mathsf{G}_{3.8}\) \
59: \(m := \mathsf{Decode}(x_1', r)\) \
60: Return \((m, k)\)

**Figure 9:** \(\mathsf{G}_{3.1}\)-\(\mathsf{G}_{3.8}\) for the proof of Theorem 15. If a code line has no "//", this line occurs in all games.

<!-- PDF page 44 -->

tains a list \(\mathcal{L}\) to store each tuple \((x_1, x_2, \sigma)\), where \((x_1, x_2) := \mathsf{F}^{-1}(c)\) is generated in oracle Decap\((ct = (c, \sigma))\). At the end of the game, \(\mathcal{C}\) extracts \((pk', x_1', x_2')\) by invoking \((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\) for each \((x_1, x_2, \sigma) \in \mathcal{L}\) where \(f((pk, x_1, x_2), (\sigma, k)) := \sigma\). Since the extraction is done at the end of the game, by Theorem 19 (1), we have

\[
\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.2}] = \Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.1}].
\]

Meanwhile, we define the following event \(\mathsf{Bad}\) in \(\mathsf{G}_{3.2}\):

\[
\mathsf{Bad} : \; \exists (x_1, x_2, \sigma) \in L \; s.t. \; (pk, x_1, x_2) \neq (pk', x_1', x_2') \; \wedge \; \mathsf{eRO.RO}(pk, x_1, x_2) = \sigma,
\]

where \((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\). By Theorem 19 (3), we know that \(\Pr[\mathsf{Bad} \text{ in } \mathsf{G}_3] \le \frac{300(q_H + q_d + 1)^3 \Gamma'(f) + 2}{2^{2\lambda}} + 8 q_d^2 \sqrt{\frac{2\Gamma(f)}{2^{\lambda}}}\). Note that \(\Gamma(f) = \Gamma'(f) = 2^{\lambda}\) for \(f(x, y_1 \vert y_2) = y_1\). Therefore, we have \(\Pr[\mathsf{Ext} \wedge \neg\mathsf{Bad} \text{ in } \mathsf{G}_{3.2}] \ge \Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.2}] - \Pr[\mathsf{Bad} \text{ in } \mathsf{G}_{3.2}] \ge \Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.2}] - \frac{300(q_H + q_d + 1)^3 + 2}{2^{\lambda}} - \frac{8\sqrt{2} q_d^2}{2^{\lambda/2}}\).

**Game \(\mathsf{G}_{3.3}\).** In \(\mathsf{G}_{3.3}\), for each Decap\((ct = (c, \sigma))\), if \(c \neq c^*\), then challenger \(\mathcal{C}\) immediately extracts \((pk', x_1', x_2')\) from \(\mathsf{eRO.E}(f, \sigma)\), instead of doing the extraction at the end of the game. By Theorem 19 (2.c), each swap of an invocation of \(\mathsf{eRO.RO}\) with an invocation of \(\mathsf{eRO.E}\) query affects the probability by at most \(8\sqrt{2\Gamma(f)/2^{2\lambda}} = \frac{8\sqrt{2}}{2^{\lambda/2}}\). There are at most \(q_d\) queries to \(\mathsf{eRO.E}\) and at most \((q_d + q_H)\) queries to \(\mathsf{eRO.RO}\). By a union bound we have

\[
\Pr[\mathsf{Ext} \wedge \neg\mathsf{Bad} \text{ in } \mathsf{G}_{3.3}] \ge \Pr[\mathsf{Ext} \wedge \neg\mathsf{Bad} \text{ in } \mathsf{G}_{3.2}] - \frac{8\sqrt{2} q_d (q_d + q_H)}{2^{\lambda/2}} .
\]

**Game \(\mathsf{G}_{3.4}\).** \(\mathsf{G}_{3.4}\) is the same as \(\mathsf{G}_{3.3}\), except for the simulation of Decap oracle.

In \(\mathsf{G}_{3.4}\), upon a decryption query Decap\((ct = (c, \sigma))\) query from \(\mathcal{A}\), if \(c \neq c^*\), challenger \(\mathcal{C}\) computes \((x_1, x_2) := \mathsf{F}^{-1}(c)\) and \((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\), just like \(\mathsf{G}_{3.3}\). Next, a new rejection rule is added in \(\mathsf{G}_{3.4}\).

- **Rejection rule I:** If \((pk, x_1, x_2) \neq (pk', x_1', x_2')\), then \(\mathcal{C}\) returns \(\bot\) directly.

Otherwise, \(\mathcal{C}\) computes \(\sigma' := \mathsf{eRO.RO}(pk', x_1', x_2')\), checks whether \(c = \mathsf{F}(x_1', x_2')\), and then proceeds with \((x_1', x_2')\) just like \(\mathcal{C}\) does in \(\mathsf{G}_{3.3}\) with \((x_1, x_2)\).

Note that \(\mathsf{G}_{3.4}\) and \(\mathsf{G}_{3.3}\) differs only when \(\mathcal{A}\) makes a decryption query Decap\((ct = (c, \sigma))\) s.t. \(\mathcal{C}\) returns \(m \neq \bot\) in \(\mathsf{G}_{3.3}\) but returns \(\bot\) due to the rejection rule in \(\mathsf{G}_{3.4}\). This implies there exists \((pk', x_1', x_2') \neq (pk, x_1, x_2) \wedge \mathsf{eRO.RO}(pk, x_1, x_2) = \sigma\) for a decryption query Decap\((ct = (c, \sigma))\), which means event \(\mathsf{Bad}\) happens in \(\mathsf{G}_{3.3}\). In other words, if event \(\mathsf{Bad}\) does not happen in \(\mathsf{G}_{3.3}\), \(\mathsf{G}_{3.4}\) and \(\mathsf{G}_{3.3}\) are the same. So we have \(\Pr[\mathsf{Ext} \wedge \neg\mathsf{Bad} \text{ in } \mathsf{G}_{3.4}] = \Pr[\mathsf{Ext} \wedge \neg\mathsf{Bad} \text{ in } \mathsf{G}_{3.3}]\). Obviously, \(\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.4}] \ge \Pr[\mathsf{Ext} \wedge \neg\mathsf{Bad} \text{ in } \mathsf{G}_{3.4}]\).

**Game \(\mathsf{G}_{3.5}\).** \(\mathsf{G}_{3.5}\) is the same as \(\mathsf{G}_{3.4}\), except that we replace the Rejection rule I with the following Rejection rule II.

- **Rejection rule II:** If \(pk \neq pk'\), then \(\mathcal{C}\) returns \(\bot\) directly.

Otherwise, \(\mathcal{C}\) computes \(\sigma' := \mathsf{eRO.RO}(pk', x_1', x_2')\), checks whether \(c = \mathsf{F}(x_1', x_2')\), and then proceeds just like \(\mathcal{C}\) does in \(\mathsf{G}_{3.4}\) with \((x_1', x_2')\).

<!-- PDF page 45 -->

Note that \(\mathsf{G}_{3.5}\) and \(\mathsf{G}_{3.4}\) differs only in the case that \(\mathcal{A}\) makes a decryption query Decap\((ct = (c, \sigma))\) s.t. \(\mathcal{C}\) returns \(m \neq \bot\) in \(\mathsf{G}_{3.5}\) but returns \(\bot\) due to Rejection rule I in \(\mathsf{G}_{3.4}\). Let \((x_1, x_2) := \mathsf{F}^{-1}(c)\), \((pk', x_1', x_2') \leftarrow \mathsf{eRO.E}(f, \sigma)\). On the one hand, \(\mathcal{C}\) returns \(m \neq \bot\) in \(\mathsf{G}_{3.5}\) implies that Rejection rule II does not hold, so \(pk = pk'\). On the other hand, \(\mathcal{C}\) returns \(\bot\) due to the Rejection rule I in \(\mathsf{G}_{3.4}\) means \((pk, x_1, x_2) \neq (pk', x_1', x_2')\). Therefore, it must hold that \((x_1, x_2) \neq (x_1', x_2')\). We also know that \(\mathsf{F}(x_1', x_2') = c\) since Decap\((c, \sigma) \neq \bot\) in \(\mathsf{G}_{3.5}\). Then we have \((x_1, x_2) := \mathsf{F}^{-1}(c) = \mathsf{F}^{-1}(\mathsf{F}(x_1', x_2'))\), which is contradictory to the injectivity of the underlying \(\mathsf{F}\). Therefore, the above case does not happen, and \(\mathsf{G}_{3.5}\) is the same as \(\mathsf{G}_{3.4}\). So we have \(\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.5}] = \Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.4}]\).

Thanks to \(\mathsf{eRO.E}\) and Rejection rule II, \(\mathcal{C}\) can answer Decap queries without \(\mathsf{F}^{-1}\) from \(\mathsf{G}_{3.5}\) on.

**Game \(\mathsf{G}_{3.6}\).** In \(\mathsf{G}_{3.6}\), after \(\mathcal{C}\) obtains \((\hat{x}_1, \hat{x}_2)\) by measuring \(\mathcal{A}\)'s \(j\)-th post-challenge hash query to \(H\), \(\mathcal{C}\) will make an additional query to \(G(\hat{x}_2)\). This query \(G(\hat{x}_2)\) does not affect the probability of \(\mathsf{Ext}\). So we have \(\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.6}] = \Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.5}]\). This additional query is used to remove the square root loss by applying Semi-O2H lemma in the following game.

**Game \(\mathsf{G}_{3.7}\).** In \(\mathsf{G}_{3.7}\), \(\mathcal{C}\) introduces a new random oracle \(\overline{G}\) such that \(\overline{G}(x_2) = G(x_2)\) for all \(x_2 \neq x_2^*\) and \(\overline{G}(x_2^*) \leftarrow_{\$} \mathcal{U}\). \(\mathcal{C}\) still computes \(x_1^* := \mathsf{Encode}(m_b, G(x_2^*))\) with random oracle \(G\). However, \(\mathcal{C}\) uses the punctured oracle \(\overline{G}\setminus\{x_2^*\}\) (cf. Definition 20) to respond any (quantum) random oracle query to \(G\) (both from \(\mathcal{A}\)'s queries and from oracle Decap). Now that \(\mathcal{A}\) has no information of \(G(x_2^*)\), so \(x_1^* := \mathsf{Encode}(m_b, G(x_2^*))\) has the same distribution as \(x_1^* := \mathsf{Encode}(m_b, u)\) for \(u \leftarrow_{\$} \mathcal{U}\). By the semi-classical O2H lemma (Lemma 21), we have

\[
\sqrt{\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.6}]} \le \sqrt{\Pr[\mathsf{Ext} \wedge \neg\mathsf{Find} \text{ in } \mathsf{G}_{3.7}]} + 2\sqrt{(q_G + q_d + 2)\Pr[\mathsf{Find} \text{ in } \mathsf{G}_{3.7}]}.
\]

Here \(\mathsf{Find}\) is defined as follows. For each \(\mathcal{C}\)'s (quantum) random oracle query \(\lvert x\rangle\) to \(G\setminus\{x_2^*\}\), it first computes \(\lvert x\rangle\lvert f_{x_2^*}(x)\rangle\) with an auxiliary qubit, where \(f_{x_2^*}(x) = 1\) if \(x_2^* = x_2\) and \(f_{x_2^*}(x) = 0\) otherwise. Then it measures the auxiliary qubit \(\lvert f_{x_2^*}(x)\rangle\), and forwards the (collapsed) qubit \(\lvert x\rangle\) to hash function \(G\). \(\mathsf{Find}\) happens if any of the measurements of \(\lvert f_{x_2^*}(x)\rangle\) outputs 1.

Note that \(\Pr[\mathsf{Ext} \wedge \neg\mathsf{Find} \text{ in } \mathsf{G}_{3.7}] = 0\). The reason is as follows. Recall that \(\mathcal{C}\) will query \(\overline{G}\setminus\{x_2^*\}(\hat{x}_2)\) after it obtains \((\hat{x}_1, \hat{x}_2)\) by measuring \(\mathcal{A}\)'s \(j\)-th query to \(H\). If \(\mathsf{Ext}\) occurs, which means \((\hat{x}_1, \hat{x}_2) = (x_1^*, x_2^*)\), then this hash query \(\overline{G}\setminus\{x_2^*\}(\hat{x}_2)\) must trigger the event \(\mathsf{Find}\). So we have \(\Pr[\mathsf{Ext} \wedge \neg\mathsf{Find} \text{ in } \mathsf{G}_{3.7}] = 0\) and thus

\[
\Pr[\mathsf{Ext} \text{ in } \mathsf{G}_{3.6}] \le 4(q_G + q_d + 2)\Pr[\mathsf{Find} \text{ in } \mathsf{G}_{3.7}].
\]

**Game \(\mathsf{G}_{3.8}\).**\(\mathsf{G}_{3.8}\) is the same as \(\mathsf{G}_{3.7}\) except for two changes. The first change in \(\mathsf{G}_{3.8}\) is the generation of \(x_1^*\). In \(\mathsf{G}_{3.8}\), \(\mathcal{C}\) samples \(x_1^* \leftarrow \psi_1\) at the beginning of the game. Recall that in \(\mathsf{G}_{3.7}\), \(x_1^* := \mathsf{Encode}(m_b, u)\) for \(u \leftarrow_{\$} \mathcal{U}\). By the \(\psi_1\)-message hiding property of underlying \(\mathsf{SOTP}\), we know that \(x_1^* = \mathsf{Encode}(m_b, u)\) follows distribution \(\psi_1\). Therefore, this is only a conceptual change.

The second change is that \(\mathcal{C}\) uses \(\overline{G}\) rather than the punctured oracle \(\overline{G}\setminus\{x_2^*\}\) to respond to any (quantum) random oracle query to \(G\). Besides, \(\mathcal{C}\) randomly

<!-- PDF page 46 -->

samples \(i \leftarrow_{\$} [q_G + q_d + 1]\), and measures the \(i\)-th query to \(G\) to obtain \(\hat{x}_2\). By Lemma 22, we have \(\Pr[\mathsf{Find} \text{ in } \mathsf{G}_{3.7}] \le 4(q_G + q_d + 2) \cdot \Pr[\hat{x}_2 = x_2^* \text{ in } \mathsf{G}_{3.8}]\).

Now in \(\mathsf{G}_{3.8}\), \(\mathcal{C}\) can simulate the whole game only with \(\mathsf{F}\) and \(c^*\). So we are ready to prove \(\Pr[\hat{x}_2 = x_2^* \text{ in } \mathsf{G}_{3.8}] \le \mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{B})\) with a security reduction.

Let \(\mathcal{B}\) be an algorithm that takes as input \((\mathsf{F}, c^*)\) with \(c^* := \mathsf{F}(x_1^*, x_2^*)\) where \((x_1^*, x_2^*) \leftarrow (\psi_1, \psi_2)\), and aims to find \(x_2^*\). To this end, \(\mathcal{B}\) first samples \(i \leftarrow_{\$} [q_G + q_d + 1]\) and simulates \(\mathsf{G}_{3.8}\) with \((\mathsf{F}, c^*)\) and random oracle \(\overline{G}\) just before the \(i\)-th query to \(\overline{G}\). Then \(\mathcal{B}\) measures the argument of the \(i\)-th query in the computational basis and outputs \(\hat{x}_2\). Clearly, up to now \(\mathcal{B}\) perfectly simulates \(\mathsf{G}_{3.8}\) for \(\mathcal{A}\). If \(\hat{x}_2 = x_2^*\) happens in \(\mathsf{G}_{3.8}\), then \(\mathcal{B}\) wins. Therefore, we have

\[
\Pr[\hat{x}_2 = x_2^* \text{ in } \mathsf{G}_{3.8}] \le \mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{B}).
\]

Backtracking all the above (in)equalities from \(\mathsf{G}_{3.8}\) to \(\mathsf{G}_3\) and set \(q := q_G + q_H + q_d + 2\), we obtain that

\[
\lvert\Pr[\mathsf{G}_3 \Rightarrow 1] - \Pr[\mathsf{G}_2 \Rightarrow 1]\rvert \le 2q\sqrt{16 q^2 \mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{B}) + \frac{16\sqrt{2} q^2}{2^{\lambda/2}} + \frac{300 q^3}{2^{\lambda}}} + \frac{6\sqrt{q}}{2^{\kappa/4}} .
\]

**Game \(\mathsf{G}_4\).** \(\mathsf{G}_4\) is the same as \(\mathsf{G}_3\), except that for two changes. Firstly, \(\mathcal{C}\) uses the extractable random oracle simulator \(\mathsf{eRO}\) to simulate random oracle \(H\), and simulate Decap without usage of \(\mathsf{F}^{-1}\). Secondly, upon a decryption query Decap\((ct = (c, \sigma))\), if \(pk \neq pk'\), then \(\mathcal{C}\) returns \(\bot\) directly, where \((pk', x_1, x_2) := \mathsf{eRO.E}(f, \sigma)\). With the same argument from \(\mathsf{G}_{3.2}\) to \(\mathsf{G}_{3.5}\) , we have

\[
\lvert\Pr[\mathsf{G}_4 \Rightarrow 1] - \Pr[\mathsf{G}_3 \Rightarrow 1]\rvert \le \frac{16\sqrt{2} q^2}{2^{\lambda/2}} + \frac{300 q^3}{2^{\lambda}} .
\]

Now \(\mathcal{C}\) can simulate the recovery of \((x_1, x_2)\) in oracle Decap without \(\mathsf{F}^{-1}\).

**Game \(\mathsf{G}_5\).** In \(\mathsf{G}_5\), \(\mathcal{C}\) introduces a new random oracle \(\overline{G}\) satisfying \(\overline{G}(x_2) = G(x_2)\) for all \(x_2 \neq x_2^*\) and \(\overline{G}(x_2^*) \leftarrow_{\$} \mathcal{U}\). \(\mathcal{C}\) still computes \(x_1^* := \mathsf{Encode}(m_b, G(x_2^*))\) with random oracle \(G\). However, \(\mathcal{C}\) uses the new oracle \(\overline{G}\) to respond to (quantum) random oracle queries to \(G\) from \(\mathcal{A}\) and the Decap oracle. By the semi-classical O2H lemma (Lemma 21), we have

\[
\lvert\Pr[\mathsf{G}_5 \Rightarrow 1] - \Pr[\mathsf{G}_4 \Rightarrow 1]\rvert \le 2\sqrt{(q_G + 1)\Pr\left[\mathsf{Find} \text{ in } \mathsf{G}_5^{\overline{G}\setminus\{x_2^*\}}\right]},
\]

where \(\mathsf{G}_5^{\overline{G}\setminus\{x_2^*\}}\) is similar to \(\mathsf{G}_5\) except that \(\overline{G}\) is replaced by \(\overline{G}\setminus\{x_2^*\}\). \(\mathsf{Find}\) is the event that any of the measurement of \(\lvert f_{x_2^*}(x)\rangle\) returns 1 in \(\mathsf{G}_5^{\overline{G}\setminus\{x_2^*\}}\).

Now in \(\mathsf{G}_5\), \(\mathcal{A}\) has no information of \(G(x_2^*)\), so \(G(x_2^*)\) is uniform. By the message hiding property of underlying \(\mathsf{SOTP}\), \(\mathsf{Encode}(m_0; G(x_2^*))\) must have the same distribution as that of \(\mathsf{Encode}(m_1; G(x_2^*))\). So we have \(\Pr[\mathsf{G}_5 \Rightarrow 1] = 1/2\).

The remaining is to bound the probability of the event \(\mathsf{Find}\) in \(\mathsf{G}_5^{\overline{G}\setminus\{x_2^*\}}\).

**Game \(\mathsf{G}_6\).** \(\mathsf{G}_6\) is similar to \(\mathsf{G}_5\), except that \(\mathcal{C}\) first samples \(i \leftarrow_{\$} [q_G]\) and measures the argument of the \(i\)-th query to \(\overline{G}\) in the computational basis and outputs

<!-- PDF page 47 -->

\(x_2'\). If \(x_2' = x_2^*\), then \(\mathsf{Find}\) happens in \(\mathsf{G}_6\). By Lemma 22, we have

\[
\Pr\left[\mathsf{Find} \text{ in } \mathsf{G}_5^{\overline{G}\setminus\{x_2^*\}}\right] \le 4 q_G \cdot \Pr[\mathsf{Find} \text{ in } \mathsf{G}_6].
\]

Now we prove \(\Pr[\mathsf{Find} \text{ in } \mathsf{G}_6] \le \mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{B})\). Let \(\mathcal{B}\) be an algorithm that takes as input \((\mathsf{F}, c^*)\) with \(c^* := \mathsf{F}(x_1^*, x_2^*)\) where \((x_1^*, x_2^*) \leftarrow (\psi_1, \psi_2)\). \(\mathcal{B}\)'s aim is to find \(x_2^*\). To this end, \(\mathcal{B}\) first samples \(i \leftarrow_{\$} [q_G]\) and runs \(\mathcal{C}\) in \(\mathsf{G}_6\) with \((\mathsf{F}, c^*)\) and random oracle \(\overline{G}\) just before \(\mathcal{C}\) makes the \(i\)-th query to \(\overline{G}\). Then \(\mathcal{B}\) measures the argument of the query in the computational basis and outputs \(x_2'\). Note that \(\mathcal{B}\) perfectly simulates \(\mathsf{G}_6\). If \(\mathsf{Find}\) happens, then \(x_2' = x_2^*\) and \(\mathcal{B}\) wins. So we have

\[
\Pr[\mathsf{Find} \text{ in } \mathsf{G}_6] \le \mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{B}).
\]

Backtracking all the above (in)equalities and set \(q := q_G + q_H + q_d + 2\), we get the following bound for any \((\mathsf{F}, \mathsf{F}^{-1})\) with injectivity:

\[
\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A}) \le 16 q^2 \sqrt{\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathsf{F},\mathsf{F}^{-1},\psi}(\mathcal{B})} + 4q\sqrt{\frac{300 q^3}{2^{\lambda}} + \frac{16\sqrt{2} q^2}{2^{\lambda/2}}} + \frac{6\sqrt{q}}{2^{\kappa}/4} .
\]

For \((\mathsf{F}, \mathsf{F}^{-1})\) without injectivity, we have \(\mathsf{Adv}^{\mathsf{CCA}}_{\mathsf{F},\mathsf{F}^{-1}}(\mathcal{A}) \le 1\). Taking the expectation over \((\mathsf{F}, \mathsf{F}^{-1}) \leftarrow \mathsf{Gen}\) and applying Jensen's inequality, Theorem 15 follows. \(\square\)

### A.3 Proofs of Additional Properties

We give the proof of PR-CCA security of our OAEP<sup>†</sup> transform. This implies the anonymity of our OAEP<sup>†</sup>.

*Proof of Theorem 16.* The proof outline is almost the same as Theorem 15.

**Game \(\mathsf{G}_0'\).** \(\mathsf{G}_0'\) is the original \(\mathsf{Exp}^{\mathsf{PR\text{-}CCA}}_{\mathsf{KEM}}\). So \(\mathsf{Adv}^{\mathsf{PR\text{-}CCA}}_{\mathsf{KEM}}(\mathcal{A}) = \lvert\Pr[\mathsf{G}_0' \Rightarrow 1] - 1/2\rvert\) .

**Game \(\mathsf{G}_1'\).** The hybrid from \(\mathsf{G}_0'\) to \(\mathsf{G}_1'\) is similar to the hybrid from \(\mathsf{G}_0\) to \(\mathsf{G}_5\) in the proof of Theorem 15, so we have

\[
\lvert\Pr[\mathsf{G}_1' \Rightarrow 1] - \Pr[\mathsf{G}_0' \Rightarrow 1]\rvert \le 16 q^2 \sqrt{\mathsf{Adv}^{\mathsf{PD\text{-}OW}}_{\mathcal{F},\psi}(\mathcal{B})} + 4q\sqrt{\frac{300 q^3}{2^{\lambda}} + \frac{8\sqrt{2} q^2}{2^{\lambda/2}}} + \frac{6\sqrt{q}}{2^{\kappa/4}} + \eta .
\]

In \(\mathsf{G}_1'\), the challenger generates the challenge ciphertext \(ct_0^* := (c_0^*, \sigma_0^*)\) and the challenge key \(k_b^*\) by \(c_0^* := \mathsf{F}(x_1^*, x_2^*)\), \(\sigma_0^* \leftarrow_{\$} \{0,1\}^{\lambda}\) and \(k_b^* \leftarrow_{\$} \{0,1\}^{\lambda}\), where \((x_1^*, x_2^*) \leftarrow (\psi_1, \psi_2)\). The challenger simulates \(H\) with \(\mathsf{eRO.RO}\) and simulates \(G\) with \(\overline{G}\). It simulates Decap oracle with \(\mathsf{eRO.E}\) instead of \(\mathsf{F}^{-1}\). The description of \(\mathsf{G}_1'\) is shown in Fig. 10.

Next we show that \(\left\lvert\Pr[\mathsf{G}_1' \Rightarrow 1] - \frac{1}{2}\right\rvert \le \mathsf{Adv}^{\mathsf{PR}}_{\mathcal{F},\psi}(\mathcal{B})\). Let \(\mathcal{B}\) be an algorithm that takes as input \((\mathsf{F}, c_b)\), where \(c_0 = \mathsf{F}(x_1, x_2)\) when \(b = 0\) and \(c_1 \leftarrow_{\$} \mathcal{Y}\) when \(b = 1\). \(\mathcal{B}\) aims to guess the bit \(b\). To this end, it simulates \(\mathsf{G}_1'\) for \(\mathcal{A}\) as follows. \(\mathcal{B}\) forwards \(pk := \mathsf{F}\) to \(\mathcal{A}\) and simulates Decap oracle with \(\mathsf{eRO}\). After \(\mathcal{A}\) outputs \((m, st)\), \(\mathcal{B}\) randomly samples \(\sigma \leftarrow_{\$} \{0,1\}^{\lambda}\) and \(k_b^* \leftarrow_{\$} \{0,1\}^{\lambda}\), outputs

<!-- PDF page 48 -->

**Game \(\mathsf{G}_1'\)**

09: \((pk, sk) := (\mathsf{F}, \mathsf{F}^{-1})\) \
10: \(b \leftarrow_{\$} \{0,1\}\) \
11: \(x_1^* \leftarrow \psi_1, x_2^* \leftarrow \psi_2\) \
12: \((m, st) \leftarrow \mathcal{A}^{\overline{G},\mathsf{eRO.RO},\mathrm{Decap}_{\perp}}(pk)\) \
13: \(c_0^* := \mathsf{F}(x_1^*, x_2^*)\) \
14: \(\sigma_0^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
15: \(ct_0^* := (c_0^*, \sigma_0^*), k_0^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
16: \(c_1^* \leftarrow_{\$} \mathcal{Y}\) \
17: \(\sigma_1^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
18: \(ct_1^* := (c_1^*, \sigma_1^*), k_1^* \leftarrow_{\$} \{0,1\}^{\lambda}\) \
19: \(b' \leftarrow \mathcal{A}^{\overline{G},\mathsf{eRO.RO},\mathrm{Decap}_{ct_b^*}}(st, pk, ct_b^*, k_b^*)\) \
20: Return \(b = b'\)

**\(\mathrm{Dec}_{ct_b^*}(ct)\)**

21: If \(ct = ct_b^*\): Return \(\bot\) \
22: Parse \(ct_b^* := (c_b^*, \sigma_b^*)\) \
23: Parse \(ct := (c, \sigma)\) \
24: If \(c = c_b^*\): Return \(\bot\) \
25: \((pk', x_1', x_2') := \mathsf{eRO.E}(f, c)\) \
26: If \(pk' \neq pk\): Return \(\bot\) \
27: If \(\mathsf{F}(x_1', x_2') \neq c\) : Return \(\bot\) \
28: \((\sigma', k) := \mathsf{eRO.RO}(pk', x_1', x_2')\) \
29: If \(\sigma' \neq \sigma\): Return \(\bot\) \
30: \(r := \overline{G}(x_2')\) \
31: \(m := \mathsf{Decode}(x_1', r)\) \
32: Return \((m, k)\)

**Figure 10:** \(\mathsf{G}_1'\) for proof in Theorem 16.

\(ct_b^* = (c_b, \sigma)\) and \(k_b^*\) to \(\mathcal{A}\). Finally, \(\mathcal{B}\) just takes the guessing bit \(b'\) of \(\mathcal{A}\) as its own output. Note that \(\mathcal{B}\)'s simulation of \(\mathsf{G}_1'\) is perfect for \(\mathcal{A}\). Therefore, if \(\mathcal{A}\) wins \(\mathsf{G}_1'\), i.e., \(\mathsf{G}_1' \Rightarrow 1\), then \(\mathcal{B}\) breaks the pseudo-randomness of the \(\mathsf{ATIF}\) family \(\mathsf{F}\). So \(\left\lvert\Pr[\mathsf{G}_1' \Rightarrow 1] - \frac{1}{2}\right\rvert \le \mathsf{Adv}^{\mathsf{PR}}_{\mathcal{F},\psi}(\mathcal{B})\). This completes the proof of Theorem 16. \(\square\)

Now we show the proof of robustness of our OAEP<sup>†</sup> transform.

*Proof of Theorem 17.* Let \((pk_0, sk_0) = (\mathsf{F}_0, \mathsf{F}_0^{-1}) \leftarrow \mathsf{Gen}\) and \((pk_1, sk_1) = (\mathsf{F}_1, \mathsf{F}_1^{-1}) \leftarrow \mathsf{Gen}\). Then by the collision resistance of \(\mathsf{ATIF}\), we know that \(pk_0 \neq pk_1\) overwhelmingly. Suppose \(\mathcal{A}\) outputs a ciphertext \(ct = (c, \sigma)\) and breaks the \(\mathsf{ROB\text{-}CCA}\) security of \(\mathsf{KEM}\). Let \((x_1, x_2) := \mathsf{F}_0^{-1}(c)\) and \((x_1', x_2') := \mathsf{F}_1^{-1}(c)\). If \((\sigma, k) := H(pk_0, x_1, x_2)\) and \((\sigma', k') = H(pk_1, x_1', x_2')\), then we have \(\sigma = \sigma'\). Further define \(\tilde{H}(\cdot, \cdot, \cdot)\) as the first half output of \(H\), then \(\sigma = \tilde{H}(pk_0, x_1, x_2) = \tilde{H}(pk_1, x_1', x_2')\). This means that \(\mathcal{A}\) has broken the collision resistance of the hash function \(\tilde{H}\), which happens with probability at most \(\frac{648(q_H + 1)^3}{2^{\lambda}}\) by Lemma 24. \(\square\)
