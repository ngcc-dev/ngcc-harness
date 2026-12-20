<!-- PDF page 1 -->

# ReSolveD-\(\alpha\): A Digital Signature Scheme from Regular Syndrome Decoding and VOLE-in-the-Head

Algorithm Specifications and Supporting Documentation

(Version 1.1)

Yu Yu<sup>1,6</sup>, Kang Yang<sup>2</sup>, Xiaojie Guo<sup>3</sup>, Hongrui Cui<sup>1</sup>, Chun Guo<sup>4,7</sup>, Di Yan<sup>2</sup>, Yituo He<sup>1</sup>, Lizheng Wang<sup>1</sup> and Jiangxia Ge<sup>5</sup>

<sup>1</sup> Shanghai Jiao Tong University, Shanghai, China \
<sup>2</sup> State Key Laboratory of Cryptology, Beijing, China \
<sup>3</sup> Shanghai Qi Zhi Institute, Shanghai, China \
<sup>4</sup> Shandong University, Qingdao, China \
<sup>5</sup> China Telecom Quantum Group Ltd., Hefei, China \
<sup>6</sup> East China Normal University, Shanghai, China \
<sup>7</sup> State Key Laboratory of Cryptography and Digital Economy Security, Qingdao, China

June 30, 2026

<!-- PDF page 2 -->

## Table of Contents

1 Introduction 5 \
1.1 Features and Advantages 5 \
1.2 Organization 8

2 Design Rationale 8 \
2.1 Zero-Knowledge Proofs for RSD 8 \
2.1.1 Overview of Regular Syndrome Decoding 8 \
2.1.2 Linear Sketching 9 \
2.1.3 Proving Knowledge of Solutions of RSD Problems 9 \
2.2 VOLEitH-based Non-Interactive Zero-Knowledge Proofs 10 \
2.2.1 Vector Oblivious Linear Evaluation 10 \
2.2.2 QuickSilver 10 \
2.2.3 VOLE-in-the-Head 11 \
2.3 TCCR Hash Function 12

3 Preliminaries 13 \
3.1 Notation 13 \
3.1.1 Sampling and Assignment 13 \
3.1.2 Integer Ranges 13 \
3.1.3 Vectors and Matrices 13 \
3.1.4 Tuples and Bit Strings 14 \
3.2 Hash Function 14 \
3.3 Pseudorandom Generator 15 \
3.4 Zero-Knowledge Proof 16 \
3.5 Information-Theoretic Message Authentication Code 17 \
3.6 Digital Signature Scheme 18 \
3.7 Regular Syndrome Decoding 19 \
3.8 Linear Sketching 22 \
3.9 Signature Size of VOLEitH 25

4 The ReSolveD-\(\alpha\) Signature Scheme 25 \
4.1 Parameter Structure 26 \
4.2 Top-Level APIs 26 \
4.2.1 Key Generation 27 \
4.2.2 Signing 27 \
4.2.3 Verification 28 \
4.3 Vector Oblivious Linear Evaluation 29 \
4.3.1 VOLE Challenge Decoding 30 \
4.3.2 Decoding All VOLE Challenges 30 \
4.3.3 VOLE Commitment 31 \
4.3.4 VOLE Reconstruction 32 \
4.3.5 VOLE Correction 32 \
4.3.6 Seed Conversion to VOLE 33 \
4.4 Batch All-but-one Vector Commitment 34 \
4.4.1 BAVC Commitment 35 \
4.4.2 BAVC Opening 35

<!-- PDF page 3 -->

4.4.3 BAVC Verification 36 \
4.4.4 Leaf Interleaving 37 \
4.4.5 Leaf Deinterleaving 38 \
4.4.6 Minimum-Span Opening 38 \
4.4.7 Leaf Hashing 39 \
4.5 RSD-based One-Way Function 39 \
4.5.1 RSD Matrix Sampling 39 \
4.5.2 RSD Noise Sampling 40 \
4.5.3 RSD Noise Encoding 40 \
4.5.4 RSD Noise Decoding 41 \
4.6 QuickSilver Proof System 41 \
4.6.1 QuickSilver Proving 42 \
4.6.2 QuickSilver Verification 43 \
4.7 Universal Hash Functions 44 \
4.7.1 VOLE Linear Universal Hash 44 \
4.7.2 ZK Linear Universal Hash 45 \
4.8 Utility Functions 46 \
4.8.1 Bits to Integer 46 \
4.8.2 Integer to Bits 46 \
4.8.3 Bits to Field 47 \
4.8.4 Field to Bits 47 \
4.9 Symmetric Primitives 47 \
4.9.1 Message Hash 48 \
4.9.2 Signing-Coin Hash 48 \
4.9.3 BAVC Commitment Hash 48 \
4.9.4 Matrix Expansion Hash 49 \
4.9.5 First Fiat-Shamir Hash 49 \
4.9.6 Second Fiat-Shamir Hash 49 \
4.9.7 Third Fiat-Shamir Hash 50 \
4.9.8 TCCR Hash Function 50 \
4.9.9 Pseudorandom Number Generator 50 \
4.9.10 Extendable-Output Function 51 \
4.9.11 Block-Cipher Interface 51

5 Parameter Selection 52 \
5.1 Classical and Quantum Security Levels 52 \
5.2 Selection of RSD Parameters 52 \
5.3 Selection Approach of VOLEitH Parameters 53 \
5.4 Failure Probability Analysis 54 \
5.5 VOLE-in-the-Head Parameters 55

6 Performance Evaluation 55 \
6.1 Instantiations of Standard Symmetric-key Primitives 56 \
6.2 Implementation Platform 57 \
6.3 Software Performance 58 \
6.4 Comparison 58 \
6.4.1 Comparison with SDitH 59 \
6.4.2 Comparison with A Variant of ReSolveD-\(\alpha\) 60 \
6.5 Discussion 60

<!-- PDF page 4 -->

7 Concrete Security Analysis 62 \
7.1 Known Attacks 62 \
7.1.1 Brute-Force the Public Key 62 \
7.1.2 Brute-Force the TCCR Tree Generation 62 \
7.1.3 Brute-Force the PRG 63 \
7.1.4 Attack Soundness of the ZK Protocol 64 \
7.1.5 Multi-User Attacks 64 \
7.2 Concrete Security of the RSD Problem 64 \
7.3 Concrete Security of Symmetric Primitives 67

8 Security Proof 67 \
8.1 Correctness Analysis 67 \
8.2 Security Proof in the QROM and QICM 71 \
8.3 Security Proof in the ROM and ICM 96 \
8.4 Proofs of Subroutine Lemmas and Theorems 99 \
8.4.1 Local Emulation of Ideal Cipher 99 \
8.4.2 Proof of Lemma 3.1 100 \
8.4.3 (Quantum) Security of the CTR-based PRG 103 \
8.4.4 TCCR Security 110

A Proving Knowledge of Secret Keys for NEV-KEM 129 \
A.1 Definition of NEV 129 \
A.2 Expressing Public/Secret Key Relation as Polynomials 130 \
A.3 Estimating the Proof Size 131

<!-- PDF page 5 -->

## 1 Introduction

This document describes and specifies the post-quantum digital signature scheme ReSolveD-\(\alpha\), which is based on the Regular Syndrome Decoding (RSD) assumption and the VOLE-in-the-Head (VOLEitH) framework [BBD<sup>+</sup>23b].<sup>1</sup> It provides the design rationale, algorithm specification, parameter-selection details, provable security analysis, concrete security evaluation, and performance evaluation of ReSolveD-\(\alpha\). ReSolveD-\(\alpha\) is designed to provide security against quantum adversaries. Other than standard symmetric-key primitives (i.e., cryptographic hash functions and block ciphers), ReSolveD-\(\alpha\) relies only on the conservative code-based RSD assumption over \(\mathbb{F}_2\). Prior works [FJR22, LWYY24] have established that RSD is asymptotically equivalent to the standard Syndrome Decoding (SD) problem. In this document, we rigorously prove the existential unforgeability under chosen-message attacks (EUF-CMA) of ReSolveD-\(\alpha\) in the Quantum Random Oracle Model (QROM) and Quantum Ideal Cipher Model (QICM).

### 1.1 Features and Advantages

**Techniques.** ReSolveD-\(\alpha\) is constructed in the VOLEitH framework [BBD<sup>+</sup>23b]. It uses the VOLE-based zero-knowledge proof system QuickSilver [YSWW21] for concrete efficiency. The scheme builds upon ReSolveD [CLY<sup>+</sup>24], a code-based post-quantum signature scheme originally proposed by the design team of ReSolveD-\(\alpha\). As in ReSolveD, the ReSolveD-\(\alpha\) scheme adopts the Half-Tree construction [GYW<sup>+</sup>23] to generate VOLE correlations. Compared with the original ReSolveD scheme, ReSolveD-\(\alpha\) makes the following changes.

- We propose a new construction of Tweakable Circular Correlation Robust (TCCR) hash functions for instantiating the underlying hash function in Half-Tree at classical security levels from 160 bits to 512 bits. The TCCR construction achieves beyond \(\lambda\)-bit classical security from any \(n_b\)-bit block cipher, and is provably secure in both ICM and QICM. Previously, the state-of-the-art TCCR construction with high security was proposed by the design team in [CGW<sup>+</sup>24]. Compared with that construction, ours has two improvements. First, the two block-cipher calls in [CGW<sup>+</sup>24] use distinct keys for separation, whereas our construction uses the same key; reusing the key saves one key-schedule function call and improves computational efficiency. Second, the construction in [CGW<sup>+</sup>24] makes two (or multiple) calls to a linear orthomorphism \(\sigma\), instantiated as \(\sigma(x_L\|x_R) = x_R \oplus x_L\|x_L\), where \(x_L, x_R\) are the left and right halves of the input \(x\). Our construction avoids these calls, saving one or two CPU cycles per hash call.

- We integrate Half-Tree with the recent large-GGM-tree construction [BBM<sup>+</sup>24] for batch all-but-one vector commitment (BAVC) generation. We also propose an efficient method for estimating the distribution of the BAVC opening size, from which we further estimate the distribution of the signing time.

- We replace the *random* linear sketching in ReSolveD [CLY<sup>+</sup>24] with the *deterministic* linear sketching used in SDitH [ABB<sup>+</sup>26], a code-based signature candidate in the third round of NIST's Post-Quantum Cryptography (PQC) competition for additional post-quantum signatures [ABC<sup>+</sup>26]. Compared with the original ReSolveD scheme, this reduces the number of quadratic constraints and yields faster signing and verification.

**Provable security.** We rigorously prove the EUF-CMA security of ReSolveD-\(\alpha\) under the RSD assumption in the QROM and QICM. To the best of our knowledge, this is the first security proof against quantum adversaries for a code-based post-quantum signature scheme in the VOLEitH framework. Our proof follows the strategy used to prove the security of the second

<sup>1</sup>VOLE is an abbreviation of vector oblivious linear evaluation [ADI<sup>+</sup>17]. VOLEitH extends the design idea of the SoftSpokenOT protocol [Roy22] to generate VOLE correlations in a non-interactive way.

<!-- PDF page 6 -->

version of FAEST in the QROM [BBB<sup>+</sup>25, BBB<sup>+</sup>26], a symmetric-key-based candidate in the third round of the same NIST PQC competition for additional post-quantum signatures. For completeness, we also fill in proof details that are implicit or omitted in the FAEST specification. In addition, ReSolveD-\(\alpha\) is also provably secure in the classical ROM and ICM.

**Conservative assumption.** The ReSolveD-\(\alpha\) scheme relies on the hardness of the RSD problem over \(\mathbb{F}_2\), which is a variant of the standard SD problem. The worst-case SD problem in certain parameter regimes is known to be NP-hard [BMvT78, Bar94], and its average-case analogue is one of the most promising assumptions for post-quantum cryptography. Asymptotically, recent work [FJR22, LWYY24] gives reductions from SD to RSD, providing theoretical support for the hardness of RSD. For the concrete parameters used by our signature scheme, however, the exact relationship between RSD and SD remains unclear [CCJ23, ES24]. Nevertheless, the best known attacks do not exploit the regular structure of the noise to gain any speed-up at these parameters [CCJ23, BØ23, ES24]. We therefore regard RSD as a conservative and promising hardness assumption for designing code-based post-quantum signatures.

**Conservative security estimate.** We select four parameter sets for ReSolveD-\(\alpha\), targeting 160-bit, 256-bit, 384-bit, and 512-bit classical security, which correspond to 80-bit, 128-bit, 192-bit, and 256-bit quantum security. The RSD parameters are selected using the most conservative estimator of [CCJ23], which we call the CCJ estimator. Under this estimator, the selected parameters achieve a security margin of 17–22 bits over the target security levels. The CCJ estimator assumes that an approximate collision search between two lists can be found in linear time. However, no such linear-time algorithm is currently known, and moreover the existence of a linear-time algorithm appears far from obvious [CCJ23]. Therefore, the parameters selected with the CCJ estimator are very conservative. In addition, some code-based post-quantum signature schemes (e.g., SDitH [ABB<sup>+</sup>26]) involve the cost of memory accesses when analyzing the classical/quantum security against known attacks, as recent attacks make extensive use of memory. We ignore the cost of memory accesses for the recent attacks to obtain a more conservative security estimate. Due to the conservative security of ReSolveD-\(\alpha\), even if new attacks are developed in the future, they have no impact on the security level of ReSolveD-\(\alpha\).

**Table 1:** **Summary of communication cost, computational cost, and concrete security of RSD for ReSolveD-\(\alpha\) under different parameter sets.** In this table, ABP denotes the Approximate Birthday Paradox attack [CCJ23], which assumes the existence of a linear-time nearest neighbor search algorithm. This assumption does not hold for now, which makes the RSD security estimate in the column "w/ ABP" very conservative. The \(\lvert\mathsf{pk}\rvert\) and \(\lvert\sigma\rvert\) denote the public key size and signature size, respectively.

| Scheme | Size (Bytes) / \(\lvert\mathsf{pk}\rvert\) | Size (Bytes) / \(\lvert\sigma\rvert\) | Running time (ms) / KeyGen | Running time (ms) / Sign | Running time (ms) / Verify | RSD security (bits) / w/o ABP | RSD security (bits) / w/ ABP |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160s | 121 | 5,307 | 0.21 | 2.77 | 2.32 | 231 (\(\ge\)115) | 177 (\(\ge\)88) |
| ReSolveD-\(\alpha\)-160f | 121 | 6,851 | 0.21 | 0.48 | 0.37 | 231 (\(\ge\)115) | 177 (\(\ge\)88) |
| ReSolveD-\(\alpha\)-256s | 194 | 13,973 | 0.57 | 5.13 | 4.45 | 366 (\(\ge\)183) | 276 (\(\ge\)138) |
| ReSolveD-\(\alpha\)-256f | 194 | 17,932 | 0.57 | 0.74 | 0.59 | 366 (\(\ge\)183) | 276 (\(\ge\)138) |
| ReSolveD-\(\alpha\)-384s | 288 | 31,575 | 1.70 | 21.87 | 20.60 | 543 (\(\ge\)271) | 404 (\(\ge\)202) |
| ReSolveD-\(\alpha\)-384f | 288 | 40,469 | 1.67 | 3.44 | 3.03 | 543 (\(\ge\)271) | 404 (\(\ge\)202) |
| ReSolveD-\(\alpha\)-512s | 385 | 56,239 | 3.96 | 56.41 | 55.46 | 723 (\(\ge\)361) | 534 (\(\ge\)267) |
| ReSolveD-\(\alpha\)-512f | 385 | 72,611 | 3.96 | 7.45 | 6.83 | 723 (\(\ge\)361) | 534 (\(\ge\)267) |

<!-- PDF page 7 -->

**Competitive performance.** In Table 1, we summarize the sizes of a public key and signature, running time of three algorithms, and the RSD security for the ReSolveD-\(\alpha\) scheme under different parameter sets. The running time is taken from the optimized AVX implementation. This performance is competitive among code-based post-quantum signature schemes, even under the conservative security estimate. For the security estimate of RSD, the final two columns of Table 1 show the classical security strength and quantum security strength in parenthesis. When estimating quantum security of RSD, we consider that the Information Set Decoding (ISD) algorithm can be accelerated by a square root gain using a Grover quantum algorithm [Ber10]. We do not assume the depth constraint of quantum circuits, which allows us to obtain a conservative security.

At the 128-bit quantum security level (or the 256-bit classical security level), ReSolveD-\(\alpha\) reduces the "public key + signature" size by 86 bytes for the small variant, but increases the total size by 454 bytes for the fast variant, compared to the state-of-the-art code-based signature scheme SDitH [ABB<sup>+</sup>26]. In terms of computational efficiency, compared to SDitH, ReSolveD-\(\alpha\) improves the signing (resp., verification) time by a factor of 7.4\(\times\) (resp., 8.1\(\times\)) for the small variant; it speeds up the signing (resp., verification) time by a factor of 9.4\(\times\) (resp., 11\(\times\)) for the fast variant. Note that the security estimate of ReSolveD-\(\alpha\) is more conservative than SDitH.

**Flexibility.** The VOLEitH framework exposes several parameters that trade signature size for running time. For each security level, we therefore specify a small variant targeting smaller signatures and a fast variant targeting faster signing and verification.

**Extensibility.** The Non-Interactive Zero-Knowledge (NIZK) proof framework in ReSolveD-\(\alpha\) can be used to prove a broader range of statements beyond the RSD instances. Specifically, the underlying VOLEitH proof system excels at proving systems of low-degree constraints, and is particularly efficient when the underlying statement has a relatively short witness. Such statements arise in applications, for example, when proving knowledge of secret keys for lattice-based Key Encapsulation Mechanisms (KEMs). NIZK proofs for such statements can be applied in post-quantum Public Key Infrastructure (PKI) systems for Transport Layer Security (TLS) and Authenticated Key Exchange (AKE) protocols built from lattice-based KEMs. For instance, we can use the VOLEitH-based NIZK proof system in ReSolveD-\(\alpha\) to prove knowledge of the secret keys on public keys for lattice-based KEMs, e.g., Kyber [SAB<sup>+</sup>20], NEV [ZFY23] and Aigis-enc [ZYF<sup>+</sup>20]. As an example, we show how to prove knowledge of the secret key on a public key for a lattice-based NEV KEM in Appendix A.

**Simplicity.** Other than RSD, the ReSolveD-\(\alpha\) scheme is built entirely from symmetric-key primitives: block ciphers for Pseudo-Random Generator (PRG) and TCCR hashing, and cryptographic hash functions for Fiat-Shamir transformation and commitments. No number-theoretic operations (e.g., modular exponentiation, number-theoretic transforms, or Gaussian sampling) or floating-point arithmetic are required. This makes the ReSolveD-\(\alpha\) design conceptually simple, easy to audit, and straightforward to implement in constant time. It also simplifies protection against side-channel attacks such as timing attacks and power-analysis attacks.

**Compatibility.** The symmetric-key primitives used in ReSolveD-\(\alpha\) are block ciphers and cryptographic hash functions. We instantiate them with standardized algorithms (i.e., AES, SHA2, and SHA3), which have been widely studied. ReSolveD-\(\alpha\) invokes these primitives only in a black-box way, so it is straightforward to replace them with future symmetric-key primitives.

<!-- PDF page 8 -->

### 1.2 Organization

The rest of this document is organized as follows. Section 2 explains the design rationale of ReSolveD-\(\alpha\), including the overall construction approach, the use of linear sketching, the parameter-selection methodology, the failure-probability analysis, and other design considerations. Section 3 introduces the notation, recalls the formal definition of digital signature schemes, and defines the Regular Syndrome Decoding problem used by the scheme. Section 4 presents the full algorithm description, including the parameter structure, the top-level algorithms, the underlying VOLE, BAVC, RSD, QuickSilver, universal-hashing, utility, and symmetric-key components, as well as the selected parameter sets. Section 6 reports the implementation setting and benchmark results for the current software implementations. Section 7 discusses known attacks and evaluates the concrete security of the RSD assumption and the symmetric primitives used in the scheme. Section 8 gives the correctness analysis and shows the formal security proof in the QROM and QICM. Section A shows an example of how to prove knowledge of secret keys in a lattice-based NEV-KEM scheme.

## 2 Design Rationale

ReSolveD-\(\alpha\) is a digital signature scheme based on the Regular Syndrome Decoding (RSD) problem. A key pair in ReSolveD-\(\alpha\) describes an instance-witness pair for the RSD problem, and a signature of ReSolveD-\(\alpha\) is a Non-Interactive Zero-Knowledge (NIZK) proof of the knowledge of RSD witness (i.e., a noise vector). The NIZK proof system is constructed in the VOLE-in-the-Head (VOLEitH) framework.

### 2.1 Zero-Knowledge Proofs for RSD

Zero-knowledge proofs [GMR85, GMW91] allow a prover to convince a verifier that a statement is valid, without revealing anything beyond the validity of the statement. A standard paradigm of designing signature schemes is to use an NIZK scheme to prove knowledge of the preimage of a One-Way Function (OWF), while binding the message to be signed with the proving process. Therefore, to design the ReSolveD-\(\alpha\) signature scheme, we use an NIZK proof, which is only based on symmetric-key primitives, to prove knowledge of the solution of an RSD instance (used as an OWF).

#### 2.1.1 Overview of Regular Syndrome Decoding

We recall the RSD problem [AFS03, AFS05], which serves as a one-way function proven in zero-knowledge with the VOLEitH framework. RSD is a regular noise variant of the Syndrome Decoding (SD) problem, which asks to recover a sparse noise vector \(\boldsymbol{e} \in \mathbb{F}_2^m\) from \((\boldsymbol{H}, \boldsymbol{y})\), where \(\boldsymbol{H} \in \mathbb{F}_2^{(m-k)\times m}\) is a random matrix, the Hamming weight of \(\boldsymbol{e}\) is \(w\), and \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e} \in \mathbb{F}_2^{(m-k)}\). The recent works [FJR22, LWYY24] have proven that RSD is asymptotically equivalent to the SD problem. RSD adopts the *regular noise distribution*: a noise vector \(\boldsymbol{e}\) consists of \(w\) equal-length blocks \(\boldsymbol{e}_0, \ldots, \boldsymbol{e}_{w-1}\), where each block has Hamming weight exactly 1, with the nonzero noisy position uniformly distributed within the block. Current research indicates that, apart from Grover's search algorithm [Gro96], there are no known efficient quantum algorithms for the RSD problem. During the process of selecting RSD parameters, we have accounted for the square root speed up of Grover's algorithm, i.e., we do *not* limit the maximum depth of quantum circuits. This makes the parameters of ReSolveD-\(\alpha\) conservative.

<!-- PDF page 9 -->

#### 2.1.2 Linear Sketching

Due to the hardness of the RSD problem, the map \(\boldsymbol{e} \mapsto \boldsymbol{H} \cdot \boldsymbol{e}\) is a one-way function. Given an image \(\boldsymbol{y}\), proving knowledge of the preimage \(\boldsymbol{e}\) needs to prove that: 1) \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e}\) and 2) \(\boldsymbol{e}\) is a regular noise. Looking ahead, since VOLEitH supports free additive homomorphic operations on committed values, the first constraint can be easily proven without any communication. Then proving the regularity of \(\boldsymbol{e}\) is reduced to proving that each block of \(\boldsymbol{e}\) has a Hamming weight of 1. In the following, we show how to use the linear sketching to translate this constraint into a quadratic constraint, which can be efficiently proven in the VOLEitH framework.

Linear sketching was first introduced by Boyle et al. [BGI16] in the context of distributed point functions, where a *randomized* linear sketching method is proposed. The original ReSolveD signature scheme adopted the method to prove the regularity of a noise vector that has been committed. In the SDitH scheme [ABB<sup>+</sup>26], a *deterministic* linear sketching scheme is proposed, which has a better computational efficiency. We adopt the deterministic linear sketching scheme in ReSolveD-\(\alpha\) and recall the basic idea as follows.

Specifically, we use the deterministic-linear-sketching technique to prove that each block \(\tilde{\mathbf{e}} \in \{\boldsymbol{e}_0, \ldots, \boldsymbol{e}_{w-1}\}\) of a noise vector satisfies that its Hamming weight is at most 1, i.e., \(\mathsf{HW}(\tilde{\mathbf{e}}) \le 1\). Let \(\mathbb{F}_{2^\lambda} = \mathbb{F}_2[X]/f(X)\) be an extension field of \(\mathbb{F}_2\) for some monic, irreducible polynomial \(f(X)\) of degree \(\lambda\), where each element over \(\mathbb{F}_{2^\lambda}\) is a polynomial over \(\mathbb{F}_2\). We w.l.o.g. assume \(n(n + 1) < \lambda\) where \(n = m/w\) is the length of a block vector, and define

\[
x = \sum_{i=0}^{n-1} \tilde{\mathbf{e}}[i] \cdot X^i, \quad y = \sum_{i=0}^{n-1} \tilde{\mathbf{e}}[i] \cdot X^{n\cdot i}, \quad z = \sum_{i=0}^{n-1} \tilde{\mathbf{e}}[i] \cdot X^{(n+1)\cdot i} .
\tag{1}
\]

If \(\mathsf{HW}(\tilde{\mathbf{e}}) \le 1\), then at most one coordinate of \(\tilde{\mathbf{e}}\) contributes to the summations of \(x, y, z\), and it holds that \(x \cdot y = z\). If \(\mathsf{HW}(\tilde{\mathbf{e}}) > 1\), then both \(x\) and \(y\) are summations of multiple monomials. Moreover, since we placed enough margin in the powers of \(X\), the cross terms in \(x \cdot y\) would not cancel out, making \(x \cdot y \ne z\). In Section 3.8, we give the details of the deterministic linear sketching scheme, and prove its completeness and soundness formally.

#### 2.1.3 Proving Knowledge of Solutions of RSD Problems

Recall that for an RSD instance \((\boldsymbol{H}, \boldsymbol{y})\), we need to prove that 1) \(\boldsymbol{H} \cdot \boldsymbol{e} = \boldsymbol{y}\) and 2) \(\boldsymbol{e}\) consists of sub-vectors of Hamming weight 1. In ReSolveD-\(\alpha\), the first property is implicitly enforced by considering the systematic form of RSD, i.e., \(\boldsymbol{H} = [\boldsymbol{I} \mid \boldsymbol{H}_B]\) where \(\boldsymbol{I}\) is an identity sub-matrix and \(\boldsymbol{H}_B\) is a random sub-matrix. The noise vector \(\boldsymbol{e}\) is split into two parts accordingly, i.e., \(\boldsymbol{e} = (\boldsymbol{e}_A, \boldsymbol{e}_B)\). Under the systematic form, the linear relation \(\boldsymbol{y} = \boldsymbol{H}\cdot\boldsymbol{e}\) becomes \(\boldsymbol{y} = \boldsymbol{e}_A+\boldsymbol{H}_B\cdot\boldsymbol{e}_B\). Then, a prover can just commit to \(\boldsymbol{e}_B\) to let the prover and a verifier get \(\llbracket \boldsymbol{e}_B \rrbracket\), and then both parties can reconstruct \(\llbracket \boldsymbol{e} \rrbracket = (\boldsymbol{y} - \boldsymbol{H}_B \cdot \llbracket \boldsymbol{e}_B \rrbracket, \llbracket \boldsymbol{e}_B \rrbracket)\) based on the linear homomorphism of commitments, which satisfies the linear constraint.

As every noise block \(\boldsymbol{e}_i\) has Hamming weight 1, each component of \(\boldsymbol{e}_i\) XORs to 1, meaning that we can reconstruct the last coordinate of \(\boldsymbol{e}_i\) from all but the last coordinates with only linear operations. In particular, this implies that for each noise block in \(\boldsymbol{e}_B\), it suffices to commit to all but the last coordinates. This optimization was proposed by Carozza et al. [CCJ23] and further reduces the proof size.

For the regularity constraint, we need to show that for each sub-vector \(\boldsymbol{e}_i \in \mathbb{F}_2^n\) of \(\boldsymbol{e}\), its Hamming weight is 1. We break this task down into the following two sub-constraints: 1) \(\boldsymbol{e}_i[0] \oplus \ldots \oplus \boldsymbol{e}_i[n - 1] = 1\), and 2) \(\mathsf{HW}(\boldsymbol{e}_i) \le 1\). The first sub-constraint is naturally satisfied for noise blocks in \(\boldsymbol{e}_B\). As for noise blocks in \(\boldsymbol{e}_A\), we can use a linear constraint to describe them. For the second sub-constraint, by applying the deterministic linear sketching technique to each noise block \(\boldsymbol{e}_i\), we can get a system of quadratic constraints over committed values, which can be efficiently proven in zero knowledge.

<!-- PDF page 10 -->

### 2.2 VOLEitH-based Non-Interactive Zero-Knowledge Proofs

As a ReSolveD-\(\alpha\) signature consists of an NIZK transcript, the proof size affects the resulting signature size. Hence, choosing a suitable NIZK scheme is crucial for the signature scheme's efficiency. The ReSolveD-\(\alpha\) scheme utilizes the VOLEitH framework [BBD<sup>+</sup>23b] to construct the underlying NIZK. The VOLEitH framework combines the VOLE-based QuickSilver proof system [YSWW21] with a publicly-verifiable scheme of producing VOLE correlations [Roy22, BBD<sup>+</sup>23b]. We present a bottom-up overview of the VOLEitH framework in the following.

#### 2.2.1 Vector Oblivious Linear Evaluation

Given a binary field \(\mathbb{F}_2\), its extension field \(\mathbb{F}_{2^\lambda}\), and a vector length \(n\), VOLE allows a sender to obtain a vector of messages \(\boldsymbol{u} \in \mathbb{F}_2^n\) and MAC tags \(\boldsymbol{v} \in \mathbb{F}_{2^\lambda}^n\) and a receiver to get the local keys \(\boldsymbol{q} \in \mathbb{F}_{2^\lambda}^n\) and a global key \(\Delta \in \mathbb{F}_{2^\lambda}\), subject to

\[
\boldsymbol{q} = \boldsymbol{u} \cdot \Delta + \boldsymbol{v} .
\tag{2}
\]

VOLE can be viewed as a two-party commitment scheme. For any \(i \in [\ell]\), the message \(\boldsymbol{u}[i]\) is hidden from the receiver, as \(\boldsymbol{v}[i]\) offers a one-time padding to mask \(\boldsymbol{u}[i]\), which satisfies the hiding property. Moreover, the receiver can ask the sender to open \(\boldsymbol{u}[i]\) by providing \(\boldsymbol{v}[i]\) alongside \(\boldsymbol{u}[i]\), while it checks \(\boldsymbol{q}[i] = \boldsymbol{u}[i] \cdot \Delta + \boldsymbol{v}[i]\). Any attempt to provide a different pair \((\tilde{\boldsymbol{u}}[i], \tilde{\boldsymbol{v}}[i])\) while still passing the check reduces to guessing \(\Delta\), since \(\Delta = (\tilde{\boldsymbol{u}}[i] - \boldsymbol{u}[i])^{-1} \cdot (\boldsymbol{v}[i] - \tilde{\boldsymbol{v}}[i])\). This happens except with negligible probability for \(\Delta\) with sufficient min-entropy, so the scheme is also binding.

An alternative view of VOLE commitment is placing the committed message \(\boldsymbol{u}[i]\) in the leading coefficient of a degree-1 polynomial \(f(X) = \boldsymbol{u}[i]\cdot X+\boldsymbol{v}[i]\). The receiver's global key \(\Delta\) is a random point, and its local key \(\boldsymbol{q}[i]\) is the polynomial's evaluation on this point \(f(\Delta)\). Naturally, we can generalize this pattern to higher-degree polynomials. Moreover, by relating commitments to polynomials, homomorphic operations on committed messages are also straightforward, as we are essentially operating on polynomials. This implies that VOLE commitments are also homomorphic.

VOLE can also be viewed as a vector of Information-Theoretic Message Authentication Codes (IT-MACs). We recall the IT-MAC definition in Section 3.5. For the rest of this document, we use \(\llbracket x \rrbracket^d\) to denote a degree-\(d\) VOLE/IT-MAC commitment of \(x \in \mathbb{F}_{2^\lambda}\) for \(d \in \mathbb{N}^+\), and denote by \(\llbracket \boldsymbol{x} \rrbracket^d\) a vector of degree-\(d\) VOLE/IT-MAC commitments for \(\boldsymbol{x} \in \mathbb{F}_{2^\lambda}^\ell\). Below, we show that the homomorphism of VOLE/IT-MAC gives rise to efficient zero-knowledge protocols.

#### 2.2.2 QuickSilver

QuickSilver [YSWW21] is an efficient zero-knowledge protocol for proving NP relations with IT-MACs. In the following, we recall the basic approach of QuickSilver. For our purpose, we only use QuickSilver to prove degree-2 relations.

For a vector \(\boldsymbol{x} \in \mathbb{F}_2^n\), suppose that a prover Prv and a verifier Ver already hold \(\llbracket \boldsymbol{x} \rrbracket^1\). Then, for a degree-2 \(n\)-variate polynomial \(f(X)\), Prv can prove \(f(\boldsymbol{x}) = 0\) by letting both parties compute \(\llbracket y \rrbracket^2 := f(\llbracket \boldsymbol{x} \rrbracket^1)\), and then reducing the check of \(f(\boldsymbol{x}) = 0\) to that of \(y = 0\), which is accomplished via the IT-MAC opening. Based on the linear homomorphism of IT-MACs, we can verify multiple degree-2 relations in a batch. Specifically, given the authenticated witness \(\llbracket \boldsymbol{x} \rrbracket^1\), suppose that \(f_i(\boldsymbol{x}) = 0\) for each \(i \in [\ell] = \{0, \ldots, \ell - 1\}\) needs to be proven, where each \(f_i\) is a degree-2 \(n\)-variate polynomial. The QuickSilver protocol executes as follows:

- Prv and Ver compute \(\llbracket y_i \rrbracket^2 := f_i(\llbracket \boldsymbol{x} \rrbracket^1)\) for each \(i \in [\ell]\).

- Ver samples \(\chi_0, \ldots, \chi_{\ell-1} \leftarrow \mathbb{F}_{2^\lambda}\) uniformly at random, and then sends them to Prv.

<!-- PDF page 11 -->

- \(\mathsf{Prv}\) and \(\mathsf{Ver}\) compute \(\llbracket \bar{y} \rrbracket^2 := \sum_{i=0}^{\ell-1} \chi_i \cdot \llbracket y_i \rrbracket^2\), and \(\mathsf{Ver}\) checks \(\bar{y} = 0\) via the IT-MAC opening.

Let \(p_{\bar{y}}(X)\) be the degree-1 polynomial on \(\llbracket \bar{e} \rrbracket^2\) as \(\bar{y} = 0\). Since the coefficients of \(p_{\bar{y}}(X)\) depends on the secret witness \(\boldsymbol{x}\), to ensure the zero-knowledge property, \(\mathsf{Prv}\) masks \(\llbracket \bar{y} \rrbracket^2\) with a random IT-MAC of zero, i.e., \(\llbracket 0 \rrbracket^2\) where the underlying polynomial \(p_0(X)\) is a random degree-1 polynomial. The \(\llbracket 0 \rrbracket^2\) can be generated by aggregating \(\lambda\) random degree-1 IT-MACs of elements from \(\mathbb{F}_2\) into a single IT-MAC on a random element in \(\mathbb{F}_{2^\lambda}\).

Since the QuickSilver zero-knowledge protocol is private-coin and thus designated-verifier (i.e., only the verifier, who knows \(\Delta\), can verify the proof), it is not directly suitable for constructing a signature scheme. In Section 2.2.3, we describe the VOLE-in-the-Head framework, which generates VOLE correlations in a public-coin fashion, thereby transforming QuickSilver into a publicly verifiable zero-knowledge proof and subsequently into a digital signature scheme.

### 2.2.3 VOLE-in-the-Head

Based on the approach in the SoftSpokenOT protocol [Roy22], Baum et al. [BBD<sup>+</sup>23b] proposed a VOLE generation scheme, which converts QuickSilver from *private coin* to *public coin*. The verifier does not need to maintain a secret internal state, and so the scheme becomes publicly verifiable. Specifically, the scheme consists of two phases.

- In the first phase, the prover commits to its VOLE output \((\boldsymbol{u}, \boldsymbol{v})\). After this phase, the prover cannot change its output.

- In the second phase, the verifier samples \(\Delta\) at random and reveals it to open \(\boldsymbol{q} = \boldsymbol{u} \cdot \Delta + \boldsymbol{v}\).

Between the two phases, the prover uses its VOLE output to prove a given NP relation via QuickSilver. After the second phase, the verifier uses \(\boldsymbol{q}\) to check the proof. Since \(\Delta\) is revealed to the prover only after the QuickSilver protocol has terminated, this information cannot compromise the security of QuickSilver. This methodology is called VOLE-in-the-Head (VOLEitH). Using the VOLEitH framework, we can instantiate a public-coin zero-knowledge proof system for the RSD relation. The prover commits only to the truncated witness \(\boldsymbol{e}_B\), and the verifier reconstructs the commitments on the remaining portion of \(\boldsymbol{e}\) using the systematic form of \(\boldsymbol{H}\), and the QuickSilver protocol is used to prove the regularity constraint with deterministic linear sketching.

At a high level, the VOLEitH-based zero-knowledge proofs work as follows. Let \(\mathsf{PRG} : \{0,1\}^\lambda \to \{0,1\}^\ell\) be a pseudorandom generator, and suppose the construction uses \(\tau\) small VOLE instances over \(\mathbb{F}_{2^k}\). The prover first commits to a collection of seeds, and derives a random vector of degree-1 IT-MACs from these seeds. Then, the prover transforms random IT-MACs into chosen IT-MACs depending on the witness. Next, he runs QuickSilver on top of these IT-MACs; afterwards, the verifier obtains enough information to reconstruct its verification material. More concretely, the main steps are shown as follows:

1. Using a batch all-but-one vector commitment (BAVC) scheme, the prover commits to \(\tau\) sets of \(2^k\) seeds (using \(\tau\) \(k\)-depth GGM trees), denoted by \(\{\mathsf{sd}^i_j\}_{i \in [0,\tau),\, j \in [0,2^k)}\).

2. For each \(i \in [0, \tau)\), the prover expands these seeds and derives a small-field VOLE correlation by computing

   \[
   \boldsymbol{u}^i := \sum_{j \in \mathbb{F}_{2^k}} \mathsf{PRG}(\mathsf{sd}^i_j), \qquad \boldsymbol{v}^i := \sum_{j \in \mathbb{F}_{2^k}} (-j) \cdot \mathsf{PRG}(\mathsf{sd}^i_j),
   \]

   where we implicitly identify \(\mathbb{F}_{2^k}\) with the index set of size \(2^k\).

3. To merge these \(\tau\) instances into one VOLE correlation over a large field, the prover computes \(\boldsymbol{c}^i := \boldsymbol{u}^0 - \boldsymbol{u}^i\) for each \(i \in [1, \tau)\), and then sends them to the verifier. The prover defines \(\boldsymbol{u} := \boldsymbol{u}^0\) and \(\boldsymbol{v} := (\boldsymbol{v}^0, \dots, \boldsymbol{v}^{\tau-1})\). Together, \((\boldsymbol{u}, \boldsymbol{v})\) define a vector of degree-1 IT-MACs.

<!-- PDF page 12 -->

4. To ensure that \(\{\boldsymbol{c}^i\}_{i \in [1,\tau)}\) are consistent with the committed seeds, the prover and verifier execute the SoftSpokenOT consistency check [Roy22].

5. Using the random IT-MACs, the prover and verifier run the QuickSilver protocol. This is possible because the verifier messages used by QuickSilver are only random challenges, and thus can be generated before the verifier has reconstructed its verification material.

6. After the QuickSilver messages are fixed, the verifier samples challenge indices \(\Delta^i \in [0, 2^k)\) for all \(i \in [0, \tau)\). Using the BAVC opening procedure, the prover opens all committed seeds except those at the challenged positions. From the opened seeds, the verifier reconstructs

   \[
   \boldsymbol{q}^i := \sum_{j \in \mathbb{F}_{2^k}} (\Delta^i - j) \cdot \mathsf{PRG}(\mathsf{sd}^i_j),
   \]

   and additionally adds the correction term \(\boldsymbol{c}^i \cdot \Delta^i\) for each \(i \in [1, \tau)\). The verifier defines \(\boldsymbol{q} := (\boldsymbol{q}^0, \dots, \boldsymbol{q}^{\tau-1})\), which is exactly the verification material. It then uses \(\boldsymbol{q}\) to verify the QuickSilver consistency check.

**Fiat-Shamir transform.** We use the Fiat-Shamir heuristic [FS87] to transform a public-coin zero-knowledge protocol into a publicly verifiable NIZK proof. In particular, since the verifier's messages are public coins, the prover can simulate the verifier's behavior using a cryptographic hash function modeled as a random oracle: (1) the prover generates the verifier's messages by hashing the message to be signed together with the protocol transcript up to this point; (2) it uses the transcript as a signature on the message. For a One-Way Function (OWF), we can naturally define an NP relation based on the input and output of the OWF, with the corresponding preimage as the witness. Therefore, the final piece of ReSolveD-\(\alpha\) is to apply the Fiat-Shamir transform to the public-coin zero-knowledge protocol for the RSD relation in the VOLE-in-the-Head framework.

### 2.3 TCCR Hash Function

We propose a new construction of TCCR hash functions, which is provably secure in both ICM and QICM. In particular, the TCCR hashing is constructed from a blockcipher with \(n_b\)-bit block size and \(n_k\)-bit key length, and the hashing should offer \(\lambda > n_b\) bit security. This means that the hashing needs to have the input and output of \(\lambda > n_b\) bits. Previous constructions like [GKWY20, GKW<sup>+</sup>20, GWYY25] focus on the \(\lambda = n_b\) case. Intuitively, setting the security parameter higher than the block length requires making more than one blockcipher call per hash input.

Fortunately, we have \(n_b + n_k \gg \lambda\), meaning that the \(\lambda\)-bit input can be fully absorbed into each blockcipher call. Specifically, for the parameters relevant to ReSolveD-\(\alpha\), we have \(\lambda \le 2n_b\). In this parameter regime, the design team previously proposed a TCCR hash construction which makes two blockcipher calls [CGW<sup>+</sup>24]. We sketch the basic idea below, as the new construction in this specification follows the same generic idea. To avoid various attacks, the two blockcipher calls need to employ strongly correlated yet distinct inputs. By this, the idea consists of: (i) appending the \(\lambda\)-bit input with the 8-bit encoding of an integer \(i \in \{0, 1, ..., 2^8 - 1\}\); (ii) padding the result with \(n_b + n_k - \lambda - 8\) zeros; (iii) breaking the result into an \(n_b\)-bit part and a \(n_k\)-bit part and setting them as the input to the \((i+1)^{\text{th}}\) blockcipher call.

Compared to [CGW<sup>+</sup>24], our new construction incorporates further optimizations by arranging the integer \(i\) in the plaintext input part of the blockcipher calls, so that the two blockcipher calls can use the same key. This design allows us to avoid one costly key schedule function evaluation. Moreover, we remove the usage of linear orthomorphism in the new design, which brings further performance optimization. The detailed construction of the new TCCR hash function is described in Section 4.9.8. We show the architecture of the new TCCR design in

<!-- PDF page 13 -->

**Figure 1:** The new TCCR hash construction in the two-block case \(n_b < \lambda \le 2n_b\).

> **[Figure description]** Block diagram of the two-block TCCR hash. Wires carry bit-width labels (slashed wires). Components and connections:
>
> 1. Inputs at the top: \(\boldsymbol{s}\) (wire labelled \(\lambda\)), \(\boldsymbol{x}\) (wire labelled \(\lambda\)), and \(\mathsf{iv}\) (wire labelled 120).
> 2. \(\boldsymbol{s}\) and \(\boldsymbol{x}\) enter an XOR (\(\oplus\)) gate; its output is labelled \(\overline{\boldsymbol{x}}\) and goes into a box "split".
> 3. "split" has two outputs: \(\boldsymbol{x}_L\) (wire labelled \(n_b - 8\)) and \(\boldsymbol{x}_R\) (wire labelled \(\lambda - n_b + 8\)).
> 4. \(\boldsymbol{x}_L\) is branched (dot) to the left "concat" box and to the right "concat" box.
> 5. Left "concat" box (top left): inputs are the constant \(\overline{0}\) (wire labelled 8) and \(\boldsymbol{x}_L\) (\(n_b - 8\)); its output (labelled \(n_b\)) is the plaintext input of the left block "E".
> 6. Right "concat" box (top right): inputs are \(\boldsymbol{x}_L\) and the constant \(\overline{1}\) (wire labelled 8); its output (labelled \(n_b\)) is the plaintext input of the right block "E".
> 7. Middle "concat" box (centre): inputs are \(\boldsymbol{x}_R\), \(\mathsf{iv}\) (120), and the constant \(\overline{0}\); its output (labelled \(n_k\)) is branched (dot) to the key inputs of both shaded "E" blocks (the key inputs enter the E blocks from the sides facing each other, marked by triangles).
> 8. Left "E" (shaded): plaintext input from the left concat output; its output goes into an XOR (\(\oplus\)) gate whose second input is the left concat output (feed-forward loop on the left). The XOR output is \(\boldsymbol{h}_0\).
> 9. Right "E" (shaded): plaintext input from the right concat output; its output goes into an XOR (\(\oplus\)) gate whose second input is the right concat output (feed-forward loop on the right). The XOR output goes into a trapezoid box "Trunc", whose output (labelled \(\lambda - n_b\)) is \(\boldsymbol{h}_1\).
> 10. Output at the bottom: \(\boldsymbol{h} = \boldsymbol{h}_0 \| \boldsymbol{h}_1\).

Figure 1. In this figure, "split" denotes splitting operation of breaking the \(\lambda\)-bit \(\bar{\boldsymbol{x}} := \boldsymbol{x} \oplus \boldsymbol{s}\) into the \((n_b - 8)\)-bit left part \(\boldsymbol{x}_L\) and the \((\lambda - n_b + 8)\)-bit right part \(\boldsymbol{x}_R\); "concat" denotes the concatenation operation; the shaded "E" block denotes the ideal cipher with \(n_b\)-bit block size (the vertical arrows correspond to plaintext input and ciphertext output) and \(n_k\)-bit key size (the horizontal arrow corresponds to the key input); "Trunc" denotes the truncation operation that takes the least significant \(\lambda - n_b\) bits from the \(n_b\)-bit input. Note that the two ideal cipher calls share the same key, which is \(\boldsymbol{x}_R\) concatenated with \(\mathsf{iv}\) and zero-padded to \(n_k\) bits. This saves one key schedule for implementation.

## 3 Preliminaries

### 3.1 Notation

#### 3.1.1 Sampling and Assignment

We write \(x \xleftarrow{\$} S\) to denote the sampling of \(x\) from \(S\): if \(S\) is a set, then \(x\) is sampled uniformly at random from \(S\); if \(S\) is a distribution, then \(x\) is sampled according to \(S\). We write \(x := y\) to denote deterministic assignment.

#### 3.1.2 Integer Ranges

For a positive integer \(n\), we write \([n] := \{0, 1, \dots, n-1\}\); more generally, for integers \(a \le b\), we write \([a, b) := \{a, a+1, \dots, b-1\}\).

#### 3.1.3 Vectors and Matrices

Vectors are denoted by bold lowercase letters and matrices by bold uppercase letters, with entries accessed via bracket notation. For \(\boldsymbol{v} \in \mathbb{F}^n\), we write \(\boldsymbol{v}[i]\) for the \(i\)-th entry (\(i \in [0, n)\))

<!-- PDF page 14 -->

and \(\boldsymbol{v}[i, j)\) for the sub-vector from index \(i\) to \(j - 1\). For \(\boldsymbol{V} \in \mathbb{F}^{m \times n}\), we write \(\boldsymbol{V}[i, :]\) for the \(i\)-th row (\(i \in [0, m)\)) and \(\boldsymbol{V}[:, j]\) for the \(j\)-th column (\(j \in [0, n)\)). Concatenation uses brackets: for \(\boldsymbol{x} \in \mathbb{F}^m\) and \(\boldsymbol{y} \in \mathbb{F}^n\), we write \([\boldsymbol{x}, \boldsymbol{y}] \in \mathbb{F}^{m+n}\); for matrices \(\boldsymbol{A} \in \mathbb{F}^{m \times n}\) and \(\boldsymbol{B} \in \mathbb{F}^{m \times p}\), we write \([\boldsymbol{A}, \boldsymbol{B}] \in \mathbb{F}^{m \times (n+p)}\) for horizontal concatenation, and similarly for vertical concatenation. For \(\boldsymbol{x}, \boldsymbol{y} \in \mathbb{F}^n\), their *inner product* is \(\langle \boldsymbol{x}, \boldsymbol{y} \rangle := \sum_{i \in [0,n)} \boldsymbol{x}[i] \cdot \boldsymbol{y}[i] \in \mathbb{F}\).

#### 3.1.4 Tuples and Bit Strings

We write \(\{0,1\}^n\) for a bit string of length \(n\) and \(\{0,1\}^*\) for an arbitrary-length bit string. For \(\boldsymbol{a} \in \{0,1\}^m\) and \(\boldsymbol{b} \in \{0,1\}^n\), we define \(\boldsymbol{c} := \boldsymbol{a} \| \boldsymbol{b} \in \{0,1\}^{m+n}\). We write \(0^k\) and \(1^k\) for all-zero and all-one strings of length \(k\), respectively. We denote bit-wise XOR by \(\oplus\) and, for \(\boldsymbol{a} \in \{0,1\}^n\), we write \(\mathsf{HW}(\boldsymbol{a})\) for the *Hamming weight* of \(\boldsymbol{a}\), i.e., the number of nonzero entries. We use \((a, b, c)\) to denote a tuple of elements \(a, b, c\) (not necessarily from the same set). For an indexed family of elements, we write \((x_i)_{i \in I}\) when each element \(x_i\) is a single object; when the elements are themselves tuples, we use outer braces to disambiguate, i.e., we write \(\{(x_i, y_i)\}_{i \in I}\) rather than \((x_i, y_i)_{i \in I}\).

### 3.2 Hash Function

In our signature scheme, we require the following hash functions.

**Definition 3.1 (Universal Linear Hash Function).** Let \(\mathcal{H} = \{H : \mathcal{X} \to \mathcal{Y}\}\) be a family of hash functions for two Abelian groups \((\mathcal{X}, +)\) and \((\mathcal{Y}, \oplus)\). \(\mathcal{H}\) is \(\varepsilon\)-universal linear if

- **Universalness.** For any non-zero \(x \in \mathcal{X}\), \(\Pr_{H \xleftarrow{\$} \mathcal{H}} \left[ H(x) = 0 \right] \le \varepsilon\).

- **Linearity.** For any \(x, x' \in \mathcal{X}\), \(H(x + x') = H(x) \oplus H(x')\).

**Definition 3.2 (Hiding of Hash Function).** Let \(\mathcal{H} = \{H : \mathbb{F}_q^{n+h} \to \mathcal{Y}\}\) be a family of hash functions. \(H \in \mathcal{H}\) is \(\mathbb{F}_q^n\)-hiding if the distribution of \(H(x)\) is independent of \(x[0, n)\) conditioned on \(x[n, n+h) \xleftarrow{\$} \mathbb{F}_q^h\) being uniformly random. \(\mathcal{H}\) is \(\mathbb{F}_q^n\)-hiding if every \(H \in \mathcal{H}\) is \(\mathbb{F}_q^n\)-hiding.

**Definition 3.3 (Circular Correlation Robust (CCR) Hash Function [GKWY20]).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\mathsf{H}^{\mathcal{O}} : \{0,1\}^\ell \to \{0,1\}^\ell\) be a hash function using these oracles. For \(x, \Delta \in \{0,1\}^\ell\) and \(b \in \{0,1\}\), let \(\mathcal{O}^{\mathcal{O},\mathsf{ccr}}_{\mathsf{H},\Delta}(x, b) = \mathsf{H}^{\mathcal{O}}(x \oplus \Delta) \oplus b \cdot \Delta\) be the CCR oracle. \(\mathsf{H}^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, Q, \chi, \varepsilon)\)-CCR if for any adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q\) queries to its second oracle (the CCR oracle \(\mathcal{O}^{\mathcal{O},\mathsf{ccr}}_{\mathsf{H},\Delta}\) or a random function \(f\)),

\[
\mathsf{AdvCCR}^{\mathcal{O},\mathsf{H}}_{\mathcal{A}}(Q_{\mathcal{O}}, Q, \chi) = \left\lvert \Pr_{\Delta \xleftarrow{\$} \chi} \left[ \mathcal{A}^{\mathcal{O}, \mathcal{O}^{\mathcal{O},\mathsf{ccr}}_{\mathsf{H},\Delta}}() = 1 \right] - \Pr_{f \xleftarrow{\$} \mathcal{F}_{\ell+1,\ell}} \left[ \mathcal{A}^{\mathcal{O}, f}() = 1 \right] \right\rvert \le \varepsilon,
\]

where \(\mathcal{A}\) cannot query \(\mathcal{O}^{\mathcal{O},\mathsf{ccr}}_{\mathsf{H},\Delta}\) with both \((x, 0)\) and \((x, 1)\) for any \(x \in \{0,1\}^\ell\), \(\chi\) is a distribution over \(\{0,1\}^\ell\), and \(\mathcal{F}_{\ell+1,\ell} = \{f : \{0,1\}^\ell \times \{0,1\} \to \{0,1\}^\ell\}\) is a function family.

**Definition 3.4 (Tweakable Circular Correlation Robust Hash Function (TCCR)).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\mathsf{H}^{\mathcal{O}} : \{0,1\}^{2\lambda} \to \{0,1\}^\lambda\) be a hash function using these oracles, \(x, T, \Delta \in \{0,1\}^\lambda\) and \(b \in \{0,1\}\), define the TCCR oracle \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H},\Delta}(x, T, b) := \mathsf{H}(x \oplus \Delta, T) \oplus b \cdot \Delta\). \(\mathsf{H}^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, Q, \chi, \varepsilon)\)-TCCR if for any adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q\) queries to its second oracle (the TCCR oracle \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H},\Delta}\) or a random function \(f\)), and every distribution \(\chi\) over \(\{0,1\}^\lambda\) with min-entropy at least \(\rho\), it holds that

\[
\begin{aligned}
&\mathsf{AdvTCCR}_{\mathcal{A},\mathsf{H}}(Q, \rho) \\
&= \left\lvert \Pr_{\Delta \xleftarrow{\$} \chi} \left[ \mathcal{A}^{\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H},\Delta}}(1^\lambda) = 1 \right] - \Pr_{f \xleftarrow{\$} \mathcal{F}_{\lambda+1,\lambda}} \left[ \mathcal{A}^{f}(1^\lambda) = 1 \right] \right\rvert \le \mathsf{negl}(\lambda),
\end{aligned}
\]

where for any \(x, T \in \{0,1\}^\lambda\), the adversary \(\mathcal{A}\) is not allowed to query both \((x, T, 0)\) and \((x, T, 1)\).

<!-- PDF page 15 -->

The quantum analogs of CCR and TCCR are obtained by using a quantum adversary \(\mathcal{A}\) in Definition 3.3 and granting \(\mathcal{A}\) access to \(\lvert\mathcal{O}\rangle\), i.e., oracles \(\mathcal{O}\) implemented by quantum circuits (but the construction oracles \(\mathcal{O}^{\mathcal{O},\mathsf{ccr}}_{\mathsf{H},\Delta}\), \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H},\Delta}\) and \(f\) still only appear in the non-quantum form).

**Definition 3.5 (Natural and Non-trivial Query (NNQ) [GYW<sup>+</sup>23]).** Let \(\mathcal{H} : \{0,1\}^\ell \to \{0,1\}^\ell\) be a hash function, \(\mathcal{Q} : \{0,1\}^\ell \times \{0,1\} \to \{0,1\}^\ell\) be an oracle, and \(\mathcal{T} \subseteq \{0,1\}^\ell \setminus \{0^\ell\}\) be a set of linearly independent strings. We say that a query \(q_i\) is a natural and non-trivial query if the output \(x_i \in \{0,1\}^\ell\) defined by that query satisfies the following:

- **Naturality.** \(x_i\) is defined by one of the following types of computation:

  - Type 1: \(x_i := v\), where \(v \in \{0^\ell\} \cup \mathcal{T}\).
  - Type 2: \(x_i := x_j \oplus x_k\), where \(x_j, x_k\) were defined by two previous distinct NNQs \(q_j, q_k\).
  - Type 3: \(x_i := \mathcal{H}(x_j)\), where \(x_j\) was defined by a previous NNQ \(q_j\).
  - Type 4: \(x_i := \mathcal{Q}(x_j, b_j)\), where \(x_j\) was defined by a previous NNQ \(q_j\) and \(b_j \in \{0,1\}\).

- **Non-triviality.** \(x_i\) syntactically differs from any \(x_j\) defined by another NNQ \(q_j\).

Let \(\mathsf{Real}^{\mathcal{O}}_{\mathsf{H}_{S},\Delta}\) be the real-world oracle that, given an NNQ as input, implements \(\mathcal{H} = \mathsf{H}^{\mathcal{O}}_S : x \mapsto \mathsf{H}^{\mathcal{O}}(x \oplus S)\) and \(\mathcal{Q} = \mathcal{O}^{\mathcal{O},\mathsf{ccr}}_{\mathsf{H}_S,\Delta}\), executes the query according to the definition, and returns the result. Meanwhile, the ideal-world oracle \(\mathsf{Ideal}^{\mathcal{O}}_{\mathsf{H}_S}\) is identical to \(\mathsf{Real}^{\mathcal{O}}_{\mathsf{H}_S,\Delta}\) except that it replaces \(\mathcal{Q}\) with an oracle that returns a fresh uniformly random string on each invocation.

The following lemma is an improved version of the original one of [GYW<sup>+</sup>23] by counting the ideal-model queries to capture the ideal-model-based constructions of CCR hash function. Its formal proof is provided in Section 8.4.2.

**Lemma 3.1 (CCR for Natural and Non-trivial Queries).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\mathsf{H}^{\mathcal{O}} : \{0,1\}^\ell \to \{0,1\}^\ell\) be a \((Q'_{\mathcal{O}}, Q, \chi, \varepsilon)\)-CCR hash function using these oracles, where \(Q'_{\mathcal{O}} = Q_{\mathcal{O}} + (Q, \dots, Q)\) corresponds to \(Q\) more queries for each oracle in \(\mathcal{O}\). For any adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q\) NNQs to its second oracle (the real-world oracle \(\mathsf{Real}^{\mathcal{O}}_{\mathsf{H}_S,\Delta}\) or the ideal-world oracle \(\mathsf{Ideal}^{\mathcal{O}}_{\mathsf{H}_S}\)), where each NNQ only depends on the results of the previous NNQs (with the initial NNQ only depending on an empty result),

\[
\begin{aligned}
&\left\lvert \Pr_{\Delta,S \xleftarrow{\$} \chi} \left[ \mathcal{A}^{\mathcal{O}, \mathsf{Real}^{\mathcal{O}}_{\mathsf{H}_S,\Delta}}() = 1 \right] - \Pr_{S \xleftarrow{\$} \chi, c \xleftarrow{\$} \mathcal{U}} \left[ \mathcal{A}^{\mathcal{O}, \mathsf{Ideal}^{\mathcal{O}}_{\mathsf{H}_S}}() = 1 \right] \right\rvert \\
&\le 2 \cdot \mathsf{AdvCCR}^{\mathcal{O},\mathsf{H}}_{\mathcal{A}_{\mathsf{CCR}}}(Q'_{\mathcal{O}}, Q, \chi) + \frac{Q^2 \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell+1}},
\end{aligned}
\]

where \(\mathcal{U}\) is the uniform distribution of some proper unspecified length, and \(c\) is the random coin used for Type 4 NNQs in \(\mathsf{Ideal}^{\mathcal{O}}_{\mathsf{H}_S}\).

### 3.3 Pseudorandom Generator

In our signature scheme, we use an IV-based tweakable PRG, which ensures pseudorandomness given a secret seed. For the soundness of an interactive proof system underlying the signature scheme, we also require the PRG to be almost injective.

**Definition 3.6 (IV-based Tweakable PRG).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(G^{\mathcal{O}} : \mathcal{X} \times \mathcal{I} \times \mathcal{T} \to \mathcal{Y}\) be a PRG using these oracles. \(G^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, \varepsilon)\)-secure if for any adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and any \((\mathsf{iv}, t) \in \mathcal{I} \times \mathcal{T}\),

\[
\mathsf{AdvPRG}^{\mathcal{O},G}_{\mathcal{A}}(Q_{\mathcal{O}}) = \left\lvert \Pr_{x \xleftarrow{\$} \mathcal{X}} \left[ \mathcal{A}^{\mathcal{O}}(G^{\mathcal{O}}(x, \mathsf{iv}, t)) = 1 \right] - \Pr_{y \xleftarrow{\$} \mathcal{Y}} \left[ \mathcal{A}^{\mathcal{O}}(y) = 1 \right] \right\rvert \le \varepsilon.
\]

<!-- PDF page 16 -->

**Game** \(\mathsf{GameInj}^{\mathcal{O},G}_{\mathcal{A}}(Q_{\mathcal{O}}, L)\)

1: \((\mathsf{iv}, \{(t_i, y_i)\}_{i \in [L]}) \xleftarrow{\$} \mathcal{A}^{\mathcal{O}}()\) \
2: **if** \(\exists i \in [L], x \ne x' \in \mathcal{X} : G^{\mathcal{O}}(x, \mathsf{iv}, t_i) = G^{\mathcal{O}}(x', \mathsf{iv}, t_i) = y_i :\) \
3: &emsp;**return** \(1\) \
4: **else** \
5: &emsp;**return** \(0\)

**Figure 2:** The almost injectivity game.

**Definition 3.7 (Almost Injective PRG [BBB<sup>+</sup>25]).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(G^{\mathcal{O}} : \mathcal{X} \times \mathcal{I} \times \mathcal{T} \to \mathcal{Y}\) be a PRG using these oracles. \(G^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, L, \varepsilon)\)-almost-injective if for any adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\),

\[
\mathsf{AdvInj}^{\mathcal{O},G}_{\mathcal{A}}(Q_{\mathcal{O}}, L) = \Pr\left[ \mathsf{GameInj}^{\mathcal{O},G}_{\mathcal{A}}(Q_{\mathcal{O}}, L) = 1 \right] \le \varepsilon,
\]

where the almost injectivity game \(\mathsf{GameInj}^{\mathcal{O},G}_{\mathcal{A}}\) is defined in Fig. 2.

### 3.4 Zero-Knowledge Proof

A zero-knowledge proof (ZK) is a two-party protocol. In this document, we only consider zero-knowledge proofs for languages in the complexity class NP. In this setting, the goal of ZK is for the prover to convince the verifier that a public string \(\boldsymbol{x}\) belongs to an NP language \(\mathcal{L}\). Since \(\mathcal{L}\) is an NP language, there is an efficient algorithm \(\mathbb{TM}\) such that the following holds: if \(\boldsymbol{x} \in \mathcal{L}\), then there exists a *witness* vector \(\boldsymbol{w}\) with \(\mathbb{TM}(\boldsymbol{x}, \boldsymbol{w}) = 1\); conversely, if \(\boldsymbol{x} \notin \mathcal{L}\), then \(\mathbb{TM}(\boldsymbol{x}, \boldsymbol{w}) = 0\) for all \(\boldsymbol{w}\). For the ReSolveD-\(\alpha\) algorithm, the NP language of interest consists of instances \((\boldsymbol{H}, \boldsymbol{y})\) where \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e}\) for a regular noise vector \(\boldsymbol{e}\). Because we use the systematic form \(\boldsymbol{H} = [\boldsymbol{I} \mid \boldsymbol{H}_B]\), the actual committed witness is the truncated blockwise representation of \(\boldsymbol{e}_B\), from which the prover and verifier can reconstruct the full regular witness \(\boldsymbol{e}\).

We require the interactive protocol to satisfy the following properties<sup>2</sup>:

- **Completeness:** If \(\boldsymbol{x} \in \mathcal{L}\), then the verifier should accept the proof.

- **Soundness:** If \(\boldsymbol{x} \notin \mathcal{L}\), then the verifier should reject with high probability.

- **Knowledge soundness:** If the verifier accepts the proof, then we can extract \(\boldsymbol{w}\) by interacting with the prover. (This property is a strengthening of soundness.)

- **Zero-knowledge:** If \(\boldsymbol{x} \in \mathcal{L}\), then the proof should not leak the witness \(\boldsymbol{w}\).

In 1987, Goldreich, Micali, and Wigderson proved that every NP language admits a ZK protocol [GMW87]. Through ZK, we can construct *identification protocols*, in which the prover demonstrates to the verifier that it possesses the witness \(\boldsymbol{w}\) corresponding to public information \(\boldsymbol{x}\). In this process, the knowledge soundness of ZK guarantees that if the verifier accepts the proof, then the prover must hold the corresponding witness; meanwhile, the zero-knowledge property ensures that the protocol execution does not leak any information about \(\boldsymbol{w}\).

<sup>2</sup>As a core concept of modern cryptography, the rigorous definition of zero knowledge can be found in Goldreich's textbook [Gol01, Chapter 4]. Since our focus is on the security of the signature scheme, we only provide a brief introduction here.

<!-- PDF page 17 -->

**Proof system.** We formalize the properties of an interactive proof (IP) system to be used in our security proofs.

**Definition 3.8 (Soundness).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\Pi^{\mathcal{O}} = (\mathcal{P}^{\mathcal{O}}, \mathcal{V}^{\mathcal{O}})\) be a proof system for an NP relation \(\mathcal{R}\) and its language \(\mathcal{L}_{\mathcal{R}}\) using these oracles. \(\Pi^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, \varepsilon)\)-sound if for any (possibly unbounded) adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\),

\[
\mathsf{AdvSnd}^{\mathcal{O},\Pi}_{\mathcal{A}}(Q_{\mathcal{O}}) = \Pr\left[ \mathbb{x} \xleftarrow{\$} \mathcal{A}^{\mathcal{O}}(), b \xleftarrow{\$} \langle \mathcal{A}^{\mathcal{O}}, \mathcal{V}^{\mathcal{O}} \rangle(\mathbb{x}) : \mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \land b = 1 \right] \le \varepsilon,
\]

where \(\langle \mathcal{A}^{\mathcal{O}}, \mathcal{V}^{\mathcal{O}} \rangle(\mathbb{x}) \in \{0,1\}\) returns 1 if and only if the execution for the instance \(\mathbb{x}\) between the prover \(\mathcal{A}\) and the verifier \(\mathcal{V}\) makes the verifier output \(\mathsf{accept}\).

**Definition 3.9 (Interactive Proof System).** For an NP relation \(\mathcal{R}\) with its language \(\mathcal{L}_{\mathcal{R}}\) and \(k \in \mathbb{N}^+\), a \(k\)-round IP system \(\mathsf{IP} = (\mathcal{P}_{\mathsf{IP}}, \mathcal{V}_{\mathsf{IP}})\) is defined as follows:

- The prover \(\mathcal{P}_{\mathsf{IP}}\) takes an instance \(\mathbb{x}\) and a witness \(\mathbb{w}\) such that \((\mathbb{x}, \mathbb{w}) \in \mathcal{R}\) as its initial input, while the verifier \(\mathcal{V}_{\mathsf{IP}}\) only takes \(\mathbb{x}\) as its initial input.

- In the \(i\)-th round, where \(i \in [k]\), the prover \(\mathcal{P}_{\mathsf{IP}}\) sends a message \(\mathsf{pmsg}_i\) to the receiver \(\mathcal{V}_{\mathsf{IP}}\), who sends back a challenge \(\mathsf{chall}_i\) to the prover \(\mathcal{P}_{\mathsf{IP}}\).

- Upon receiving the last message \(\mathsf{pmsg}_k\) from the prover \(\mathcal{P}_{\mathsf{IP}}\), the verifier \(\mathcal{V}_{\mathsf{IP}}\) outputs

  \[
  \{\mathsf{reject}, \mathsf{accept}\} \xleftarrow{\$} \mathcal{V}_{\mathsf{IP}}(\mathbb{x}, \{(\mathsf{pmsg}_i, \mathsf{chall}_i)\}_{i \in [k]}, \mathsf{pmsg}_k).
  \]

A transcript \(\mathsf{tr}\) of \(\mathsf{IP}\) is an ordered list of messages and has one of the following cases:

- \(i \in [k] \cup \{k\}\) and the prover moves next: \(\mathsf{tr}_{2i} = (\mathsf{pmsg}_0, \mathsf{chall}_0, \dots, \mathsf{pmsg}_{i-1}, \mathsf{chall}_{i-1})\). As a special case, \(\mathsf{tr}_0 = \varnothing\) for \(i = 0\) is an empty transcript.

- \(i \in [k] \cup \{k\}\) and the verifier moves next: \(\mathsf{tr}_{2i+1} = (\mathsf{pmsg}_0, \mathsf{chall}_0, \dots, \mathsf{pmsg}_i)\). As a special case, \(\mathsf{tr}_{2k+1} = (\mathsf{pmsg}_0, \mathsf{chall}_0, \dots, \mathsf{pmsg}_{k-1}, \mathsf{chall}_{k-1}, \mathsf{pmsg}_k)\) is a full transcript.

**Definition 3.10 (Round-by-Round Soundness [CCH<sup>+</sup>19]).** Let \(\mathsf{IP} = (\mathcal{P}_{\mathsf{IP}}, \mathcal{V}_{\mathsf{IP}})\) be a \(k\)-round IP system for some NP relation \(\mathcal{R}\) with a language \(\mathcal{L}_{\mathcal{R}}\). \(\mathsf{IP}\) is \(\varepsilon\)-RBR-sound if there exists a deterministic (not necessarily polynomial-time) algorithm \(\mathsf{state}\), which takes an instance \(\mathbb{x}\) and a transcript as input and outputs \(\mathsf{reject}\) or \(\mathsf{accept}\), such that

- If \(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}}\), then \(\mathsf{state}(\mathbb{x}, \varnothing) = \mathsf{reject}\) for the empty transcript.

- In the \(i\)-th round, where \(i \in [k]\), for any transcript \(\mathsf{tr}_{2i}\) and prover's message \(\mathsf{pmsg}_i\), we have

  \[
  \Pr_{\mathsf{chall}_i} \left[ \mathsf{state}(\mathbb{x}, \mathsf{tr}_{2i} \| \mathsf{pmsg}_i \| \mathsf{chall}_i) = \mathsf{accept} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_{2i}) = \mathsf{reject} \right] \le \varepsilon_i \le \varepsilon,
  \]

  where the probability is taken over the uniform \(\mathsf{chall}_i\).

- For any full transcript \(\mathsf{tr}_{2k+1}\), if \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_{2k+1}) = \mathsf{reject}\), then \(\mathcal{V}_{\mathsf{IP}}(\mathbb{x}, \mathsf{tr}_{2k+1}) = \mathsf{reject}\).

### 3.5 Information-Theoretic Message Authentication Code

We adopt the generalized Information-Theoretic Message Authentication Code (IT-MAC) definition of Agarwal et al. [ABBS25]. The original presentation in [ABBS25] supports general modulus, whereas ReSolveD-\(\alpha\) only needs modulus 2. In Definition 3.11, we simplify the notation accordingly.

<!-- PDF page 18 -->

**Definition 3.11.** For \(d \in \mathbb{Z}\), a degree-d IT-MAC for \(a \in \mathbb{F}_{2^\lambda}\) is defined as \(\llbracket a \rrbracket^d := (p_a(x), k_a, \Delta)\), where a prover \(\mathsf{Prv}\) holds a polynomial \(p_a(x) \in \mathbb{F}_{2^\lambda}[x]\) with \(\deg(p_a) = d\) and leading coefficient \(a\); while a verifier \(\mathsf{Ver}\) holds the evaluation \(k_a = p_a(\Delta)\), for a global key \(\Delta \in \mathbb{F}_{2^\lambda}\) unknown to \(\mathsf{Prv}\). The degree superscript d is omitted when clear from context.

Let \(\llbracket a \rrbracket^{d_a}\) and \(\llbracket b \rrbracket^{d_b}\) be two IT-MACs, with corresponding polynomials \(p_a(x), p_b(x)\) and evaluations \(k_a, k_b\), and assume w.l.o.g. that \(d_a \ge d_b\). IT-MAC supports the following local homomorphic operations:

- **Addition**. To compute \(\llbracket a + b \rrbracket^{d_a} = \llbracket a \rrbracket^{d_a} + \llbracket b \rrbracket^{d_b}\), \(\mathsf{Prv}\) computes \(p_{a+b}(x) = p_a(x) + p_b(x) \cdot x^{d_a - d_b}\), while \(\mathsf{Ver}\) computes \(k_{a+b} = k_a + k_b \cdot \Delta^{d_a - d_b}\).

- **Multiplication**. To compute \(\llbracket ab \rrbracket^{d_a \cdot d_b} = \llbracket a \rrbracket^{d_a} \cdot \llbracket b \rrbracket^{d_b}\), \(\mathsf{Prv}\) computes \(p_{ab}(x) = p_a(x) \cdot p_b(x)\), while \(\mathsf{Ver}\) computes \(k_{ab} = k_a \cdot k_b\).

- **Constants**. For any \(c \in \mathbb{F}_{2^\lambda}\) and \(d \in \mathbb{Z}\), define \(\llbracket c \rrbracket^d\) by \(p_c(x) = cx^d\) and \(k_c = c\Delta^d\). Combining this with the above operations, constant addition and scalar multiplication preserve degree. Subtraction follows as \(\llbracket a \rrbracket - \llbracket b \rrbracket := \llbracket a \rrbracket + \llbracket -1 \rrbracket^1 \cdot \llbracket b \rrbracket\). Moreover, to de-randomize a random IT-MAC \(\llbracket r \rrbracket^1\) (where \(r \leftarrow \mathbb{F}_2\)) into a target value \(x \in \mathbb{F}_2\), \(\mathsf{Prv}\) publishes \(\delta := x - r\), and both parties compute \(\llbracket x \rrbracket^1 := \llbracket r \rrbracket^1 + \delta\).

IT-MAC satisfies the following hiding and binding properties:

- **Hiding**. Random degree-1 IT-MACs are typically generated from VOLE protocols, which inherently ensure that the committed value \(a\) is independent of \(\mathsf{Ver}\)'s authentication material. Thus, hiding is guaranteed.

- **Binding**. To open a committed value \(a\), \(\mathsf{Prv}\) sends its (purported) associated polynomial \(\tilde{p}_{a'}(x)\) to \(\mathsf{Ver}\), who checks whether \(\tilde{p}_{a'}(\Delta) = k_a\). Any attempt by \(\mathsf{Prv}\) to open a different value \(a' \ne a\) while passing this check implies \(\tilde{p}_{a'}(\Delta) = p_a(\Delta)\). Assuming \(\Delta \leftarrow \mathbb{F}_{2^\lambda}\), the probability of such a collision is at most \(\frac{\deg(p_a)}{2^\lambda}\).

### 3.6 Digital Signature Scheme

**Definition 3.12 (Digital Signature Scheme).** A digital signature scheme \(\Sigma = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})\) consists of three algorithms:

- \((\mathsf{sk}, \mathsf{pk}) \xleftarrow{\$} \mathsf{KeyGen}(1^\lambda)\): A probabilistic key generation algorithm that takes as input the security parameter \(1^\lambda\) and outputs a secret key \(\mathsf{sk}\) and a public key \(\mathsf{pk}\).
- \(\sigma \xleftarrow{\$} \mathsf{Sign}(\mathsf{sk}, \mathsf{msg})\): A (possibly probabilistic) signing algorithm that takes as input the secret key \(\mathsf{sk}\) and a message \(\mathsf{msg} \in \{0,1\}^*\), and outputs a signature \(\sigma\).
- \(b := \mathsf{Verify}(\mathsf{pk}, \mathsf{msg}, \sigma)\): A deterministic verification algorithm that takes as input the public key \(\mathsf{pk}\), a message \(\mathsf{msg}\), and a signature \(\sigma\), and outputs \(b \in \{\mathsf{accept}, \mathsf{reject}\}\).

We say \(\Sigma\) is correct if for all \((\mathsf{sk}, \mathsf{pk}) \xleftarrow{\$} \mathsf{KeyGen}(1^\lambda)\) and all \(\mathsf{msg} \in \{0,1\}^*\):

\[
\Pr\left[\mathsf{Verify}(\mathsf{pk}, \mathsf{msg}, \mathsf{Sign}(\mathsf{sk}, \mathsf{msg})) = \mathsf{accept}\right] = 1. \tag{3}
\]

We consider two standard security notions of a signature scheme: existential unforgeability under key-only attacks (EUF-KO) and existential unforgeability under chosen message attacks (EUF-CMA).

**Definition 3.13 (EUF-KO and EUF-CMA Security).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\Sigma^{\mathcal{O}} = (\mathsf{KeyGen}^{\mathcal{O}}, \mathsf{Sign}^{\mathcal{O}}, \mathsf{Verify}^{\mathcal{O}})\) be a signature scheme using these oracles. \(\Sigma^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, \varepsilon)\)-EUF-KO-secure if for any stateful adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\),

\[
\mathsf{AdvEUFKO}^{\mathcal{O},\Sigma}_{\mathcal{A}}(Q_{\mathcal{O}}) = \Pr\left[ \mathsf{GameEUFKO}^{\mathcal{O},\Sigma}_{\mathcal{A}}(Q_{\mathcal{O}}) = 1 \right] \le \varepsilon,
\]

<!-- PDF page 19 -->

**Game** \(\mathsf{GameEUFKO}^{\mathcal{O},\Sigma}_{\mathcal{A}}(Q_{\mathcal{O}})\)

1: \(\mathcal{A}^{\mathcal{O}}()\) \
2: \((\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \mathsf{KeyGen}^{\mathcal{O}}()\) \
3: \((\mathsf{msg}, \sigma) \xleftarrow{\$} \mathcal{A}^{\mathcal{O}}(\mathsf{pk})\) \
4: **return** \(\mathsf{Verify}^{\mathcal{O}}(\mathsf{pk}, \mathsf{msg}, \sigma) = \mathsf{accept}\)

**Game** \(\mathsf{GameEUFCMA}^{\mathcal{O},\Sigma}_{\mathcal{A}}(Q_{\mathcal{O}}, Q_{\mathsf{sig}})\)

1: \(\mathcal{A}^{\mathcal{O}}()\) \
2: \((\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \mathsf{KeyGen}^{\mathcal{O}}()\) \
3: \(\textcolor{blue}{M := \varnothing}\) \
4: \((\mathsf{msg}, \sigma) \xleftarrow{\$} \mathcal{A}^{\mathcal{O}, \textcolor{blue}{\mathsf{OSig}_{\mathsf{sk}}}}(\mathsf{pk})\) \
5: **return** \(\mathsf{Verify}^{\mathcal{O}}(\mathsf{pk}, \mathsf{msg}, \sigma) = \mathsf{accept} \;\textcolor{blue}{\land\; \mathsf{msg} \notin M}\)

\(\mathsf{OSig}_{\mathsf{sk}}(\mathsf{msg})\)

1: \(M := M \cup \{\mathsf{msg}\}\) \
2: **return** \(\mathsf{Sign}^{\mathcal{O}}(\mathsf{sk}, \mathsf{msg})\)

**Figure 3:** The EUF-KO and EUF-CMA games, where <span style="color:blue">the blue parts</span> are different.

where the EUF-KO game \(\mathsf{GameEUFKO}^{\mathcal{O},\Sigma}_{\mathcal{A}}\) is defined in Fig. 3. Meanwhile, \(\Sigma^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, Q_{\mathsf{sig}}, \varepsilon)\)-EUF-CMA-secure if for any stateful adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q_{\mathsf{sig}}\) queries to the signature oracle \(\mathsf{OSig}_{\mathsf{sk}}\),

\[
\mathsf{AdvEUFCMA}^{\mathcal{O},\Sigma}_{\mathcal{A}}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = \Pr\left[ \mathsf{GameEUFCMA}^{\mathcal{O},\Sigma}_{\mathcal{A}}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \le \varepsilon,
\]

where the EUF-CMA game \(\mathsf{GameEUFCMA}^{\mathcal{O},\Sigma}_{\mathcal{A}}\) is defined in Fig. 3.

### 3.7 Regular Syndrome Decoding

For an \((m, k)\)-linear code over \(\mathbb{F}_2\), the generator matrix \(\boldsymbol{G} \in \mathbb{F}_2^{m \times k}\) fully describes the code. The encoding process for a message \(\boldsymbol{s} \in \mathbb{F}_2^k\) can be expressed as

\[
\boldsymbol{c} = \boldsymbol{G} \cdot \boldsymbol{s}.
\]

The purpose of encoding is to add redundancy so that the message can be recovered even in the presence of channel noise. Here, the noise flips the bits at certain positions of the transmitted codeword, so the receiver obtains a corrupted codeword \(\tilde{\boldsymbol{c}}\). That is, for a sparse *noise vector* \(\boldsymbol{e} \in \mathbb{F}_2^m\), we have

\[
\tilde{\boldsymbol{c}} = \boldsymbol{c} \oplus \boldsymbol{e}.
\]

The parity-check matrix \(\boldsymbol{H} \in \mathbb{F}_2^{(m-k) \times m}\) has rows that form a basis for the \((m-k)\)-dimensional space orthogonal to the column space of \(\boldsymbol{G}\), so that \(\boldsymbol{HG} = \mathbf{0}\). We have

\[
\boldsymbol{y} := \boldsymbol{H} \cdot \tilde{\boldsymbol{c}} = \boldsymbol{H} \cdot (\boldsymbol{G} \cdot \boldsymbol{s} \oplus \boldsymbol{e}) = \boldsymbol{H} \cdot \boldsymbol{e}.
\]

We call \(\boldsymbol{y} \in \mathbb{F}_2^{m-k}\) a *syndrome*. When the noise weight is less than half the minimum distance of the code, the noise \(\boldsymbol{e}\) is uniquely determined by the syndrome \(\boldsymbol{y}\). Therefore, from an information-theoretic perspective, we can recover \(\boldsymbol{e}\) from \(\boldsymbol{y}\), thereby recovering the original codeword \(\boldsymbol{c}\), and subsequently finding the original message \(\boldsymbol{s}\) via Gaussian elimination. Recovering \(\boldsymbol{e}\) from \(\boldsymbol{y}\) in this way is known as *syndrome decoding*.

Formally, the Syndrome Decoding (SD) problem asks to recover a sparse noise vector from its syndrome under a random parity-check matrix. The worst-case SD problem in certain parameter regimes is known to be NP-hard [BMvT78, Bar94], and its average-case analogue is one of the most promising assumptions for PQC. The SD problem is equivalent to the well-known Learning Parity with Noise (LPN) problem [BFKL94], and is also called dual LPN.

<!-- PDF page 20 -->

**Game** \(\mathsf{GameSD}^{b}_{\mathcal{A}}(m, k, w)\)

1: \(\boldsymbol{H} \xleftarrow{\$} \mathbb{F}_2^{(m-k) \times m}\) \
2: **if** \(b = 0\) : \
3: &emsp;\(\boldsymbol{e} \xleftarrow{\$} \mathbb{F}_2^m\) such that \(\mathsf{HW}(\boldsymbol{e}) = w\) \
4: &emsp;\(\boldsymbol{y} := \boldsymbol{H} \cdot \boldsymbol{e} \in \mathbb{F}_2^{m-k}\) \
5: **if** \(b = 1\) : \
6: &emsp;\(\boldsymbol{y} \xleftarrow{\$} \mathbb{F}_2^{m-k}\) \
7: \(b' \xleftarrow{\$} \mathcal{A}(\boldsymbol{H}, \boldsymbol{y})\) \
8: **return** \(b'\)

**Figure 4:** The Syndrome Decoding (SD) game.

**Definition 3.14 (Syndrome Decoding).** Let \(m, k, w\) be positive integers with \(m > k\) and \(m > w\). The decisional SD problem \(\mathsf{SD}(m, k, w)\) is \((T, \varepsilon)\)-hard if for any probabilistic adversary \(\mathcal{A}\) running in time \(T\),

\[
\mathsf{AdvSD}_{\mathcal{A}}(m, k, w) = \left\lvert \Pr\left[ \mathsf{GameSD}^{0}_{\mathcal{A}}(m, k, w) = 1 \right] - \Pr\left[ \mathsf{GameSD}^{1}_{\mathcal{A}}(m, k, w) = 1 \right] \right\rvert \le \varepsilon,
\]

where the SD game \(\mathsf{GameSD}^{b}_{\mathcal{A}}\) is defined in Figure 4. It is simply \(\varepsilon\)-hard if the advantage holds for any PPT adversary \(\mathcal{A}\).

The search SD problem \(\mathsf{sSD}(m, k, w)\) is \((T, \varepsilon)\)-hard if for any probabilistic adversary \(\mathcal{A}\) running in time \(T\), \(\boldsymbol{H} \xleftarrow{\$} \mathbb{F}_2^{(m-k) \times m}\), and \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e}\) where \(\boldsymbol{e} \xleftarrow{\$} \mathbb{F}_2^m\) such that \(\mathsf{HW}(\boldsymbol{e}) = w\),

\[
\mathsf{AdvsSD}_{\mathcal{A}}(m, k, w) = \Pr\left[ \mathcal{A}(\boldsymbol{H}, \boldsymbol{y}) = \boldsymbol{e} \right] \le \varepsilon.
\]

It is simply \(\varepsilon\)-hard if the advantage holds for any PPT adversary \(\mathcal{A}\).

The Regular Syndrome Decoding (RSD) problem is a variant of SD, in which a noise vector has the *regular* structure: it is divided into \(w\) consecutive blocks of size \(\ell_{\mathsf{bs}} = m/w\), and each block has Hamming weight exactly 1. The regular structure was first introduced by Augot et al. [AFS03, AFS05], and the RSD problem has been used and analyzed in a lot of recent works such as [HOSS18, BCGI18, BCG<sup>+</sup>19a, BCG<sup>+</sup>19b, YWZ20, BCG<sup>+</sup>22, CCJ23, LWYY24, CLY<sup>+</sup>24, BCC<sup>+</sup>24, OTX24, WWY<sup>+</sup>25].

**Definition 3.15 (Regular Syndrome Decoding).** Let \(m, k, w\) be positive integers such that \(m > k\) and \(m > w\). The decisional RSD problem \(\mathsf{RSD}(m, k, w)\) is \((T, \varepsilon)\)-hard if for any probabilistic adversary \(\mathcal{A}\) running in time \(T\),

\[
\mathsf{AdvRSD}_{\mathcal{A}}(m, k, w) = \left\lvert \Pr\left[ \mathsf{GameRSD}^{0}_{\mathcal{A}}(m, k, w) = 1 \right] - \Pr\left[ \mathsf{GameRSD}^{1}_{\mathcal{A}}(m, k, w) = 1 \right] \right\rvert \le \varepsilon,
\]

where the RSD game \(\mathsf{GameRSD}^{b}_{\mathcal{A}}\) for \(b \in \{0, 1\}\) is defined in Figure 5. It is simply \(\varepsilon\)-hard if the advantage holds for any PPT adversary \(\mathcal{A}\).

The search RSD problem \(\mathsf{sRSD}(m, k, w)\) is \((T, \varepsilon)\)-hard if for any probabilistic adversary \(\mathcal{A}\) running in time \(T\), \(\boldsymbol{H} \xleftarrow{\$} \mathbb{F}_2^{(m-k) \times m}\) and \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e}\) where \(\boldsymbol{e} = [\boldsymbol{e}_0 \| \dots \| \boldsymbol{e}_{w-1}] \xleftarrow{\$} \mathbb{F}_2^m\) such that for each \(i \in [0, w)\) : \(\boldsymbol{e}_i \in \mathbb{F}_2^{m/w}\) and \(\mathsf{HW}(\boldsymbol{e}_i) = 1\),

\[
\mathsf{AdvsRSD}_{\mathcal{A}}(m, k, w) = \Pr\left[ \mathcal{A}(\boldsymbol{H}, \boldsymbol{y}) = \boldsymbol{e} \right] \le \varepsilon.
\]

It is simply \(\varepsilon\)-hard if the advantage holds for any PPT adversary \(\mathcal{A}\).

<!-- PDF page 21 -->

**Game** \(\mathsf{GameRSD}^{b}_{\mathcal{A}}(m, k, w)\)

1: \(\boldsymbol{H} \xleftarrow{\$} \mathbb{F}_2^{(m-k)\times m}\) \
2: **if** \(b = 0\) : \
3: &emsp;\(\boldsymbol{e} = [\boldsymbol{e}_0 \Vert \ldots \Vert \boldsymbol{e}_{w-1}] \xleftarrow{\$} \mathbb{F}_2^{m}\) such that \(\forall i \in [0, w) : \boldsymbol{e}_i \in \mathbb{F}_2^{m/w}\) and \(\mathsf{HW}(\boldsymbol{e}_i) = 1\) \
4: &emsp;\(\boldsymbol{y} := \boldsymbol{H} \cdot \boldsymbol{e} \in \mathbb{F}_2^{m-k}\) \
5: **if** \(b = 1\) : \
6: &emsp;\(\boldsymbol{y} \xleftarrow{\$} \mathbb{F}_2^{m-k}\) \
7: \(b' \xleftarrow{\$} \mathcal{A}(\boldsymbol{H}, \boldsymbol{y})\) \
8: **return** \(b'\)

Figure 5: The RSD game.

**Relation between SD and RSD.** The set of regular-noise vectors of weight \(w\) is a subset of all weight-\(w\) vectors, and so any algorithm that solves the SD problem can also solve the RSD problem. In the other direction, Feneuil et al. [FJR22] first showed that the exact-noise SD problem can be reduced to the RSD problem with a combinatorial security loss of \(\frac{\left(\frac{m}{w}\right)^w}{\binom{m}{w}}\). Later, Liu et al. [LWYY24] gave a parameterized reduction from SD with an exact noise distribution to RSD with a significantly smaller security loss.

**Lemma 3.2 ([LWYY24, Corollary 1]).** Let \(w, m \in \mathbb{N}\) and \(\alpha \ge 2\) such that \(\alpha w \in \mathbb{N}\) and \((\alpha w) \vert m\). If the decisional SD problem \(\mathsf{SD}(m, k, w)\) is \((T, \varepsilon)\)-hard, then the decisional RSD problem \(\mathsf{RSD}(m + \alpha w, k + \alpha w, \alpha w)\) is \((T - \mathsf{poly}(m, k), 2^{w/\alpha} \cdot \varepsilon)\)-hard.

This shows that RSD is not easier than SD in the asymptotical sense. From the concrete security perspective, current cryptanalysis results confirm that introducing regular noise does not significantly reduce the hardness of the underlying SD problem. In particular, the best known attacks against RSD — including information set decoding [ES24], the generalized birthday attack [CCJ23], and algebraic attacks [BØ23] — yield complexities comparable to those against SD for our parameter range. The concrete security analysis of the RSD parameters used in ReSolveD-\(\alpha\) is given in Section 7.

**Systematic form.** In our construction, we work with the systematic form of the public parity-check matrix, namely

\[
\boldsymbol{H} = [\boldsymbol{I} \mid \boldsymbol{H}_B],
\]

where \(\boldsymbol{H}_B \in \mathbb{F}_2^{(m-k)\times k}\) is sampled uniformly at random. The systematic-form SD (resp. RSD) problem is the same as the standard SD (resp. RSD) problem, except that the public matrix is sampled in this form. The following lemma shows that this restriction only incurs a constant-factor loss: for a uniformly random SD/RSD instance, the leftmost square block is invertible with exact probability

\[
p_{\mathsf{sys}} := \prod_{i=1}^{m-k} (1 - 2^{-i}),
\]

and conditioned on this event, left-multiplying by its inverse yields a uniformly random systematic-form instance.

**Lemma 3.3 (Reduction to systematic form).** Fix either the SD problem or the RSD problem with parameters \((m, k, w)\), and let

\[
p_{\mathsf{sys}} := \prod_{i=1}^{m-k} (1 - 2^{-i}).
\]

<!-- PDF page 22 -->

Then \(p_{\mathsf{sys}}\) is exactly the probability that a uniformly random matrix in \(\mathbb{F}_2^{(m-k)\times(m-k)}\) is invertible.

If there exists a PPT algorithm solving the systematic-form search version with success probability \(\varepsilon\), then there exists a PPT algorithm solving the corresponding standard search version with success probability \(p_{\mathsf{sys}} \cdot \varepsilon\). Likewise, if there exists a PPT algorithm solving the systematic-form decisional version with distinguishing advantage \(\varepsilon\), then there exists a PPT algorithm solving the corresponding standard decisional version with distinguishing advantage \(p_{\mathsf{sys}} \cdot \varepsilon\).

Consequently, if the standard SD/RSD problem is \((T, \varepsilon)\)-hard, then its systematic-form variant is \((T - \mathsf{poly}(m), \varepsilon/p_{\mathsf{sys}})\)-hard.

*Proof.* Let \((\boldsymbol{H}, \boldsymbol{y})\) be a uniformly random SD or RSD instance, and write \(\boldsymbol{H} = [\boldsymbol{L} \mid \boldsymbol{R}]\), where \(\boldsymbol{L} \in \mathbb{F}_2^{(m-k)\times(m-k)}\) is the leftmost square block. The exact probability that \(\boldsymbol{L}\) is invertible is

\[
\frac{\prod_{j=0}^{m-k-1} (2^{m-k} - 2^j)}{2^{(m-k)^2}} = \prod_{i=1}^{m-k} (1 - 2^{-i}) = p_{\mathsf{sys}}.
\]

Whenever \(\boldsymbol{L}\) is invertible, we transform the instance into

\[
(\boldsymbol{L}^{-1}\boldsymbol{H}, \boldsymbol{L}^{-1}\boldsymbol{y}) = ([\boldsymbol{I} \mid \boldsymbol{L}^{-1}\boldsymbol{R}], \boldsymbol{L}^{-1}\boldsymbol{y}).
\]

In the search case, the same noise vector \(\boldsymbol{e}\) remains a valid solution; in particular, in the RSD case its regular structure is unchanged because the transformation acts only on \(\boldsymbol{H}\) and \(\boldsymbol{y}\). In the decisional case, if \(\boldsymbol{y}\) is uniformly random in \(\mathbb{F}_2^{m-k}\), then so is \(\boldsymbol{L}^{-1}\boldsymbol{y}\). Moreover, conditioned on \(\boldsymbol{L}\) being invertible, the matrix \(\boldsymbol{L}^{-1}\boldsymbol{R}\) is uniformly distributed over \(\mathbb{F}_2^{(m-k)\times k}\), so the transformed instance is distributed exactly as a systematic-form instance. Therefore, by aborting when \(\boldsymbol{L}\) is singular and otherwise invoking the systematic-form solver, the success probability or distinguishing advantage is multiplied by exactly \(p_{\mathsf{sys}}\). \(\square\)

**Equivalence between decisional and search versions.** The decisional SD problem (aka dual LPN problem [BCG<sup>+</sup>19a]) has been shown to be polynomially equivalent to its search version [KSS10]. First, the dual LPN problem is equivalent to the primal version of LPN problem. The direction from a primal LPN instance to a dual one follows from the fact that the matrix in the dual LPN is the parity-check matrix of the generator matrix in the primal LPN; the other direction can be similarly proved (see, e.g., [MM11]). Second, the search-to-decision reduction for the primal LPN has been shown in [DI14].

These reductions extend naturally to the RSD setting, since regular noise is a special case of exact-weight noise. Consequently, the concrete security estimates obtained from analyzing the search version of the RSD problem (i.e., the complexity of recovering \(\boldsymbol{e}\) from \((\boldsymbol{H}, \boldsymbol{y})\)) directly translate to hardness guarantees for the decisional version used in our security proofs (Section 8).

### 3.8 Linear Sketching

We follow a different approach to sample the linear sketch vectors. In the original ReSolveD paper [CLY<sup>+</sup>24], the linear sketch is sampled by expanding a short seed into two vectors in \((\mathbb{F}_{2^\lambda})^m\) with an XOF. The design team of SDitH [ABB<sup>+</sup>26] showed that a deterministic mechanism also suffices for the purpose of RSD-based digital signatures. Compared with the original randomized linear sketching technique, the new sketching technique has two advantages:

- No randomness sampling is required, which reduces the number of hash/XOF calls and brings a potential performance benefit;
- For checking RSD noise vectors over \(\mathbb{F}_2\), the check results of multiple noise blocks can be packed together, reducing the number of constraints, and consequently, the input length to ZKHash. This also brings performance benefit.

<!-- PDF page 23 -->

Therefore, we adopt this new sketching technique in ReSolveD-\(\alpha\). We recall its design rationales and prove the soundness of this check.

Let \(\ell_{\mathsf{bs}} \in \mathbb{N}\) denote the noise block length. Since each noise block has Hamming weight 1, we only need to commit to the first \(\ell_{\mathsf{bs}} - 1\) entries of the vector. Let

\[
\boldsymbol{e} \in \{0, 1\}^{\ell_{\mathsf{bs}}-1}, \quad \boldsymbol{e} = [e_0, ..., e_{\ell_{\mathsf{bs}}-2}]
\]

be the vector to check. Our goal is to check that \(\mathsf{HW}(\boldsymbol{e}) \le 1\).

Let \(X\) be the indeterminate of \(\mathbb{F}_2[X]\). Equivalently, we can view \(\mathbb{F}_2[X]\) elements with degree less than \(\lambda\) as finite field \(\mathbb{F}_{2^\lambda}\) elements. Define the following \(\mathbb{F}_2[X]\) polynomial/\(\mathbb{F}_{2^\lambda}\) element:

\[
D_{\boldsymbol{e}} := \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-2} X^i \cdot e_i\right) \cdot \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i\right) - \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{\ell_{\mathsf{bs}}\cdot i} \cdot e_i\right) \tag{4}
\]

**Lemma 3.4.** Suppose \((\ell_{\mathsf{bs}} - 2) + (\ell_{\mathsf{bs}} - 1) \cdot (\ell_{\mathsf{bs}} - 3) < \lambda\) and \(\boldsymbol{e} \in \{0, 1\}^{\ell_{\mathsf{bs}}-1}\). Then

- If \(\mathsf{HW}(\boldsymbol{e}) \le 1\), then \(D_{\boldsymbol{e}} = 0 \in \mathbb{F}_{2^\lambda}\),
- If \(\mathsf{HW}(\boldsymbol{e}) > 1\), then \(D_{\boldsymbol{e}} \ne 0 \in \mathbb{F}_{2^\lambda}\).

*Proof.* View \(D_{\boldsymbol{e}} \in \mathbb{F}_{2^\lambda}\) as a \(\mathbb{F}_2[X]\) polynomial \(D_{\boldsymbol{e}}(X)\) and expand it as follows:

\[
\begin{aligned}
D_{\boldsymbol{e}}(X) &:= \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-2} X^i \cdot e_i\right) \cdot \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i\right) - \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{\ell_{\mathsf{bs}}\cdot i} \cdot e_i\right) \\
&= \underbrace{X^{\ell_{\mathsf{bs}}-2} \cdot e_{\ell_{\mathsf{bs}}-2} \cdot \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i\right)}_{E(X)} \\
&\quad + \underbrace{\left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^i \cdot e_i\right) \cdot \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i\right) - \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{\ell_{\mathsf{bs}}\cdot i} \cdot e_i\right)}_{F(X)}
\end{aligned}
\]

For the first claim, the case of \(\mathsf{HW}(\boldsymbol{e}) = 0\) holds since every term in Equation (4) is zero. For \(\mathsf{HW}(\boldsymbol{e}) = 1\), there exists a unique index \(i \in [0, \ell_{\mathsf{bs}} - 1)\) s.t. \(\boldsymbol{e}[i] = 1\). Consider the following two cases:

- \(i \in [0, \ell_{\mathsf{bs}} - 2)\). In this case, \(E(X) = 0\) since \(e_{\ell_{\mathsf{bs}}-2} = 0\). For \(F(X)\), the three summations return \(X^i\), \(X^{(\ell_{\mathsf{bs}}-1)\cdot i}\), and \(X^{\ell_{\mathsf{bs}}\cdot i} = X^i \cdot X^{(\ell_{\mathsf{bs}}-1)\cdot i}\). Therefore \(F(X) = 0\). In total, it holds that \(D_{\boldsymbol{e}}(X) = 0\).
- \(i = \ell_{\mathsf{bs}} - 2\). In this case, \(F(X) = 0\) since every \(e_i\) term is zero. \(E(X) = 0\) since the summation returns zero. Therefore, \(D_{\boldsymbol{e}}(X) = 0\).

For the second claim, we break down and re-assemble \(E(X), F(X)\) to show that every \(e_i \cdot e_j\) cross term appears in the final polynomial \(D_{\boldsymbol{e}}(X)\). We first focus on \(E(X)\).

\[
\begin{aligned}
E(X) &= X^{\ell_{\mathsf{bs}}-2} \cdot e_{\ell_{\mathsf{bs}}-2} \cdot \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i\right) \\
&= \sum_{i \in [0, \ell_{\mathsf{bs}}-3]} X^{(\ell_{\mathsf{bs}}-2)+(\ell_{\mathsf{bs}}-1)\cdot i} \cdot (e_i \cdot e_{\ell_{\mathsf{bs}}-2})
\end{aligned}
\]

<!-- PDF page 24 -->

Then, we expand \(F(X)\).

\[
\begin{aligned}
F(X) &= \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^i \cdot e_i\right) \cdot \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i\right) - \left(\sum_{i=0}^{\ell_{\mathsf{bs}}-3} X^{\ell_{\mathsf{bs}}\cdot i} \cdot e_i\right) \\
&= \sum_{i,j\in[0,\ell_{\mathsf{bs}}-3], i\ne j} X^{j+(\ell_{\mathsf{bs}}-1)\cdot i} e_i \cdot e_j
\end{aligned}
\]

Summing \(E(X)\) and \(F(X)\), we obtain

\[
\begin{aligned}
D_{\boldsymbol{e}}(X) &= \sum_{i\in[0,\ell_{\mathsf{bs}}-3]} X^{(\ell_{\mathsf{bs}}-2)+(\ell_{\mathsf{bs}}-1)\cdot i} \cdot (e_i \cdot e_{\ell_{\mathsf{bs}}-2}) + \sum_{i,j\in[0,\ell_{\mathsf{bs}}-3], i\ne j} X^{j+(\ell_{\mathsf{bs}}-1)\cdot i} e_i \cdot e_j \\
&= \sum_{i\in[0,\ell_{\mathsf{bs}}-3]} \left(\sum_{j\in[0,\ell_{\mathsf{bs}}-2], j\ne i} X^{j+(\ell_{\mathsf{bs}}-1)\cdot i} \cdot e_i \cdot e_j\right)
\end{aligned}
\]

Let \(\alpha\) be the primitive element of \(\mathbb{F}_{2^\lambda}\). Since the characteristic of \(\mathbb{F}_{2^\lambda}\) is 2, and \((\ell_{\mathsf{bs}} - 2) + (\ell_{\mathsf{bs}} - 1) \cdot (\ell_{\mathsf{bs}} - 3) < \lambda\), \(D_{\boldsymbol{e}}(\alpha) = 0\) is equivalent to the existence of two distinct monomials that cancel out. I.e., \(\exists i, i' \in [0, \ell_{\mathsf{bs}} - 3]\), \(j, j' \in [0, \ell_{\mathsf{bs}} - 2]\), s.t. \(X^{j+(\ell_{\mathsf{bs}}-1)\cdot i} = X^{j'+(\ell_{\mathsf{bs}}-1)\cdot i'}\). We show that this is impossible, proving the lemma.

If \(i = i'\), then we have \(j = j'\), showing that the two monomials are not distinct. If \(i \ne i'\), then we have \(j + (\ell_{\mathsf{bs}} - 1) \cdot i = j' + (\ell_{\mathsf{bs}} - 1) \cdot i'\), and equivalently \(j - j' = (\ell_{\mathsf{bs}} - 1) \cdot (i' - i)\). Since \(j - j' \in [-(\ell_{\mathsf{bs}} - 2), (\ell_{\mathsf{bs}} - 2)]\), while the right hand side takes multiples of \((\ell_{\mathsf{bs}} - 1)\), this clearly cannot hold. \(\square\)

For small choices of \(\ell_{\mathsf{bs}}\), the resulting \(D_{\boldsymbol{e}}\) has bounded degree when viewed as a polynomial in \(\mathbb{F}_2[X]\). Therefore, when checking multiple noise blocks as in proving the regularity of RSD noise vectors, the corresponding multiple \(D_{\boldsymbol{e}}\) values can be packed together. For instance, for \(D_{\boldsymbol{e}_0}(X), D_{\boldsymbol{e}_1}(X) \in \mathbb{F}_2[X]\) and \(\deg(D_{\boldsymbol{e}_0}(X)) < \lambda/2, \deg(D_{\boldsymbol{e}_1}(X)) < \lambda/2\), the element \(D_{\boldsymbol{e}_0,\boldsymbol{e}_1} := D_{\boldsymbol{e}_0} + D_{\boldsymbol{e}_1} \cdot X^{\lambda/2}\) satisfies that \(D_{\boldsymbol{e}_0,\boldsymbol{e}_1} \ne 0 \iff D_{\boldsymbol{e}_0} \ne 0 \lor D_{\boldsymbol{e}_1} \ne 0\), since the coefficients in \(D_{\boldsymbol{e}_0,\boldsymbol{e}_1}(X)\), viewed as a polynomial, correspond exactly to the original coefficients.

Using this method, we can reduce the number of constraints to check in QuickSilver. We prove the completeness and soundness of this linear sketching method in Lemma 3.5.

**Lemma 3.5.** For a noise vector \(\boldsymbol{e} \in (\mathbb{F}_2)^m\), denote its length-\(\ell_{\mathsf{bs}}\) sub-vectors as \([\boldsymbol{e}_0, ..., \boldsymbol{e}_{w-1}] := \boldsymbol{e}\). Let \(d_{\mathsf{pack}} := \ell_{\mathsf{bs}}^2 - 3\ell_{\mathsf{bs}} + 1\), \(\ell_{\mathsf{pack}} := \lfloor \frac{\lambda}{d_{\mathsf{pack}}+1} \rfloor\), \(\ell_{\mathsf{qs}} := \lceil \frac{w}{\ell_{\mathsf{pack}}} \rceil\). For \(i \in [0, \ell_{\mathsf{qs}})\), define

\[
D'_i := \sum_{j=i\cdot\ell_{\mathsf{pack}}}^{\min(w-1,(i+1)\cdot\ell_{\mathsf{pack}}-1)} X^{(d_{\mathsf{pack}}+1)\cdot i} \cdot D_{\boldsymbol{e}_j} . \tag{5}
\]

We have the following claims:

- **Completeness:** If \(\forall j \in [0, w)\), \(\mathsf{HW}(\boldsymbol{e}_j) \le 1\), then \(\forall i \in [0, \ell_{\mathsf{qs}})\), \(D'_i = 0 \in \mathbb{F}_{2^\lambda}\).
- **Soundness:** If \(\exists j \in [0, w)\), \(\mathsf{HW}(\boldsymbol{e}_j) > 1\), then \(\exists i \in [0, \ell_{\mathsf{qs}})\), \(D'_i \ne 0 \in \mathbb{F}_{2^\lambda}\).

*Proof.* For completeness, Lemma 3.4 shows that for all \(j \in [0, w)\), \(D_{\boldsymbol{e}_j} = 0 \in \mathbb{F}_{2^\lambda}\). Therefore, their linear combinations, which are \(D'_i\) for \(i \in [0, \ell_{\mathsf{qs}})\), are also zeros.

For soundness, by the definition of \(D'_i\), the coefficients of \(D_{\boldsymbol{e}_j}(X)\) for \(j \in [i \cdot \ell_{\mathsf{pack}}, (i+1) \cdot \ell_{\mathsf{pack}})\) are packed into the coefficients of \(D'_i(X)\) without overlapping. By Lemma 3.4, if \(\exists j \in [0, w)\), \(\mathsf{HW}(\boldsymbol{e}_j) > 1\), then \(D_{\boldsymbol{e}_j} \ne 0\). By the above argument, the corresponding \(D'_i \ne 0 \in \mathbb{F}_{2^\lambda}\). \(\square\)

<!-- PDF page 25 -->

### 3.9 Signature Size of VOLEitH

We recall the signature size formula in Equation (6), as it critically informs the parameter selection process. Some messages of the VOLEitH framework can be reconstructed by the verifier locally, so after the Fiat-Shamir transform we can omit these from the protocol transcript, saving communication. The meaning of the parameters in Equation (6) is specified in Table 2. We fix the BAVC leaf-node commitment size to \(2\lambda\) bits [BBB<sup>+</sup>26]. Also, as using linear sketching to prove RSD only yields quadratic constraints, we have \(d = 2\) in ReSolveD-\(\alpha\).

\[
\begin{aligned}
\text{Size} = {} & \underbrace{\ell_{\mathsf{wit}}}_{\text{Fixing witness}} + \underbrace{(\tau - 1)(\ell_{\mathsf{wit}} + d\lambda + \mathtt{B})}_{\boldsymbol{c}_{1},\ldots,\boldsymbol{c}_{\tau-1}} + \underbrace{(T_{\mathsf{open}} + 2\tau)\lambda}_{\text{BAVC Opening}} \\
& + \underbrace{(d - 1)\lambda}_{\text{QuickSilver}} + \underbrace{\lambda + \mathtt{B}}_{\text{SoftSpoken}} + \underbrace{\lambda}_{\mathsf{chall}_3} + \underbrace{120}_{\mathsf{iv}} + \underbrace{32}_{\text{Counter}}
\end{aligned} \tag{6}
\]

## 4 The ReSolveD-\(\alpha\) Signature Scheme

In this section, we specify the ReSolveD-\(\alpha\) post-quantum digital signature scheme. We present the algorithms in a top-down manner by first defining the top-level APIs and then specifying its building blocks. As discussed in Section 2, the principle component of ReSolveD-\(\alpha\) is an efficient zero-knowledge proof of the RSD problem in the VOLEitH framework. ReSolveD-\(\alpha\) consists of following components.

- Section 4.2 describes the top-level APIs, including the ReSolveD-\(\alpha\).KeyGen, ReSolveD-\(\alpha\).Sign, and ReSolveD-\(\alpha\).Verify algorithms. They offer the overall signature functionality.
- Section 4.3 describes algorithms related to vector oblivious linear evaluation relations, including VOLE.Commit, VOLE.Reconstruct, VOLE.ConvertToVOLE, VOLE.Fix, VOLE.ChalDec, and VOLE.ChalDecAll. They serve to generate IT-MACs (i.e., VOLE correlations) as well as providing a de-randomization process of IT-MACs.
- Section 4.4 describes Batch All-but-one Vector Commitment, including the BAVC.Commit, BAVC.Open, BAVC.Verify, BAVC.Interleave, BAVC.Deinterleave, BAVC.MinSpan, and LeafHash algorithms. They provide the vector commitment functionality for use of the VOLE component.
- Section 4.5 describes procedures related to RSD evaluation, including the RSD.SampleMatrix, RSD.SampleNoise, RSD.EncodeNoise, and RSD.DecodeNoise algorithms. They serve to provide plaintext evaluation functionality of the RSD one-way function, as well as the encoding/decoding process related to the RSD one-way function for use in conjunction with the QuickSilver proof system.
- Section 4.6 describes the QuickSilver proof system, including the QS.RSDProve and QS.RSDVerify algorithms. They utilize the QuickSilver proof system and the linear sketching technique to prove that the IT-MAC-committed RSD noise vector satisfies regularity.
- Section 4.7 describes linear universal hash functions, including the VOLEHash and ZKHash algorithms. They are two linear universal hash functions that correspond to the SoftSpoken VOLE check and QuickSilver batch quadratic relation check, respectively.
- Section 4.8 describes utility functions, including the BitsToInt, IntToBits, FieldToBits, and BitsToField algorithms. They offer data-representation conversion utilities.
- Section 4.9 describes symmetric primitives, including the fundamental symmetric-key algorithms Enc and XOF, as well as the pseudorandom generator PRG, the tweakable circular

<!-- PDF page 26 -->

correlation robust hash function TCCR, and the domain-separated hash functions MsgHash, CoinHash, BAVCHash, MatHash, \(\mathsf{FSHash}_1\), \(\mathsf{FSHash}_2\), and \(\mathsf{FSHash}_3\).

We begin with a detailed specification of the parameter structure in ReSolveD-\(\alpha\), followed by the pseudocode of the eight components, and conclude with selected parameter sets of ReSolveD-\(\alpha\). Unless stated otherwise, vectors and matrices that participate in linear-algebra operations are written over \(\mathbb{F}_2\). Bitstrings that are sampled uniformly or returned by XOF or PRG are written over \(\{0, 1\}\). When an object over \(\mathbb{F}_2\) is used as input to a hash function or serialized into a public key or signature, we identify \(\mathbb{F}_2 = \{0, 1\}\) and serialize its coordinates in the natural order.

### 4.1 Parameter Structure

We define the parameters of ReSolveD-\(\alpha\) in Table 2. For \(\mathtt{param}_{\mathsf{BAVC}}\), we have \(k_1 = k_0 + 1\), and for \(\alpha \in [0, \tau)\), if \(\alpha < t_1\), then \(n_\alpha = k_1\) and \(N_\alpha = 2^{k_1}\); otherwise, \(n_\alpha = k_0\) and \(N_\alpha = 2^{k_0}\). The total number of leaves in the BAVC tree is defined to be \(L = \sum_{\alpha\in[0,\tau)} N_\alpha\). For \(\mathtt{param}_{\mathsf{RSD}}\), it holds that \(m = \ell_{\mathsf{bs}} \cdot w\) and \(\ell_{\mathsf{bs}} \mid m\). For \(\mathtt{param}_{\mathsf{VOLE}}\), we fix \(\mathtt{B} = 16\) following the choice of FAEST. Under our RSD noise encoding method, we have \(\ell_{\mathsf{wit}} = k \cdot (1 - \frac{1}{\ell_{\mathsf{bs}}})\).

**Table 2:** Parameters in ReSolveD-\(\alpha\)

| Group | Parameter | Description |
| --- | --- | --- |
| \(\mathtt{param}\) | \(\lambda\) | Security parameter |
| \(\mathtt{param}\) | \(\mathtt{param}_{\mathsf{RSD}}\) | RSD parameter structure |
| \(\mathtt{param}\) | \(\mathtt{param}_{\mathsf{BAVC}}\) | BAVC parameter structure |
| \(\mathtt{param}\) | \(\mathtt{param}_{\mathsf{VOLE}}\) | VOLE parameter structure |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(\tau\) | Number of VOLE instances |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(k_0\) | Dimension of the first small-field type |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(t_0\) | Number of instances of the first type |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(k_1\) | Dimension of the second small-field type |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(t_1\) | Number of instances of the second type |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \((N_\alpha)_{\alpha\in[0,\tau)}\) | Number of leaves in each VOLE instance's binary tree |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \((n_\alpha)_{\alpha\in[0,\tau)}\) | Dimension of each VOLE instance |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(L\) | Total number of leaves in the BAVC tree |
| \(\mathtt{param}_{\mathsf{BAVC}}\) | \(T_{\mathsf{open}}\) | Threshold for the number of opened BAVC nodes |
| \(\mathtt{param}_{\mathsf{RSD}}\) | \(m\) | RSD code length |
| \(\mathtt{param}_{\mathsf{RSD}}\) | \(k\) | RSD code dimension |
| \(\mathtt{param}_{\mathsf{RSD}}\) | \(w\) | RSD noise weight |
| \(\mathtt{param}_{\mathsf{RSD}}\) | \(\ell_{\mathsf{bs}}\) | RSD block size |
| \(\mathtt{param}_{\mathsf{VOLE}}\) | \(\ell_{\mathsf{wit}}\) | Encoded length of the one-way function input |
| \(\mathtt{param}_{\mathsf{VOLE}}\) | \(\ell_{\mathsf{vole}}\) | VOLE commitment length |
| \(\mathtt{param}_{\mathsf{VOLE}}\) | \(\mathtt{B}\) | Security redundancy constant for the universal hash function, fixed to be 16 |
| \(\mathtt{param}_{\mathsf{VOLE}}\) | \(w_{\mathsf{grind}}\) | Proof-of-work level |

### 4.2 Top-Level APIs

This subsection presents the public interface of ReSolveD-\(\alpha\). It contains the following algorithms.

- ReSolveD-\(\alpha\).KeyGen: generates an RSD public instance and the corresponding signing secret.
- ReSolveD-\(\alpha\).Sign: produces a Fiat-Shamir signature proving knowledge of a valid RSD witness.
- ReSolveD-\(\alpha\).Verify: reconstructs the public transcript and checks the signature.

<!-- PDF page 27 -->

#### 4.2.1 Key Generation

The key-generation algorithm takes a parameter set \(\mathtt{param}\) as input, which fixes the RSD dimensions and the security parameter \(\lambda\). It samples two independent \(\lambda\)-bit seeds. The first seed, \(\mathsf{seed}_{\mathsf{pk}}\), is public and determines the public RSD matrix through RSD.SampleMatrix. The second seed, \(\mathsf{seed}_{\mathsf{sk}}\), remains secret and determines the regular noise vector through RSD.SampleNoise.

After expanding the two seeds, the algorithm computes the public syndrome \(\boldsymbol{y} := \boldsymbol{H} \cdot \boldsymbol{e}\). The public key is \(\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y})\), so the verifier can reconstruct the same RSD matrix but not the witness. The secret key is \(\mathsf{sk} = (\mathsf{seed}_{\mathsf{pk}}, \mathsf{seed}_{\mathsf{sk}})\), which lets the signer reconstruct both the public matrix and the regular noise when signing.

**ReSolveD-\(\alpha\).KeyGen\((\mathtt{param})\)**

**Input:** \((\mathtt{param}, \mathtt{param}_{\mathsf{RSD}})\) \
**Output:** \(\begin{pmatrix} \mathsf{pk} := (\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^\lambda, \boldsymbol{y} \in \mathbb{F}_2^{m-k}) \\ \mathsf{sk} := (\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^\lambda, \mathsf{seed}_{\mathsf{sk}} \in \{0,1\}^\lambda) \end{pmatrix}\) \
1: \(\mathsf{seed}_{\mathsf{pk}} \xleftarrow{\$} \{0,1\}^\lambda\) \
2: \(\mathsf{seed}_{\mathsf{sk}} \xleftarrow{\$} \{0,1\}^\lambda\) \
3: \(\boldsymbol{H} := \mathsf{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}})\) \
4: \(\boldsymbol{e} := \mathsf{RSD.SampleNoise}(\mathsf{seed}_{\mathsf{sk}})\) \
5: \(\boldsymbol{y} := \boldsymbol{H} \cdot \boldsymbol{e}\) \
6: \(\mathsf{pk} := (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y})\) \
7: \(\mathsf{sk} := (\mathsf{seed}_{\mathsf{pk}}, \mathsf{seed}_{\mathsf{sk}})\) \
8: **return** \((\mathsf{pk}, \mathsf{sk})\)

#### 4.2.2 Signing

The signing algorithm takes a secret key \(\mathsf{sk} = (\mathsf{seed}_{\mathsf{pk}}, \mathsf{seed}_{\mathsf{sk}})\) and a message \(\mathsf{msg}\). It first reconstructs the public RSD matrix from \(\mathsf{seed}_{\mathsf{pk}}\) and the regular noise vector from \(\mathsf{seed}_{\mathsf{sk}}\). This also reconstructs the public key \(\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y})\), which is hashed together with the message by MsgHash to obtain the digest \(\mu\) and the salt \(\boldsymbol{s}\) used by VOLE.Commit.

The signing procedure then runs in four phases, following the VOLEitH and QuickSilver transcript structure. In the first phase, the signer samples signature randomness \(\rho\) (or sets \(\rho = 0^\lambda\) in deterministic signing) and derives the BAVC root seed \(\boldsymbol{r}\) and IV \(\mathsf{iv}\) using CoinHash. It calls VOLE.Commit to create the BAVC commitment \(\mathsf{com}\), the decommitment state \(\mathsf{decom}\), correction vectors \((\boldsymbol{c}_i)_{i\in[1,\tau)}\), and prover-side VOLE values \((\boldsymbol{u}, \boldsymbol{V})\). The first Fiat-Shamir challenge \(\mathsf{chall}_1\) is then derived from the commitment and correction vectors.

In the second phase, the signer performs the SoftSpokenOT-style VOLE consistency check and commits to the RSD witness. In particular, the signer use a linear universal hash function VOLEHash to compress the generated IT-MACs \(\llbracket \boldsymbol{u} \rrbracket^1\) into \(\llbracket \tilde{u} \rrbracket^1\) (algorithmically, the signer hashes \(\boldsymbol{u}\) and its matrix-form tag \(\boldsymbol{V}\) with VOLEHash), encodes the regular noise as \(\boldsymbol{w} := \) RSD.EncodeNoise\((\boldsymbol{e})\), and masks this witness as \(\boldsymbol{d} := \boldsymbol{w} \oplus \boldsymbol{u}[0, \ell_{\mathsf{wit}})\). The second challenge \(\mathsf{chall}_2\) is obtained by hashing \(\mathsf{chall}_1\), the opening of \(\llbracket \tilde{u} \rrbracket^1\) (namely, \(\tilde{u}\) and \(\tilde{\boldsymbol{V}}\)), and the masked witness.

In the third phase, the signer restricts \(\boldsymbol{u}\) and \(\boldsymbol{V}\) to the rows needed by the QuickSilver check and invokes QS.RSDProve. This produces \((\tilde{a}_1, \tilde{a}_0)\), which are the batched QuickSilver values proving that the committed witness encodes a regular RSD noise vector satisfying the public syndrome equation.

In the final phase, the signer derives the last challenge \(\mathsf{chall}_3\) by hashing the QuickSilver response and a counter \(\mathsf{ctr}\). The counter is increased until two conditions hold: the last \(w_{\mathsf{grind}}\) bits of \(\mathsf{chall}_3\) are zero, and the BAVC opening for the decoded challenge indices fits within the threshold \(T_{\mathsf{open}}\). The signature consists of the correction vectors, the compressed VOLE value

<!-- PDF page 28 -->

\(\tilde{\boldsymbol{u}}\), the masked witness \(\boldsymbol{d}\), the QuickSilver value \(\tilde{a}_1\), the partial BAVC opening \(\mathsf{decom}_I\), the final challenge, the IV, and the counter.

**ReSolveD-\(\alpha\).Sign\((\mathsf{sk}, \mathsf{msg}; \mathtt{param})\)**

**Input:** \(\begin{pmatrix} \mathsf{sk} := (\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^\lambda, \mathsf{seed}_{\mathsf{sk}} \in \{0,1\}^\lambda), \\ \mathsf{msg} \in \{0,1\}^*; \mathtt{param} \end{pmatrix}\) \
**Output:** \(\sigma := \begin{pmatrix} (\boldsymbol{c}_i)_{i\in[1,\tau)} \in (\mathbb{F}_2^{\ell_{\mathsf{vole}}})^{\tau-1}, \tilde{\boldsymbol{u}} \in \{0,1\}^{\lambda+\mathtt{B}}, \boldsymbol{d} \in \mathbb{F}_2^{\ell_{\mathsf{wit}}}, \\ \tilde{a}_1 \in \{0,1\}^\lambda, \mathsf{decom}_I \in \{0,1\}^{(T_{\mathsf{open}}+2\tau)\cdot\lambda}, \\ \mathsf{chall}_3 \in \{0,1\}^\lambda, \mathsf{iv} \in \{0,1\}^{120}, \mathsf{ctr} \in \{0,1\}^{32} \end{pmatrix}\)

1: Extract \(\lambda, \ell_{\mathsf{wit}}, \tau, \mathtt{B}, T_{\mathsf{open}}\) from \(\mathtt{param}\) \
2: \(\boldsymbol{H} := \mathsf{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}}; \mathtt{param})\) \
3: \(\boldsymbol{e} := \mathsf{RSD.SampleNoise}(\mathsf{seed}_{\mathsf{sk}}; \mathtt{param})\) \
4: \(\boldsymbol{y} := \boldsymbol{H} \cdot \boldsymbol{e}\) \
5: \(\mathsf{pk} := (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y})\) \
6: \((\mu, \boldsymbol{s}) := \mathsf{MsgHash}(\mathsf{pk}, \mathsf{msg})\) \
7: \(\rho \xleftarrow{\$} \{0,1\}^\lambda\) &emsp; \(\triangleright\) For deterministic signing, set \(\rho = 0^\lambda\) \
8: \((\boldsymbol{r}, \mathsf{iv}) := \mathsf{CoinHash}(\mathsf{sk}, \mu, \rho)\) \
9: \((\mathsf{com}, \mathsf{decom}, (\boldsymbol{c}_i)_{i\in[1,\tau)}, \boldsymbol{u}, \boldsymbol{V}) := \mathsf{VOLE.Commit}(\boldsymbol{r}, \mathsf{iv}, \mu, \boldsymbol{s}; \mathtt{param})\) \
10: \(\boldsymbol{V} := \left[\boldsymbol{V}, 0^{\ell_{\mathsf{vole}}}, \ldots, 0^{\ell_{\mathsf{vole}}}\right]\) &emsp; \(\triangleright\) Extend \(\boldsymbol{V}\) from \(\lambda - w_{\mathsf{grind}}\) to \(\lambda\) columns. \
11: \(\mathsf{chall}_1 := \mathsf{FSHash}_1(\mathsf{com}, (\boldsymbol{c}_i)_{i\in[1,\tau)})\) \
12: \(\tilde{\boldsymbol{u}} := \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u})\) \
13: \(\tilde{\boldsymbol{V}} := \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V})\) \
14: \(\boldsymbol{w} := \mathsf{RSD.EncodeNoise}(\boldsymbol{e}; \mathtt{param})\) \
15: \(\boldsymbol{d} := \boldsymbol{w} \oplus \boldsymbol{u}[0, \ell_{\mathsf{wit}})\) \
16: \(\mathsf{chall}_2 := \mathsf{FSHash}_2(\mathsf{chall}_1, \tilde{\boldsymbol{u}}, \tilde{\boldsymbol{V}}, \boldsymbol{d})\) \
17: \(\boldsymbol{u} := \boldsymbol{u}[0, \ell_{\mathsf{wit}} + \lambda)\) \
18: \(\boldsymbol{V} := \boldsymbol{V}[0, \ell_{\mathsf{wit}} + \lambda)\) \
19: \((\tilde{a}_1, \tilde{a}_0) := \mathsf{QS.RSDProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \boldsymbol{H}, \boldsymbol{y}, \mathsf{chall}_2; \mathtt{param})\) \
20: \(\mathsf{ctr} := 0\) \
21: \(\mathsf{decom}_I := \bot\) \
22: **while** \(\mathsf{decom}_I = \bot\) **do** \
23: &emsp;\(\mathsf{chall}_3 := \mathsf{FSHash}_3(\mathsf{chall}_2, \tilde{a}_1, \tilde{a}_0, \mathsf{ctr})\) \
24: &emsp;**if** \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}, \lambda) \ne 0^{w_{\mathsf{grind}}}\) **then** \
25: &emsp;&emsp;\(\mathsf{ctr} := \mathsf{ctr} + 1\) \
26: &emsp;&emsp;**continue** \
27: &emsp;**end if** \
28: &emsp;\(I := \mathsf{VOLE.ChalDecAll}(\mathsf{chall}_3; \mathtt{param})\) \
29: &emsp;\(\mathsf{decom}_I := \mathsf{BAVC.Open}(\mathsf{decom}, I, \mathsf{iv}; \mathtt{param})\) \
30: **end while** \
31: **return** \(\sigma := ((\boldsymbol{c}_i)_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}, \mathsf{ctr})\)

**Deterministic vs. randomized signing.** We explicitly list the master randomness seed \(\rho\) in the signing algorithm ReSolveD-\(\alpha\).Sign. So deterministic signing can be achieved by setting it to all zeros.

#### 4.2.3 Verification

The verification algorithm takes a public key \(\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y})\), a message \(\mathsf{msg}\), and a signature \(\sigma\). It parses the signature into the correction vectors, compressed VOLE value, masked witness,

<!-- PDF page 29 -->

QuickSilver response value, BAVC opening, final challenge, IV, and grinding counter. The verifier recomputes the message digest \(\mu\) and salt \(\boldsymbol{s}\) from \(\mathsf{pk}\) and \(\mathsf{msg}\), so the same public key is bound to the transcript checked by the verifier.

The verifier first reconstructs its IT-MAC/VOLE local keys. Using \(\mathsf{chall}_3\), the partial opening \(\mathsf{decom}_I\), the correction vectors, and the IV, it calls VOLE.Reconstruct to recover the commitment \(\mathsf{com}\) and the matrix \(\boldsymbol{Q}\), where each row corresponds to a local key. It then recomputes \(\mathsf{chall}_1\) from \(\mathsf{com}\) and the correction vectors. As in signing, it hashes the VOLE local keys with VOLEHash. To verify the opening of \(\llbracket \tilde{u} \rrbracket^1\), the verifier applies VOLE.Fix with \(\tilde{\boldsymbol{u}}\) and the final challenge as the global IT-MAC key. For a correct \(\tilde{\boldsymbol{u}}\) value, this reconstructs the verifier's local key to a degree-1 authentication of zero, making the fixed \(\tilde{\boldsymbol{Q}}\) identical to the signer's \(\tilde{\boldsymbol{V}}\).

Next, the verifier recomputes \(\mathsf{chall}_2\) from \(\mathsf{chall}_1\), \(\tilde{\boldsymbol{u}}\), \(\tilde{\boldsymbol{Q}}\), and the masked witness \(\boldsymbol{d}\). It truncates \(\boldsymbol{Q}\) to the rows needed by the RSD QuickSilver check and calls QS.RSDVerify. This routine reconstructs the missing value \(\tilde{a}_0\) from the verifier-side IT-MAC keys, the masked witness, the public RSD instance, and \(\mathsf{chall}_3\).

Finally, the verifier recomputes \(\mathsf{chall}'_3 := \mathsf{FSHash}_3(\mathsf{chall}_2, \tilde{a}_1, \tilde{a}_0, \mathsf{ctr})\). It accepts if and only if \(\mathsf{chall}'_3\) equals the supplied \(\mathsf{chall}_3\) and \(\mathsf{chall}_3\) satisfies the proof-of-work suffix condition.

**ReSolveD-\(\alpha\).Verify\((\mathsf{pk}, \mathsf{msg}, \sigma; \mathtt{param})\)**

**Input:** \(\begin{pmatrix} \mathsf{pk} := (\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^\lambda, \boldsymbol{y} \in \mathbb{F}_2^{m-k}), \\ \mathsf{msg} \in \{0,1\}^*, \\ \sigma := \begin{pmatrix} (\boldsymbol{c}_i)_{i\in[1,\tau)} \in (\mathbb{F}_2^{\ell_{\mathsf{vole}}})^{\tau-1}, \tilde{\boldsymbol{u}} \in \{0,1\}^{\lambda+\mathtt{B}}, \boldsymbol{d} \in \mathbb{F}_2^{\ell_{\mathsf{wit}}}, \\ \tilde{a}_1 \in \{0,1\}^\lambda, \mathsf{decom}_I \in \{0,1\}^{(T_{\mathsf{open}}+2\tau)\cdot\lambda}, \\ \mathsf{chall}_3 \in \{0,1\}^\lambda, \mathsf{iv} \in \{0,1\}^{120}, \mathsf{ctr} \in \{0,1\}^{32} \end{pmatrix} \end{pmatrix}\) \
**Output:** \(b \in \{0,1\}\) &emsp; \(\triangleright\) 1 = accept, 0 = reject.

1: Extract \(\lambda, \tau, \ell_{\mathsf{wit}}, \mathtt{B}\) from \(\mathtt{param}\) \
2: \((\mu, \boldsymbol{s}) := \mathsf{MsgHash}(\mathsf{pk}, \mathsf{msg})\) \
3: \((\mathsf{com}, \boldsymbol{Q}) := \mathsf{VOLE.Reconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, (\boldsymbol{c}_i)_{i\in[1,\tau)}, \mathsf{iv}, \mu, \boldsymbol{s}; \mathtt{param})\) \
4: \(\boldsymbol{Q} := \left[\boldsymbol{Q}, 0^{\ell_{\mathsf{vole}}}, ..., 0^{\ell_{\mathsf{vole}}}\right]\) &emsp; \(\triangleright\) Extend \(\boldsymbol{Q}\) from \(\lambda - w_{\mathsf{grind}}\) to \(\lambda\) columns. \
5: \(\mathsf{chall}_1 := \mathsf{FSHash}_1(\mathsf{com}, (\boldsymbol{c}_i)_{i\in[1,\tau)})\) \
6: \(\boldsymbol{Q}' := \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{Q})\) \
7: \(\tilde{\boldsymbol{Q}} := \mathsf{VOLE.Fix}(\boldsymbol{Q}', \tilde{\boldsymbol{u}}, \mathsf{chall}_3; \lambda, \lambda + \mathtt{B})\) \
8: \(\mathsf{chall}_2 := \mathsf{FSHash}_2(\mathsf{chall}_1, \tilde{\boldsymbol{u}}, \tilde{\boldsymbol{Q}}, \boldsymbol{d})\) \
9: \(\boldsymbol{Q} := \begin{bmatrix} \boldsymbol{Q}[0, :] \\ \vdots \\ \boldsymbol{Q}[\ell_{\mathsf{wit}} + \lambda - 1, :] \end{bmatrix}\) &emsp; \(\triangleright\) Take the first \(\ell_{\mathsf{wit}} + \lambda\) rows of \(\boldsymbol{Q}\). \
10: \(\tilde{a}_0 := \mathsf{QS.RSDVerify}(\boldsymbol{d}, \boldsymbol{Q}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \boldsymbol{H}, \boldsymbol{y}; \mathtt{param})\) \
11: \(\mathsf{chall}'_3 := \mathsf{FSHash}_3(\mathsf{chall}_2, \tilde{a}_1, \tilde{a}_0, \mathsf{ctr})\) \
12: **if** \(\mathsf{chall}_3 = \mathsf{chall}'_3 \land \mathsf{chall}_3[\lambda - w_{\mathsf{grind}}, \lambda) = 0^{w_{\mathsf{grind}}}\) **then** \
13: &emsp;**return** 1 \
14: **else** \
15: &emsp;**return** 0 \
16: **end if**

### 4.3 Vector Oblivious Linear Evaluation

This subsection specifies the generation of VOLE correlations over \(\mathbb{F}_{2^\lambda}\) in VOLEitH. The external interfaces include VOLE.Commit, VOLE.Reconstruct, which generate IT-MAC authentication materials of the prover and verifier respectively, and VOLE.Fix, which computes the verifier's

<!-- PDF page 30 -->

IT-MAC local key during the IT-MAC de-randomization process. Conceptually, the algorithms first commit to \(\tau\) small VOLE instances through BAVC, then convert the committed seeds into small-field VOLE correlations, and finally use correction vectors to align all small instances so that the committed messages become identical, making a VOLE correlation over \(\mathbb{F}_{2^\lambda}\). The remaining procedures in this subsection are internal. It contains the following algorithms.

- VOLE.ChalDec and VOLE.ChalDecAll: decode the final Fiat-Shamir challenge into one hidden leaf index per VOLE instance.
- VOLE.Commit: commits to seed trees, converts their leaves into prover-side share of the VOLE correlations (i.e., committed random messages and tags), and outputs correction vectors.
- VOLE.Reconstruct: verifies a partial BAVC opening and reconstructs the verifier-side VOLE local keys.
- VOLE.Fix: applies the correction vector to the IT-MAC local key.
- VOLE.ConvertToVOLE: converts a complete binary tree (resp. a binary tree with all-but-one leaf node) into prover-side (resp. verifier-side) VOLE correlations.

#### 4.3.1 VOLE Challenge Decoding

The challenge decoding algorithm extracts the part of the final Fiat-Shamir challenge \(\mathsf{chall}_3\) assigned to one VOLE instance. The decoded value determines the leaf that remains hidden in the corresponding all-but-one vector commitment opening. Due to the proof-of-work condition, the last \(w_{\mathsf{grind}}\) bits of \(\mathsf{chall}_3\) are fixed to zero and the remaining challenge bits are divided among the \(\tau\) VOLE instances.

Because the BAVC tree depths can differ by one, not every instance receives the same number of challenge bits. For the first \(t_1\) instances, VOLE.ChalDec reads a \(k_1\)-bit substring and interprets it as an integer in \([0, 2^{k_1})\). For the remaining instances, it reads a \(k_0\)-bit substring and obtains an integer in \([0, 2^{k_0})\). The all-instance decoder simply applies this rule to every instance and returns \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\).

**VOLE.ChalDec\((\mathsf{chall}_3, i; \mathtt{param})\)**

**Input:** \((\mathsf{chall}_3 \in \{0,1\}^\lambda, i \in [0, \tau))\) &emsp; \(\triangleright\) Due to PoW, the last \(w_{\mathsf{grind}}\) bits of \(\mathsf{chall}_3\) are 0. \
**Output:** \(\delta \in \{0,1\}^{k_0} \cup \{0,1\}^{k_1}\) &emsp; \(\triangleright\) Output is \(k_1\) bits if \(i < t_1\), otherwise \(k_0\) bits.

1: Extract \(k_0, t_0, k_1, t_1\) from \(\mathtt{param}\) \
2: **if** \(i < t_1\) **then** \
3: &emsp;\(\mathsf{low} := i \cdot k_1\) \
4: &emsp;\(\mathsf{high} := (i + 1) \cdot k_1\) \
5: &emsp;\(\Delta := \mathsf{BitsToInt}(\mathsf{chall}_3[\mathsf{low}, \mathsf{high}); k_1)\) \
6: **else** \
7: &emsp;\(\mathsf{low} := t_1 \cdot k_1 + (i - t_1) \cdot k_0\) \
8: &emsp;\(\mathsf{high} := t_1 \cdot k_1 + (i + 1 - t_1) \cdot k_0\) \
9: &emsp;\(\Delta := \mathsf{BitsToInt}(\mathsf{chall}_3[\mathsf{low}, \mathsf{high}); k_0)\) \
10: **end if** \
11: **return** \(\Delta\)

#### 4.3.2 Decoding All VOLE Challenges

The all-instance decoding algorithm applies VOLE.ChalDec to each of the \(\tau\) VOLE instances. The resulting vector \(I\) specifies the leaves that remain hidden in the BAVC opening. Equivalently, each \(\Delta_\alpha\) corresponds to the verifier's VOLE global key for the \(\alpha\)-th small VOLE instance.

<!-- PDF page 31 -->

**\(\mathsf{VOLE.ChalDecAll}(\mathsf{chall}_3; \mathtt{param})\)**

**Input:** \((\mathsf{chall}_3 \in \{0,1\}^{\lambda})\) \
**Output:** \(I := (\Delta_0, \ldots, \Delta_{\tau-1}) \in [0, N_0) \times \cdots \times [0, N_{\tau-1})\) \
1: Extract \(\tau\) from \(\mathtt{param}\) \
2: **for** \(\alpha \in [0, \tau)\) **do** \
3: &emsp;\(\Delta_\alpha := \mathsf{VOLE.ChalDec}(\mathsf{chall}_3, \alpha; \mathtt{param})\) \
4: **end for** \
5: \(I := (\Delta_0, \ldots, \Delta_{\tau-1})\) \
6: **return** \(I\)

### 4.3.3 VOLE Commitment

The VOLE commitment algorithm is the prover-side interface of VOLE correlation generation in VOLEitH. It takes the root seed \(\boldsymbol{r}\), the IV \(\mathsf{iv}\), and the hashed message \(\mu\) and salt \(\boldsymbol{s}\). It first invokes BAVC.Commit, which expands \(\boldsymbol{r}\) into the large pcGGM tree and returns a global commitment \(\mathsf{com}\), a decommitment state \(\mathsf{decom}\), and the per-leaf seeds for all \(\tau\) logical VOLE instances.

For each instance \(\alpha\), the algorithm calls VOLE.ConvertToVOLE on the seeds of that instance. This produces a secret committed vector \(\boldsymbol{u}_\alpha\) and its authentication tag in matrix form \(\boldsymbol{V}_\alpha\). In this form, the columns \(\boldsymbol{V}_\alpha\) correspond to the bits of the small-field challenge for that instance. The matrices \(\boldsymbol{V}_0, \ldots, \boldsymbol{V}_{\tau-1}\) are concatenated to form the prover-side tag matrix \(\boldsymbol{V}\) used by the later VOLE consistency check and QuickSilver proof.

Initially, the different small VOLE instances have independent committed vectors. To aggregate the small VOLE instances into VOLE over \(\mathbb{F}_{2^\lambda}\), the algorithm designates \(\boldsymbol{u}_0\) as the shared vector \(\boldsymbol{u}\). For every \(\alpha \ge 1\), it publishes the correction vector \(\boldsymbol{c}_\alpha := \boldsymbol{u} \oplus \boldsymbol{u}_\alpha\). These correction vectors allow the verifier, after seeing the challenge-selected hidden leaves, to shift the receiver-side local keys so that all reconstructed columns are consistent with the same vector \(\boldsymbol{u}\).

**\(\mathsf{VOLE.Commit}(\boldsymbol{r}, \mathsf{iv}, \mu, \boldsymbol{s}; \mathtt{param})\)**

**Input:** \((\boldsymbol{r} \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{120}, \mu \in \{0,1\}^{2\lambda}, \boldsymbol{s} \in \{0,1\}^{\lambda})\) \
**Output:** \(\left(\mathsf{com} \in \{0,1\}^{2\lambda}, \mathsf{decom} \in \{0,1\}^{\lambda}, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)} \in (\mathbb{F}_2^{\ell_{\mathsf{vole}}})^{\tau-1}, \boldsymbol{u} \in \mathbb{F}_2^{\ell_{\mathsf{vole}}}, \boldsymbol{V} \in \mathbb{F}_2^{\ell_{\mathsf{vole}} \times \lambda}\right)\) \
1: Extract \(\lambda, \ell_{\mathsf{vole}}, \tau, (N_\alpha)_{\alpha \in [0,\tau)}\) from \(\mathtt{param}\) \
2: \((\mathsf{com}, \mathsf{decom}, (\mathsf{seed}_i^\alpha)_{\alpha \in [0,\tau), i \in N_\alpha}) := \mathsf{BAVC.Commit}(\boldsymbol{r}, \mathsf{iv}, \mu, \boldsymbol{s}; \mathtt{param})\) \
3: **for** \(\alpha \in [0, \tau)\) **do** \
4: &emsp;\((\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha) := \mathsf{VOLE.ConvertToVOLE}((\mathsf{seed}_i^\alpha)_{i \in N_\alpha}, \mathsf{iv}; \mathtt{param})\) \
5: **end for** \
6: \(\boldsymbol{V} := [\boldsymbol{V}_0, \ldots, \boldsymbol{V}_{\tau-1}]\) \
7: \(\boldsymbol{u} := \boldsymbol{u}_0\) \
8: **for** \(\alpha \in [1, \tau)\) **do** \
9: &emsp;\(\boldsymbol{c}_\alpha := \boldsymbol{u} \oplus \boldsymbol{u}_\alpha\) \
10: **end for** \
11: **return** \((\mathsf{com}, \mathsf{decom}, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}, \boldsymbol{V})\)

<!-- PDF page 32 -->

### 4.3.4 VOLE Reconstruction

The VOLE reconstruction algorithm is the verifier-side counterpart of VOLE.Commit. It takes the final challenge \(\mathsf{chall}_3\), the partial BAVC opening \(\mathsf{decom}_I\), the correction vectors, the IV, and the hashed message \(\mu\) and salt \(\boldsymbol{s}\). It first decodes \(\mathsf{chall}_3\) into \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\). The value \(\Delta_\alpha\) identifies the unopened leaf in the \(\alpha\)-th logical VOLE instance.

The algorithm then calls BAVC.Verify on the partial opening. If the opening is invalid, too large, or inconsistent with the leaf commitments, reconstruction returns \(\bot\). Otherwise, BAVC.Verify returns the commitment \(\mathsf{com}\) and all leaf seeds except the hidden seed at index \(\Delta_\alpha\) for each instance. This recovered commitment is later hashed again in the top-level verifier, which allows the verifier to produce the same transcript as the signer.

For each \(\alpha\), the verifier re-indexes the opened seeds by XOR-ing their indices with \(\Delta_\alpha\). This moves the hidden seed to position 0. The verifier represents that seed by \(\bot\) and converts the partially hidden list with VOLE.ConvertToVOLE. The result is an uncorrected local-key matrix \(\boldsymbol{Q}'_\alpha\). The bit decomposition of \(\Delta_\alpha\) acts as the small instance VOLE global key \(\Delta_\alpha\). Applying VOLE.Fix with \(\Delta_\alpha\) and the published correction vector shifts the columns of \(\boldsymbol{Q}'_\alpha\) to match the unified committed message \(\boldsymbol{u}_0\) chosen by the prover. Finally, the matrices for all \(\tau\) instances are concatenated into the verifier-side matrix \(\boldsymbol{Q}\).

**\(\mathsf{VOLE.Reconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)}, \mathsf{iv}, \mu, \boldsymbol{s}; \mathtt{param})\)**

**Input:** \(\left(\mathsf{chall}_3 \in \{0,1\}^{\lambda}, \mathsf{decom}_I \in \{0,1\}^{(T_{\mathsf{open}}+2\tau)\lambda}, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)} \in (\mathbb{F}_2^{\ell_{\mathsf{vole}}})^{\tau-1}, \mathsf{iv} \in \{0,1\}^{120}, \mu \in \{0,1\}^{2\lambda}, \boldsymbol{s} \in \{0,1\}^{\lambda}\right)\) \
**Output:** \((\mathsf{com}, \boldsymbol{Q}) \in \{0,1\}^{2\lambda} \times \mathbb{F}_2^{\ell_{\mathsf{vole}} \times \lambda}\) \
1: Extract \(\lambda, \ell_{\mathsf{vole}}, \tau, (n_\alpha)_{\alpha \in [0,\tau)}, (N_\alpha)_{\alpha \in [0,\tau)}, L, T_{\mathsf{open}}\) from \(\mathtt{param}\) \
2: \(I := \mathsf{VOLE.ChalDecAll}(\mathsf{chall}_3; \mathtt{param})\) \
3: Parse \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\) \
4: \(\mathsf{out} := \mathsf{BAVC.Verify}(I, \mathsf{iv}, \mu, \boldsymbol{s}, \mathsf{decom}_I; \mathtt{param})\) \
5: **if** \(\mathsf{out} = \bot\) **then** \
6: &emsp;**return** \(\bot\) \
7: **else** \
8: &emsp;Parse \(\mathsf{out} := (\mathsf{com}, (\mathsf{seed}_i^\alpha)_{\alpha \in [0,\tau), i \ne \Delta_\alpha})\) \
9: **end if** \
10: **for** \(\alpha \in [0, \tau)\) **do** \
11: &emsp;\(\overline{\mathsf{seed}}_0^\alpha := \bot\) \
12: &emsp;**for** \(i \in [1, N_\alpha)\) **do** \
13: &emsp;&emsp;\(i' := \mathsf{BitsToInt}(\mathsf{IntToBits}(i; n_\alpha) \oplus \mathsf{IntToBits}(\Delta_\alpha; n_\alpha); n_\alpha)\) \
14: &emsp;&emsp;\(\overline{\mathsf{seed}}_i^\alpha := \mathsf{seed}_{i'}^\alpha\) \
15: &emsp;**end for** \
16: &emsp;\((\boldsymbol{u}'_\alpha, \boldsymbol{Q}'_\alpha) := \mathsf{VOLE.ConvertToVOLE}((\overline{\mathsf{seed}}_i^\alpha)_{i \in N_\alpha}, \mathsf{iv}, \ell_{\mathsf{vole}})\) \
17: &emsp;\(\boldsymbol{Q}_\alpha := \mathsf{VOLE.Fix}(\boldsymbol{Q}'_\alpha, \boldsymbol{c}_\alpha, \Delta_\alpha; n_\alpha, \ell_{\mathsf{vole}})\) \
18: **end for** \
19: \(\boldsymbol{Q} := [\boldsymbol{Q}_0, \ldots, \boldsymbol{Q}_{\tau-1}]\) \
20: **return** \((\mathsf{com}, \boldsymbol{Q})\)

### 4.3.5 VOLE Correction

The correction algorithm turns an uncorrected verifier-side matrix \(\boldsymbol{Q}'\) into the corrected local-key matrix \(\boldsymbol{Q}\). It is a linear post-processing step. For every challenge bit \(\Delta[i]\), the algorithm either leaves the corresponding column unchanged or XORs the correction vector \(\boldsymbol{c}\) into it. Thus, if the \(\alpha\)-th small VOLE instance was generated with committed vector \(\boldsymbol{u}_\alpha\), the correction

<!-- PDF page 33 -->

vector \(\boldsymbol{c}_\alpha = \boldsymbol{u}_0 \oplus \boldsymbol{u}_\alpha\) changes the verifier's local keys from authenticating \(\boldsymbol{u}_\alpha\) into authenticating \(\boldsymbol{u}_0\). The same operation is also used later by the top-level verifier when deriving the prover's IT-MAC tag for the compressed VOLE consistency checking value. This is done by correcting the verifier's local key with the compressed VOLE consistency checking value itself, essentially performing an IT-MAC opening check.

**\(\mathsf{VOLE.Fix}(\boldsymbol{Q}', \boldsymbol{c}, \Delta; k, \ell)\)**

**Input:** \(\left(\boldsymbol{Q}' \in \mathbb{F}_2^{\ell \times k}, \boldsymbol{c} \in \mathbb{F}_2^{\ell}, \Delta \in \{0,1\}^{k}\right)\) \
**Output:** \(\boldsymbol{Q} \in \mathbb{F}_2^{\ell \times k}\) \
1: **for** \(i \in [0, k)\) **do** \
2: &emsp;\(\boldsymbol{q}_i := \boldsymbol{Q}'[:, i] \oplus \Delta[i] \cdot \boldsymbol{c}\) &emsp; \(\triangleright\) \(\Delta[i] \in \{0,1\}\). \
3: **end for** \
4: \(\boldsymbol{Q} := [\boldsymbol{q}_0, \ldots, \boldsymbol{q}_{k-1}]\) \
5: **return** \(\boldsymbol{Q}\)

### 4.3.6 Seed Conversion to VOLE

This conversion algorithm expands the leaves of a binary seed tree into VOLE correlations. It is used in two modes. During VOLE.Commit, all leaf seeds are known to the signer and the algorithm outputs the prover-side vector \(\boldsymbol{u}\) and its authentication tag in matrix form \(\boldsymbol{V}\). During VOLE.Reconstruct, one leaf is hidden and represented as \(\bot\); the algorithm treats this missing seed as the zero vector and outputs the verifier-side IT-MAC local key in matrix form before correction.

To make the connection with the high-level expression explicit, define

\[
\boldsymbol{r}_{0,i} := \mathsf{PRG}(\mathsf{seed}_i, \mathsf{iv}, \lceil 2\lambda/128 \rceil; \ell_{\mathsf{vole}}), \qquad \boldsymbol{b}_i := \mathsf{IntToBits}(i; k).
\]

Here, \(\boldsymbol{b}_i\) is the little-endian binary representation of the leaf index \(i\). For each row position \(h \in [0, \ell_{\mathsf{vole}})\), the small-field VOLE tag can be viewed as

\[
v[h] := \sum_{i \in [0,N)} \mathsf{BitsToField}(\boldsymbol{b}_i; k) \cdot \boldsymbol{r}_{0,i}[h] \in \mathbb{F}_{2^k}.
\]

Equivalently, \(\boldsymbol{V}\) stores these tags in bit-sliced form rather than as explicit \(\mathbb{F}_{2^k}\) elements. Its \(j\)-th column is

\[
\boldsymbol{V}[:, j] = \boldsymbol{v}_j := \bigoplus_{i \in [0,N):\, \boldsymbol{b}_i[j]=1} \boldsymbol{r}_{0,i},
\]

so for every row \(h\), the row vector \(\boldsymbol{V}[h, :]\) is exactly the \(k\)-bit binary representation of the field element \(v[h]\). Applying \(\mathsf{BitsToField}(\boldsymbol{V}[h, :]; k)\) therefore recovers the authentication tag corresponding to the \(h\)-th committed bit. Since the field has characteristic two, the sign in the overview formula \(\sum_i (-i) \cdot \mathsf{PRG}(\mathsf{seed}_i)\) does not change this representation.

The algorithm first expands every available seed with PRG into a vector in \(\mathbb{F}_2^{\ell_{\mathsf{vole}}}\). It then folds the complete binary tree upward by XORing sibling vectors. At level \(j\), the XOR of the odd children is accumulated into the column vector \(\boldsymbol{v}_j\). This is exactly the same as XORing all expanded leaves whose \(j\)-th index bit is 1. After all levels have been processed, the remaining root value is the committed message vector \(\boldsymbol{u} = \bigoplus_{i \in [0,N)} \boldsymbol{r}_{0,i}\), while the collected odd-child sums form the columns of \(\boldsymbol{V}\). This folding procedure is the bridge between a committed seed tree and the VOLE/IT-MAC correlations consumed by the rest of the proof system.

<!-- PDF page 34 -->

**\(\mathsf{VOLE.ConvertToVOLE}((\mathsf{seed}_i)_{i \in [0,N)}, \mathsf{iv}; \mathtt{param})\)**

**Input:** \(\left((\mathsf{seed}_i)_{i \in [0,N)} \in \{0,1\}^{N \cdot \lambda}, \mathsf{iv} \in \{0,1\}^{120}\right)\) &emsp; \(\triangleright\) \(N = 2^k\). \
**Output:** \((\boldsymbol{u} \in \mathbb{F}_2^{\ell_{\mathsf{vole}}}, \boldsymbol{V} \in \mathbb{F}_2^{\ell_{\mathsf{vole}} \times k})\) \
1: Extract \(\ell_{\mathsf{vole}}\) from \(\mathtt{param}\) \
2: **if** \(\mathsf{seed}_0 = \bot\) **then** \
3: &emsp;\(\boldsymbol{r}_{0,0} := 0^{\ell_{\mathsf{vole}}}\) \
4: **else** \
5: &emsp;\(\boldsymbol{r}_{0,0} := \mathsf{PRG}(\mathsf{seed}_0, \mathsf{iv}, \lceil \frac{2\lambda}{128} \rceil; \ell_{\mathsf{vole}})\) \(\triangleright\) Increased index to avoid collision with LeafHash. \
6: **end if** \
7: **for** \(i \in [1, N)\) **do** \
8: &emsp;\(\boldsymbol{r}_{0,i} := \mathsf{PRG}(\mathsf{seed}_i, \mathsf{iv}, \lceil \frac{2\lambda}{128} \rceil; \ell_{\mathsf{vole}})\) \(\triangleright\) Increased index to avoid collision with LeafHash. \
9: **end for** \
10: \(k = \log_2(N)\) \
11: **for** \(i \in [0, k)\) **do** \
12: &emsp;\(\boldsymbol{v}_i := 0^{\ell_{\mathsf{vole}}}\) \
13: **end for** \
14: **for** \(j \in [0, k)\) **do** \
15: &emsp;**for** \(i \in [0, \frac{N}{2^{j+1}})\) **do** \
16: &emsp;&emsp;\(\boldsymbol{v}_j := \boldsymbol{v}_j \oplus \boldsymbol{r}_{j,2i+1}\) \
17: &emsp;&emsp;\(\boldsymbol{r}_{j+1,i} := \boldsymbol{r}_{j,2i} \oplus \boldsymbol{r}_{j,2i+1}\) \
18: &emsp;**end for** \
19: **end for** \
20: \(\boldsymbol{u} := \boldsymbol{r}_{k,0}\) \
21: \(\boldsymbol{V} := [\boldsymbol{v}_0, \ldots, \boldsymbol{v}_{k-1}]\) \
22: **return** \((\boldsymbol{u}, \boldsymbol{V})\)

### 4.4 Batch All-but-one Vector Commitment

This subsection describes the batch all-but-one vector commitment used to realize the many small VOLE instances compactly. The algorithms generate a large pcGGM tree, which is conceptually \(\tau\) small trees, with leaf nodes mapped via the interleaving rule. For each logical small VOLE instance \(\alpha\), the challenge index \(\Delta_\alpha\) derived from \(\mathsf{chall}_3\) identifies the one leaf that remains hidden. The opening then reveals enough internal nodes to reconstruct every other leaf, while also revealing the commitments to the hidden leaves so that the verifier can recompute the global BAVC commitment. This subsection contains the following algorithms.

- BAVC.Commit: expands a root seed into the large pcGGM tree and commits to all leaf commitments.
- BAVC.Open: opens all leaves except the challenge-selected leaves, subject to the threshold \(T_{\mathsf{open}}\).
- BAVC.Verify: checks a partial opening, reconstructs the opened leaf seeds, and recomputes the commitment.
- BAVC.Interleave and BAVC.Deinterleave: translate between per-instance leaf indices and leaf positions in the large pcGGM tree.
- BAVC.MinSpan: compresses a set of opened leaves to a minimal set of internal tree nodes.
- LeafHash: derives the seed used by VOLE conversion and the corresponding leaf commitment.

<!-- PDF page 35 -->

In the algorithms BAVC.Commit and BAVC.Verify, we use two constants \(\mathtt{const}_0, \mathtt{const}_1 \in \{0,1\}^{\lambda}\) satisfying \(\mathtt{const}_0 \ne \mathtt{const}_1\). In our implementation, we choose \(\mathtt{const}_0 = \mathsf{IntToBits}(0; \lambda)\) and \(\mathtt{const}_1 = \mathsf{IntToBits}(1; \lambda)\).

### 4.4.1 BAVC Commitment

The BAVC commitment algorithm takes a root seed \(\boldsymbol{r}\), the IV \(\mathsf{iv}\), and the hashed message \(\mu\) and salt \(\boldsymbol{s}\). It expands \(\boldsymbol{r}\) into the large pcGGM tree with \(L\) leaves. For internal nodes in the upper part of the tree, the left child is obtained by applying TCCR to the parent seed, and the right child is derived by XOR-ing the left child with the parent seed. For the bottom internal nodes, the two children are derived by hashing the parent seed XOR-ed with the two fixed constants \(\mathtt{const}_0\) and \(\mathtt{const}_1\). This gives a deterministic tree expansion from the root seed, the salt, and the IV.

Each leaf index \(\mathsf{id} \in [L, 2L)\) in the large pcGGM tree is mapped back to a small VOLE instance \(\alpha\) and a leaf index \(i_\alpha\) in its corresponding small tree by BAVC.Deinterleave. The leaf value is then processed by LeafHash, which outputs the seed \(\mathsf{seed}_{i_\alpha}^\alpha\) used later by VOLE.ConvertToVOLE and the corresponding leaf commitment \(\mathsf{com}_{i_\alpha}^\alpha\). After all leaves are processed, BAVCHash compresses all leaf commitments together with \(\mu\), \(\boldsymbol{s}\), and \(\mathsf{iv}\) into the global commitment \(\mathsf{com}\). The decommitment state is the root seed \(\mathsf{decom} := \boldsymbol{r}_1\), which allows the signer to reproduce the whole tree when opening.

**\(\mathsf{BAVC.Commit}(\boldsymbol{r}, \mathsf{iv}, \mu, \boldsymbol{s}; \mathtt{param})\)**

**Input:** \((\boldsymbol{r} \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{120}, \mu \in \{0,1\}^{2\lambda}, \boldsymbol{s} \in \{0,1\}^{\lambda})\) \
**Output:** \(\left(\mathsf{com} \in \{0,1\}^{2\lambda}, \mathsf{decom} \in \{0,1\}^{\lambda}, (\mathsf{seed}_i^\alpha)_{\alpha \in [0,\tau), i \in N_\alpha} \in (\{0,1\}^{\lambda})^{N_0} \times \cdots \times (\{0,1\}^{\lambda})^{N_{\tau-1}}\right)\) \
1: Extract \(\lambda, \tau, (N_\alpha)_{\alpha \in [0,\tau)}, L\) from \(\mathtt{param}\) \
2: \(\boldsymbol{r}_1 := \boldsymbol{r}\) \
3: **for** \(\mathsf{id} \in [1, L/2)\) **do** \
4: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}}, \boldsymbol{s}, \mathsf{iv})\) \
5: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}+1} := \boldsymbol{r}_{2 \cdot \mathsf{id}} \oplus \boldsymbol{r}_{\mathsf{id}}\) \
6: **end for** \
7: **for** \(\mathsf{id} \in [L/2, L)\) **do** \
8: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}} \oplus \mathtt{const}_0, \boldsymbol{s}, \mathsf{iv})\) \
9: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}+1} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}} \oplus \mathtt{const}_1, \boldsymbol{s}, \mathsf{iv})\) \
10: **end for** \
11: **for** \(\mathsf{id} \in [L, 2L)\) **do** \
12: &emsp;\((\alpha, i_\alpha) := \mathsf{BAVC.Deinterleave}(\mathsf{id}; \mathtt{param})\) \
13: &emsp;\((\mathsf{seed}_{i_\alpha}^\alpha, \mathsf{com}_{i_\alpha}^\alpha) := \mathsf{LeafHash}(\boldsymbol{r}_{\mathsf{id}}, \mathsf{iv})\) \
14: **end for** \
15: \(\mathsf{com} := \mathsf{BAVCHash}(\mu, \boldsymbol{s}, (\mathsf{com}_i^\alpha)_{\alpha \in [0,\tau), i \in [0,N_\alpha)}, \mathsf{iv})\) \
16: \(\mathsf{decom} := \boldsymbol{r}_1\) \
17: **return** \((\mathsf{com}, \mathsf{decom}, (\mathsf{seed}_i^\alpha)_{\alpha \in [0,\tau), i \in N_\alpha})\)

### 4.4.2 BAVC Opening

The BAVC opening algorithm takes the root decommitment and a challenge vector \(I\). It recomputes the pcGGM tree from the root seed and parses \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\). For small VOLE instance \(\alpha\), the leaf \(\Delta_\alpha\) is the one that must remain hidden in its corresponding small tree. The algorithm maps each pair \((\alpha, \Delta_\alpha)\) into its position \(\mathsf{id}_\alpha\) in the large pcGGM tree with BAVC.Interleave and stores the commitment to that hidden leaf in the opening.

<!-- PDF page 36 -->

All other leaves in the large pcGGM tree are considered opened. Rather than revealing every opened leaf seed individually, the algorithm calls BAVC.MinSpan on the set of opened leaves. This replaces sibling pairs by their parent whenever possible and produces a compact set of internal node seeds from which the verifier can re-expand all opened leaves. If this compact node set is larger than \(T_{\mathsf{open}}\), the algorithm returns \(\bot\). This abort is handled by the signing algorithm via grinding (deriving a different \(\mathsf{chall}_3\) using an incremented counter). Otherwise, the partial opening \(\mathsf{decom}_I\) consists of the \(\tau\) hidden leaf commitments and the selected internal node seeds, padded to a fixed length.

**\(\mathsf{BAVC.Open}(\mathsf{decom}, I, \mathsf{iv}; \mathtt{param})\)**

**Input:** \((\mathsf{decom} \in \{0,1\}^{\lambda}, I \in [0, N_0) \times \cdots \times [0, N_{\tau-1}), \mathsf{iv} \in \{0,1\}^{120})\) \
**Output:** \(\mathsf{decom}_I \in \{0,1\}^{(T_{\mathsf{open}}+2\tau)\lambda} \cup \{\bot\}\) \
1: Extract \(\lambda, \tau, L, T_{\mathsf{open}}, (N_\alpha)_{\alpha \in [0,\tau)}\) from \(\mathtt{param}\) \
2: \(\boldsymbol{r}_1 := \mathsf{decom}\) \
3: **for** \(\mathsf{id} \in [1, L/2)\) **do** \
4: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}}, \boldsymbol{s}, \mathsf{iv})\) \
5: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}+1} := \boldsymbol{r}_{2 \cdot \mathsf{id}} \oplus \boldsymbol{r}_{\mathsf{id}}\) \
6: **end for** \
7: **for** \(\mathsf{id} \in [L/2, L)\) **do** \
8: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}} \oplus \mathtt{const}_0, \boldsymbol{s}, \mathsf{iv})\) \
9: &emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}+1} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}} \oplus \mathtt{const}_1, \boldsymbol{s}, \mathsf{iv})\) \
10: **end for** \
11: Parse \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\) &emsp; \(\triangleright\) For \(\alpha \in [0,\tau)\), \(\Delta_\alpha \in N_\alpha\). \
12: **for** \(\alpha \in [0, \tau)\) **do** \
13: &emsp;\(\mathsf{id}_\alpha := \mathsf{BAVC.Interleave}(\alpha, \Delta_\alpha; \mathtt{param})\) \
14: &emsp;\((\mathsf{seed}_{\Delta_\alpha}^\alpha, \mathsf{com}_{\Delta_\alpha}^\alpha) := \mathsf{LeafHash}(\boldsymbol{r}_{\mathsf{id}_\alpha}, \mathsf{iv})\) \
15: **end for** \
16: \(\mathsf{id}\text{-}\mathsf{list} := \mathsf{BAVC.MinSpan}([L, 2L) \setminus (\mathsf{id}_0, \ldots, \mathsf{id}_{\tau-1}); \mathtt{param})\) \
17: **if** \(\lvert \mathsf{id}\text{-}\mathsf{list} \rvert \le T_{\mathsf{open}}\) **then** \
18: &emsp;\(\mathsf{decom}_I := ((\mathsf{com}_{\Delta_\alpha}^\alpha)_{\alpha \in [0,\tau)}, (\boldsymbol{r}_{\mathsf{id}})_{\mathsf{id} \in \mathsf{id}\text{-}\mathsf{list}}) \Vert 0^{(T_{\mathsf{open}} - \lvert \mathsf{id}\text{-}\mathsf{list} \rvert) \cdot \lambda}\) \
19: **else** \
20: &emsp;\(\mathsf{decom}_I := \bot\) \
21: **end if** \
22: **return** \(\mathsf{decom}_I\)

### 4.4.3 BAVC Verification

The BAVC verification algorithm takes the challenge vector \(I\), the IV, the hashed message \(\mu\) and salt \(\boldsymbol{s}\), and the partial opening \(\mathsf{decom}_I\). It first recomputes the hidden leaf positions in the large pcGGM tree from \(I\) and computes the same minimum-span node set that the signer should have opened. If this set exceeds \(T_{\mathsf{open}}\), the verifier returns \(\bot\).

The verifier then parses \(\mathsf{decom}_I\) into the commitments of the hidden leaves and the internal node seeds for the opened part of the tree. Starting from those internal node seeds, it expands the tree downward using the same tree expansion rules as in BAVC.Commit. For every reconstructed opened leaf, it runs LeafHash to recover both the seed returned to VOLE.Reconstruct and the leaf commitment used for the final hash. The verifier combines the reconstructed and hidden leaf commitments, then recomputes the global BAVC hash. The output is the recomputed global commitment \(\mathsf{com}\) together with all leaf seeds except the hidden seeds \(\mathsf{seed}_{\Delta_\alpha}^\alpha\). Thus the verifier obtains exactly the seeds needed for all-but-one reconstruction, without learning the hidden leaf seeds.

<!-- PDF page 37 -->

**\(\mathsf{BAVC.Verify}(I, \mathsf{iv}, \mu, \boldsymbol{s}, \mathsf{decom}_I; \mathtt{param})\)**

**Input:** \(\left(I := (\Delta_0, \ldots, \Delta_{\tau-1}) \in [0, N_0) \times \cdots \times [0, N_{\tau-1}), \mathsf{iv} \in \{0,1\}^{120}, \mu \in \{0,1\}^{2\lambda}, \boldsymbol{s} \in \{0,1\}^{\lambda}, \mathsf{decom}_I := ((\mathsf{com}_{i_\alpha}^\alpha)_{\alpha \in [0,\tau)} \in \{0,1\}^{2\tau\lambda}, (\boldsymbol{r}_i)_{i \in \mathsf{id}\text{-}\mathsf{list}} \in \{0,1\}^{T_{\mathsf{open}} \cdot \lambda})\right)\) \
**Output:** \((\mathsf{com}, (\mathsf{seed}_i^\alpha)_{\alpha \in [0,\tau), i \ne \Delta_\alpha}) \cup \{\bot\}\) \
1: Extract \(\lambda, \tau, L, T_{\mathsf{open}}, (N_\alpha)_{\alpha \in [0,\tau)}\) from \(\mathtt{param}\) \
2: **for** \(\alpha \in [0, \tau)\) **do** \
3: &emsp;\(\mathsf{id}_\alpha := \mathsf{BAVC.Interleave}(\alpha, \Delta_\alpha; \mathtt{param})\) \
4: **end for** \
5: \(\mathsf{id}\text{-}\mathsf{list} := \mathsf{BAVC.MinSpan}([L, 2L) \setminus (\mathsf{id}_0, \ldots, \mathsf{id}_{\tau-1}); \mathtt{param})\) \
6: **if** \(\lvert \mathsf{id}\text{-}\mathsf{list} \rvert > T_{\mathsf{open}}\) **then** \
7: &emsp;**return** \(\bot\) \
8: **end if** \
9: Parse \(\mathsf{decom}_I = ((\mathsf{com}_{\Delta_\alpha}^\alpha)_{\alpha \in [0,\tau)}, (\boldsymbol{r}_{\mathsf{id}})_{\mathsf{id} \in \mathsf{id}\text{-}\mathsf{list}})\) \
10: **for** \(\mathsf{id} \in [1, L)\) **do** \
11: &emsp;**if** \(\mathsf{id} \in \mathsf{id}\text{-}\mathsf{list}\) **then** \
12: &emsp;&emsp;Remove \(\mathsf{id}\) from \(\mathsf{id}\text{-}\mathsf{list}\) \
13: &emsp;&emsp;Add \(2 \cdot \mathsf{id}\) and \(2 \cdot \mathsf{id} + 1\) to \(\mathsf{id}\text{-}\mathsf{list}\) \
14: &emsp;&emsp;**if** \(\mathsf{id} < L/2\) **then** \
15: &emsp;&emsp;&emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}}, \boldsymbol{s}, \mathsf{iv})\) \
16: &emsp;&emsp;&emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}+1} := \boldsymbol{r}_{2 \cdot \mathsf{id}} \oplus \boldsymbol{r}_{\mathsf{id}}\) \
17: &emsp;&emsp;**else** \
18: &emsp;&emsp;&emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}} \oplus \mathtt{const}_0, \boldsymbol{s}, \mathsf{iv})\) \
19: &emsp;&emsp;&emsp;\(\boldsymbol{r}_{2 \cdot \mathsf{id}+1} := \mathsf{TCCR}(\boldsymbol{r}_{\mathsf{id}} \oplus \mathtt{const}_1, \boldsymbol{s}, \mathsf{iv})\) \
20: &emsp;&emsp;**end if** \
21: &emsp;**end if** \
22: **end for** \
23: **for** \(\mathsf{id} \in \mathsf{id}\text{-}\mathsf{list}\) **do** &emsp; \(\triangleright\) \(\mathsf{id}\text{-}\mathsf{list}\) has \(L - \tau\) indices. \
24: &emsp;\((\alpha, i_\alpha) := \mathsf{BAVC.Deinterleave}(\mathsf{id}; \mathtt{param})\) \
25: &emsp;\((\mathsf{seed}_{i_\alpha}^\alpha, \mathsf{com}_{i_\alpha}^\alpha) := \mathsf{LeafHash}(\boldsymbol{r}_{\mathsf{id}}, \mathsf{iv})\) \
26: **end for** \
27: \(\mathsf{com} := \mathsf{BAVCHash}(\mu, \boldsymbol{s}, (\mathsf{com}_i^\alpha)_{\alpha \in [0,\tau), i \in [0,N_\alpha)}, \mathsf{iv})\) \
28: **return** \((\mathsf{com}, (\mathsf{seed}_i^\alpha)_{\alpha \in [0,\tau), i \ne \Delta_\alpha})\)

### 4.4.4 Leaf Interleaving

The interleaving algorithm maps a leaf index inside one of the \(\tau\) small trees to the corresponding leaf position in the large pcGGM tree. The first \(2^{k_0}\) leaf positions are valid for all \(\tau\) small instances. So the mapping interleaves them with stride \(\tau\). The remaining leaves exist only for the \(t_1\) instances with depth \(k_1\), and these extra leaves are interleaved with stride \(t_1\). This layout lets the implementation commit to all VOLE instances with a single large pcGGM tree while still supporting per-instance challenge indices of length \(k_0\) or \(k_1\).

**\(\mathsf{BAVC.Interleave}(\alpha, i_\alpha; \mathtt{param})\)**

**Input:** \((\alpha \in [0, \tau), i_\alpha \in [0, N_\alpha))\) \
**Output:** \(\mathsf{id} \in [L, 2L)\) \
1: Extract \(\tau, k_0, t_0, k_1, t_1, L\) from \(\mathtt{param}\)

<!-- PDF page 38 -->

2: **if** \(i_\alpha < 2^{k_0}\) **then** \
3: &emsp;\(\mathsf{id} = L + i_\alpha \cdot \tau + \alpha\) \
4: **else** &emsp; \(\triangleright\) Tree \(\alpha\) of depth \(k_1\); \(\alpha \in [0, t_1)\). \
5: &emsp;\(\mathsf{id} = L + 2^{k_0} \cdot \tau + (i_\alpha - 2^{k_0}) \cdot t_1 + \alpha\) \
6: **end if** \
7: **return** \(\mathsf{id}\)

### 4.4.5 Leaf Deinterleaving

The deinterleaving algorithm is the inverse of BAVC.Interleave. Given a leaf position in the large pcGGM tree, it recovers the index \(\alpha\) of the small VOLE instance and the leaf index \(i_\alpha\) inside that instance. It first checks whether the position lies in the common \(2^{k_0}\)-leaf region. If so, division by \(\tau\) gives \(i_\alpha\), while the remainder gives \(\alpha\). Otherwise, the position lies in the extra region for the \(t_1\) larger instances, so the same computation is performed with stride \(t_1\) and offset \(2^{k_0}\).

**\(\mathsf{BAVC.Deinterleave}(\mathsf{id}; \mathtt{param})\)**

**Input:** \(\mathsf{id} \in [L, 2L)\) \
**Output:** \((\alpha \in [0, \tau), i_\alpha \in [0, N_\alpha))\) \
1: Extract \(\tau, k_0, t_0, k_1, t_1, L\) from \(\mathtt{param}\) \
2: **if** \(\mathsf{id} < L + \tau \cdot 2^{k_0}\) **then** \
3: &emsp;\(\alpha := (\mathsf{id} - L) \bmod \tau\) \
4: &emsp;\(i_\alpha := \lfloor \frac{\mathsf{id} - L}{\tau} \rfloor\) \
5: **else** \
6: &emsp;\(\alpha := (\mathsf{id} - L - \tau \cdot 2^{k_0}) \bmod t_1\) \
7: &emsp;\(i_\alpha := \lfloor \frac{\mathsf{id} - L - 2^{k_0} \cdot \tau}{t_1} \rfloor + 2^{k_0}\) \
8: **end if** \
9: **return** \((\alpha, i_\alpha)\)

### 4.4.6 Minimum-Span Opening

The minimum-span algorithm compresses a set of tree nodes by replacing sibling pairs with their parent whenever possible. In BAVC.Open, the input set is the collection of leaves in the large pcGGM tree that should be opened. The algorithm scans the tree bottom-up. Whenever both children of an internal node are present, it removes the children and adds their parent. Repeating this operation produces a compact node set that spans exactly the same opened leaves. This is the node set included in \(\mathsf{decom}_I\), and its size determines whether the BAVC opening fits below \(T_{\mathsf{open}}\).

**\(\mathsf{BAVC.MinSpan}(\mathsf{id}\text{-}\mathsf{list}; \mathtt{param})\)**

**Input:** \(\mathsf{id}\text{-}\mathsf{list} \subseteq [1, 2L)\) \
**Output:** \(\mathsf{id}\text{-}\mathsf{list} \subseteq [1, 2L)\) \
1: **for** \(\mathsf{id}\) from \(L - 1\) down to \(1\) **do** \
2: &emsp;**if** \(2 \cdot \mathsf{id} \in \mathsf{id}\text{-}\mathsf{list} \land 2 \cdot \mathsf{id} + 1 \in \mathsf{id}\text{-}\mathsf{list}\) **then** \
3: &emsp;&emsp;Remove \(2 \cdot \mathsf{id}\) and \(2 \cdot \mathsf{id} + 1\) from \(\mathsf{id}\text{-}\mathsf{list}\) \
4: &emsp;&emsp;Add \(\mathsf{id}\) to \(\mathsf{id}\text{-}\mathsf{list}\) \
5: &emsp;**end if**

<!-- PDF page 39 -->

6: **end for** \
7: **return** \(\mathsf{id}\text{-}\mathsf{list}\)

### 4.4.7 Leaf Hashing

The leaf-hashing algorithm binds each expanded tree leaf to a commitment while retaining the leaf value as the seed used by the VOLE conversion step. It outputs \(\mathsf{seed} := \boldsymbol{x}\) and computes the leaf commitment as \(\mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, 0^8; 2\lambda)\). The fixed tweak \(0^8\) separates leaf commitments from the PRG calls used inside VOLE.ConvertToVOLE. By committing all leaf values, the later expanded VOLE/IT-MAC correlations of the prover are also committed.

**\(\mathsf{LeafHash}(\boldsymbol{x}, \mathsf{iv})\)**

**Input:** \((\boldsymbol{x} \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{120})\) \
**Output:** \((\mathsf{seed} \in \{0,1\}^{\lambda}, \mathsf{com} \in \{0,1\}^{2\lambda})\) \
1: \(\mathsf{seed} := \boldsymbol{x}\) \
2: \(\mathsf{com} := \mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, 0^8; 2\lambda)\) \
3: **return** \((\mathsf{seed}, \mathsf{com})\)

### 4.5 RSD-based One-Way Function

This subsection specifies the RSD one-way function and the witness representation used by the proof system. The public instance is a systematic RSD matrix \(\boldsymbol{H} = [\boldsymbol{I} \mid \boldsymbol{H}_B]\) together with a syndrome \(\boldsymbol{y}\), and the witness is a regular noise vector \(\boldsymbol{e}\) satisfying \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e}\). We split the noise vector as \(\boldsymbol{e} = (\boldsymbol{e}_A, \boldsymbol{e}_B)\) according to the systematic matrix. Because \(\boldsymbol{e}_A\) can be recovered linearly from \(\boldsymbol{y}\) and \(\boldsymbol{e}_B\), the signer only commits to a compact representation of \(\boldsymbol{e}_B\).

For the sake of conciseness, we use the IT-MAC notation in RSD.DecodeNoise. When the signing algorithm invokes this function, the same affine operations are applied to the prover's IT-MAC tags; when the verification algorithm invokes it, they are applied to the verifier's IT-MAC local keys. It contains the following algorithms.

- RSD.SampleMatrix: expands the public-key seed into the systematic RSD matrix.
- RSD.SampleNoise: expands the secret-key seed into a block-regular noise vector.
- RSD.EncodeNoise: compresses the regular noise into the witness committed by VOLEitH.
- RSD.DecodeNoise: reconstructs the full RSD noise, or its IT-MAC representation, from the committed witness coordinates.

### 4.5.1 RSD Matrix Sampling

The matrix-sampling algorithm derives the public RSD matrix from the public-key seed \(\mathsf{seed}_{\mathsf{pk}}\). The matrix is stored in systematic form \(\boldsymbol{H} = [\boldsymbol{I} \mid \boldsymbol{H}_B]\), where the identity block has \((m - k)\) rows and columns. Only the dense block \(\boldsymbol{H}_B\) needs to be sampled, so MatHash expands \(\mathsf{seed}_{\mathsf{pk}}\) into \((m - k) \cdot k\) bits and interprets them as a binary matrix. This lets the public key contain only \(\mathsf{seed}_{\mathsf{pk}}\) and \(\boldsymbol{y}\), while every verifier can reconstruct the same \(\boldsymbol{H}\).

**\(\mathsf{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}}; \mathtt{param})\)**

**Input:** \(\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^{\lambda}\)

<!-- PDF page 40 -->

**Output:** \(\boldsymbol{H} \in \mathbb{F}_2^{(m-k) \times m}\) \
1: Extract \(\lambda, m, k\) from \(\mathtt{param}\) \
2: \(\boldsymbol{H}_B := \mathsf{MatHash}(\mathsf{seed}_{\mathsf{pk}})\) \
3: **return** \(\boldsymbol{H} := [\boldsymbol{I} \Vert \boldsymbol{H}_B]\) &emsp; \(\triangleright\) \(\boldsymbol{I}\) is the identity matrix.

### 4.5.2 RSD Noise Sampling

The noise-sampling algorithm derives the secret RSD witness from \(\mathsf{seed}_{\mathsf{sk}}\). The codeword error is partitioned into \(w\) blocks of length \(\ell_{\mathsf{bs}}\). For each block, the algorithm expands \(\mathsf{seed}_{\mathsf{sk}}\) with a block counter, interprets the output as an integer, and reduces it modulo \(\ell_{\mathsf{bs}}\) to choose the unique nonzero position in that block. The resulting vector is regular by construction: every block contains exactly one 1 and all other coordinates are 0.

**\(\mathsf{RSD.SampleNoise}(\mathsf{seed}_{\mathsf{sk}}; \mathtt{param})\)**

**Input:** \(\mathsf{seed}_{\mathsf{sk}} \in \{0,1\}^{\lambda}\) \
**Output:** \(\boldsymbol{e} \in \mathbb{F}_2^m\) \
1: Extract \(\lambda, m, \ell_{\mathsf{bs}}, w\) from \(\mathtt{param}\) \
2: **for** \(i \in [0, w)\) **do** \
3: &emsp;\(\boldsymbol{r}_i := \mathsf{PRG}(\mathsf{seed}_{\mathsf{sk}}, \mathsf{IntToBits}(i; 120), 0; \lambda)\) \
4: &emsp;\(r_i := \mathsf{BitsToInt}(\boldsymbol{r}_i; \lambda)\) \
5: &emsp;\(\boldsymbol{e}_i := 0^{\ell_{\mathsf{bs}}}\) \
6: &emsp;\(\boldsymbol{e}_i[r_i \bmod \ell_{\mathsf{bs}}] = 1\) \
7: **end for** \
8: \(\boldsymbol{e} := [\boldsymbol{e}_0, \ldots, \boldsymbol{e}_{w-1}]\) \
9: **return** \(\boldsymbol{e}\)

### 4.5.3 RSD Noise Encoding

The encoding algorithm converts the full sampled noise \(\boldsymbol{e}\) into the compact witness \(\boldsymbol{w}\) committed by VOLEitH. The systematic relation lets the proof recover \(\boldsymbol{e}_A\) from \(\boldsymbol{y}\) and \(\boldsymbol{e}_B\), so \(\boldsymbol{w}\) only contains information about the suffix \(\boldsymbol{e}_B\). Moreover, each \(\boldsymbol{e}_B\) block has odd parity equal to 1 because the block has Hamming weight one. Therefore the last coordinate of each block is determined by the first \(\ell_{\mathsf{bs}} - 1\) coordinates, and the witness omits this last coordinate. This reduces the committed witness length from \(k\) to \(k - k/\ell_{\mathsf{bs}}\).

**\(\mathsf{RSD.EncodeNoise}(\boldsymbol{e}; \mathtt{param})\)**

**Input:** \(\boldsymbol{e} \in \mathbb{F}_2^m\) \
**Output:** \(\boldsymbol{w} \in \mathbb{F}_2^{k - k/\ell_{\mathsf{bs}}}\) &emsp; \(\triangleright\) Our parameters ensure \(\ell_{\mathsf{bs}} \mid k\). \
1: Extract \(m, k, \ell_{\mathsf{bs}}, w\) from \(\mathtt{param}\) \
2: \(\boldsymbol{e}_B := \boldsymbol{e}[m - k, m)\) \
3: Parse \(\boldsymbol{e}_B := [\boldsymbol{e}_{B,0}, \ldots, \boldsymbol{e}_{B,w_B-1}]\) &emsp; \(\triangleright\) \(w_B = k/\ell_{\mathsf{bs}}\), each block is equal-sized. \
4: **for** \(i \in [0, w_B)\) **do** \
5: &emsp;\(\boldsymbol{w}_i := \boldsymbol{e}_{B,i}[0, \ell_{\mathsf{bs}} - 1)\) \
6: **end for** \
7: \(\boldsymbol{w} := [\boldsymbol{w}_0, \ldots, \boldsymbol{w}_{w_B-1}]\) \
8: **return** \(\boldsymbol{w}\) &emsp; \(\triangleright\) Commit only the first \(\ell_{\mathsf{bs}} - 1\) bits of each block in \(\boldsymbol{e}_B\).

<!-- PDF page 41 -->

### 4.5.4 RSD Noise Decoding

The decoding algorithm expands the compact witness back into the full noise representation used by QuickSilver. It first parses the committed witness into the shortened \(\boldsymbol{e}_B\) blocks. For each block, it reconstructs the omitted last coordinate as the XOR of 1 with the committed coordinates, enforcing the block-sum equation by construction. It then recovers the remaining part as \(\boldsymbol{e}_A := \boldsymbol{y} \oplus \boldsymbol{H}_B \cdot \boldsymbol{e}_B\), which makes \(\boldsymbol{H} \cdot \boldsymbol{e} = \boldsymbol{y}\) hold automatically for the reconstructed vector.

This procedure does not by itself prove that every block has Hamming weight one. Instead, it provides the authenticated full vector on which the QuickSilver layer checks the remaining regularity constraints. Because all operations in RSD.DecodeNoise are affine over \(\mathbb{F}_2\), the same pseudocode applies to concrete bits, prover-side IT-MAC tags, and verifier-side IT-MAC local keys.

**RSD.DecodeNoise**\((\llbracket \boldsymbol{w} \rrbracket, \boldsymbol{H}, \boldsymbol{y}; \mathtt{param})\)

**Input:** \(\llbracket \boldsymbol{w} \rrbracket\) for \(\boldsymbol{w} \in \mathbb{F}_2^{k-k/\ell_{\mathsf{bs}}}\), \(\boldsymbol{H} := [\boldsymbol{I} \mid \boldsymbol{H}_B] \in \mathbb{F}_2^{(m-k)\times m}\), \(\boldsymbol{y} \in \mathbb{F}_2^{m-k}\) \
**Output:** \(\llbracket \boldsymbol{e} \rrbracket\) for \(\boldsymbol{e} \in \mathbb{F}_2^m\) \
1: Extract \(m, k, \ell_{\mathsf{bs}}, w\) from \(\mathtt{param}\) \
2: Parse \(\llbracket \boldsymbol{w} \rrbracket := [\llbracket \boldsymbol{w}_0 \rrbracket, \ldots, \llbracket \boldsymbol{w}_{w_B-1} \rrbracket]\) &emsp; \(\triangleright\) \(w_B := k/\ell_{\mathsf{bs}}\). \
3: **for** \(i \in [0, w_B)\) **do** \
4: &emsp; \(\llbracket \boldsymbol{e}_{B,i}[0, \ell_{\mathsf{bs}} - 1) \rrbracket := \llbracket \boldsymbol{w}_i \rrbracket\) &emsp; \(\triangleright\) The length of each \(\boldsymbol{e}_{B,i}\) is \(\ell_{\mathsf{bs}}\). \
5: &emsp; \(\llbracket \boldsymbol{e}_{B,i}[\ell_{\mathsf{bs}} - 1] \rrbracket := 1 \oplus \bigoplus_{j \in [0, \ell_{\mathsf{bs}}-1)} \llbracket \boldsymbol{w}_i[j] \rrbracket\) \
6: **end for** \
7: \(\llbracket \boldsymbol{e}_B \rrbracket := [\llbracket \boldsymbol{e}_{B,0} \rrbracket, \ldots, \llbracket \boldsymbol{e}_{B,w_B-1} \rrbracket]\) \
8: \(\llbracket \boldsymbol{e}_A \rrbracket := \boldsymbol{y} \oplus \boldsymbol{H}_B \cdot \llbracket \boldsymbol{e}_B \rrbracket\) \
9: **return** \(\llbracket \boldsymbol{e} \rrbracket := [\llbracket \boldsymbol{e}_A \rrbracket, \llbracket \boldsymbol{e}_B \rrbracket]\)

### 4.6 QuickSilver Proof System

This subsection instantiates the QuickSilver proof layer for the regularity constraints of the RSD witness. At this point in the signing transcript, the VOLE layer has already committed to the compact RSD witness and produced IT-MAC authentication material for it. QuickSilver is used to check that each reconstructed noise block has Hamming weight exactly 1. We split this regularity condition into two parts. First, the deterministic linear-sketching method of Section 3.8 is applied only to the all-but-last coordinates of each block. This proves that the first \(\ell_{\mathsf{bs}} - 1\) coordinates contain either zero or one nonzero entry. Second, a linear block-sum check enforces that all \(\ell_{\mathsf{bs}}\) coordinates xor to 1. Together, these two conditions imply that the full block contains exactly one 1. For the \(\boldsymbol{e}_B\) blocks, the xor-to-1 condition is already enforced by RSD.DecodeNoise, which recovers the last coordinate from the first \(\ell_{\mathsf{bs}} - 1\) coordinates. Thus the explicit linear block-sum checks are only needed for the recovered \(\boldsymbol{e}_A\) blocks.

For the sake of conciseness, we follow the convention of Section 4.5 and use IT-MAC notation in the QS.RSDProve and QS.RSDVerify functions. When the signing algorithm invokes this subsection, the operations are carried out on the prover-side IT-MAC tags. When the verification algorithm invokes it, the same algebraic expressions are evaluated on the verifier-side IT-MAC local keys. It contains the following algorithms.

- QS.RSDProve: computes the prover-side aggregated QuickSilver check values from the committed RSD witness.

- QS.RSDVerify: reconstructs the missing QuickSilver response from the verifier-side VOLE keys and the final challenge.

<!-- PDF page 42 -->

### 4.6.1 QuickSilver Proving

The QuickSilver proving algorithm evaluates the low-degree RSD regularity constraints on IT-MAC-authenticated witness values. The input \(\boldsymbol{w}\) is the compact RSD witness, while \(\boldsymbol{u}\) is the committed VOLE/IT-MAC message and \(\boldsymbol{V}\) contains the corresponding prover-side tags. The algorithm first converts each row of \(\boldsymbol{V}\) into an element of \(\mathbb{F}_{2^\lambda}\). Together with the entries of \(\boldsymbol{w}\), the first \(\ell_{\mathsf{wit}}\) converted tags define degree-1 IT-MACs for the committed witness coordinates.

The prover then calls RSD.DecodeNoise on these authenticated coordinates. Since this decoding is affine, it gives authenticated values for the full reconstructed noise vector while preserving the linear syndrome relation. For every reconstructed block \(\boldsymbol{e}_i\), the prover evaluates the deterministic sketch polynomial on the first \(\ell_{\mathsf{bs}} - 1\) coordinates. The resulting object is a degree-2 IT-MAC committing to the sketch value. When the sketch constraint is satisfied, this committed value is 0. Equivalently, the degree-2 coefficient of the IT-MAC polynomial is fixed to 0, and the prover only has to provide the remaining degree-1 and degree-0 coefficients. Several such quadratic checks are packed into one field element according to Lemma 3.5, and these lower-degree coefficients are appended to \(\boldsymbol{a}_1\) and \(\boldsymbol{a}_0\).

The prover also checks the xor-to-1 constraints for the \(\boldsymbol{e}_A\) blocks. Each such constraint gives a degree-1 IT-MAC of an \(\mathbb{F}_2\) element that should be zero. Since one \(\mathbb{F}_{2^\lambda}\) element can encode \(\lambda\) elements of \(\mathbb{F}_2\), the algorithm packs up to \(\lambda\) linear checks together. To combine these linear checks with the quadratic sketch checks, the prover lifts the degree-1 zero commitment to degree 2 by multiplying its polynomial by the IT-MAC indeterminate. This is why the constant coefficient of the degree-1 check is appended to \(\boldsymbol{a}_1\), while 0 is appended to \(\boldsymbol{a}_0\).

Finally, the extra \(\lambda\) VOLE rows are aggregated into one field element. They provide the random zero IT-MAC used by ZKHash to batch and mask all QuickSilver checks. The output \((a_1, a_0)\) is the prover-side opening information for the batched zero-checking, with the degree-2 coefficient fixed to zero.

**QS.RSDProve**\((\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \boldsymbol{H}, \boldsymbol{y}, \mathsf{chall}_2; \mathtt{param})\)

**Input:** \(\left(\begin{array}{l} \boldsymbol{w} \in \mathbb{F}_2^{\ell_{\mathsf{wit}}}, \boldsymbol{u} \in \mathbb{F}_2^{\ell_{\mathsf{wit}}+\lambda}, \boldsymbol{V} \in \mathbb{F}_2^{(\ell_{\mathsf{wit}}+\lambda)\times\lambda}, \\ \boldsymbol{H} := [\boldsymbol{I} \mid \boldsymbol{H}_B] \in \mathbb{F}_2^{(m-k)\times m}, \boldsymbol{y} \in \mathbb{F}_2^{m-k}, \mathsf{chall}_2 \in \{0,1\}^{3\lambda+64} \end{array}\right)\) \
**Output:** \((a_1 \in \mathbb{F}_{2^\lambda}, a_0 \in \mathbb{F}_{2^\lambda})\) \
1: Extract \(\lambda, \ell_{\mathsf{wit}}, \tau, \ell_{\mathsf{bs}}, m, k\) from \(\mathtt{param}\) \
2: **for** \(i \in [0, \ell_{\mathsf{wit}} + \lambda)\) **do** \
3: &emsp; \(\boldsymbol{v}[i] := \) BitsToField\((\boldsymbol{V}[i, :]; \lambda)\) &emsp; \(\triangleright\) Convert the \(i\)-th row of \(\boldsymbol{V}\) to \(\mathbb{F}_{2^\lambda}\). \
4: **end for** \
5: Let \(\boldsymbol{w}[0, \ell_{\mathsf{wit}})\), \(\boldsymbol{v}[0, \ell_{\mathsf{wit}})\) define degree-1 IT-MACs \(\llbracket \boldsymbol{w} \rrbracket^1\) \
6: \((\llbracket \boldsymbol{e}_0 \rrbracket^1, ..., \llbracket \boldsymbol{e}_{w-1} \rrbracket^1) := \) RSD.DecodeNoise\((\boldsymbol{w}, \boldsymbol{H}, \boldsymbol{y}; \mathtt{param})\) &emsp; \(\triangleright\) For \(i \in [0, w)\), \(\boldsymbol{e}_i \in \mathbb{F}_2^{\ell_{\mathsf{bs}}}\) \
7: Let \(d_{\mathsf{pack}} := \ell_{\mathsf{bs}}^2 - 3\ell_{\mathsf{bs}} + 1\), \(\ell_{\mathsf{pack}} := \left\lfloor \frac{\lambda}{d_{\mathsf{pack}}+1} \right\rfloor\), \(\ell_{\mathsf{qs}} := \left\lceil \frac{w}{\ell_{\mathsf{pack}}} \right\rceil\) \
8: **for** \(i \in [0, w)\) **do** \
9:

\[
\llbracket z_i \rrbracket^2 := \left( \sum_{j=0}^{\ell_{\mathsf{bs}}-2} X^j \cdot \llbracket \boldsymbol{e}_i[j] \rrbracket^1 \right) \cdot \left( \sum_{j=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot j} \cdot \llbracket \boldsymbol{e}_i[j] \rrbracket^1 \right) - \left( \sum_{j=0}^{\ell_{\mathsf{bs}}-3} X^{\ell_{\mathsf{bs}}\cdot j} \cdot \llbracket \boldsymbol{e}_i[j] \rrbracket^1 \right)
\]

10: **end for** \
11: Initialize \(\boldsymbol{a}_1, \boldsymbol{a}_0\) as empty vectors \
12: **for** \(i \in [0, \ell_{\mathsf{qs}})\) **do** \
13: &emsp; \(\llbracket z'_i \rrbracket^2 := \sum_{j=i\cdot d_{\mathsf{pack}}}^{\min(m-1,(i+1)\cdot d_{\mathsf{pack}}-1)} X^{d_{\mathsf{pack}}\cdot j} \cdot \llbracket z_j \rrbracket^2\) \
14: &emsp; Parse \(p_{z'_i}(x) := z'_{i,0} + z'_{i,1} \cdot x\) &emsp; \(\triangleright\) By Lemma 3.5, \(\deg(p_{z'_i}(x)) = 1\).

<!-- PDF page 43 -->

15: &emsp; \(\boldsymbol{a}_1 := [\boldsymbol{a}_1, z'_{i,1}]\) \
16: &emsp; \(\boldsymbol{a}_0 := [\boldsymbol{a}_0, z'_{i,0}]\) \
17: **end for** \
18: Let \(\ell_{\mathsf{lin}} := \frac{m-k}{\ell_{\mathsf{bs}}}\), \(\ell'_{\mathsf{qs}} := \left\lceil \frac{\ell_{\mathsf{lin}}}{\lambda} \right\rceil\) \
19: **for** \(i \in [0, \ell'_{\mathsf{qs}})\) **do** \
20: &emsp; \(\llbracket l_i \rrbracket^1 := \sum_{j=i\cdot\lambda}^{\min((i+1)\cdot\lambda,\ell_{\mathsf{lin}})} X^j \cdot (\llbracket \boldsymbol{e}_j[0] \rrbracket^1 + ... + \llbracket \boldsymbol{e}_j[\ell_{\mathsf{bs}} - 1] \rrbracket^1 + \llbracket 1 \rrbracket^1)\) \
21: &emsp; Parse \(p_{l_i}(x) := l_{i,0} + l_{i,1} \cdot x\) \
22: &emsp; \(\boldsymbol{a}_1 := [\boldsymbol{a}_1, l_{i,0}]\) \
23: &emsp; \(\boldsymbol{a}_0 := [\boldsymbol{a}_0, 0]\) \
24: **end for** \
25: \(\tilde{u} := \) BitsToField\((\boldsymbol{u}[\ell_{\mathsf{wit}}, \ell_{\mathsf{wit}} + \lambda); \lambda)\) \
26: \(\tilde{v} := \sum_{i=0}^{\lambda-1} \boldsymbol{v}[\ell_{\mathsf{wit}} + i] X^i\) &emsp; \(\triangleright\) \(X\) is the generator of \(\mathbb{F}_{2^\lambda}\). \
27: \(a_1 := \) ZKHash\((\mathsf{chall}_2, [\boldsymbol{a}_1, \tilde{u}])\) \
28: \(a_0 := \) ZKHash\((\mathsf{chall}_2, [\boldsymbol{a}_0, \tilde{v}])\) \
29: **return** \((a_1, a_0)\)

### 4.6.2 QuickSilver Verification

The QuickSilver verification algorithm mirrors the prover's constraint computation using the verifier's local IT-MAC keys. The verifier starts from the matrix \(\boldsymbol{Q}\) reconstructed by the VOLE layer, whose rows authenticate the committed message \(\boldsymbol{u}\). The signature contains the public witness offset \(\boldsymbol{d} = \boldsymbol{w} \oplus \boldsymbol{u}[0, \ell_{\mathsf{wit}})\). After interpreting \(\mathsf{chall}_3\) as the global IT-MAC key \(\Delta\), the verifier applies VOLE.Fix with \(\boldsymbol{d}\) to the first \(\ell_{\mathsf{wit}}\) rows of \(\boldsymbol{Q}\). This changes the local keys from authenticating the random message \(\boldsymbol{u}\) from VOLE.Commit into authenticating the actual witness \(\boldsymbol{w}\).

The verifier then evaluates the same affine decoding and the same linear sketch computation as the prover, but on local keys rather than on tags. For each packed quadratic check, it records the local key contribution in \(\boldsymbol{b}\). For the linear block-sum checks on the \(\boldsymbol{e}_A\) blocks, it first obtains the local key of the packed degree-1 zero commitment. It then multiplies this key by \(\Delta\), matching the prover's degree-lifting step from \(p_{l_i}(x)\) to \(x \cdot p_{l_i}(x)\). The last \(\lambda\) rows of \(\boldsymbol{Q}\) are aggregated into \(\tilde{q}\), matching the prover's use of the extra VOLE rows in QS.RSDProve.

After hashing these verifier-side quantities with ZKHash, the verifier obtains the local-key evaluation of the same batched degree-2 IT-MAC opening check. Since the degree-2 coefficient is fixed to 0, the prover only supplies \(\tilde{a}_1\). The verifier reconstructs the unique constant term \(a_0\) that makes the IT-MAC opening equation hold at \(\Delta\). The top-level verifier then hashes \((\mathsf{chall}_2, \tilde{a}_1, a_0, \mathsf{ctr})\) to check consistency with the final challenge \(\mathsf{chall}_3\).

**QS.RSDVerify**\((\boldsymbol{d}, \boldsymbol{Q}, \mathsf{chall}_2, \mathsf{chall}_3, a_1, \boldsymbol{H}, \boldsymbol{y}; \mathtt{param})\)

**Input:** \(\left(\begin{array}{l} \boldsymbol{d} \in \mathbb{F}_2^{\ell_{\mathsf{wit}}}, \boldsymbol{Q} \in \mathbb{F}_2^{(\ell_{\mathsf{wit}}+\lambda)\times\lambda}, \mathsf{chall}_2 \in \{0,1\}^{3\lambda+64}, \mathsf{chall}_3 \in \{0,1\}^{\lambda}, \\ \tilde{a}_1 \in \mathbb{F}_{2^\lambda}, \boldsymbol{H} := [\boldsymbol{I} \mid \boldsymbol{H}_B] \in \mathbb{F}_2^{(m-k)\times m}, \boldsymbol{y} \in \mathbb{F}_2^{m-k} \end{array}\right)\) \
**Output:** \(a_0 \in \mathbb{F}_{2^\lambda}\) \
1: Extract \(\lambda, \ell_{\mathsf{wit}}, \tau, m, k\) from \(\mathtt{param}\) \
2: \(\Delta := \) BitsToField\((\mathsf{chall}_3; \lambda)\) \
3: Parse \(\boldsymbol{Q} := \begin{bmatrix} \boldsymbol{Q}_0 \\ \boldsymbol{Q}_1 \end{bmatrix}\) &emsp; \(\triangleright\) \(\boldsymbol{Q}_0\) has \(\ell_{\mathsf{wit}}\) rows, while \(\boldsymbol{Q}_1\) has \(\lambda\) rows. \
4: \(\hat{\boldsymbol{Q}}_0 := \) VOLE.Fix\((\boldsymbol{Q}_0, \boldsymbol{d}, \Delta; \lambda, \ell_{\mathsf{wit}})\) \
5: \(\hat{\boldsymbol{Q}} := \begin{bmatrix} \hat{\boldsymbol{Q}}_0 \\ \boldsymbol{Q}_1 \end{bmatrix}\)

<!-- PDF page 44 -->

6: **for** \(i \in [0, \ell_{\mathsf{wit}} + \lambda)\) **do** \
7: &emsp; \(\boldsymbol{q}[i] := \) BitsToField\((\hat{\boldsymbol{Q}}[i, :]; \lambda)\) &emsp; \(\triangleright\) Convert the \(i\)-th row of \(\boldsymbol{Q}\) to \(\mathbb{F}_{2^\lambda}\). \
8: **end for** \
9: Let \(\boldsymbol{q}[0, \ell_{\mathsf{wit}})\) define \(\llbracket \boldsymbol{w} \rrbracket^1\) \
10: \((\llbracket \boldsymbol{e}_0 \rrbracket^1, ..., \llbracket \boldsymbol{e}_{w-1} \rrbracket^1) := \) RSD.DecodeNoise\((\boldsymbol{w}, \boldsymbol{H}, \boldsymbol{y}; \mathtt{param})\) &emsp; \(\triangleright\) For \(i \in [0, w)\), \(\boldsymbol{e}_i \in \mathbb{F}_2^{\ell_{\mathsf{bs}}}\) \
11: Let \(d_{\mathsf{pack}} := \ell_{\mathsf{bs}}^2 - 3\ell_{\mathsf{bs}} + 1\), \(\ell_{\mathsf{pack}} := \left\lfloor \frac{\lambda}{d_{\mathsf{pack}}+1} \right\rfloor\), \(\ell_{\mathsf{qs}} := \left\lceil \frac{w}{\ell_{\mathsf{pack}}} \right\rceil\) \
12: **for** \(i \in [0, w)\) **do** \
13:

\[
\llbracket z_i \rrbracket^2 := \left( \sum_{j=0}^{\ell_{\mathsf{bs}}-2} X^j \cdot \llbracket \boldsymbol{e}_i[j] \rrbracket^1 \right) \cdot \left( \sum_{j=0}^{\ell_{\mathsf{bs}}-3} X^{(\ell_{\mathsf{bs}}-1)\cdot j} \cdot \llbracket \boldsymbol{e}_i[j] \rrbracket^1 \right) - \left( \sum_{j=0}^{\ell_{\mathsf{bs}}-3} X^{\ell_{\mathsf{bs}}\cdot j} \cdot \llbracket \boldsymbol{e}_i[j] \rrbracket^1 \right)
\]

14: **end for** \
15: Initialize \(\boldsymbol{b}\) as an empty vector \
16: **for** \(i \in [0, \ell_{\mathsf{qs}})\) **do** \
17: &emsp; \(\llbracket z'_i \rrbracket^2 := \sum_{j=i\cdot d_{\mathsf{pack}}}^{\min(m-1,(i+1)\cdot d_{\mathsf{pack}}-1)} X^{d_{\mathsf{pack}}\cdot j} \cdot \llbracket z_j \rrbracket^2\) \
18: &emsp; Let \(k_{z'_i} \in \mathbb{F}_{2^\lambda}\) be the IT-MAC local key for \(\llbracket z'_i \rrbracket^1\). \
19: &emsp; \(\boldsymbol{b} := [\boldsymbol{b}, k_{z'_i}]\) \
20: **end for** \
21: Let \(\ell_{\mathsf{lin}} := \frac{m-k}{\ell_{\mathsf{bs}}}\), \(\ell'_{\mathsf{qs}} := \left\lceil \frac{\ell_{\mathsf{lin}}}{\lambda} \right\rceil\) \
22: **for** \(i \in [0, \ell'_{\mathsf{qs}})\) **do** \
23: &emsp; \(\llbracket l_i \rrbracket^1 := \sum_{j=i\cdot\lambda}^{\min((i+1)\cdot\lambda,\ell_{\mathsf{lin}})} X^j \cdot (\llbracket \boldsymbol{e}_j[0] \rrbracket^1 + ... + \llbracket \boldsymbol{e}_j[\ell_{\mathsf{bs}} - 1] \rrbracket^1 + \llbracket 1 \rrbracket^1)\) \
24: &emsp; Let \(k_{l_i} \in \mathbb{F}_{2^\lambda}\) be the IT-MAC local key for \(\llbracket l_i \rrbracket^1\). \
25: &emsp; \(\boldsymbol{b} := [\boldsymbol{b}, k_{l_i} \cdot \Delta]\) \
26: **end for** \
27: \(\tilde{q} := \sum_{i=0}^{\lambda-1} \boldsymbol{q}[\ell_{\mathsf{wit}} + i] X^i\) &emsp; \(\triangleright\) \(X\) is the generator of \(\mathbb{F}_{2^\lambda}\). \
28: \(b := \) ZKHash\((\mathsf{chall}_2, [\boldsymbol{b}, \tilde{q}])\) \
29: **return** \(a_0 := b - \tilde{a}_1 \cdot \Delta\)

### 4.7 Universal Hash Functions

This subsection defines the linear universal hash functions. Both hash functions batch IT-MAC/VOLE checks by compressing many authenticated values into a short challenge-dependent value with linear operations. The difference is the underlying linear space. VOLEHash is linear over \(\mathbb{F}_2\) and is used for checking consistency of the VOLE correlations generated from the small VOLE instances. ZKHash is linear over \(\mathbb{F}_{2^\lambda}\) and is used for batched zero-checking in QuickSilver. In both cases, the prover applies the hash to committed messages or prover-side tags, while the verifier applies the same linear map to local keys and then performs the corresponding IT-MAC opening check. It contains the following algorithms.

- VOLEHash: compresses VOLE vectors over \(\mathbb{F}_2\) for the consistency check.

- ZKHash: compresses QuickSilver check vectors over \(\mathbb{F}_{2^\lambda}\).

#### 4.7.1 VOLE Linear Universal Hash

The VOLEHash algorithm batches checks on degree-1 IT-MACs over \(\mathbb{F}_2\). After VOLE.Commit, the prover has \(\tau\) small VOLE instances. After applying the published correction vectors, all instances should authenticate the same committed message \(\boldsymbol{u}\). Rather than checking the full VOLE vectors and tag matrices, the signer computes the compressed values \(\tilde{\boldsymbol{u}}\) and \(\tilde{\boldsymbol{V}}\) with

<!-- PDF page 45 -->

VOLEHash and binds them into the Fiat-Shamir transcript. The verifier applies the same linear map to the verifier-side local keys and then uses VOLE.Fix with \(\tilde{\boldsymbol{u}}\) and the IT-MAC global key defined by \(\mathsf{chall}_3\). This reconstructs the compressed local-key value that should match the signer's compressed tag in the transcript.

The input is split into a long part \(\boldsymbol{x}_0\) and a short part \(\boldsymbol{x}_1\). The long part is padded to a multiple of \(\lambda\) bits. It is parsed once as a vector over \(\mathbb{F}_{2^\lambda}\) and once as a vector over \(\mathbb{F}_{2^{64}}\). The algorithm evaluates a polynomial hash in each representation. The 64-bit result is embedded back into \(\mathbb{F}_{2^\lambda}\), and two random linear combinations produce \(\lambda + \mathtt{B}\) output bits. Finally, the short vector \(\boldsymbol{x}_1\) is XOR-ed into the output. This final XOR gives the hiding property since the last \(\lambda + \mathtt{B}\) input bits are uniformly random and are not utilized elsewhere in the signature scheme. When VOLEHash is applied to a matrix, it is applied column-wise with the same seed.

**VOLEHash**\((\mathsf{seed}, (\boldsymbol{x}_0, \boldsymbol{x}_1))\) &emsp; (VOLEHash is linear over \(\mathbb{F}_2\))

**Input:** \(\left(\begin{array}{l} \mathsf{seed} := \left(\begin{array}{l} \boldsymbol{r}_0 \in \{0,1\}^\lambda, \boldsymbol{r}_1 \in \{0,1\}^\lambda, \boldsymbol{r}_2 \in \{0,1\}^\lambda, \\ \boldsymbol{r}_3 \in \{0,1\}^\lambda, \boldsymbol{s} \in \{0,1\}^\lambda, \boldsymbol{t} \in \{0,1\}^{64} \end{array}\right), \\ (\boldsymbol{x}_0 \in \mathbb{F}_2^{\ell_{\mathsf{wit}}+\lambda}, \boldsymbol{x}_1 \in \mathbb{F}_2^{\lambda+\mathtt{B}}) \end{array}\right)\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^{\lambda+\mathtt{B}}\) \
1: **for** \(i \in [0, 3]\) **do** \
2: &emsp; \(r_i := \) BitsToField\((\boldsymbol{r}_i; \lambda)\) \
3: **end for** \
4: \(s := \) BitsToField\((\boldsymbol{s}; \lambda)\) \
5: \(t := \) BitsToField\((\boldsymbol{t}; 64)\) \
6: \(\ell' := \lambda \cdot \left\lceil \frac{\ell_{\mathsf{wit}}+\lambda}{\lambda} \right\rceil\) \
7: \(\hat{\boldsymbol{y}} := \) BitsToField\((\boldsymbol{x}_0; \lambda)\) \
8: \(\bar{\boldsymbol{y}} := \) BitsToField\((\boldsymbol{x}_0; 64)\) \
9: \(h_0 := \sum_{i=0}^{\ell'/\lambda-1} s^{\ell'/\lambda-1-i} \cdot \hat{\boldsymbol{y}}[i]\) &emsp; \(\triangleright\) over \(\mathbb{F}_{2^\lambda}\). \
10: \(h_1 := \sum_{i=0}^{\ell'/64-1} t^{\ell'/64-1-i} \cdot \bar{\boldsymbol{y}}[i]\) &emsp; \(\triangleright\) over \(\mathbb{F}_{2^{64}}\). \
11: \(h'_1 := \) BitsToField(FieldToBits\((h_1; 64) \Vert 0^{\lambda-64}; \lambda)\) \
12: \((h_2, h_3) := (r_0 \cdot h_0 + r_1 \cdot h'_1, r_2 \cdot h_0 + r_3 \cdot h'_1)\) \
13: \(\boldsymbol{h} := (\)FieldToBits\((h_2; \lambda) \Vert \)FieldToBits\((h_3; \lambda)[0, \mathtt{B})) \oplus \boldsymbol{x}_1\) \
14: **return** \(\boldsymbol{h}\)

#### 4.7.2 ZK Linear Universal Hash

The ZKHash algorithm batches checks on IT-MACs over \(\mathbb{F}_{2^\lambda}\). In QS.RSDProve, it is applied to the IT-MAC coefficient vectors \(\boldsymbol{a}_1\) and \(\boldsymbol{a}_0\), together with the extra field elements \(\tilde{u}\) and \(\tilde{v}\) for masking. In QS.RSDVerify, it is applied to the corresponding verifier-side local-key vector \(\boldsymbol{b}\) and the extra local-key \(\tilde{q}\) for \(\tilde{u}\). The result is the compressed value used in the final IT-MAC opening check. Thus ZKHash plays the same batching role as VOLEHash, but for \(\mathbb{F}_{2^\lambda}\)-linear IT-MAC checks rather than \(\mathbb{F}_2\)-linear VOLE consistency checks.

The seed is parsed into two random coefficients \(r_0, r_1\) and two evaluation points \(s, t\) in \(\mathbb{F}_{2^\lambda}\). The vector \(\boldsymbol{x}_0\) is viewed as the coefficient vector of a polynomial over \(\mathbb{F}_{2^\lambda}\) and evaluated twice, once at \(s\) and once at \(t\). The two evaluations are then combined as \(r_0 h_0 + r_1 h_1\). Finally, the field element \(x_1\) is added. As in VOLEHash, adding \(x_1\) provides hiding.

**ZKHash**\((\mathsf{seed}, (\boldsymbol{x}_0, x_1))\) &emsp; (ZKHash is linear over \(\mathbb{F}_{2^\lambda}\))

**Input:** \(\left(\begin{array}{l} \mathsf{seed} := (\boldsymbol{r}_0 \in \{0,1\}^\lambda, \boldsymbol{r}_1 \in \{0,1\}^\lambda, \boldsymbol{s} \in \{0,1\}^\lambda, \boldsymbol{t} \in \{0,1\}^{64}), \\ (\boldsymbol{x}_0 \in \mathbb{F}_{2^\lambda}^{\ell_{\mathsf{wit}}}, x_1 \in \mathbb{F}_{2^\lambda}) \end{array}\right)\)

<!-- PDF page 46 -->

**Output:** \(\boldsymbol{h} \in \{0,1\}^\lambda\) \
1: \(r_0 := \) BitsToField\((\boldsymbol{r}_0; \lambda)\) \
2: \(r_1 := \) BitsToField\((\boldsymbol{r}_1; \lambda)\) \
3: \(s := \) BitsToField\((\boldsymbol{s}; \lambda)\) \
4: \(t := \) BitsToField\((\boldsymbol{t} \Vert 0^{\lambda-64}; \lambda)\) \
5: \(h_0 := \sum_{i=0}^{\ell_{\mathsf{wit}}-1} s^{\ell_{\mathsf{wit}}-1-i} \cdot \boldsymbol{x}_0[i]\) \
6: \(h_1 := \sum_{i=0}^{\ell_{\mathsf{wit}}-1} t^{\ell_{\mathsf{wit}}-1-i} \cdot \boldsymbol{x}_0[i]\) \
7: \(\boldsymbol{h} := \) FieldToBits\((r_0 \cdot h_0 + r_1 \cdot h_1 + x_1; \lambda)\) \
8: **return** \(\boldsymbol{h}\)

### 4.8 Utility Functions

This subsection collects the basic conversion routines used throughout the rest of the section. Since the construction moves repeatedly between integers, bit strings, and finite-field elements, these helpers make the serialization and parsing conventions explicit and keep the interfaces of the higher-level algorithms concise.

We use three representations for data: integers, finite-field elements, and bit strings. All bit strings are indexed from left to right as \(\boldsymbol{x}[0], \boldsymbol{x}[1], \ldots\) but interpreted in little-endian order for arithmetic conversions. Thus \(\boldsymbol{x}[0]\) is the coefficient of \(2^0\) when converting to an integer, and it is the coefficient of \(X^0\) when converting to a field element. The parameter \(k \in \mathbb{N}^+\) fixes the bit length and the target field \(\mathbb{F}_{2^k}\). These conventions are used for challenge decoding, counters, domain-separation bytes, and the universal-hash parsing routines above. The subsection contains the following algorithms.

- BitsToInt: interprets a little-endian bit string as an integer modulo \(2^k\).

- IntToBits: serializes an integer modulo \(2^k\) as a little-endian bit string.

- BitsToField: interprets a bit string as a polynomial-basis element of \(\mathbb{F}_{2^k}\).

- FieldToBits: serializes a field element by listing its polynomial-basis coefficients.

#### 4.8.1 Bits to Integer

The BitsToInt algorithm interprets a length-\(k\) bit string as a little-endian integer modulo \(2^k\). It is used whenever a challenge substring or hash output must be read as an index, such as the BAVC leaf index in VOLE.ChalDec.

**BitsToInt**\((\boldsymbol{x}; k)\)

**Input:** \(\boldsymbol{x} \in \{0,1\}^k\) \
**Output:** \(x \in \mathbb{Z}_{2^k}\) \
1: \(x := \sum_{i=0}^{k-1} \boldsymbol{x}[i] \cdot 2^i\) \
2: **return** \(x\)

#### 4.8.2 Integer to Bits

The IntToBits algorithm is the inverse serialization map for integers modulo \(2^k\). It outputs the little-endian bit decomposition used throughout the hash inputs, domain-separation bytes, counters, and public constants. The input is viewed modulo \(2^k\), so the output always has exactly \(k\) bits. This fixed-length convention keeps XOF inputs unambiguous.

<!-- PDF page 47 -->

**IntToBits**\((x; k)\)

**Input:** \(x \in \mathbb{Z}_{2^k}\) \
**Output:** \(\boldsymbol{x} \in \{0,1\}^k\) \
1: **for** \(i \in [0, k)\) **do** \
2: &emsp; \(\boldsymbol{x}[i] := (x \gg i) \pmod{2}\) \
3: **end for** \
4: **return** \(\boldsymbol{x}\)

#### 4.8.3 Bits to Field

The BitsToField algorithm interprets a length-\(k\) bit string as the polynomial-basis representation of an element of \(\mathbb{F}_{2^k}\). The bit \(\boldsymbol{x}[i]\) is the coefficient of \(X^i\), where \(X\) denotes the fixed generator used by the implementation of \(\mathbb{F}_{2^k}\). This conversion is used to turn rows of VOLE tag matrices and local-key matrices into \(\mathbb{F}_{2^\lambda}\) elements, and also to parse universal-hash seeds as field coefficients.

**BitsToField**\((\boldsymbol{x}; k)\)

**Input:** \(\boldsymbol{x} \in \{0,1\}^k\) \
**Output:** \(x \in \mathbb{F}_{2^k}\) \
1: \(x := \sum_{i=0}^{k-1} \boldsymbol{x}[i] \cdot X^i\) &emsp; \(\triangleright\) \(X\) is the generator of \(\mathbb{F}_{2^k}\). \
2: **return** \(x\)

#### 4.8.4 Field to Bits

The FieldToBits algorithm serializes a field element by listing its coefficients in the same polynomial basis. It is the inverse of BitsToField under the fixed basis convention. All hash outputs that are computed as field elements are serialized with this routine before they are concatenated into transcripts or signatures.

**FieldToBits**\((x; k)\)

**Input:** \(x \in \mathbb{F}_{2^k}\) \
**Output:** \(\boldsymbol{x} \in \{0,1\}^k\) \
1: Parse \(x = x_0 + x_1 X + \cdots + x_{k-1} X^{k-1}\) \
2: \(\boldsymbol{x} := [x_0, x_1, \ldots, x_{k-1}]\) \
3: **return** \(\boldsymbol{x}\)

### 4.9 Symmetric Primitives

This subsection specifies the symmetric-key cryptographic primitives used in \(\mathsf{ReSolveD}\)-\(\alpha\). It includes the XOF-based hash functions used to derive Fiat-Shamir challenges and commitments, the TCCR hash used in the pcGGM tree, the PRG used for seed expansion, leaf commitment, and noise sampling, and the underlying standardized interfaces for the XOF and block cipher. It contains the following algorithms.

- MsgHash, CoinHash, BAVCHash, and MatHash: domain-separated XOF calls for message binding, signing randomness, BAVC commitments, and matrix expansion.

<!-- PDF page 48 -->

- FSHash\(_1\), FSHash\(_2\), and FSHash\(_3\): the three Fiat-Shamir random-oracle calls used in the signing transcript.

- TCCR: the tweakable circular correlation robust hash used in the pcGGM tree of BAVC.

- PRG: the pseudorandom generator used for leaf commitments, noise sampling, and VOLE seed expansion.

- XOF and Enc: standardized primitive interfaces used to instantiate the random oracles and ideal ciphers.

For a hash function, whenever the security proof of Section 8 requires it to be a random oracle, we realize it using XOF with a distinct domain separator. In contrast, TCCR and PRG are based on block ciphers.

#### 4.9.1 Message Hash

The message hash binds the public key to the signed message and also derives the salt \(\boldsymbol{s}\) used by the TCCR hash function. Including the public key prevents key-substitution attacks.

**MsgHash**\((\mathsf{pk}, \mathsf{msg})\)

**Input:** \(\mathsf{msg} \in \{0,1\}^*\), \(\mathsf{pk} := (\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^\lambda, \boldsymbol{y} \in \mathbb{F}_2^{m-k})\) \
**Output:** \((\mu \in \{0,1\}^{2\lambda}, \boldsymbol{s} \in \{0,1\}^\lambda)\) \
1: \((\mu, \boldsymbol{s}) := \) XOF(IntToBits\((0; 8) \Vert \mathsf{seed}_{\mathsf{pk}} \Vert \boldsymbol{y} \Vert \mathsf{msg}; 3\lambda)\) \(\triangleright\) IntToBits\((0; 8)\) is a domain separator. \
2: **return** \((\mu, \boldsymbol{s})\)

#### 4.9.2 Signing-Coin Hash

The signing-coin hash deterministically derives the BAVC root seed and the 120-bit IV from the secret key, the message digest, and the per-signature randomness \(\rho\). Setting \(\rho = 0^\lambda\) gives deterministic signing, while random \(\rho\) gives randomized signatures.

**CoinHash**\((\mathsf{sk}, \mu, \rho)\)

**Input:** \(\mathsf{sk} \in \{0,1\}^{2\lambda}\), \(\mu \in \{0,1\}^{2\lambda}\), \(\rho \in \{0,1\}^\lambda\) \
**Output:** \((\boldsymbol{r}, \mathsf{iv}) \in \{0,1\}^\lambda \times \{0,1\}^{120}\) \
1: \(\boldsymbol{r} \Vert \mathsf{iv} := \) XOF(IntToBits\((1; 8) \Vert \mathsf{sk} \Vert \mu \Vert \rho; \lambda + 120)\) &emsp; \(\triangleright\) IntToBits\((1; 8)\) is a domain separator. \
2: **return** \((\boldsymbol{r}, \mathsf{iv})\) &emsp; \(\triangleright\) BAVC seed and salt.

#### 4.9.3 BAVC Commitment Hash

The BAVC commitment hash compresses all leaf commitments into the single commitment value \(\mathsf{com}\) used in the Fiat-Shamir transcript. It first hashes the leaves in each small tree and then hashes the resulting per-tree digests together with \(\mu\), \(\boldsymbol{s}\), and \(\mathsf{iv}\).

**BAVCHash**\((\mu, \boldsymbol{s}, (\mathsf{com}_i^\alpha)_{\alpha \in [0,\tau), i \in [0,N_\alpha)}, \mathsf{iv})\)

**Input:** \(\mu \in \{0,1\}^{2\lambda}\), \(\boldsymbol{s} \in \{0,1\}^\lambda\), \((\mathsf{com}_i^\alpha)_{\alpha \in [0,\tau), i \in [0,N_\alpha)} \in \{0,1\}^{2L\lambda}\), \(\mathsf{iv} \in \{0,1\}^{120}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2\lambda}\) \
1: **for** \(\alpha \in [0, \tau)\) **do**

<!-- PDF page 49 -->

2: &emsp; \(\mathsf{com}^\alpha := \) XOF\(((\mathsf{com}_i^\alpha)_{i \in [0,N_\alpha)}; 2\lambda)\) \
3: **end for** \
4: \(\mathsf{com} := \) XOF(IntToBits\((2; 8) \Vert \mu \Vert \boldsymbol{s} \Vert (\mathsf{com}^\alpha)_{\alpha \in [0,\tau)} \Vert \mathsf{iv}; 2\lambda)\) &emsp; \(\triangleright\) IntToBits\((2; 8)\) is a domain separator. \
5: **return** \(\mathsf{com}\)

#### 4.9.4 Matrix Expansion Hash

The matrix hash expands the public-key seed into the dense matrix block \(\boldsymbol{H}_B\). Together with the fixed identity block, this determines the systematic RSD matrix used by the public key.

**MatHash**\((\mathsf{seed}_{\mathsf{pk}})\)

**Input:** \(\mathsf{seed}_{\mathsf{pk}} \in \{0,1\}^\lambda\) \
**Output:** \(\boldsymbol{H}_B \in \mathbb{F}_2^{(m-k)\times k}\) \
1: \(\boldsymbol{h} := \) XOF(IntToBits\((3; 8) \Vert \mathsf{seed}_{\mathsf{pk}}; (m - k) \cdot k)\) &emsp; \(\triangleright\) IntToBits\((3; 8)\) is a domain separator. \
2: **for** \(i \in [0, m - k)\) **do** \
3: &emsp; **for** \(j \in [0, k)\) **do** \
4: &emsp;&emsp; \(\boldsymbol{H}_B[i, j] := \boldsymbol{h}[i \cdot k + j]\) \
5: &emsp; **end for** \
6: **end for** \
7: **return** \(\boldsymbol{H}_B\)

#### 4.9.5 First Fiat-Shamir Hash

The first Fiat-Shamir hash derives \(\mathsf{chall}_1\) from the BAVC commitment and the correction vectors. Its output serves as a seed of the VOLE consistency hash.

**FSHash**\(_1(\boldsymbol{x})\)

**Input:** \(\boldsymbol{x} \in \{0,1\}^*\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^{5\lambda+64}\) \
1: \(\boldsymbol{h} := \) XOF(IntToBits\((8 + 1; 8) \Vert \boldsymbol{x}; 5\lambda + 64)\) &emsp; \(\triangleright\) IntToBits\((8 + 1; 8)\) is a domain separator. \
2: **return** \(\boldsymbol{h}\)

#### 4.9.6 Second Fiat-Shamir Hash

The second Fiat-Shamir hash derives \(\mathsf{chall}_2\) after the VOLE consistency values and masked witness have been fixed. This challenge seeds the QuickSilver batching hashes.

**FSHash**\(_2(\boldsymbol{x})\)

**Input:** \(\boldsymbol{x} \in \{0,1\}^*\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^{3\lambda+64}\) \
1: \(\boldsymbol{h} := \) XOF(IntToBits\((8 + 2; 8) \Vert \boldsymbol{x}; 3\lambda + 64)\) &emsp; \(\triangleright\) IntToBits\((8 + 2; 8)\) is a domain separator. \
2: **return** \(\boldsymbol{h}\)

<!-- PDF page 50 -->

#### 4.9.7 Third Fiat-Shamir Hash

The third Fiat-Shamir hash derives the final challenge \(\mathsf{chall}_3\) from the QuickSilver response and the grinding counter. The signer repeats this call until the proof-of-work suffix condition and the BAVC opening bound are both satisfied.

**FSHash**\(_3(\boldsymbol{x})\)

**Input:** \(\boldsymbol{x} \in \{0,1\}^*\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^\lambda\) \
1: \(\boldsymbol{h} := \) XOF(IntToBits\((8 + 3; 8) \Vert \boldsymbol{x}; \lambda)\) &emsp; \(\triangleright\) IntToBits\((8 + 3; 8)\) is a domain separator. \
2: **return** \(\boldsymbol{h}\)

#### 4.9.8 TCCR Hash Function

We define the following Tweakable Circular Correlation Robust (TCCR) hash function with 120-bit salt. The TCCR design is based on the block-cipher interface Enc with \(n_k\)-bit key and \(n_b\)-bit block size, satisfying \(n_k \ge \lambda\), \(\left\lceil \frac{\lambda}{n_b} \right\rceil \le 2^8\), and \(n_b \ge 128\). The TCCR algorithm hashes a \(\lambda\)-bit value with a salt-derived tweak and a public mask \(\boldsymbol{s}\). For \(\lambda \le n_b\), one block-cipher call suffices; for larger parameters, the construction derives a fixed key from the right part of the masked input and emits enough block-cipher outputs to cover \(\lambda\) bits.

**TCCR**\((\boldsymbol{x}, \boldsymbol{s}, \mathsf{iv})\)

**Input:** \((\boldsymbol{x} \in \{0,1\}^\lambda, \boldsymbol{s} \in \{0,1\}^\lambda, \mathsf{iv} \in \{0,1\}^{120})\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^\lambda\) \
1: \(\overline{\boldsymbol{x}} := \boldsymbol{x} \oplus \boldsymbol{s}\) \
2: **if** \(\lambda \le n_b\) **then** \
3: &emsp; **return** \(\boldsymbol{h} := \) Enc\((\mathsf{iv} \Vert 0^{n_k-120}, \sigma(\overline{\boldsymbol{x}} \Vert 0^{n_b-\lambda}); \lambda) \oplus \sigma(\overline{\boldsymbol{x}} \Vert 0^{n_b-\lambda})\) \
4: **end if** \
5: \(\boldsymbol{x}_L := \overline{\boldsymbol{x}}[0, n_b - 8)\) \
6: \(\boldsymbol{x}_R := \overline{\boldsymbol{x}}[n_b - 8, \lambda)\) \
7: \(N_{\text{block}} := \left\lceil \frac{\lambda}{n_b} \right\rceil\) \
8: **for** \(i \in [0, N_{\text{block}})\) **do** \
9: &emsp; \(\overline{i} := \) IntToBits\((i; 8)\) \
10: &emsp; \(\boldsymbol{h}_i := \) Enc\((\boldsymbol{x}_R \Vert \mathsf{iv} \Vert 0^{n_k+n_b-128-\lambda}, \overline{i} \Vert \boldsymbol{x}_L; \lambda) \oplus (\overline{i} \Vert \boldsymbol{x}_L)\) \
11: **end for** \
12: **return** \(\boldsymbol{h} := \boldsymbol{h}_0 \Vert \cdots \Vert \boldsymbol{h}_{N_{\text{block}}-1}[0, \lambda - n_b \cdot (N_{\text{block}} - 1))\)

#### 4.9.9 Pseudorandom Number Generator

Based on the off-the-shelf block cipher construction, we follow different strategies for building PRG under different security parameters. In particular, for \(\lambda = 160, 256, 512\), there are suitable block ciphers with sufficient key lengths, namely AES-192, AES-256, and SHACAL-2. Therefore, the regular counter mode cipher is sufficient. For \(\lambda = 384\), we re-use the existing TCCR infrastructure.

As for the counter range, PRG is called in VOLE.ConvertToVOLE, LeafHash and RSD.SampleNoise, and in all cases the total output length for a fixed seed and \(\mathsf{iv}\) is less than \(2^8 \cdot n_b\). Therefore, using an 8-bit counter in counter mode is sufficient. The PRG algorithm therefore exposes a uniform interface over all parameter sets while switching internally between counter-mode encryption and the TCCR-based construction for \(\lambda = 384\).

<!-- PDF page 51 -->

**\(\mathsf{PRG}(\boldsymbol{k}, \mathsf{iv}, t; \ell)\)**

**Input:** \((\boldsymbol{k} \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{120}, t \in \mathbb{Z}_{2^8}; \ell \in \mathbb{N}^+)\) \
**Output:** \(\boldsymbol{r} \in \{0,1\}^{\ell}\) \
1: **if** \(\lambda \in \{160, 256, 512\}\) **then** \
2: &emsp;\(\overline{\boldsymbol{k}} := \boldsymbol{k} \Vert 0^{n_k-\lambda}\) &emsp; \(\triangleright\) Zero-pad the seed to \(n_k\) bits. \
3: &emsp;\(c := \lceil \frac{\ell}{n_b} \rceil\) \
4: &emsp;**for** \(i \in [0, c)\) **do** \
5: &emsp;&emsp;\(\boldsymbol{m} := \mathsf{iv} \Vert \mathsf{IntToBits}(t+i; 8) \Vert 0^{n_b-128}\) &emsp; \(\triangleright\) Zero-pad \(\boldsymbol{m}\) to \(n_b\) bits. \
6: &emsp;&emsp;\(\boldsymbol{r}_i := \mathsf{Enc}(\overline{\boldsymbol{k}}, \boldsymbol{m}; \lambda)\) \
7: &emsp;**end for** \
8: &emsp;**return** \(\boldsymbol{r} := \boldsymbol{r}_0 \Vert \boldsymbol{r}_1 \Vert \cdots \Vert \boldsymbol{r}_{c-1}[0, \ell - (c-1) \cdot n_b)\) \
9: **else** &emsp; \(\triangleright\) \(\lambda = 384\) \
10: &emsp;\(c := \lceil \frac{\ell}{384} \rceil\) \
11: &emsp;**for** \(i \in [0, c)\) **do** \
12: &emsp;&emsp;\(\boldsymbol{s} := \mathsf{IntToBits}(t+i; 8) \Vert 0^{\lambda-8}\) \
13: &emsp;&emsp;\(\boldsymbol{r}_i := \mathsf{TCCR}(\boldsymbol{k}, \boldsymbol{s}, \mathsf{iv})\) \
14: &emsp;**end for** \
15: &emsp;**return** \(\boldsymbol{r} := \boldsymbol{r}_0 \Vert \boldsymbol{r}_1 \Vert \cdots \Vert \boldsymbol{r}_{c-1}[0, \ell - (c-1) \cdot \lambda)\) \
16: **end if**

#### 4.9.10 Extendable-Output Function

The XOF algorithm is the common random-oracle interface used by all domain-separated hash calls. It is modeled as a random oracle in the security analysis. We provide two versions of this interface. The first one is the SM3-based “pseudoXOF” function provided by the contest, and the second one is a standardized Keccak-based instantiation. The concrete choice for each security parameter is given in Table 5.

**\(\mathsf{XOF}(\boldsymbol{x}; \ell)\)**

**Input:** \(\boldsymbol{x} \in \{0,1\}^*\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^{\ell}\) \
1: \(\boldsymbol{h} := \mathsf{PseudoXOF}(\boldsymbol{x}; \ell)\) or \(\boldsymbol{h} := \mathsf{Keccak}[2\lambda](\boldsymbol{x}; \ell)\) &emsp; \(\triangleright\) \(\mathsf{Keccak}[2\lambda](\cdot; \ell)\) denotes Keccak function with \(2\lambda\)-bit capacity and \(\ell\)-bit output. \
2: **return** \(\boldsymbol{h}\)

#### 4.9.11 Block-Cipher Interface

The Enc algorithm abstracts the concrete block cipher used by TCCR and PRG. It has \(n_b\)-bit block size and \(n_k\)-bit key size, and it is modeled as an ideal cipher in the security analysis. In the current implementation, the selected primitive depends on the target security parameter as specified in Table 6. Future standardized symmetric cryptographic algorithms with suitable key and block lengths could serve as direct drop-in replacements for the current choices.

**\(\mathsf{Enc}(\boldsymbol{k}, \boldsymbol{x}; \lambda)\)**

**Input:** \((\boldsymbol{k} \in \{0,1\}^{n_k}, \boldsymbol{x} \in \{0,1\}^{n_b})\) &emsp; \(\triangleright\) \(\lambda \in \{160, 256, 384, 512\}\) \
**Output:** \(\boldsymbol{c} \in \{0,1\}^{n_b}\) \
1: **if** \(\lambda = 160\) **then**

<!-- PDF page 52 -->

2: &emsp;**return** \(\boldsymbol{c} := \text{AES-192}(\boldsymbol{k}, \boldsymbol{x})\) \
3: **else if** \(\lambda = 256\) **then** \
4: &emsp;**return** \(\boldsymbol{c} := \text{AES-256}(\boldsymbol{k}, \boldsymbol{x})\) \
5: **else if** \(\lambda = 384\) **then** \
6: &emsp;**return** \(\boldsymbol{c} := \text{Rijndael-256}(\boldsymbol{k}, \boldsymbol{x})\) \
7: **else** &emsp; \(\triangleright\) \(\lambda = 512\) \
8: &emsp;**return** \(\boldsymbol{c} := \text{SHACAL-2}(\boldsymbol{k}, \boldsymbol{x})\) \
9: **end if**

## 5 Parameter Selection

### 5.1 Classical and Quantum Security Levels

The submission requirements of the NGCC competition [Ins25] define three mandatory security levels and one optional security level: 128-bit classical (80-bit quantum), 256-bit classical (128-bit quantum), 384-bit classical (192-bit quantum), and 512-bit classical (256-bit quantum) security levels. Accordingly, this document provides four parameter sets, i.e., ReSolveD-\(\alpha\)-160, ReSolveD-\(\alpha\)-256, ReSolveD-\(\alpha\)-384, and ReSolveD-\(\alpha\)-512, corresponding to the 80-bit, 128-bit, 192-bit, and 256-bit quantum security, respectively.

We consider the Grover algorithm with unlimited depth of quantum circuits to obtain a conservative security estimate. In this case, for the \(\lambda\)-bit quantum security level, one should use symmetric-key primitives with at least \(2\lambda\)-bit classical security. Similarly, we argue that the statistical security level of the proof systems should also be at least \(2\lambda\) bits, because we can imagine a trivial forgery strategy of enumerating the random coins until running into one that fails the check’s soundness. A \(2\lambda\)-bit soundness level guarantees that the density of such “bad” coins is upper-bounded by \(1/2^{2\lambda}\). Therefore, even with Grover’s search, the expected work of such a strategy is bounded by \(2^{\lambda}\), satisfying the \(\lambda\)-bit security requirement.

All required parameters satisfy the above pattern except the first one, which requires 128-bit classical security and 80-bit quantum security. Following the above argument, we conservatively target 160-bit classical security in the first parameter set, namely, ReSolveD-\(\alpha\)-160.

### 5.2 Selection of RSD Parameters

Following standard practice for symmetric cryptography, we interpret a target classical security parameter \(\lambda\) as requiring at least \(2^{\lambda}\) symmetric-key operations, and we estimate the cost of one symmetric-key operation over a \(\lambda\)-bit key as \(\lambda^{2.3}\). We view this estimate as conservative, as in the call for proposals of the NIST PQC project [NIS22] the circuit complexities of AES-128, AES-192, and AES-256 are estimated to be \(128^{2.14}\), \(192^{1.98}\), and \(256^{2.0}\), respectively. Accordingly, the underlying RSD instances are chosen so that the best-known classical attacks still exceed the required work factor after this overhead is taken into account.

To identify suitable RSD instances, we enumerate block sizes and noise weights within the ranges \(\ell_{\mathsf{bs}} \in [4, 128]\), \(w \in [50, 999]\). For each candidate, we choose the code dimension \(k\) in the hardness-maximizing regime identified by Carozza, Couteau, and Joux [CCJ23], namely

\[
\ell_{\mathsf{bs}}^{w} \le 2^{m-k} \le \binom{m}{w} .
\tag{7}
\]

Moreover, to facilitate provable security in the quantum random oracle model following the approach in [BBB<sup>+</sup>26], we additionally require the RSD-based one-way function to have a co-domain larger than its domain. In particular, we require that the number of regular noise

<!-- PDF page 53 -->

vectors does not exceed the number of syndromes, namely \(\ell_{\mathsf{bs}}^{w} \le 2^{m-k}\). By the constraint in Equation (7), this constraint is satisfied automatically.

We then evaluate the concrete bit security of the resulting \((m, k, w, \ell_{\mathsf{bs}})\) combinations, under the conservative estimation of the RSD attacks in Section 7.2. We retain only those parameters that can offer \((\lambda + 2.3 \cdot \log(\lambda))\)-bit security level. Among the candidates with sufficient security levels, we select parameters that minimize the effective witness length

\[
\ell_{\mathsf{vole}} = \ell_{\mathsf{wit}} + (d-1) \cdot \lambda,
\tag{8}
\]

where \(\ell_{\mathsf{wit}}\) is the length of the extended witness in the underlying zero-knowledge proof and \(d\) is the maximum degree of the proved constraints. This quantity is a primary driver of signature size in the VOLE-in-the-Head framework, because the final signature length grows essentially linearly with \(\ell_{\mathsf{vole}}\). Since in ReSolveD-\(\alpha\) we utilize the linear sketching-based method to prove the RSD problem, we only need to prove degree two constraints in QuickSilver, i.e., \(d = 2\). Following the witness length shrinking trick in [CCJ23], we have

\[
\ell_{\mathsf{wit}} = k \cdot \left(1 - \frac{1}{\ell_{\mathsf{bs}}}\right) .
\tag{9}
\]

Following the above method, we selected the RSD parameters for \(\lambda \in \{160, 256, 384, 512\}\), which corresponds to classical and statistical security levels \(\mathtt{bitsec}_c \in \{160, 256, 384, 512\}\) and quantum security levels \(\mathtt{bitsec}_q \in \{80, 128, 192, 256\}\).

In particular, we enumerate noise block sizes in the range 4 to 128 and noise weights in the range 50 to 999, and estimate their bit security with the conservative method in Section 7.2. Among the parameters that offer the targeted \(\lambda + 2.3\log(\lambda)\) bit security level, we choose those that minimize signature sizes. The RSD parameters of ReSolveD-\(\alpha\) is listed in Table 3. The concrete hardness estimation results is shown in Table 18.

**Table 3:** RSD parameters for ReSolveD-\(\alpha\)

| Parameter Set | Quantum Security \(\mathtt{bitsec}_q\) | Code Length \(m\) | Code Dimension \(k\) | Noise Weight \(w\) | Block Size \(\ell_{\mathsf{bs}}\) |
| --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160 | 80 | 1860 | 1056 | 310 | 6 |
| ReSolveD-\(\alpha\)-256 | 128 | 2988 | 1698 | 498 | 6 |
| ReSolveD-\(\alpha\)-384 | 192 | 4452 | 2532 | 742 | 6 |
| ReSolveD-\(\alpha\)-512 | 256 | 5940 | 3378 | 990 | 6 |

### 5.3 Selection Approach of VOLEitH Parameters

Once the RSD parameters are fixed, the remaining concrete efficiency trade-offs are determined by the VOLE-in-the-Head parameters, namely the repetition parameter \(\tau\), the proof-of-work parameter \(w_{\mathsf{grind}}\), and the BAVC opening-size threshold \(T_{\mathsf{open}}\). These parameters jointly determine the signature size and the expected signing time. A larger \(\tau\) means more VOLE instances with shallower per-instance GGM trees, which reduces the total number of BAVC leaves \(L\) and thus speeds up signing (since BAVC tree operations dominate the running time), but increases the signature size due to the additional \(\tau - 1\) correction vectors \(\boldsymbol{c}_i\). The proof-of-work parameter \(w_{\mathsf{grind}}\) reduces the effective challenge space from \(\lambda\) to \(\lambda - w_{\mathsf{grind}}\) bits, forcing the signer to perform roughly \(2^{w_{\mathsf{grind}}}\) extra hash iterations to find a valid \(\mathsf{chall}_3\); this reduces the BAVC tree size at the cost of increased signing work. \(T_{\mathsf{open}}\) controls the space–time trade-off within each parameter band: a smaller \(T_{\mathsf{open}}\) reduces the signature size but raises the probability that the BAVC opening exceeds the threshold, requiring the signer to retry.

<!-- PDF page 54 -->

Our selection methodology follows the structural patterns observed across the 12 FAEST and FAEST-EM parameter sets [BBB<sup>+</sup>26]. Analysis of these variants reveals that the GGM tree depth \(k_0 = \lceil (\lambda - w_{\mathsf{grind}})/\tau \rceil\) consistently falls into one of two bands: fast variants use \(k_0 \in \{7, 8\}\), while short variants use \(k_0 \in \{11, 12\}\). We therefore adopt the same bands and, for each of the four Next Generation Commercial Cryptography (NGCC) security levels (\(\lambda = 160, 256, 384, 512\)) [Ins25], enumerate all feasible \((\tau, w_{\mathsf{grind}}, T_{\mathsf{open}})\) triples within the corresponding \(k_0\) range. From the candidates, we select those minimizing the combined size–speed cost metric \(L \cdot (T_{\mathsf{open}} + 2\tau)\), where \(L\) reflects the signing time (proportional to the number of BAVC leaf commitments and tree PRG calls) and \(T_{\mathsf{open}} + 2\tau\) reflects the signature-size contribution of the BAVC component. The BAVC opening-size distribution, which determines the acceptance probability for a given \(T_{\mathsf{open}}\), is computed exactly using the divide-and-conquer dynamic programming method described in Section 5.4.

For the *fast* variant, we additionally require \(w_{\mathsf{grind}} \ge 8\) and \(2^{w_{\mathsf{grind}}} \le L/10\), ensuring that the proof-of-work grinding dominates the total signing attempts. We set \(T_{\mathsf{open}}\) generously such that the BAVC rejection probability is at most \(1/3\), so the expected number of attempts stays close to the grinding floor \(2^{w_{\mathsf{grind}}}\). For the *small* variant, we set \(T_{\mathsf{open}}\) more tightly, targeting an expected number of attempts in the range \([L/6, L/4]\), which yields a shorter signature at the cost of more retries during signing. The resulting parameters are shown in Table 4 of Section 5.5.

### 5.4 Failure Probability Analysis

As described in Section 5.3, the rejection sampling threshold \(T_{\mathsf{open}}\) directly affects both the signature size and the expected signing time. Choosing \(T_{\mathsf{open}}\) requires knowledge of the distribution of the BAVC opening size, i.e., the number of internal tree nodes that must be revealed when opening all-but-\(\tau\) leaves of a binary tree with \(L\) leaves.

In the ReSolveD-\(\alpha\) algorithm, the \(\tau\) small binary trees are mapped to a single large tree by interleaving their leaves: the \(j\)-th leaf of the large tree corresponds to the \(\lfloor j/\tau \rfloor\)-th leaf of the \((j \bmod \tau)\)-th small tree. This layout is convenient for implementation. However, this interleaved layout does not decompose cleanly into independent subproblems, making it difficult to compute the opening-size distribution analytically. To address this, we consider a broader random model in which the \(\tau\) punctured leaves are chosen uniformly at random from all \(L\) leaves. This model covers the interleaved layout as a special case, and crucially, it admits a recursive decomposition: the sampling problem on a tree with \(L\) leaves and \(\tau\) punctured leaves can be split into independent subproblems on the left and right subtrees.

The following algorithm exploits this recursive structure to compute the exact distribution of the opening size. Dynamic programming with memoization on \((L, \tau)\) avoids recomputation of subproblems.

**\(\mathsf{RandOneTreeSample}(L, \tau)\)**

**Input:** \(L, \tau\) &emsp; \(\triangleright\) Number of leaves and number of punctured leaves. \
**Output:** \(D\) &emsp; \(\triangleright\) Distribution of opening sizes. \
1: **if** \(\tau = 0\) **then** \
2: &emsp;**return** \(\{1 : 0\}\) \
3: **else if** \(L \le \tau\) **then** \
4: &emsp;**return** \(\{0 : 1\}\) \
5: **end if** \
6: \(D := \{\}\) &emsp; \(\triangleright\) Format: {opening size : probability}. \
7: \(L_L :=\) number of leaves in left subtree \
8: \(L_R :=\) number of leaves in right subtree \
9: **for** \(i \in [0, \tau]\) **do**

<!-- PDF page 55 -->

> **[Figure description]** Line plot titled "Opening-size distribution: exact DP vs interleaved MC, csp=160, tau=13, w_grind=6 (csp_grinded=154)". X axis: "Opening size (number of proof nodes)", tick labels 20, 40, 60, 80, 100, 120, 140, 160. Y axis: "Probability", tick labels 0.00, 0.02, 0.04, 0.06, 0.08. Legend: "Exact DP" (solid blue line with round markers) and "Interleaved MC (5,000 trials)" (dashed orange line with x markers). Both series start at about opening size 12 and end at about 154 (csp_grinded = 154), and are 0.00 up to about 115. Exact DP (blue) rises from about 120, has a single peak of about 0.093 at an opening size of about 145, and falls to about 0.00 at about 154. Interleaved MC (orange) rises from about 118, has a single peak of about 0.085 at an opening size of about 137 to 138, and falls to 0.00 at about 150. The orange curve lies to the left of the blue curve (smaller opening sizes), and its peak is lower than the blue peak. Values read off the plot are approximate.

**Figure 6:** An example of BAVC opening size with \(\lambda = 160\), \(w_{\mathsf{grind}} = 6\), \(\tau = 13\), illustrating that the random sampling model is a conservative one in terms of size estimation.

10: &emsp;\(D_L := \mathsf{RandOneTreeSample}(L_L, i)\) \
11: &emsp;\(D_R := \mathsf{RandOneTreeSample}(L_R, \tau - i)\) \
12: &emsp;\(D' := D_L * D_R\) &emsp; \(\triangleright\) Cartesian product of the two distributions. \
13: &emsp;\(D := D + \frac{\binom{L_L}{i} \cdot \binom{L_R}{\tau - i}}{\binom{L}{\tau}} \cdot D'\) &emsp; \(\triangleright\) Weighted sum. \
14: **end for** \
15: **return** \(D\)

Empirical validation confirms that the random sampling model used by RandOneTreeSample provides a conservative estimate of the opening size: it consistently yields slightly larger opening sizes than the actual interleaved layout, which leads to a lower rejection rate in practice and is therefore favorable for parameter selection. For example, in Figure 6, the opening size distribution of the random sampling model, which is exactly computed using the dynamic programming method, is juxtaposed with the distribution of the actual interleaving method, which is heuristically obtained using the Monte-Carlo method with 5,000 trials.

### 5.5 VOLE-in-the-Head Parameters

We follow the approach outlined in the previous subsections, and select two variants of parameters for each security level—a small variant and a fast variant. The rejection probability is estimated using the RandOneTreeSample algorithm as described in Section 5.4. The parameters, together with signature sizes, are listed in Table 4.

## 6 Performance Evaluation

We provide two implementations of ReSolveD-\(\alpha\) as part of our proposal. The first one is a reference implementation, which is written in standard ANSI C, targeting close adherence to the specification and maximum portability. The second one is an optimized C++ implementation for x86 platforms, using platform-specific instruction sets such as AES-NI, SHA-NI, AVX2, AVX-512, and VAES. The two implementations are functionally equivalent and provide the same API. We benchmark both implementations with two XOF backends: the NGCC SM3-based pseudoXOF backend specified in the `API_PKC.zip` package and a standard Keccak backend.

<!-- PDF page 56 -->

**Table 4:** VOLE-in-the-Head parameters for ReSolveD-\(\alpha\). \(\ell_{\mathsf{vole}}\), \(\tau\), \(w_{\mathsf{grind}}\), and \(T_{\mathsf{open}}\) denote the VOLE commitment length, the number of VOLE instances, the proof-of-work level, and the threshold for the number of opened BAVC nodes, respectively. \(\vert\mathsf{pk}\vert\), \(\vert\mathsf{sk}\vert\), and \(\vert\sigma\vert\) denote the sizes of public key, secret key, and signature, respectively.

| Parameter set | VOLEitH Parameters / \(\ell_{\mathsf{vole}}\) | VOLEitH Parameters / \(\tau\) | VOLEitH Parameters / \(w_{\mathsf{grind}}\) | VOLEitH Parameters / \(T_{\mathsf{open}}\) | Sizes (Bytes) / \(\vert\mathsf{pk}\vert\) | Sizes (Bytes) / \(\vert\mathsf{sk}\vert\) | Sizes (Bytes) / \(\vert\sigma\vert\) | Sizes (Bytes) / \(\vert\mathsf{pk}\vert + \vert\sigma\vert\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160s | 1056 | 14 | 6 | 129 | 121 | 40 | 5307 | 5428 |
| ReSolveD-\(\alpha\)-160f | 1056 | 21 | 8 | 139 | 121 | 40 | 6851 | 6972 |
| ReSolveD-\(\alpha\)-256s | 1687 | 22 | 12 | 224 | 194 | 64 | 13973 | 14167 |
| ReSolveD-\(\alpha\)-256f | 1687 | 35 | 8 | 223 | 194 | 64 | 17932 | 18126 |
| ReSolveD-\(\alpha\)-384s | 2510 | 34 | 10 | 332 | 288 | 96 | 31575 | 31863 |
| ReSolveD-\(\alpha\)-384f | 2510 | 53 | 9 | 336 | 288 | 96 | 40469 | 40757 |
| ReSolveD-\(\alpha\)-512s | 3343 | 46 | 6 | 439 | 385 | 128 | 56239 | 56624 |
| ReSolveD-\(\alpha\)-512f | 3343 | 72 | 8 | 447 | 385 | 128 | 72611 | 72996 |

### 6.1 Instantiations of Standard Symmetric-key Primitives

Except for RSD, the ReSolveD-\(\alpha\) signature scheme depends on the standard symmetric-key primitives: *block ciphers* for PRG and TCCR, and *cryptographic hash functions* for Fiat-Shamir and sampling public randomness. Below, we show how to instantiate these symmetric-key primitives with AES [Nat01], SHACAL-2 [KKL<sup>+</sup>05] and Keccak [ND15] whose security has been extensively studied over a long period of time. In the future, we are able to replace these symmetric-key primitives with future standardized primitives.

**Cryptographic hash functions.** The NGCC competition provides an SM3-based pseudoXOF function (in the `API_PKC.zip` package) for the evaluation of the submitted algorithms’ correctness and functionality. To comply with this evaluation framework, we include a version of ReSolveD-\(\alpha\) that uses pseudoXOF as its underlying XOF. For a standardized alternative, we also offer a version that employs Keccak, which is the winner of the NIST SHA-3 cryptographic hash competition [ND15] and has withstood extensive public scrutiny, providing high confidence in its security. In this version, for a given security parameter \(\lambda\), we instantiate the XOF as Keccak[\(2\lambda\)] with a capacity of \(2\lambda\) bits, offering \(\lambda\)-bit collision resistant, which is indeed a SHAKE variant. The XOF choices for each parameter set are summarized in Table 5.

**Table 5:** XOF used in each parameter set

| Parameter Set | Quantum security | pseudoXOF backend | Keccak backend | Reference |
| --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160 | 80 | pseudoXOF | Keccak[320] | [ND15] |
| ReSolveD-\(\alpha\)-256 | 128 | pseudoXOF | Keccak[512] | [ND15] |
| ReSolveD-\(\alpha\)-384 | 192 | pseudoXOF | Keccak[768] | [ND15] |
| ReSolveD-\(\alpha\)-512 | 256 | pseudoXOF | Keccak[1024] | [ND15] |

**Symmetric-key primitives from block ciphers.** Aside from random oracles, we utilize the following standardized primitives in various components of ReSolveD-\(\alpha\):

- The TCCR algorithm requires a suitable block cipher modeled as an ideal cipher;
- The LeafHash algorithm in BAVC.Commit and BAVC.Verify invokes a PRG;
- The VOLE.ConvertToVOLE algorithm utilizes a PRG;

<!-- PDF page 57 -->

- The RSD.SampleNoise algorithm utilizes a PRG to sample an RSD noise.

We use the standardized block ciphers to instantiate the above components, with the concrete choice depending on the target security level. The general principles are that:

- For the TCCR construction in Section 2.3, the combined key length and block length \(n_k + n_b\) should be no less than \(\lambda + 128\), where \(\lambda\) is the security parameter;
- To instantiate PRG with a block cipher in the counter mode, we require \(n_k \ge \lambda\).

The design choices are summarized in Table 6. For the 160-bit and 256-bit parameter sets, we use AES-192 and AES-256, with 192/256-bit key and 128-bit block, to instantiate both TCCR and PRG. For the 384-bit parameter set, we use Rijndael-256 with 256-bit key and 256-bit block to construct a TCCR hash function following the approach outlined in Section 2.3, and then use this TCCR construction to build the PRG. For the 512-bit parameter set, we use SHACAL-2 with 512-bit key and 256-bit block to instantiate the TCCR hash function, and use its counter mode to realize the PRG.

**Table 6:** Symmetric-key primitives based on block ciphers for each parameter set

| Parameter Set | Quantum security | TCCR Hash | PRG | Reference |
| --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160 | 80 | AES-192 | AES-192 | [Nat01] |
| ReSolveD-\(\alpha\)-256 | 128 | AES-256 | AES-256 | [Nat01] |
| ReSolveD-\(\alpha\)-384 | 192 | Rijndael-256 | Rijndael-256-based TCCR | [DR00] |
| ReSolveD-\(\alpha\)-512 | 256 | SHACAL-2 | SHACAL-2 | [KKL<sup>+</sup>05] |

The block ciphers AES-128, AES-192, and AES-256 are the Rijndael variants selected by NIST as the Advanced Encryption Standard (AES) [Nat01]. The Rijndael-256 is now promoted as an officially recognized new standard variant by NIST [Nat24]. Modern processors provide dedicated instruction sets such as `AES-NI`, which offer substantial acceleration for AES or Rijndael computations. SHACAL-2 reuses the compression function of SHA-256 standard [Nat15]. It was chosen as a standard block cipher by the NESSIE project [Eur03] in 2003 and remains secure for more than 20 years. Moreover, the evaluation of SHACAL-2 can be accelerated using the `SHA-NI` instruction set.

### 6.2 Implementation Platform

We tested both implementations on a laptop computer equipped with an AMD Ryzen 9 9955HX3D CPU (16 cores, 32 threads, x86\_64) and 30 GiB memory. The CPU clock frequency ranges from 1.22 GHz to 5.46 GHz. The compiler is GCC 15.2.0 and the operating system is Ubuntu 26.04 LTS, Linux 7.0.0-15-generic. Table 7 summarizes the implementation platforms used for benchmarking.

**Table 7:** Benchmark platforms for the reference and optimized implementations.

| **Item** | **Reference implementation** | **Optimized implementation** |
| --- | --- | --- |
| Language | `ANSI C` | `C++` |
| Instruction set | `Portable C` only | `AES-NI`, `AVX2`, `SHA-NI`, `AVX-512`, `VAES`, `VPCLMULQDQ` |
| Cryptographic library | `XKCP` for Keccak | `XKCP` for Keccak |

<!-- PDF page 58 -->

### 6.3 Software Performance

Tables 8 to 11 report the wall-clock time as well as cycle counts for key generation, signing, and verification across all parameter sets. Each entry is the mean over 100 trials. For the optimized AVX tables, cycle counts are the median of 100 cycle-counter samples after 10 warm-up invocations. We report separate tables for each combination of implementation and XOF backend. In all tables, time is reported in ms and cycle counts are reported as processor cycles, with commas used as thousands separators.

**Table 8:** Benchmarks for the reference implementation using the NGCC pseudoXOF backend.

| Parameter set | KeyGen / ms | KeyGen / cycles | Sign / ms | Sign / cycles | Verify / ms | Verify / cycles |
| --- | --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160s | 1.588 | 3,963,209 | 133.459 | 333,017,046 | 127.867 | 319,063,191 |
| ReSolveD-\(\alpha\)-160f | 1.600 | 3,994,012 | 24.771 | 61,811,652 | 21.872 | 54,576,924 |
| ReSolveD-\(\alpha\)-256s | 4.010 | 10,006,987 | 358.171 | 893,732,579 | 343.452 | 857,004,888 |
| ReSolveD-\(\alpha\)-256f | 4.046 | 10,096,658 | 50.152 | 125,142,311 | 44.173 | 110,225,498 |
| ReSolveD-\(\alpha\)-384s | 9.308 | 23,226,718 | 977.054 | 2,438,010,082 | 923.580 | 2,304,577,976 |
| ReSolveD-\(\alpha\)-384f | 9.527 | 23,773,328 | 137.443 | 342,957,045 | 121.954 | 304,308,796 |
| ReSolveD-\(\alpha\)-512s | 23.710 | 59,163,496 | 659.060 | 1,644,528,999 | 568.416 | 1,418,349,272 |
| ReSolveD-\(\alpha\)-512f | 24.084 | 60,096,685 | 140.210 | 349,861,554 | 110.093 | 274,711,947 |

**Table 9:** Benchmarks for the reference implementation using the Keccak backend.

| Parameter set | KeyGen / ms | KeyGen / cycles | Sign / ms | Sign / cycles | Verify / ms | Verify / cycles |
| --- | --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160s | 0.814 | 2,032,308 | 123.602 | 308,420,439 | 120.478 | 300,623,412 |
| ReSolveD-\(\alpha\)-160f | 0.947 | 2,363,586 | 22.670 | 56,569,314 | 20.376 | 50,845,244 |
| ReSolveD-\(\alpha\)-256s | 1.992 | 4,971,751 | 328.132 | 818,777,851 | 322.292 | 804,204,490 |
| ReSolveD-\(\alpha\)-256f | 2.016 | 5,030,334 | 43.785 | 109,255,154 | 39.950 | 99,687,140 |
| ReSolveD-\(\alpha\)-384s | 5.075 | 12,664,333 | 870.154 | 2,171,264,265 | 858.382 | 2,141,891,088 |
| ReSolveD-\(\alpha\)-384f | 5.070 | 12,651,140 | 119.243 | 297,542,672 | 110.232 | 275,058,955 |
| ReSolveD-\(\alpha\)-512s | 8.295 | 20,699,043 | 422.351 | 1,053,878,445 | 403.273 | 1,006,273,612 |
| ReSolveD-\(\alpha\)-512f | 8.293 | 20,695,033 | 90.675 | 226,258,413 | 77.573 | 193,565,584 |

### 6.4 Comparison

We first compare the performance of ReSolveD-\(\alpha\) with a state-of-the-art RSD-based post-quantum digital signature scheme SDitH [ABB<sup>+</sup>26], which has proceeded into the third round of the NIST PQC competition for additional signatures [NIS22]. As discussed in Sections 1.1 and 7, during selecting RSD parameters, we assumed a linear-time approximate collision search algorithm, which greatly accelerated RSD attack algorithms. Nevertheless, existing approximate collision search algorithms are strictly super-linear [MO15, ES24]. This renders the selected RSD parameters in ReSolveD-\(\alpha\) particularly conservative with respect to security margins. Therefore, we also evaluate the overhead with the *recommended* conservative parameters, by comparing ReSolveD-\(\alpha\) with a variant of ReSolveD-\(\alpha\) (called ReSolveD-\(\alpha'\)), where ReSolveD-\(\alpha'\) is the same as ReSolveD-\(\alpha\) except for adopting an *alternative* set of somewhat more aggressive parameters that are estimated via the best-known RSD attacks (ignoring the linear-time approximate collision search attacks).

<!-- PDF page 59 -->

**Table 10:** Benchmarks for the optimized AVX implementation using the NGCC pseudoXOF backend.

| Parameter set | KeyGen / ms | KeyGen / cycles | Sign / ms | Sign / cycles | Verify / ms | Verify / cycles |
| --- | --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160s | 0.922 | 2,301,300 | 13.488 | 33,532,362 | 10.646 | 26,499,312 |
| ReSolveD-\(\alpha\)-160f | 0.921 | 2,301,462 | 1.712 | 4,186,050 | 1.440 | 3,599,587 |
| ReSolveD-\(\alpha\)-256s | 2.395 | 5,985,275 | 37.558 | 83,875,600 | 27.370 | 68,300,150 |
| ReSolveD-\(\alpha\)-256f | 2.400 | 5,988,350 | 3.550 | 8,680,762 | 3.159 | 7,895,962 |
| ReSolveD-\(\alpha\)-384s | 5.435 | 13,503,650 | 134.735 | 299,571,875 | 95.539 | 237,810,587 |
| ReSolveD-\(\alpha\)-384f | 5.424 | 13,525,912 | 14.322 | 33,839,787 | 11.776 | 29,365,562 |
| ReSolveD-\(\alpha\)-512s | 18.201 | 44,799,762 | 290.054 | 714,007,712 | 234.144 | 583,250,600 |
| ReSolveD-\(\alpha\)-512f | 17.974 | 44,794,937 | 28.939 | 70,727,225 | 26.761 | 66,863,762 |

**Table 11:** Benchmarks for the optimized AVX implementation using the Keccak backend.

| Parameter set | KeyGen / ms | KeyGen / cycles | Sign / ms | Sign / cycles | Verify / ms | Verify / cycles |
| --- | --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-160s | 0.213 | 530,787 | 2.772 | 6,542,162 | 2.318 | 5,778,512 |
| ReSolveD-\(\alpha\)-160f | 0.213 | 529,550 | 0.482 | 1,178,187 | 0.372 | 917,237 |
| ReSolveD-\(\alpha\)-256s | 0.574 | 1,432,400 | 5.126 | 12,152,362 | 4.446 | 11,095,425 |
| ReSolveD-\(\alpha\)-256f | 0.574 | 1,432,362 | 0.742 | 1,843,525 | 0.587 | 1,461,162 |
| ReSolveD-\(\alpha\)-384s | 1.697 | 4,160,262 | 21.867 | 53,723,987 | 20.604 | 51,265,962 |
| ReSolveD-\(\alpha\)-384f | 1.665 | 4,153,012 | 3.438 | 8,534,750 | 3.031 | 7,591,400 |
| ReSolveD-\(\alpha\)-512s | 3.958 | 9,884,300 | 56.414 | 139,763,400 | 55.464 | 134,346,762 |
| ReSolveD-\(\alpha\)-512f | 3.961 | 9,889,825 | 7.455 | 18,568,062 | 6.826 | 17,001,450 |

#### 6.4.1 Comparison with SDitH

We compare the 256-bit security instances of ReSolveD-\(\alpha\) with the SDitH instance at NIST level 5 security, as it is the only matching security level among the parameter sets for both schemes. We benchmarked the optimized implementation from the submission package of SDitH on the same testing platform as described in Section 6.2. For ReSolveD-\(\alpha\), we use the optimized AVX implementation with Keccak backend from Table 11. The results are listed in Table 12.

**Table 12:** Performance comparison between ReSolveD-\(\alpha\) and SDitH.

| **Scheme** | **Running time (\(ms\))** / Signing | **Running time (\(ms\))** / Verification | **Communication (Bytes)** / Public key | **Communication (Bytes)** / Signature |
| --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha\)-256s | 5.126 | 4.446 | 194 | 13,973 |
| ReSolveD-\(\alpha\)-256f | 0.742 | 0.587 | 194 | 17,932 |
| SDitH-cat5-short | 38.11 | 36.16 | 132 | 14,121 |
| SDitH-cat5-fast | 6.973 | 6.410 | 132 | 17,540 |

<!-- PDF page 60 -->

#### 6.4.2 Comparison with A Variant of ReSolveD-\(\alpha\)

**The variant of ReSolveD-\(\alpha\) under an alternative set of RSD parameters.** We select a set of RSD parameters with bit security evaluated using the best-known RSD attacks without the linear-time approximate collision search attacks (where the underlying heuristic assumption does not hold for now). To be consistent with our previous parameter selection process, for a security parameter of \(\lambda\) bits (targeting \(\lambda\)-bit classical security), we also choose a target \((\lambda + 2.3 \cdot \log(\lambda))\) bit RSD security level. To the best of our knowledge, the LPN estimator [YYW<sup>+</sup>25] and RSD estimator [ES24] already covers existing RSD attacks, including the linearization and ISD-type attack in [CCJ23], so we only use these two estimators to derive bit security values.

**Table 13:** The alternative set of RSD parameters for ReSolveD-\(\alpha'\)

| Parameter Set | Quantum Security \(\mathtt{bitsec}_q\) | Code Length \(m\) | Code Dimension \(k\) | Noise Weight \(w\) | Block Size \(\ell_{\mathsf{bs}}\) |
| --- | --- | --- | --- | --- | --- |
| ReSolveD-\(\alpha'\)-160 | 80 | 1460 | 780 | 292 | 5 |
| ReSolveD-\(\alpha'\)-256 | 128 | 2320 | 1240 | 464 | 5 |
| ReSolveD-\(\alpha'\)-384 | 192 | 3455 | 1850 | 691 | 5 |
| ReSolveD-\(\alpha'\)-512 | 256 | 4560 | 2440 | 912 | 5 |

We follow the same approach as in Section 5.1 to minimize \(\ell_{\mathsf{wit}} = k \cdot (1 - \frac{1}{\ell_{\mathsf{bs}}})\) among parameters satisfying the target security level. The selected parameters are listed in Table 13. We stress that this set of parameters only serve as a comparison object showing the performance potential if a more accurate RSD security model (without considering the non-existing linear-time approximate collision algorithm) were to be adopted. The parameters in Table 3 remains the recommended parameters. The complexity estimate of existing RSD attacks on the new parameters are listed in Tables 14 and 15.

**Table 14:** Complete results returned by the RSD estimator [ES24] for the alternative RSD parameters in Table 13.

| Algorithm | ReSolveD-\(\alpha'\)-160 | ReSolveD-\(\alpha'\)-256 | ReSolveD-\(\alpha'\)-384 | ReSolveD-\(\alpha'\)-512 |
| --- | --- | --- | --- | --- |
| RegularISDPerm | 201.7 | 304.9 | 441.5 | 572.2 |
| RegularISDEnum | 180.9 | 281.1 | 414.1 | 541.7 |
| RegularISDRep | 178.8 | 276.0 | 406.2 | 533.3 |
| CCJ-Enum | 211.6 | 330.1 | 487.3 | 638.6 |
| CCJ-Lin | 222.2 | 332.5 | 478.3 | 617.7 |
| SDAttack | 387.6 | 611.0 | 909.5 | 1197.5 |

Under the same VOLEitH parameters, we instantiated ReSolveD-\(\alpha\) using the alternative set of RSD parameters in Table 13; we denote this alternative parameterization by ReSolveD-\(\alpha'\). In Table 16 and Table 17, we demonstrate its communication and computation compared to ReSolveD-\(\alpha\), respectively. The percentage shown next to each ReSolveD-\(\alpha'\) entry is the relative *reduction* compared to the corresponding ReSolveD-\(\alpha\) entry.

### 6.5 Discussion

The performance bottlenecks of ReSolveD-\(\alpha\) can be read off directly from the pseudocode in Sections 4.2, 4.4 and 4.9. The dominant costs are not isolated expensive primitives, but rather a few symmetric-key functions that are executed a very large number of times.

**Key generation.** The main extra cost of ReSolveD-\(\alpha\) compared with FAEST appears already in ReSolveD-\(\alpha\).KeyGen. The routine RSD.SampleMatrix expands \(\mathsf{seed}_{\mathsf{pk}}\) mininto the full systematic

<!-- PDF page 61 -->

**Table 15:** Complete results returned by the current LPN estimator [YYW<sup>+</sup>25] for the alternative RSD parameters in Table 13.

| Algorithm | \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}160\) | \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}256\) | \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}384\) | \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}512\) |
| --- | --- | --- | --- | --- |
| Gauss | 302.2 | 467.9 | 688.1 | 898.9 |
| SD | 696.0 | 1102.0 | 1643.9 | 2162.9 |
| SD2 | 209.6 | 345.3 | 523.7 | 698.9 |
| SDISD | 285.9 | 448.2 | 664.6 | 872.0 |
| BJMM | 284.8 | 445.8 | 661.4 | 867.7 |
| ISD | 209.6 | 345.3 | 523.7 | 698.9 |
| HYB | 183.7 | 285.0 | 420.3 | 550.6 |
| PER | 201.7 | 304.9 | 441.5 | 572.2 |
| ENU | 180.9 | 281.1 | 414.1 | 541.7 |
| REP | 180.2 | 280.3 | 413.5 | 541.6 |
| AGB2 | 230.3 | 336.9 | 477.4 | 612.1 |

matrix part \(\boldsymbol{H}_B \in \mathbb{F}_2^{(m-k)\times k}\) via MatHash, i.e., one long XOF call producing \((m-k)k\) bits. This is substantially heavier than FAEST's key generation, where the public key is obtained from a small number of forward AES evaluations.

**BAVC tree generation and leaf processing.** The first major hotspot is BAVC.Commit. The loops over \(\mathsf{id} \in [1, L/2)\) and \(\mathsf{id} \in [L/2, L)\) evaluate TCCR for essentially every internal tree node, while the loop over \(\mathsf{id} \in [L, 2L)\) calls LeafHash for every leaf. Since LeafHash itself expands each leaf by \(\mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, 0^8; 2\lambda)\), the total cost scales with the whole interleaved BAVC forest size as reflected by \(L\). A higher \(\tau\) value results in a smaller \(L\) value. This is the most computation-heavy part of signing, and it is also mirrored during verification in BAVC.Verify, where all opened internal nodes are expanded again and the remaining leaves are recomputed.

**VOLE expansion.** The second hotspot is VOLE.ConvertToVOLE. In VOLE.Commit, this conversion is executed once for every \(\alpha \in [0, \tau)\), and each call first expands all seeds with \(\mathsf{PRG}(\mathsf{seed}_i, \mathsf{iv}, \cdot; \ell_{\mathsf{vole}})\) before performing the XOR folding that derives \((\boldsymbol{u}, \boldsymbol{V})\). Thus the cost is driven by repeated seed expansion over all leaves of all VOLE instances. For the 160/256/512-bit parameter sets, this directly translates into a large number of block-cipher invocations in counter mode; for the 384-bit set, the same step is implemented through repeated TCCR calls.

**Fiat-Shamir hashing, rejection sampling, and proof-of-work.** The top-level signing algorithm computes MsgHash, CoinHash, \(\mathsf{FSHash}_1\), and \(\mathsf{FSHash}_2\) once, but the real hashing bottleneck is the while-loop that repeatedly computes \(\mathsf{FSHash}_3(\mathsf{chall}_2, \tilde{a}_1, \tilde{a}_0, \mathsf{ctr})\) until both the proof-of-work condition and the opening-size condition are met. This loop combines proof-of-work with rejection sampling, so the cost grows with the expected number of signing attempts. Consequently, the wall-clock signing time is much more sensitive to \((\tau, w_{\mathsf{grind}}, T_{\mathsf{open}})\) than the verification time.

**Benefit of instruction-set acceleration.** The optimized implementation should benefit most from accelerating exactly the symmetric-key primitives above. AES-NI directly speeds up both the counter-mode PRG and the block-cipher calls inside TCCR at the 160, 256, and 384 security levels, as they use ciphers in the Rijndael family. This affects tree expansion, leaf-node commitments, and VOLE seed expansion simultaneously, so one low-level optimization improves several top-level algorithms at once. For the 512-bit security level, since we use the SHA256-based SHACAL-2 cipher, the SHA-NI instructions can be used for acceleration.

<!-- PDF page 62 -->

**Table 16:** VOLE-in-the-Head parameters and sizes for \(\mathsf{ReSolveD}\text{-}\alpha\) with the recommended and alternative RSD parameters. Compared to \(\mathsf{ReSolveD}\text{-}\alpha\), the improvement ratio of \(\mathsf{ReSolveD}\text{-}\alpha'\) is shown in parentheses.

| Parameter Set | VOLEitH Parameters / \(\ell_{\mathsf{vole}}\) | VOLEitH Parameters / \(\tau\) | VOLEitH Parameters / \(w_{\mathsf{grind}}\) | VOLEitH Parameters / \(T_{\mathsf{open}}\) | Sizes (Bytes) / \(\lvert\mathsf{pk}\rvert\) | Sizes (Bytes) / \(\lvert\mathsf{sk}\rvert\) | Sizes (Bytes) / \(\lvert\sigma\rvert\) | Sizes (Bytes) / \(\lvert\mathsf{pk}\rvert + \lvert\sigma\rvert\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160s\) | 1056 | 14 | 6 | 129 | 121 | 40 | 5307 | 5428 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160f\) | 1056 | 21 | 8 | 139 | 121 | 40 | 6851 | 6972 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256s\) | 1687 | 22 | 12 | 224 | 194 | 64 | 13973 | 14167 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256f\) | 1687 | 35 | 8 | 223 | 194 | 64 | 17932 | 18126 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384s\) | 2510 | 34 | 10 | 332 | 288 | 96 | 31575 | 31863 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384f\) | 2510 | 53 | 9 | 336 | 288 | 96 | 40469 | 40757 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512s\) | 3343 | 46 | 6 | 439 | 385 | 128 | 56239 | 56624 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512f\) | 3343 | 72 | 8 | 447 | 385 | 128 | 72611 | 72996 |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}160s\) | 800 (24%) | 14 | 6 | 129 | 105 (13%) | 40 | 4859 (8%) | 4964 (8%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}160f\) | 800 (24%) | 21 | 8 | 139 | 105 (13%) | 40 | 6179 (10%) | 6284 (10%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}256s\) | 1264 (25%) | 22 | 12 | 224 | 167 (14%) | 64 | 12807 (8%) | 12974 (8%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}256f\) | 1264 (25%) | 35 | 8 | 223 | 167 (14%) | 64 | 16077 (10%) | 16244 (10%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}384s\) | 1880 (25%) | 34 | 10 | 332 | 249 (14%) | 96 | 28889 (9%) | 29138 (9%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}384f\) | 1880 (25%) | 53 | 9 | 336 | 249 (14%) | 96 | 36282 (10%) | 36531 (10%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}512s\) | 2480 (26%) | 46 | 6 | 439 | 329 (15%) | 128 | 51271 (9%) | 51600 (9%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}512f\) | 2480 (26%) | 72 | 8 | 447 | 329 (15%) | 128 | 64835 (11%) | 65164 (11%) |

## 7 Concrete Security Analysis

We analyze the security of ReSolveD-\(\alpha\) with respect to known attacks in Section 7.1. In Section 7.2, we give a detailed analysis of the concrete security of the RSD one-way function. The cryptographic primitives used in ReSolveD-\(\alpha\) are the one-way function (OWF) based on the Regular Syndrome Decoding problem, the block-cipher-based PRG and TCCR, and the hash functions (XOF) instantiated as random oracles. The symmetric primitives used in ReSolveD-\(\alpha\) are instantiated from well-studied block ciphers and standardized hash-function interfaces; their concrete security is discussed in Section 7.3. In our security proof, we model the hash functions as random oracles. This is a standard practice in security analysis of cryptography.

### 7.1 Known Attacks

#### 7.1.1 Brute-Force the Public Key

The simplest attack strategy is to recover the signing key by inverting the OWF output contained in the public key. In ReSolveD-\(\alpha\), this is exactly the search version of the RSD problem: given \((\boldsymbol{H}, \boldsymbol{y})\), recover a regular noise vector \(\boldsymbol{e}\) such that \(\boldsymbol{H} \cdot \boldsymbol{e} = \boldsymbol{y}\). This attack is therefore captured by the concrete RSD analysis in Section 7.2.

#### 7.1.2 Brute-Force the TCCR Tree Generation

Another way to try to recover the signing key is to attack the TCCR construction used in BAVC.Commit and BAVC.Verify to generate the correlated GGM tree. This is the analogue of the PRG attack discussed in FAEST, except that our tree expansion in BAVC.Commit is driven by a tweakable circular-correlation-robust hash rather than a length-doubling PRG. At each internal node of the tree, a signature reveals all-but-one of the relevant descendants along the

<!-- PDF page 63 -->

**Table 17:** Benchmarks for the optimized AVX implementation using the Keccak backend with the recommended and alternative RSD parameters. Compared to \(\mathsf{ReSolveD}\text{-}\alpha\), the improvement ratio of \(\mathsf{ReSolveD}\text{-}\alpha'\) is shown in parentheses.

| Parameter set | KeyGen / ms | KeyGen / cycles | Sign / ms | Sign / cycles | Verify / ms | Verify / cycles |
| --- | --- | --- | --- | --- | --- | --- |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160s\) | 0.213 | 530,787 | 2.772 | 6,542,162 | 2.318 | 5,778,512 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160f\) | 0.213 | 529,550 | 0.482 | 1,178,187 | 0.372 | 917,237 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256s\) | 0.574 | 1,432,400 | 5.126 | 12,152,362 | 4.446 | 11,095,425 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256f\) | 0.574 | 1,432,362 | 0.742 | 1,843,525 | 0.587 | 1,461,162 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384s\) | 1.697 | 4,160,262 | 21.867 | 53,723,987 | 20.604 | 51,265,962 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384f\) | 1.665 | 4,153,012 | 3.438 | 8,534,750 | 3.031 | 7,591,400 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512s\) | 3.958 | 9,884,300 | 56.414 | 139,763,400 | 55.464 | 134,346,762 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512f\) | 3.961 | 9,889,825 | 7.455 | 18,568,062 | 6.826 | 17,001,450 |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}160s\) | 0.142 (33%) | 357,100 (33%) | 2.567 (7%) | 6,014,500 (8%) | 2.141 (8%) | 5,323,737 (8%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}160f\) | 0.143 (33%) | 358,337 (32%) | 0.388 (20%) | 965,075 (18%) | 0.341 (8%) | 831,162 (9%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}256s\) | 0.324 (44%) | 814,250 (43%) | 4.843 (6%) | 11,342,950 (7%) | 4.158 (7%) | 10,371,337 (7%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}256f\) | 0.325 (43%) | 811,312 (43%) | 0.581 (22%) | 1,438,300 (22%) | 0.505 (14%) | 1,262,162 (14%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}384s\) | 1.025 (40%) | 2,566,362 (38%) | 18.930 (13%) | 45,778,862 (15%) | 17.745 (14%) | 44,014,475 (14%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}384f\) | 1.026 (38%) | 2,568,025 (38%) | 2.762 (20%) | 6,828,200 (20%) | 2.469 (19%) | 6,186,800 (19%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}512s\) | 2.296 (42%) | 5,728,400 (42%) | 49.801 (12%) | 122,824,762 (12%) | 47.243 (15%) | 117,742,262 (12%) |
| \(\mathsf{ReSolveD}\text{-}\alpha'\text{-}512f\) | 2.289 (42%) | 5,722,750 (42%) | 6.156 (17%) | 15,062,025 (19%) | 5.752 (16%) | 14,556,162 (14%) |

opened paths. An attacker may therefore try to guess the hidden node value and test the guess by evaluating TCCR and checking consistency with the revealed tree structure. This is a multi-target attack surface, because many tree nodes across one or more signatures are expanded under the same construction. However, the relevant security notion here is precisely the multi-target TCCR security of the block-cipher-based construction. Since the per-signature salt \(\mathsf{iv}\) is chosen uniformly at random and independently for every signature, and the tree computations are domain-separated by their explicit inputs (including \(\mathtt{const}_0\), \(\mathtt{const}_1\) in the lower half of the tree), we are not aware of any attack that performs better than attacking a single target of the underlying block-cipher-based TCCR primitive.

Moreover, the proof in Section 8.4.2 guarantees information-theoretic security in the ideal cipher model. Therefore, the advantage of any attack against TCCR translates to a distinguishing attack against the underlying block cipher.

#### 7.1.3 Brute-Force the PRG

The PRG in ReSolveD-\(\alpha\) is used in LeafHash, in VOLE.ConvertToVOLE, and in RSD.SampleNoise. The first two uses are most relevant to signature forgery. In LeafHash, a hidden leaf seed can be tested by expanding it to a candidate commitment. In VOLE.ConvertToVOLE, all-but-one seeds are known after opening, so an attacker may try to guess the missing seed and verify the resulting VOLE correlation. This is similar in spirit to the corresponding FAEST attack on the PRG used in leaf commitments and VOLE conversion. Nevertheless, the calls are separated by the random per-signature \(\mathsf{iv}\) and by distinct counter values, so we are not aware of any effective multi-target attack that combines these invocations in a way that is meaningfully better than attacking a single target of the underlying block-cipher-based PRG.

**Given multiple signatures.** Suppose the attacker is given up to \(Q_{\mathsf{sig}}\) signatures. Each signature uses an independent random \(\mathsf{iv} \in \{0, 1\}^{120}\), so IV collisions are expected to remain negligible as long as \(Q_{\mathsf{sig}} \ll 2^{60}\). If the IVs are unique, then both the TCCR-based tree generation and the PRG-based expansions are independent across signatures, and the best known attacks reduce to the corresponding single-signature attacks described above. Even if

<!-- PDF page 64 -->

a small number of IV collisions were to occur accidentally, they are not under the control of the attacker and do not appear to create a practical attack vector that competes with directly attacking the RSD public key.

#### 7.1.4 Attack Soundness of the ZK Protocol

Instead of recovering the signing key, an attacker may attempt to forge a signature by violating the soundness of the underlying VOLE-in-the-Head proof system. This possibility is covered by the EUF-KO security proof in Theorem 8.4. As in FAEST, the concrete meaning of this bound is that an attacker must either break the random-oracle layer, violate the binding and hiding guarantees of the commitment layer, or produce a false witness that passes the QuickSilver checks. We are not aware of any attack strategy on these components that is more effective than exhaustive search against the underlying primitives.

#### 7.1.5 Multi-User Attacks

We also consider the setting where the attacker is given many public keys and signatures under independently generated keys. Since each public key uses an independently sampled RSD instance, there is no obvious way to aggregate users into a single multi-target inversion attack on the OWF. Moreover, the fresh per-signature IV randomizes the TCCR and PRG instances used inside the commitment and VOLE layers, so the auxiliary symmetric-key computations are also isolated across users. Finally, key-substitution attacks [MS04] are prevented because the public key is hashed together with the message in MsgHash, so each signature is bound to its originating public key.

### 7.2 Concrete Security of the RSD Problem

We provide the concrete security analysis of the RSD problem. Our parameter selection is based on the latest publicly available cryptanalysis results [CCJ23, ES24, LWYY24]. Below we review the different attack algorithms and their complexities.

**Linearization attack (Lin).** The linearization attack was first proposed by Saarinen [Saa07]. The basic idea is to exploit the regularity of the noise to reduce the number of columns in the parity-check matrix \(\boldsymbol{H}\). Within each block of \(\ell_{\mathsf{bs}}\) columns, the first column is XORed with all remaining columns and removed. The same operation is applied to the syndrome \(\boldsymbol{y}\). After this transformation, one obtains a reduced system over a matrix \(\boldsymbol{H}' \in \mathbb{F}_2^{(m-k)\times(w(\ell_{\mathsf{bs}}-1))}\). The system is then solved by random sub-matrix inversion: a square sub-matrix is selected and inverted; if the resulting solution vector is sparse, it is accepted. The expected cost of this attack is \((m-k)^{\omega}/P\), where \(\omega = 2.3\) and \(P\) is the success probability per iteration, given by

\[
P = \left[ \frac{\binom{\ell_{\mathsf{bs}}-2}{k/w-1}}{\binom{\ell_{\mathsf{bs}}-1}{k/w-1}} \right]^{(1-1/\ell_{\mathsf{bs}})w} .
\]

The implementation in the *RSD Estimator* artifact [ES24] uses instead the smoothed closed-form model derived in [ES24] from the linearization analysis of [CCJ23]. More precisely, the artifact evaluates the inverse success probability through the continuous approximation

\[
\left( \frac{m-w}{m-k} \right)^{(1-w/m)w} ,
\]

and models the linear-algebra cost as \((m-k)^2 m\), yielding the complexity expression

\[
\log_2\left((m-k)^2 m\right) + (1-w/m)w \log_2\left( \frac{m-w}{m-k} \right) . \tag{10}
\]

<!-- PDF page 65 -->

This is exactly the quantity reported in the “CCJ-Lin” row of Table 20. We follow the same approximation method in our estimation. Notice that in Equation (10) the matrix operation's complexity is estimated to be \((m-k)^2 m\) whereas we estimate this quantity as \((m-k)^{2.3}\). Therefore, we conclude that our estimation is a more conservative one.

**Information Set Decoding attack (ISD).** Information Set Decoding is a family of algorithms for solving the syndrome decoding problem, originally proposed by Prange [Pra62] and subsequently improved by Lee–Brickell [LB88], Stern [Ste88], BJMM [BJMM12], May–Ozerov [MO15], and others. For regular-noise instances, there are two complementary ways to use this line of work. One may first reduce the regular instance to an exact-noise LPN/SD instance by using the per-block regularity constraint, and then apply the pooled-Gauss, statistical-decoding, Stern–Dumer, and BJMM-style estimators analyzed in [LWYY24]. Alternatively, one may exploit the regular structure directly. Esser and Santini [ES24] developed regular-ISD variants, including permutation-based, enumeration-based, and representation-based algorithms; the representation-based variant is usually the strongest of these attacks for our parameter range.

The ISD attack for RSD operates on the systematic form of \(\boldsymbol{H}\) and exploits the regularity of the noise to split the target vector into two halves, each with weight \(w/2\), enabling an efficient birthday-type search. The approximate total cost is

\[
\left( q \cdot \frac{k+q}{\ell_{\mathsf{bs}}} \cdot \ell_{\mathsf{bs}}^{\frac{k+q}{2\ell_{\mathsf{bs}}}} \right) + \left( \frac{\ell_{\mathsf{bs}}^{\frac{k+q}{\ell_{\mathsf{bs}}}}}{2^q} \cdot (m-k-q) \cdot \frac{k+q}{\ell_{\mathsf{bs}}} \right) , \tag{11}
\]

where \(q\) is an optimization parameter balancing the two terms.

The current LPN Estimator [YYW<sup>+</sup>25] combines both viewpoints: it reports the reduced exact-noise attacks under the rows Gauss, SD, SD2, SDISD, and BJMM, and it also reports the regular-ISD rows PER, ENU, and REP. It further includes the recent hybrid algebraic attack of Wang et al. [WWY<sup>+</sup>25], shown as HYB in Table 21. This hybrid attack constructs a reduced quadratic system from the regular instance and replaces the meet-in-the-middle enumeration step by a hybrid procedure that enumerates selected block positions and solves the remaining system.

**Nearest Neighbor search attack (NN).** Carozza et al. [CCJ23] proposed a variant of ISD that applies a nearest neighbor search between two lists instead of an exact collision search. The attack augments \(\boldsymbol{H}\) with \(w\) additional rows encoding the odd-weight constraint on each noise block, then performs the nearest neighbor search. A conservative lower bound on the cost (assuming linear-time nearest neighbor search) is

\[
\text{Cost} \ge (\ell_{\mathsf{bs}})^{(k-w)/(2\ell_{\mathsf{bs}})-1} \cdot (k-w) \cdot (m-k) . \tag{12}
\]

For clarity, this estimate corresponds directly to Eq. (6) of [CCJ23]. By contrast, the *RSD Estimator* artifact of Esser and Santini [ES24] does not implement Eq. (6) verbatim in its “CCJ-Enum” entry. Instead, it follows the concrete formulas from [ES24], where the CCJ-style enumeration algorithm and the linearization algorithm are analyzed separately.

**Algebraic attacks.** Briaud and Oygarden [BØ23] proposed an algebraic attack against the RSD assumption in the setting of secure multi-party computation. The attack transforms the regularity constraints into a polynomial system and estimates the cost of solving the resulting system. Liu, Wang, Yang, Yin, and Yu subsequently refined this approach in AGB 2.0 [LWY<sup>+</sup>25], improving the concrete algebraic estimator for RSD parameters used in PCG applications. The current LPN Estimator includes this AGB 2.0 attack as the AGB2 row in Table 21. For our

<!-- PDF page 66 -->

selected parameters, AGB 2.0 does not dominate the best regular-ISD or hybrid estimates, but we include it in the final comparison.

**Overall assessment of RSD hardness.** Table 18 summarizes the best attack complexities obtained from the three estimators that we considered. The “CCJ23 Estimator (best)” column records the minimum among the linearization, ISD, and NN values produced by our implementation of the attack methods listed in [CCJ23]. The “RSD Estimator (best)” column records the minimum among the algorithms returned by the artifact of Esser and Santini [ES24], and the “LPN Estimator” column reports the values returned by the current LPN Estimator [YYW<sup>+</sup>25], which integrates the exact-noise LPN attacks of [LWYY24], the regular-ISD attacks of [ES24], the hybrid attack of [WWY<sup>+</sup>25], and the AGB 2.0 algebraic attack of [LWY<sup>+</sup>25]. We further provide complete breakdown tables for our estimator, the RSD estimator, and the LPN estimator in Tables 19 to 21.

From Table 18, we observe that the NN estimate is indeed a very conservative one as it assumes a linear-time nearest neighbor search algorithm and all currently known algorithms have strictly super-linear running time. Consequently, it out-performs all other existing cryptanalysis, confirming our claim that the RSD parameter choice in ReSolveD-\(\alpha\) is conservative. For the LPN Estimator results, the strongest attack in our parameter range is the representation-based regular-ISD attack, shown as REP in Table 21.

**Table 18:** Concrete security estimates for the RSD parameters of \(\mathsf{ReSolveD}\text{-}\alpha\)

| Parameter Set | CCJ23 Estimator [CCJ23] | RSD Estimator [ES24] | LPN Estimator [YYW<sup>+</sup>25] |
| --- | --- | --- | --- |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160\) | 177.3 | 231.7 | 235.9 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256\) | 276.5 | 366.1 | 373.1 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384\) | 404.7 | 543.2 | 550.4 |
| \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512\) | 534.4 | 723.0 | 731.0 |

**Table 19:** Complete results returned by our implementation of [CCJ23]

| Algorithm | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512\) |
| --- | --- | --- | --- | --- |
| Lin | 266.8 | 417.5 | 612.7 | 809.9 |
| ISD | 306.2 | 483.5 | 714.2 | 947.9 |
| NN | 177.3 | 276.5 | 404.7 | 534.4 |

**Table 20:** Complete results returned by the RSD estimator [ES24]

| Algorithm | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512\) |
| --- | --- | --- | --- | --- |
| RegularISDPerm | 260.4 | 402.1 | 585.4 | 770.5 |
| RegularISDEnum | 237.4 | 374.9 | 553.4 | 734.3 |
| RegularISDRep | 231.7 | 366.1 | 543.2 | 723.0 |
| CCJ-Enum | 272.5 | 431.5 | 637.7 | 846.6 |
| CCJ-Lin | 285.7 | 437.5 | 633.7 | 831.6 |
| SDAttack | 430.9 | 690.8 | 1030.9 | 1376.6 |

<!-- PDF page 67 -->

**Table 21:** Complete results returned by the current LPN estimator [YYW<sup>+</sup>25]

| Algorithm | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}160\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}384\) | \(\mathsf{ReSolveD}\text{-}\alpha\text{-}512\) |
| --- | --- | --- | --- | --- |
| Gauss | 372.2 | 584.8 | 860.5 | 1139.0 |
| SD | 833.5 | 1336.3 | 1989.9 | 2651.1 |
| SD2 | 330.4 | 541.6 | 815.4 | 1094.5 |
| SDISD | 351.1 | 557.9 | 826.6 | \(\ge 999\) |
| BJMM | 349.0 | 553.9 | 819.9 | \(\ge 999\) |
| ISD | 330.4 | 541.6 | 815.4 | \(\ge 999\) |
| HYB | 240.0 | 379.7 | 561.2 | 746.1 |
| PER | 260.4 | 402.1 | 585.4 | 770.5 |
| ENU | 237.4 | 374.9 | 553.4 | 734.6 |
| REP | 235.9 | 373.1 | 550.4 | 731.0 |
| AGB2 | 298.5 | 449.3 | 644.2 | 842.1 |

### 7.3 Concrete Security of Symmetric Primitives

We construct PRG and TCCR in the ideal cipher model and provide information-theoretic security proofs in Section 8. As for concrete security, it is a common practice to assume that a well-tested encryption scheme (resp. XOF) offers concrete security on the same level as an ideal cipher (resp. RO). We stress that the implementation of ReSolveD-\(\alpha\) utilizes currently standardized symmetric cryptographic schemes or calls APIs provided by the contest's specification. In the future, we are able to replace these functions with future standardized schemes.

## 8 Security Proof

We first prove functional correctness and then present the security proofs against any quantum/classical adversary. For simplicity, we omit the public parameters (e.g., `param`) of functions and leave them implicit in this section.

### 8.1 Correctness Analysis

**Correctness of VOLE commitment.** We first prove the correctness of the subroutine VOLE.ConvertToVOLE used in the VOLE commitment scheme, and then derive the correctness of the full VOLE commitment scheme from it.

**Lemma 8.1 (Correctness of VOLE.ConvertToVOLE).** Given any \(k \in \mathbb{N}^+\), \(N = 2^k\), and \(\Delta \in [0, N)\), let \((\mathsf{seed}_0, \ldots, \mathsf{seed}_{N-1})\) and \((\overline{\mathsf{seed}}_0, \ldots, \overline{\mathsf{seed}}_{N-1})\) satisfy

\[
\begin{aligned}
&\overline{\mathsf{seed}}_0 = \bot, \\
&\forall i \in [1, N) : \overline{\mathsf{seed}}_i = \mathsf{seed}_{i \oplus \Delta} .
\end{aligned}
\]

For any \(\mathsf{iv}\), it holds that

\[
\Pr\left[
\begin{aligned}
&(\delta_0, \ldots, \delta_{k-1}) := (\Delta[0], \ldots, \Delta[k-1]), \\
&(\boldsymbol{u}, [\boldsymbol{v}_0, \ldots, \boldsymbol{v}_{k-1}]) := \mathsf{VOLE.ConvertToVOLE}((\mathsf{seed}_i)_{i \in [0,N)}, \mathsf{iv}), \\
&(\boldsymbol{u}', [\boldsymbol{q}_0, \ldots, \boldsymbol{q}_{k-1}]) := \mathsf{VOLE.ConvertToVOLE}((\overline{\mathsf{seed}}_i)_{i \in [0,N)}, \mathsf{iv}) \\
&: \forall j \in [0, k) : \boldsymbol{q}_j = \boldsymbol{v}_j \oplus \delta_j \cdot \boldsymbol{u}
\end{aligned}
\right] = 1 .
\]

*Proof.* Since PRG is deterministic, the PRG outputs \((\boldsymbol{r}_{0,i})_{i \in [0,N)}\) computed from \((\mathsf{seed}_i)_{i \in [0,N)}\) (i.e., the outputs of the prover) and the PRG outputs \((\overline{\boldsymbol{r}}_{0,i})_{i \in [0,N)}\) computed from \((\overline{\mathsf{seed}}_i)_{i \in [0,N)}\)

<!-- PDF page 68 -->

(i.e., the outputs of the verifier) satisfy the basic equality:

\[
\forall i \in [1, N) : \overline{\boldsymbol{r}}_{0,i} = \boldsymbol{r}_{0,i \oplus \Delta} . \tag{13}
\]

According to VOLE.ConvertToVOLE, it holds for the prover that

\[
\begin{aligned}
\boldsymbol{r}_{j,i} &= \sum_{d=i \cdot 2^j}^{(i+1) \cdot 2^j - 1} \boldsymbol{r}_{0,d} , \\
\boldsymbol{u} = \boldsymbol{r}_{k,0} &= \sum_{d \in [0,N)} \boldsymbol{r}_{0,d} \\
\boldsymbol{v}_j &= \sum_{i \in [0, \frac{N}{2^{j+1}})} \boldsymbol{r}_{j,2i+1} .
\end{aligned}
\tag{14}
\]

Meanwhile, it holds for the verifier that

\[
\begin{aligned}
\overline{\boldsymbol{r}}_{j,i} &= \sum_{d=i \cdot 2^j}^{(i+1) \cdot 2^j - 1} \overline{\boldsymbol{r}}_{0,d} , \\
\boldsymbol{q}_j &= \sum_{i \in [0, \frac{N}{2^{j+1}})} \overline{\boldsymbol{r}}_{j,2i+1} .
\end{aligned}
\tag{15}
\]

We use an induction to prove \(\overline{\boldsymbol{r}}_{j,i} = \boldsymbol{r}_{j,i \oplus \Delta_{[j:k-1]}}\) for any \(j \in [0, k)\), \(i \in [1, \frac{N}{2^j})\), and the \((k-j)\)-bit prefix \(\Delta_{[j:k-1]} = (\Delta[j], \ldots, \Delta[k-1]) = (\delta_j, \ldots, \delta_{k-1})\). For the base case \(j = 0\), this target equality holds due to Eq. (13). Then, we assume that the target equality holds for \(j-1 \in [0, k-1)\) and consider the case \(j \in [1, k)\) for induction. Following from Eq. (14) and Eq. (15), it holds that

\[
\begin{aligned}
\boldsymbol{r}_{j,i} = \sum_{d=i \cdot 2^j}^{(i+1) \cdot 2^j - 1} \boldsymbol{r}_{0,d} &= \sum_{d=(2i) \cdot 2^{j-1}}^{(2i+2) \cdot 2^{j-1} - 1} \boldsymbol{r}_{0,d} \\
&= \left( \sum_{d=(2i) \cdot 2^{j-1}}^{(2i+1) \cdot 2^{j-1} - 1} \boldsymbol{r}_{0,d} \right) \oplus \left( \sum_{d=(2i+1) \cdot 2^{j-1}}^{(2i+2) \cdot 2^{j-1} - 1} \boldsymbol{r}_{0,d} \right) = \boldsymbol{r}_{j-1,2i} \oplus \boldsymbol{r}_{j-1,2i+1} ,
\end{aligned}
\tag{16}
\]

\[
\begin{aligned}
\overline{\boldsymbol{r}}_{j,i} = \sum_{d=i \cdot 2^j}^{(i+1) \cdot 2^j - 1} \overline{\boldsymbol{r}}_{0,d} &= \sum_{d=(2i) \cdot 2^{j-1}}^{(2i+2) \cdot 2^{j-1} - 1} \overline{\boldsymbol{r}}_{0,d} \\
&= \left( \sum_{d=(2i) \cdot 2^{j-1}}^{(2i+1) \cdot 2^{j-1} - 1} \overline{\boldsymbol{r}}_{0,d} \right) \oplus \left( \sum_{d=(2i+1) \cdot 2^{j-1}}^{(2i+2) \cdot 2^{j-1} - 1} \overline{\boldsymbol{r}}_{0,d} \right) = \overline{\boldsymbol{r}}_{j-1,2i} \oplus \overline{\boldsymbol{r}}_{j-1,2i+1} .
\end{aligned}
\tag{17}
\]

Combining Eq. (16), Eq. (17), and the induction assumption, we have for any \(i \in [1, \frac{N}{2^j})\),

\[
\begin{aligned}
\overline{\boldsymbol{r}}_{j,i} &= \overline{\boldsymbol{r}}_{j-1,2i} \oplus \overline{\boldsymbol{r}}_{j-1,2i+1} && \text{(By Eq. (17))} \\
&= \boldsymbol{r}_{j-1,(2i) \oplus \Delta_{[j-1:k-1]}} \oplus \boldsymbol{r}_{j-1,(2i+1) \oplus \Delta_{[j-1:k-1]}} && \text{(By the induction assumption)} \\
&= \boldsymbol{r}_{j-1,2(i \oplus \Delta_{[j:k-1]})} \oplus \boldsymbol{r}_{j-1,2(i \oplus \Delta_{[j:k-1]})+1} && \text{(For any } \delta_{j-1} \in \{0, 1\} \text{)} \\
&= \boldsymbol{r}_{j,i \oplus \Delta_{[j:k-1]}} , && \text{(By Eq. (16))}
\end{aligned}
\]

showing that the target equality holds and concluding the induction.

For any \(j \in [0, k)\), if \(\delta_j = 0\) (i.e., \(\Delta_{[j:k-1]}\) is even), it holds that \(\boldsymbol{q}_j = \boldsymbol{v}_j\) since the permutation \(i \mapsto (i \oplus \Delta_{[j:k-1]})\) does not change the oddness of the second subscripts of the terms summed in

<!-- PDF page 69 -->

\(\boldsymbol{q}_j\) and \(\boldsymbol{v}_j\) so that the two sums are equivalent. Otherwise, if \(\delta_j = 1\) (i.e., \(\Delta_{[j:k-1]}\) is odd), the permutation will flip the parity of the second subscripts of the summed terms. By using the proved target equality for all \(\overline{\boldsymbol{r}}_{j,i}\)'s with odd \(i\)'s (thus, \(i \in [1, \frac{N}{2^j})\)) in \(\boldsymbol{q}_j\), we have that

\[
\begin{aligned}
\boldsymbol{q}_j \oplus \boldsymbol{v}_j &= \left( \sum_{i \in [0, \frac{N}{2^{j+1}})} \overline{\boldsymbol{r}}_{j,2i+1} \right) \oplus \left( \sum_{i \in [0, \frac{N}{2^{j+1}})} \boldsymbol{r}_{j,2i+1} \right) \\
&= \left( \sum_{i \in [0, \frac{N}{2^{j+1}})} \boldsymbol{r}_{j,2i} \right) \oplus \left( \sum_{i \in [0, \frac{N}{2^{j+1}})} \boldsymbol{r}_{j,2i+1} \right) \\
&= \sum_{i \in [0, \frac{N}{2^j})} \boldsymbol{r}_{j,i} = \sum_{i \in [0, \frac{N}{2^j})} \sum_{d=i \cdot 2^j}^{(i+1) \cdot 2^j - 1} \boldsymbol{r}_{0,d} = \sum_{d \in [0,N)} \boldsymbol{r}_{0,d} = \boldsymbol{u} .
\end{aligned}
\]

Putting the two cases together, we have that \(\boldsymbol{q}_j = \boldsymbol{v}_j \oplus \delta_j \cdot \boldsymbol{u}\) for any \(j \in [0, k)\). \(\square\)

**Definition 8.1 (Correctness of VOLE Commitment).** The correctness of the VOLE commitment scheme \(\mathsf{VOLE} = (\mathsf{VOLE.Commit}, \mathsf{VOLE.Reconstruct})\) holds if:

- \(\forall \boldsymbol{r} \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{120}, \mu \in \{0,1\}^{2\lambda}, \boldsymbol{s} \in \{0,1\}^{\lambda}\).
- \((\mathsf{com}, \mathsf{decom}, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow \mathsf{VOLE.Commit}(\boldsymbol{r}, \mathsf{iv}, \mu, \boldsymbol{s})\).
- \(\forall \mathsf{chall} \in \{0,1\}^{\lambda}, I = (I_0, \ldots, I_{\tau-1}) \leftarrow \mathsf{VOLE.ChalDecAll}(\mathsf{chall})\).
- \(\mathsf{decom}_I \leftarrow \mathsf{BAVC.Open}(\mathsf{decom}, I, \mathsf{iv})\).
- One of the following cases holds:
  - VOLE.Reconstruct outputs \(\bot\), or
  - \((\overline{\mathsf{com}}, \boldsymbol{Q}) \leftarrow \mathsf{VOLE.Reconstruct}(\mathsf{chall}, \mathsf{decom}_I, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)}, \mathsf{iv}, \mu, \boldsymbol{s})\) such that \(\overline{\mathsf{com}} = \mathsf{com}\) and \(\boldsymbol{Q} = \boldsymbol{V} \oplus \mathsf{chall} \cdot \boldsymbol{u}\).

**Lemma 8.2 (Correctness of VOLE Commitment).** The VOLE commitment scheme \(\mathsf{VOLE} = (\mathsf{VOLE.Commit}, \mathsf{VOLE.Reconstruct})\) satisfies the correctness defined in Definition 8.1.

*Proof.* VOLE.Reconstruct returns \(\bot\) if and only if BAVC.Verify returns \(\bot\), and the latter happens if and only if \(\lvert\mathsf{id}\text{-}\mathsf{list}\rvert > T_{\mathsf{open}}\).

Otherwise, the partial decommitment \(\mathsf{decom}_I\) gives the binary-tree nodes in BAVC.Commit indexed by id-list that span all leaves except the \(\tau\) punctured leaves in the set \(I\), together with the commitment values corresponding to these punctured leaves. Using the binary-tree nodes in id-list, BAVC.Verify reconstructs all seed values and commitment values except those at the punctured leaves. It then uses these commitment values together with the commitment values of the punctured leaves to recover the same \(\mathsf{com}\) as computed by BAVC.Commit.

Moreover, for each \(\alpha \in [0, \tau)\), the seed values returned by BAVC.Verify agree with those computed by BAVC.Commit at every position in the block of size \(N_\alpha\) except at the punctured index \(\Delta_\alpha\). By Lemma 8.1, we obtain at step 16 of VOLE.Reconstruct that

\[
\boldsymbol{Q}'_\alpha = \boldsymbol{V}_\alpha \oplus \left[ \delta_{\alpha,0} \cdot \boldsymbol{u}_\alpha, \ldots, \delta_{\alpha,n_\alpha-1} \cdot \boldsymbol{u}_\alpha \right] ,
\]

where \((\delta_{\alpha,0}, \ldots, \delta_{\alpha,n_\alpha-1}) = (\Delta_\alpha[0], \ldots, \Delta_\alpha[n_\alpha - 1])\). Since \(\boldsymbol{c}_\alpha = \boldsymbol{u} \oplus \boldsymbol{u}_\alpha\) for each \(\alpha \in [1, \tau)\), the final output of VOLE.Reconstruct satisfies

\[
\begin{aligned}
&\forall \alpha \in [0, \tau) : \boldsymbol{Q}_\alpha = \boldsymbol{V}_\alpha \oplus \left[ \delta_{\alpha,0} \cdot \boldsymbol{u}, \ldots, \delta_{\alpha,n_\alpha-1} \cdot \boldsymbol{u} \right] , \\
&\boldsymbol{Q} = \boldsymbol{V} \oplus \left[ \delta_{0,0} \cdot \boldsymbol{u}, \ldots, \delta_{0,n_0-1} \cdot \boldsymbol{u}, \ldots, \delta_{\tau-1,0} \cdot \boldsymbol{u}, \ldots, \delta_{\tau-1,n_{\tau-1}-1} \cdot \boldsymbol{u} \right] .
\end{aligned}
\]

This proves correctness. \(\square\)

<!-- PDF page 70 -->

**Correctness of QuickSilver.** Given correctly generated VOLE correlations, we prove the correctness of QuickSilver, the zero-knowledge proof protocol used in our signature scheme.

**Lemma 8.3 (Correctness of QuickSilver).** For any \(\mathsf{chall}_3 \in \{0,1\}^{\lambda}\), let a set of VOLE correlations \((\boldsymbol{u}, \boldsymbol{V}, \boldsymbol{Q}, \Delta) \in \mathbb{F}_2^{\ell_{\mathsf{wit}}+\lambda} \times \mathbb{F}_2^{(\ell_{\mathsf{wit}}+\lambda)\times\lambda} \times \mathbb{F}_2^{(\ell_{\mathsf{wit}}+\lambda)\times\lambda} \times \mathbb{F}_2^{\lambda}\) satisfy

\[
\boldsymbol{Q} = \boldsymbol{V} \oplus \left[\delta_{0,0}\cdot\boldsymbol{u}, \ldots, \delta_{0,n_0-1}\cdot\boldsymbol{u}, \ldots, \delta_{\tau-1,0}\cdot\boldsymbol{u}, \ldots, \delta_{\tau-1,n_{\tau-1}-1}\cdot\boldsymbol{u}\right],
\]

where \(\Delta = (\Delta_0, \ldots, \Delta_{\tau-1}) := \mathrm{VOLE.ChalDecAll}(\mathsf{chall}_3)\) and for each \(i \in [0,\tau)\), it holds that \((\delta_{i,0}, \ldots, \delta_{i,n_i-1}) := (\Delta_i[0], \ldots, \Delta_i[n_i-1])\). For any \(\mathsf{chall}_2\), we have

\[
\Pr\left[
\begin{array}{r}
(\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \text{ReSolveD-}\alpha\text{.KeyGen}(),\\
\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}),\\
\mathsf{sk} = (\mathsf{seed}_{\mathsf{pk}}, \mathsf{seed}_{\mathsf{sk}}),\\
\boldsymbol{H} := \text{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}}),\\
\boldsymbol{e} := \text{RSD.SampleNoise}(\mathsf{seed}_{\mathsf{sk}}),\\
\boldsymbol{w} := \text{RSD.EncodeNoise}(\boldsymbol{e}),\\
\boldsymbol{d} := \boldsymbol{w} \oplus \boldsymbol{u}[0,\ell_{\mathsf{wit}}),\\
(a_1, a_0) := \text{QS.RSDProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \boldsymbol{H}, \boldsymbol{y}, \mathsf{chall}_2),\\
\tilde{a}_0 := \text{QS.RSDVerify}(\boldsymbol{d}, \boldsymbol{Q}, \mathsf{chall}_2, \mathsf{chall}_3, a_1, \boldsymbol{H}, \boldsymbol{y})
\end{array}
: a_0 = \tilde{a}_0 \right] = 1.
\]

*Proof.* In QS.RSDProve and QS.RSDVerify, the given VOLE correlations are converted into a new VOLE relation \(\boldsymbol{q} = \boldsymbol{v} \oplus \Delta \cdot \boldsymbol{u}\), where \(\boldsymbol{q}, \boldsymbol{v} \in \mathbb{F}_{2^{\lambda}}^{\ell_{\mathsf{wit}}+\lambda}\). This new VOLE relation is used to verify that the extended witness \(\boldsymbol{w}\) derived from \(\boldsymbol{e}\) satisfies the constraints corresponding to \(\boldsymbol{H} \cdot \boldsymbol{e} = \boldsymbol{y}\), where \(\boldsymbol{H}\) and \(\boldsymbol{y}\) are the public values given to QS.RSDProve and QS.RSDVerify. Since the extended witness \(\boldsymbol{w}\) is valid, all these constraints are satisfied. Therefore, the value \(b\) computed by QS.RSDVerify is derived from a quadratic polynomial whose constant coefficient is exactly \(\tilde{a}_0 = a_0\). This proves the lemma. \(\square\)

**Correctness of** ReSolveD-\(\alpha\). Based on the correctness of QuickSilver, we can prove the correctness of our signature scheme.

**Theorem 8.1 (Correctness of ReSolveD-\(\alpha\)).** The signature scheme ReSolveD-\(\alpha\) satisfies that, for any message \(\mathsf{msg} \in \{0,1\}^*\),

\[
\Pr\left[
\begin{array}{r}
(\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \text{ReSolveD-}\alpha\text{.KeyGen}(),\\
\sigma \xleftarrow{\$} \text{ReSolveD-}\alpha\text{.Sign}(\mathsf{sk}, \mathsf{msg}),\\
b := \text{ReSolveD-}\alpha\text{.Verify}(\mathsf{pk}, \mathsf{msg}, \sigma)
\end{array}
: b = 1 \right] = 1.
\]

*Proof.* For a given signature \(\sigma\), up to Step 3 of ReSolveD-\(\alpha\).Verify, the correctness of the VOLE commitment scheme (Lemma 8.2) implies that the value \(\mathsf{com}\) computed in Step 9 of ReSolveD-\(\alpha\).Sign equals the value computed in Step 3 of ReSolveD-\(\alpha\).Verify, and that

\[
\begin{aligned}
\boldsymbol{Q} &= \boldsymbol{V} \oplus \left[\delta_{0,0}\cdot\boldsymbol{u}, \ldots, \delta_{0,n_0-1}\cdot\boldsymbol{u}, \ldots, \delta_{\tau-1,0}\cdot\boldsymbol{u}, \ldots, \delta_{\tau-1,n_{\tau-1}-1}\cdot\boldsymbol{u}\right],\\
\tilde{\boldsymbol{Q}} &= \tilde{\boldsymbol{V}},
\end{aligned}
\]

where \((\Delta_0, \ldots, \Delta_{\tau-1}) := \mathrm{VOLE.ChalDecAll}(\mathsf{chall}_3)\) and, for each \(i \in [0,\tau)\), \((\delta_{i,0}, \ldots, \delta_{i,n_i-1}) := (\Delta_i[0], \ldots, \Delta_i[n_i-1])\). These equalities imply that ReSolveD-\(\alpha\).Sign and ReSolveD-\(\alpha\).Verify compute the same values of \(\mathsf{chall}_1\) and \(\mathsf{chall}_2\).

By the correctness of the QuickSilver proof system (Lemma 8.3), the value \(\tilde{a}_0\) computed in ReSolveD-\(\alpha\).Verify equals the value \(\tilde{a}_0\) implicitly determined by the signer through the call to QS.RSDProve in ReSolveD-\(\alpha\).Sign. Together with the above equalities and the definition of \(\mathsf{ctr}\) in a valid signature, it follows that the value \(\mathsf{chall}_3'\) computed by ReSolveD-\(\alpha\).Verify satisfies the check in Step 12, so ReSolveD-\(\alpha\).Verify outputs 1. Hence the theorem follows. \(\square\)

<!-- PDF page 71 -->

### 8.2 Security Proof in the QROM and QICM

**Proof overview.** Our proof uses a similar blueprint to FAESTv2 [BBB<sup>+</sup>26] in the round 2 NIST submission. In the QROM, we would like to reduce the EUF-KO security of ReSolveD-\(\alpha\) to the soundness of its underlying (public-coin) IP system. To do so, we first view the random-oracle calls in ReSolveD-\(\alpha\) (including those at very low-level subroutine BAVC.Commit) as the generation of Fiat-Shamir challenges. From the view of Fiat-Shamir transformation, we can reversely define the underlying IP system and analyze its RBR soundness. Then, using the implication lemma of [BBB<sup>+</sup>25] from RBR soundness to soundness, we prove the soundness of the IP system. Finally, by switching a valid public key in the EUF-KO security game into a random one, which would be invalid with a non-negligible probability (depending on the concrete parameter choices), we obtain a lossy-key argument [KW03] to show that an efficient EUF-KO adversary can break the soundness of the IP system when the public key is invalid. This proof strategy does not require the knowledge soundness of the IP system since the witness extraction is difficult in the QROM.

Moreover, we can reduce the EUF-CMA security to the EUF-KO security. The high-level idea is that we use a hybrid argument to replace the signature oracle \(\mathsf{OSig}_{\mathsf{sk}}\) by a simulated oracle that never requires the secret key \(\mathsf{sk}\). In this hybrid argument, we use the quantum unpredictability of the commitment scheme and the adaptive reprogramming lemma [LGX25] to replace some Fiat-Shamir challenges \((\mathsf{chall}_i)_{i\in\{1,2,3\}}\) by uniform values in the QROM. Based on these uniform challenges and the hiding property of the commitment scheme, we simulate the secret key \(\mathsf{sk}\) committed in the signature by a random value, removing the required \(\mathsf{sk}\).

**Interactive proof system** R\(\alpha\)-IP. We construct the following public-coin interactive proof system R\(\alpha\)-IP. In R\(\alpha\)-IP, the prover \(\mathcal{P}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) takes the instance \(\mathbb{x} = \mathsf{pk}' = (\boldsymbol{H}, \boldsymbol{y})\) and the witness \(\mathbb{w} = \mathsf{sk}' = \boldsymbol{e}\) as input while the verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) only includes the instance \(\mathbb{x}\) in its input. The interaction between the prover and the verifier is shown in Fig. 7.

The prover \(\mathcal{P}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) runs ReSolveD-\(\alpha\).Sign except for the following modifications:

1. It does not call RSD.SampleMatrix and RSD.SampleNoise to compute \(\boldsymbol{H}\) and \(\boldsymbol{e}\), respectively, but uses these values in \(\mathsf{pk}'\) and \(\mathsf{sk}'\) instead. It never uses \(\mathsf{seed}_{\mathsf{pk}}\) or \(\mathsf{seed}_{\mathsf{sk}}\).
2. It replaces \(\mathsf{pk}\) by \(\mathsf{pk}'\) in MsgHash at the step 6.
3. It does not call CoinHash at the step 8 but uses uniformly sampled \((r, \mathsf{iv})\).
4. It ignores the requirement that \(\mathsf{chall}_3\) should include \(w_{\mathsf{grind}} > 0\) trailing zero bits, but uses a uniformly sampled \(\mathsf{ctr}\) for only one trial.
5. It does not query any random oracle but instead interacts with the verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) to receive the challenges (see Fig. 7) as the outputs of random oracle.

The verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) runs ReSolveD-\(\alpha\).Verify but has the following modifications:

1. It does not call RSD.SampleMatrix to compute \(\boldsymbol{H}\) but uses the value in \(\mathsf{pk}'\) instead. It never uses \(\mathsf{seed}_{\mathsf{pk}}\).
2. It replaces \(\mathsf{pk}\) by \(\mathsf{pk}'\) in MsgHash at the step 2.
3. It ignores the computation of challenges at the step 2 of ReSolveD-\(\alpha\).Verify, the step 27 of BAVC.Verify and the step 5, 8, and 11 of ReSolveD-\(\alpha\).Verify, but sends uniformly sampled challenges (with their specified lengths) to the prover \(\mathcal{P}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\).
4. Given \(\mathsf{pmsg}_0 = (\textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}, \mathsf{iv})\), it outputs reject finally if there exists \(\alpha \in [0,\tau)\) such that (i) there exists \(i \in [0,N_\alpha)\) such that \(\textcolor{green}{\mathsf{com}_i^{\alpha}}\) has at least two pre-images, or (ii) there

<!-- PDF page 72 -->

> **[Figure description]**
> Message-flow diagram between Prover \(\mathcal{P}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) (holding \(\mathbb{x} = \mathsf{pk}'\), \(\mathbb{w} = \mathsf{sk}'\)) on the left and Verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) (holding \(\mathbb{x} = \mathsf{pk}'\)) on the right. Messages in order:
>
> 1. Prover \(\to\) Verifier: \(\mathsf{pmsg}_{-1} = \mathsf{msg}\), annotated "at the step 6 of ReSolveD-\(\alpha\).Sign".
> 2. Verifier \(\to\) Prover: \(\mathsf{chall}_{-1} = (\mu, \boldsymbol{s})\).
> 3. Prover \(\to\) Verifier: \(\mathsf{pmsg}_0 = (\textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}, \mathsf{iv})\), annotated "at the step 15 of BAVC.Commit".
> 4. Verifier \(\to\) Prover: \(\mathsf{chall}_0 = \mathsf{com}\).
> 5. Prover \(\to\) Verifier: \(\mathsf{pmsg}_1 = (\boldsymbol{c}_\alpha)_{\alpha\in[1,\tau)}\), annotated "at the step 11 of ReSolveD-\(\alpha\).Sign".
> 6. Verifier \(\to\) Prover: \(\mathsf{chall}_1\).
> 7. Prover \(\to\) Verifier: \(\mathsf{pmsg}_2 = (\tilde{\boldsymbol{u}}, \textcolor{green}{\tilde{\boldsymbol{V}}}, \boldsymbol{d})\), annotated "at the step 16 of ReSolveD-\(\alpha\).Sign".
> 8. Verifier \(\to\) Prover: \(\mathsf{chall}_2\).
> 9. Prover \(\to\) Verifier: \(\mathsf{pmsg}_3 = (\tilde{a}_1, \textcolor{green}{\tilde{a}_0}, \mathsf{ctr})\), annotated "at the step 23 of ReSolveD-\(\alpha\).Sign".
> 10. Verifier \(\to\) Prover: \(\mathsf{chall}_3\).
> 11. Prover \(\to\) Verifier: \(\mathsf{pmsg}_4 = \mathsf{decom}_I\); the verifier then outputs accept/reject.

**Figure 7:** IP system R\(\alpha\)-IP, where <span style="color:green">the green parts</span> are additional to the original signature. The subscript starts from \(-1\) to be consistent with the algorithms.

exist two distinct \(i, i' \in [0,N_\alpha)\) such that both \(\textcolor{green}{\mathsf{com}_i^{\alpha}}\) and \(\textcolor{green}{\mathsf{com}_{i'}^{\alpha}}\) have no pre-images. The verifier needs a brute force for all possible pre-images and is exponential-time. However, the soundness of R\(\alpha\)-IP does not require an efficient verifier so that this runtime has no effect.

5. Given \(\mathsf{pmsg}_2 = (\tilde{\boldsymbol{u}}, \textcolor{green}{\tilde{\boldsymbol{V}}}, \boldsymbol{d})\), if \(\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}}\) at the step 7, it outputs reject finally.
6. Given \(\mathsf{pmsg}_3 = (\tilde{a}_1, \textcolor{green}{\tilde{a}_0}, \mathsf{ctr})\), if \(\tilde{a}_0 \neq \textcolor{green}{\tilde{a}_0}\) at the step 10, it outputs reject finally. Moreover, it ignores the condition "\(\mathsf{chall}_3 = \mathsf{chall}_3'\)" at the step 12.
7. Given \(\mathsf{pmsg}_4 = \mathsf{decom}_I\), it outputs reject finally if the commitments \((\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}\) reconstructed from \(\mathsf{decom}_I\) (as per BAVC.Verify) do not equal \(\textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}\).

The above IP system R\(\alpha\)-IP does not use any random oracle. We will see that replacing \(\mathsf{pk}\) by \(\mathsf{pk}'\) in MsgHash does not affect the soundness since \((\mu, \boldsymbol{s})\) is identically distributed. To see this, we apply the Fiat-Shamir transformation [FS87] to R\(\alpha\)-IP to obtain a signature scheme FS[R\(\alpha\)-IP]. More concretely, the transformation is as follows:

- The prover (i.e., the signing algorithm) invokes random oracles to non-interactively produce the challenges of the verifier:

  1. \(\mathsf{chall}_{-1} = (\mu, \boldsymbol{s}) = \mathsf{MsgHash}(\mathsf{pk}', \mathsf{pmsg}_{-1}) = \mathsf{MsgHash}(\mathsf{pk}', \mathsf{msg})\).
  2. \(\mathsf{chall}_0 = \mathsf{com} = \mathsf{BAVCHash}(\mathsf{chall}_{-1}, \mathsf{pmsg}_0) = \mathsf{BAVCHash}(\mu, \boldsymbol{s}, \textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}, \mathsf{iv})\).
  3. \(\mathsf{chall}_1 = \mathsf{FSHash}_1(\mathsf{chall}_0, \mathsf{pmsg}_1) = \mathsf{FSHash}_1(\mathsf{com}, (\boldsymbol{c}_\alpha)_{\alpha\in[1,\tau)})\).

<!-- PDF page 73 -->

  4. \(\mathsf{chall}_2 = \mathsf{FSHash}_2(\mathsf{chall}_1, \mathsf{pmsg}_2) = \mathsf{FSHash}_2(\mathsf{chall}_1, \tilde{\boldsymbol{u}}, \textcolor{green}{\tilde{\boldsymbol{V}}}, \boldsymbol{d})\).
  5. \(\mathsf{chall}_3 = \mathsf{FSHash}_3(\mathsf{chall}_2, \mathsf{pmsg}_3) = \mathsf{FSHash}_3(\mathsf{chall}_2, \tilde{a}_1, \textcolor{green}{\tilde{a}_0}, \mathsf{ctr})\).

  Finally, the prover sends the message \(\mathsf{msg} = \mathsf{pmsg}_{-1}\) and its signature \(\sigma'\) to the verifier:

  \[
  \begin{aligned}
  \sigma' &= (\mathsf{pmsg}_0, \mathsf{pmsg}_1, \mathsf{pmsg}_2, \mathsf{pmsg}_3, \mathsf{pmsg}_4)\\
  &= (\textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}, \mathsf{iv}, (\boldsymbol{c}_\alpha)_{\alpha\in[1,\tau)}, \tilde{\boldsymbol{u}}, \textcolor{green}{\tilde{\boldsymbol{V}}}, \boldsymbol{d}, \tilde{a}_1, \textcolor{green}{\tilde{a}_0}, \mathsf{ctr}, \mathsf{decom}_I).
  \end{aligned}
  \tag{18}
  \]

- The verifier (i.e., the verification algorithm) will use \(\mathbb{x}\), \(\sigma'\), and the given random oracles to reproduce the above challenges if needed.

Note that the signature scheme FS[R\(\alpha\)-IP] uses uniformly sampled \((r, \mathsf{iv})\) due to Item 3.

**RBR soundness of** R\(\alpha\)-IP. R\(\alpha\)-IP does not use any random oracle. The following theorem comes from pure probability analysis based on the uniformly random challenges.

**Theorem 8.2 (RBR Soundness of R\(\alpha\)-IP).** In R\(\alpha\)-IP, consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\mathcal{R}\) be the RSD relation and \(\mathcal{L}_{\mathcal{R}}\) be its language. For the language \(\mathcal{L}_{\mathcal{R}}\), R\(\alpha\)-IP is \(\varepsilon_{\mathsf{RBR}}\)-RBR-sound in the QICM parameterized by \((\mathcal{O}, \mathcal{Q}_{\mathcal{O}})\), where

\[
\begin{aligned}
\varepsilon_{\mathsf{RBR}} &= \max(\varepsilon_{-1}, \varepsilon_0, \varepsilon_1, \varepsilon_2, \varepsilon_3),\\
\varepsilon_{-1} &= \varepsilon_0 = 0,\\
\varepsilon_1 &= \varepsilon_{\mathsf{vole}} \cdot \binom{\tau}{2}, \varepsilon_2 = \varepsilon_{\mathsf{zk}}, \varepsilon_3 = \frac{2}{2^{\lambda}}.
\end{aligned}
\]

*Proof.* The RBR soundness is taken over the random challenges and independent of the ideal ciphers. We construct the following *non-polynomial-time* algorithm \(\mathsf{state}\).

- Initial case. On input an instance \(\mathbb{x}\) and an empty transcript \(\mathsf{tr}_0 = \varnothing\), \(\mathsf{state}\) enumerates all possible witness to check whether \(\mathbb{x} \in \mathcal{L}_{\mathcal{R}}\). If and only if \(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}}\), \(\mathsf{state}\) outputs \(\mathsf{reject}\).
- On input \(\mathbb{x}\) and \(\mathsf{tr}_2 = (\mathsf{msg}, \mu, \boldsymbol{s})\), \(\mathsf{state}\) outputs \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_0)\). We have

  \[
  \Pr_{(\mu,\boldsymbol{s})}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_2) = \mathsf{accept} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_0) = \mathsf{reject} \,\right] = 0 = \varepsilon_{-1}.
  \]

- On input \(\mathbb{x}\) and \(\mathsf{tr}_4 = (\mathsf{tr}_2, \textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}, \mathsf{iv}, \mathsf{com})\), \(\mathsf{state}\) outputs \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_2)\).

  \[
  \Pr_{\mathsf{com}}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{accept} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_2) = \mathsf{reject} \,\right] = 0 = \varepsilon_0.
  \]

- On input \(\mathbb{x}\) and \(\mathsf{tr}_6 = (\mathsf{tr}_4, (\boldsymbol{c}_\alpha)_{\alpha\in[1,\tau)}, \mathsf{chall}_1)\), if \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{accept}\), \(\mathsf{state}\) outputs \(\mathsf{accept}\); otherwise, \(\mathsf{state}\) enumerates all possible pre-images and distinguishes the following cases:
  - Case \(\mathsf{BadPre}\): There exists \(\alpha \in [0,\tau)\) such that (i) there exists \(i \in [0,N_\alpha)\) such that \(\textcolor{green}{\mathsf{com}_i^{\alpha}}\) has at least two pre-images, or (ii) there exist two distinct \(i, i' \in [0,N_\alpha)\) such that both \(\textcolor{green}{\mathsf{com}_i^{\alpha}}\) and \(\textcolor{green}{\mathsf{com}_{i'}^{\alpha}}\) have no pre-images. In this case, \(\mathsf{state}\) outputs \(\mathsf{reject}\).

    Conditioned on that \(\mathsf{BadPre}\) does not happen (denoted by an event \(\neg\mathsf{BadPre}\)), there must be one of the following two cases for each \(\alpha \in [0,\tau)\).

<!-- PDF page 74 -->

  - Case \(\mathsf{OneNoPre}_\alpha\): There exists only one \(i \in [0,N_\alpha)\) such that \(\textcolor{green}{\mathsf{com}_i^{\alpha}}\) has no pre-image (i.e., for any \(i' \neq i\), \(\textcolor{green}{\mathsf{com}_{i'}^{\alpha}}\) has a unique pre-image \(\mathsf{seed}_{i'}^{\alpha}\)). \(\mathsf{state}\) defines \(\Delta_\alpha = i\) and extracts

    \[
    \begin{aligned}
    (\boldsymbol{u}'_\alpha, \boldsymbol{Q}'_\alpha) &= \text{VOLE.ConvertToVOLE}((\perp, \mathsf{seed}^{\alpha}_{1\oplus\Delta_\alpha}, \ldots, \mathsf{seed}^{\alpha}_{(N_\alpha-1)\oplus\Delta_\alpha}), \mathsf{iv}),\\
    (\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha) &= \begin{cases}
    (\boldsymbol{u}'_\alpha, \text{VOLE.Fix}(\boldsymbol{Q}'_\alpha, \boldsymbol{u}'_\alpha, \Delta_\alpha)), & \alpha = 0\\
    (\boldsymbol{u}'_\alpha \oplus \boldsymbol{c}_\alpha, \text{VOLE.Fix}(\boldsymbol{Q}'_\alpha, \boldsymbol{u}'_\alpha, \Delta_\alpha)), & \alpha \in [1,\tau)
    \end{cases}
    \end{aligned}
    \tag{19}
    \]

  - Case \(\mathsf{UniquePre}_\alpha\): For any \(i \in [0,N_\alpha)\), \(\textcolor{green}{\mathsf{com}_i^{\alpha}}\) has a unique pre-image \(\mathsf{seed}_i^{\alpha}\). \(\mathsf{state}\) extracts

    \[
    (\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha) = \text{VOLE.ConvertToVOLE}((\mathsf{seed}_i^{\alpha})_{i\in[0,N_\alpha)}, \mathsf{iv}).
    \tag{20}
    \]

That is, conditioned on \(\neg\mathsf{BadPre}\), \(\mathsf{state}\) can extract \((\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha)\) for each \(\alpha \in [0,\tau)\). We define, conditioned on \(\neg\mathsf{BadPre}\), an event \(\mathsf{BadCh}_1\) that there exist two distinct \(\alpha, \alpha' \in [0,\tau)\) such that \(\boldsymbol{u}_\alpha \neq \boldsymbol{u}_{\alpha'}\) and \(\mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_\alpha) = \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_{\alpha'})\). If and only if \(\mathsf{BadCh}_1\) occurs, \(\mathsf{state}\) additionally outputs \(\mathsf{accept}\). We use the following lemma to bound the probability.

**Lemma 8.4.** Given an \(\varepsilon_{\mathsf{vole}}\)-universal linear family \(\mathsf{VOLEHash}\) of hash functions, we have

\[
\Pr_{\mathsf{chall}_1}\left[\, \mathsf{BadCh}_1 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject}\\ \wedge\, \neg\mathsf{BadPre} \end{array} \right] \le \varepsilon_{\mathsf{vole}} \cdot \binom{\tau}{2}.
\]

*Proof.* Conditioned on \(\neg\mathsf{BadPre}\), either \(\mathsf{OneNoPre}_\alpha\) or \(\mathsf{UniquePre}_\alpha\) occurs for each \(\alpha \in [0,\tau)\). All \((\boldsymbol{u}_\alpha)_{\alpha\in[0,\tau)}\)'s are well-defined (more precisely, syntactically identical due to Lemma 8.1). For any two *fixed* distinct \(\alpha, \alpha' \in [0,\tau)\), as the randomness \(\mathsf{chall}_1\) is uniform and independent of \((\boldsymbol{u}_\alpha)_{\alpha\in[0,\tau)}\), the event that \(\boldsymbol{u}_\alpha \neq \boldsymbol{u}_{\alpha'}\) and \(\mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_\alpha) = \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_{\alpha'})\) can only happen with a probability at most \(\varepsilon_{\mathsf{vole}}\) due to the universalness and linearity. The target bound follows from a simple union bound over all possible distinct \(\alpha, \alpha' \in [0,\tau)\). This lemma is a special case of the Theorem 2 in [BBD<sup>+</sup>23b]. \(\square\)

As a result, we have that

\[
\begin{aligned}
&\Pr_{\mathsf{chall}_1}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{accept} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject} \,\right]\\
&= \Pr_{\mathsf{chall}_1}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject}\\ \wedge\, \mathsf{BadPre} \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_1}\left[\, \mathsf{BadPre} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject} \,\right]\\
&\quad + \Pr_{\mathsf{chall}_1}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject}\\ \wedge\, \neg\mathsf{BadPre} \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_1}\left[\, \neg\mathsf{BadPre} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject} \,\right]\\
&= \Pr_{\mathsf{chall}_1}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject}\\ \wedge\, \neg\mathsf{BadPre} \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_1}\left[\, \neg\mathsf{BadPre} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject} \,\right]\\
&\le \Pr_{\mathsf{chall}_1}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject}\\ \wedge\, \neg\mathsf{BadPre} \end{array} \right]\\
&= \Pr_{\mathsf{chall}_1}\left[\, \mathsf{BadCh}_1 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_4) = \mathsf{reject}\\ \wedge\, \neg\mathsf{BadPre} \end{array} \right] \le \varepsilon_{\mathsf{vole}} \cdot \binom{\tau}{2} = \varepsilon_1.
\end{aligned}
\]

<!-- PDF page 75 -->

- On input \(\mathbb{x}\) and \(\mathsf{tr}_8 = (\mathsf{tr}_6, \tilde{\boldsymbol{u}}, \textcolor{green}{\tilde{\boldsymbol{V}}}, \boldsymbol{d}, \mathsf{chall}_2)\), if \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{accept}\), \(\mathsf{state}\) outputs \(\mathsf{accept}\); otherwise, the condition \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\) happens if and only if \(\mathsf{BadPre}\) or \(\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1\) occurs, where the latter event is that all \(\{(\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha)\}_{\alpha\in[0,\tau)}\) can be extracted and, for any two distinct \(\alpha, \alpha' \in [0,\tau)\), \(\boldsymbol{u}_\alpha = \boldsymbol{u}_{\alpha'}\) or \(\mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_\alpha) \neq \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_{\alpha'})\). \(\mathsf{state}\) distinguishes the following mutually exclusive and exhaustive cases of the condition:
  - Case \(\mathsf{BadPre}\). In this case, \(\mathsf{state}\) still outputs \(\mathsf{reject}\).
  - Case \(\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1\). In this case, \(\mathsf{state}\) defines \(\boldsymbol{u} := \boldsymbol{u}_0\) and \(\boldsymbol{w} := \boldsymbol{d} \oplus \boldsymbol{u}[0,\ell_{\mathsf{wit}})\), and extracts the witness \(\boldsymbol{e} := \text{RSD.DecodeNoise}(\boldsymbol{w}, \boldsymbol{H}, \boldsymbol{y})\). In QuickSilver, the relation to be proved is parsed as degree-2 polynomials. Let \(\boldsymbol{a}\) be a vector of the degree-2 terms of the polynomials evaluated on \(\boldsymbol{e}\). Note that the witness \(\boldsymbol{e}\) satisfies the RSD relation if and only if \(\boldsymbol{a} = 0\) according to Lemma 3.5. We define an event \(\mathsf{BadCh}_2\) that \(\boldsymbol{a} \neq \mathbf{0}\) and \(\mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{a}) = 0\). If and only if \(\mathsf{BadCh}_2\) happens, \(\mathsf{state}\) additionally outputs \(\mathsf{accept}\).

  **Lemma 8.5.** Given an \(\varepsilon_{\mathsf{zk}}\)-universal linear family \(\mathsf{ZKHash}\) of hash functions, we have

  \[
  \Pr_{\mathsf{chall}_2}\left[\, \mathsf{BadCh}_2 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right] \le \varepsilon_{\mathsf{zk}}.
  \]

  *Proof.* From the law of total probability, we have

  \[
  \begin{aligned}
  &\Pr_{\mathsf{chall}_2}\left[\, \boldsymbol{a} \neq 0 \wedge \mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{a}) = 0 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right]\\
  &= \Pr_{\mathsf{chall}_2}\left[\, \mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{a}) = 0 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1)\\ \wedge\, \boldsymbol{a} \neq 0 \end{array} \right]\\
  &\quad \cdot \Pr_{\mathsf{chall}_2}\left[\, \boldsymbol{a} \neq 0 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right]\\
  &\le \Pr_{\mathsf{chall}_2}\left[\, \mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{a}) = 0 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1)\\ \wedge\, \boldsymbol{a} \neq 0 \end{array} \right]\\
  &\le \varepsilon_{\mathsf{zk}}, \qquad \text{(By uniform } \mathsf{chall}_2 \text{ and the universalness)}
  \end{aligned}
  \]

  arriving at the target bound. \(\square\)

<!-- PDF page 76 -->

From this lemma and the cases, we can prove that

\[
\begin{aligned}
&\Pr_{\mathsf{chall}_2}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject} \,\right]\\
&= \Pr_{\mathsf{chall}_2}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, \mathsf{BadPre} \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_2}\left[\, \mathsf{BadPre} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject} \,\right]\\
&\quad + \Pr_{\mathsf{chall}_2}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_2}\left[\, \neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject} \,\right]\\
&= \Pr_{\mathsf{chall}_2}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_2}\left[\, \neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject} \,\right]\\
&\le \Pr_{\mathsf{chall}_2}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right]\\
&= \Pr_{\mathsf{chall}_2}\left[\, \mathsf{BadCh}_2 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_6) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1) \end{array} \right] \le \varepsilon_{\mathsf{zk}} = \varepsilon_2.
\end{aligned}
\]

- On input \(\mathbb{x}\) and \(\mathsf{tr}_{10} = (\mathsf{tr}_8, \tilde{a}_1, \textcolor{green}{\tilde{a}_0}, \mathsf{ctr}, \mathsf{chall}_3)\), if \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept}\), \(\mathsf{state}\) outputs \(\mathsf{accept}\); otherwise, the condition \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\) happens if and only if \(\mathsf{BadPre}\) or \(\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2\) occurs. \(\mathsf{state}\) distinguishes the mutually exclusive and exhaustive cases of the condition:
  - Case \(\mathsf{BadPre}\). In this case, \(\mathsf{state}\) still outputs \(\mathsf{reject}\).
  - Case \(\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2\). In this case, \(\mathsf{state}\) will use the previously extracted \(\{(\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha)\}_{\alpha\in[0,\tau)}\) and \(\mathsf{chall}_3 \in \{0,1\}^{\lambda}\) to compute

    \[
    \begin{aligned}
    \Delta = (\Delta_0, \ldots, \Delta_{\tau-1}) &:= \text{VOLE.ChalDecAll}(\mathsf{chall}_3) \in \mathbb{F}_2^{\lambda},\\
    \forall\alpha \in [0,\tau) : (\delta_{\alpha,0}, \ldots, \delta_{\alpha,k_\alpha-1}) &:= (\Delta_\alpha[0], \ldots, \Delta_\alpha[k_\alpha - 1]) \in \mathbb{F}_2^{k_\alpha},\\
    \forall\alpha \in [0,\tau) : \boldsymbol{Q}_\alpha &:= \boldsymbol{V}_\alpha \oplus [\delta_{\alpha,0}\cdot\boldsymbol{u}_\alpha, \ldots, \delta_{\alpha,k_\alpha-1}\cdot\boldsymbol{u}_\alpha] \in \mathbb{F}_2^{\ell_{\mathsf{vole}}\times k_\alpha},\\
    \boldsymbol{Q} &:= [\boldsymbol{Q}_0, \ldots, \boldsymbol{Q}_{\tau-1}] \in \mathbb{F}_2^{\ell_{\mathsf{vole}}\times\lambda}.
    \end{aligned}
    \tag{21}
    \]

    Then, \(\mathsf{state}\) uses \(\boldsymbol{Q}\) to compute \(\tilde{\boldsymbol{Q}}\) (until the step 7) and \(\tilde{a}_0\) (until the step 10) according to ReSolveD-\(\alpha\).Verify. We define an event \(\mathsf{BadQS}\) that the extracted witness \(\boldsymbol{e}\) does not satisfy the RSD relation and \(\tilde{a}_0 = \textcolor{green}{\tilde{a}_0}\), and an event \(\mathsf{BadCh}_3 := (\tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}}) \wedge \mathsf{BadQS}\). If and only if \(\mathsf{BadCh}_3\) happens, \(\mathsf{state}\) additionally outputs \(\mathsf{accept}\).

  **Lemma 8.6.** We have

  \[
  \Pr_{\mathsf{chall}_3}\left[\, \mathsf{BadCh}_3 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2) \end{array} \right] \le \frac{2}{2^{\lambda}}.
  \]

  *Proof.* Conditioned on \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject} \wedge (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2)\), we have

<!-- PDF page 77 -->

- For \(\textcolor{green}{\tilde{\boldsymbol{V}}} = [\textcolor{green}{\tilde{\boldsymbol{V}}_0}, \ldots, \textcolor{green}{\tilde{\boldsymbol{V}}_{\tau-1}}] \in \mathbb{F}_2^{(\lambda+B)\times\lambda}\), the checked equality \(\tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}}\) is equivalent to

  \[
  \begin{aligned}
  &\tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}} \in \mathbb{F}_2^{(\lambda+B)\times\lambda}\\
  &\Leftrightarrow \forall\alpha \in [0,\tau) : \text{VOLEHash}(\mathsf{chall}_1, \boldsymbol{Q}_\alpha) \oplus [\delta_{\alpha,0}\cdot\tilde{\boldsymbol{u}}, \ldots, \delta_{\alpha,k_\alpha-1}\cdot\tilde{\boldsymbol{u}}] = \textcolor{green}{\tilde{\boldsymbol{V}}_\alpha} \in \mathbb{F}_2^{(\lambda+B)\times k_\alpha}\\
  &\Leftrightarrow \forall\alpha \in [0,\tau) :\\
  &\qquad [\delta_{\alpha,0}\cdot(\text{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_\alpha) \oplus \tilde{\boldsymbol{u}}), \ldots, \delta_{\alpha,k_\alpha-1}\cdot(\text{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}_\alpha) \oplus \tilde{\boldsymbol{u}})]\\
  &\qquad\quad = \text{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V}_\alpha) \oplus \textcolor{green}{\tilde{\boldsymbol{V}}_\alpha} \in \mathbb{F}_2^{(\lambda+B)\times k_\alpha}.
  \end{aligned}
  \tag{22}
  \]

  Conditioned on \(\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1\), we define a subset from \((\{(\boldsymbol{u}_\alpha, \boldsymbol{V}_\alpha)\}_{\alpha\in[0,\tau)}, \tilde{\boldsymbol{u}}, \textcolor{green}{\tilde{\boldsymbol{V}}})\):

  \[
  S = \left\{ \begin{array}{l} \Delta = [\delta_{0,0}, \ldots, \delta_{0,k_0-1}, \ldots, \delta_{\tau-1,0}, \ldots, \delta_{\tau-1,k_{\tau-1}-1}] \in \{0,1\}^{\lambda}\\ \text{such that Eq. (22) holds} \end{array} \right\} \subseteq \{0,1\}^{\lambda},
  \]

  which corresponds to the prover's guess on \(\mathsf{chall}_3\) (i.e., \(\Delta\)) by the time of its sending \(\mathsf{pmsg}_2\). It is clear that \(\tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}}\) if and only if the uniformly sampled \(\Delta \in S \neq \varnothing\). Therefore,

  \[
  \Pr_{\mathsf{chall}_3}\left[\, \tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2) \end{array} \right] \le \frac{\lvert S\rvert}{2^{\lambda}}.
  \]

- Conditioned on \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject} \wedge \neg\mathsf{BadCh}_2\), no valid extended witness can satisfy the RSD relation (otherwise, \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_0) = \mathsf{accept}\) further guarantees \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{accept}\)). Also, \(\mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{a}) \neq 0\) for the vector of degree-2 coefficients \(\boldsymbol{a} \neq 0\) evaluated on any invalid extended witness. Additionally conditioned on the prover's correct guess on \(\Delta\) (i.e., \(\tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}}\)), the QS.RSDVerify algorithm ensures that \(\tilde{a}_0 - \textcolor{green}{\tilde{a}_0}\) is a degree-2 non-zero polynomial of \(\Delta\). With this additional condition, \(\Delta\) is uniformly sampled from \(S\) and independent of the polynomial. We can use the Schwartz-Zippel lemma to show that

  \[
  \Pr_{\mathsf{chall}_3}\left[\, \mathsf{BadQS} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2)\\ \wedge\, (\tilde{\boldsymbol{Q}} = \textcolor{green}{\tilde{\boldsymbol{V}}}) \end{array} \right] \le \frac{2}{\lvert S\rvert}.
  \]

  This lemma follows from the above two upper bounds. \(\square\)

<!-- PDF page 78 -->

Using the law of total probability, we have

\[
\begin{aligned}
&\Pr_{\mathsf{chall}_3}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{accept} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject} \,\right]\\
&= \Pr_{\mathsf{chall}_3}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, \mathsf{BadPre} \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_3}\left[\, \mathsf{BadPre} \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject} \,\right]\\
&\quad + \Pr_{\mathsf{chall}_3}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2) \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_3}\left[\, \neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2 \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject} \,\right]\\
&= \Pr_{\mathsf{chall}_3}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2) \end{array} \right]\\
&\qquad \cdot \Pr_{\mathsf{chall}_3}\left[\, \neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2 \;\middle\vert\; \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject} \,\right]\\
&\le \Pr_{\mathsf{chall}_3}\left[\, \mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{accept} \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2) \end{array} \right]\\
&= \Pr_{\mathsf{chall}_3}\left[\, \mathsf{BadCh}_3 \;\middle\vert\; \begin{array}{c} \mathsf{state}(\mathbb{x}, \mathsf{tr}_8) = \mathsf{reject}\\ \wedge\, (\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2) \end{array} \right] \le \frac{2}{2^{\lambda}} = \varepsilon_3.
\end{aligned}
\]

- Finally, on input \(\mathbb{x}\) and a full transcript \(\mathsf{tr}_{11} = (\mathsf{tr}_{10}, \mathsf{decom}_I)\), \(\mathsf{state}\) outputs \(\mathsf{reject}\) if and only if \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{reject}\) or the commitments \((\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}\) reconstructed from \(\mathsf{decom}_I\) (as per BAVC.Verify) do not equal \(\textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}\). \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_{10}) = \mathsf{reject}\) occurs if and only if \(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}}\), and either \(\mathsf{BadPre}\) or \(\neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2 \wedge \neg\mathsf{BadCh}_3\) occurs.
  - If \(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge \mathsf{BadPre}\) occurs, the verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) outputs \(\mathsf{reject}\) given \(\mathsf{pmsg}_0\).
  - If \(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge \neg\mathsf{BadPre} \wedge \neg\mathsf{BadCh}_1 \wedge \neg\mathsf{BadCh}_2 \wedge \neg\mathsf{BadCh}_3\) occurs, the sub-event

    \[
    \begin{aligned}
    \mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge \neg\mathsf{BadCh}_3 &= \mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge \left((\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}}) \vee \neg\mathsf{BadQS}\right)\\
    &= \left(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge (\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}})\right) \vee \left(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge \neg\mathsf{BadQS}\right)\\
    &= \left(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge (\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}})\right) \vee \left(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge (\tilde{a}_0 \neq \textcolor{green}{\tilde{a}_0})\right)\\
    &= \mathbb{x} \notin \mathcal{L}_{\mathcal{R}} \wedge \left((\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}}) \vee (\tilde{a}_0 \neq \textcolor{green}{\tilde{a}_0})\right)
    \end{aligned}
    \]

    must hold, which further implies that the event \((\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}}) \vee (\tilde{a}_0 \neq \textcolor{green}{\tilde{a}_0})\) occurs. According to Eq. (19), Eq. (20), Eq. (21), and Lemma 8.1, the value of \(\boldsymbol{Q}\) computed in \(\mathsf{state}\) is identically defined as its counterpart in ReSolveD-\(\alpha\).Verify run by the verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\). Thus, so is the \((\tilde{\boldsymbol{Q}}, \tilde{a}_0)\) identically computed from the same \(\boldsymbol{Q}\). This indicates that the event \((\tilde{\boldsymbol{Q}} \neq \textcolor{green}{\tilde{\boldsymbol{V}}}) \vee (\tilde{a}_0 \neq \textcolor{green}{\tilde{a}_0})\) is identically defined for \(\mathsf{state}\) and ReSolveD-\(\alpha\).Verify run by the verifier. If this event occurs, the verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) outputs \(\mathsf{reject}\) given \(\mathsf{pmsg}_2\) or \(\mathsf{pmsg}_3\).
  - If the commitments \((\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}\) reconstructed from \(\mathsf{decom}_I\) (as per BAVC.Verify) do not equal \(\textcolor{green}{(\mathsf{com}_i^{\alpha})_{\alpha\in[0,\tau),i\in[0,N_\alpha)}}\), the verifier \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}\) outputs \(\mathsf{reject}\) given \(\mathsf{pmsg}_4\).

  Therefore, for the constructed algorithm \(\mathsf{state}\), if \(\mathsf{state}(\mathbb{x}, \mathsf{tr}_{11}) = \mathsf{reject}\) for any full transcript \(\mathsf{tr}_{11}\), then \(\mathcal{V}_{\mathsf{R}\alpha\text{-}\mathsf{IP}}(\mathbb{x}, \mathsf{tr}_{11}) = \mathsf{reject}\) as required.

The above round-by-round analysis concludes this proof. \(\square\)

<!-- PDF page 79 -->

**RBR soundness of R\(\alpha\)-IP \(\Rightarrow\) soundness of FS[R\(\alpha\)-IP].** To achieve this reduction, we use the lemma of [BBB<sup>+</sup>25], which compiles RBR soundness into soundness in the QROM.

**Definition 8.2 (Collision-Resistance-Preserving and Sensitive Function [BBB<sup>+</sup>25]).** A function \(f^{\mathsf{H}} : \mathcal{X} \to \mathcal{Y}\) that can be computed using \(N\) queries to a random oracle \(\mathsf{H} : \mathcal{X}' \to \mathcal{Y}'\) is collision-resistance-preserving if, for any \(x_0, x_1 \in \mathcal{X}\) such that \(x_0 \neq x_1\) and \(f^{\mathsf{H}}(x_0) = f^{\mathsf{H}}(x_1)\), there exist \(x'_0, x'_1 \in \mathcal{X}'\) such that \(x'_0 \neq x'_1\) and

- \(\mathsf{H}\) is queried on input \(x'_i\) when \(f^{\mathsf{H}}(x_i)\) is computed for each \(i \in \{0, 1\}\).
- \(\mathsf{H}(x'_0) = \mathsf{H}(x'_1)\).

Moreover, the function \(f^{\mathsf{H}}\) is sensitive if (i) \(\left\lvert \{f^{\mathsf{H}^{x' \mapsto u}}(x) \mid u \in \mathcal{Y}'\} \right\rvert \in \{1, \lvert \mathcal{Y}' \rvert\}\), and (ii) for any \(x, x' \in \mathcal{X}\) such that \(x \neq x'\), \(f^{\mathsf{H}}(x)\) does not make the same queries to \(\mathsf{H}\) as \(f^{\mathsf{H}}(x')\).

**Lemma 8.7 (RBR Soundness of IP \(\Rightarrow\) Soundness of IP [BBB<sup>+</sup>25]).** Let IP be an IP system with \(\ell\) challenges \((\mathsf{chall}_i)_{i \in [\ell]}\). Let \(S \subset [\ell]\) and \(\lvert S \rvert = \ell_1\) such that IP has the RBR soundness with an error 0 for the challenges \((\mathsf{chall}_i)_{i \in S}\) and an error \(\varepsilon\) else. Let \(f^{\mathsf{H}_1}\) be a collision-resistance-preserving and sensitive function making \(N\) queries to the random oracle \(\mathsf{H}_1\) and FS[IP] be the Fiat-Shamir transformation of IP, where the challenges \((\mathsf{chall}_i)_{i \in S}\) are derived using \(f^{\mathsf{H}_1}\) and the challenge \(\mathsf{chall}_i\) is derived using the random oracle \(\mathsf{H}_2^i\) for each \(i \in [\ell] \setminus S\). Let \(Q_{\mathsf{H}_1}\) be the number of queries to \(\mathsf{H}_1\) and \(Q_{\mathsf{H}_2^i}\) be the number of queries to \(\mathsf{H}_2^i\) for each \(i \in [\ell] \setminus S\). Let \(\mathcal{O} = (\mathsf{H}_1, (\mathsf{H}_2^i)_{i \in [\ell] \setminus S})\) and \(Q_{\mathcal{O}} = (Q_{\mathsf{H}_1}, (Q_{\mathsf{H}_2^i})_{i \in [\ell] \setminus S})\). For any quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) quantum queries respectively to the oracles in \(\mathcal{O}\),

\[
\mathsf{AdvSnd}_{\mathcal{A}}^{\mathcal{O},\mathsf{FS[IP]}}(Q_{\mathcal{O}}) \le 30 \cdot Q^3 \cdot 2^{-\ell_{\mathsf{out}}} + 10 \cdot Q^2 \cdot \varepsilon
\]

where \(\ell_{\mathsf{out}}\) is the output length of \(\mathsf{H}_1\) and \(Q = (Q_{\mathsf{H}_1} + \sum_{i \in [\ell] \setminus S} Q_{\mathsf{H}_2^i}) + 2\ell + 2(N - 1)\ell_1\).

[BBB<sup>+</sup>25] has argued that \(f^{\mathsf{H}}(x_0, \ldots, x_{N-1}) = (\mathsf{H}(x_0), \ldots, \mathsf{H}(x_{N-1}))\) meets Definition 8.2. Using this result, we have the following theorem.

**Theorem 8.3 (Soundness of FS[R\(\alpha\)-IP]).** In FS[R\(\alpha\)-IP], consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries,
- MsgHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{MsgHash}}\) queries,
- BAVCHash is a random oracle in BAVC.Commit, with \(Q_{\mathsf{BAVCHash}}\) queries,
- \(\mathsf{FSHash}_1\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_1}\) queries,
- \(\mathsf{FSHash}_2\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_2}\) queries,
- \(\mathsf{FSHash}_3\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_3}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles (where \(\mathsf{E}\) and \(\mathsf{E}'\) are inherited from R\(\alpha\)-IP and do not affect RBR soundness) and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. For any quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) quantum queries respectively to the oracles in \(\mathcal{O}\),

\[
\mathsf{AdvSnd}_{\mathcal{A}}^{\mathcal{O},\mathsf{FS[R\alpha\text{-}IP]}}(Q_{\mathcal{O}}) \le 30 \cdot Q^3 \cdot 2^{-2\lambda} + 10 \cdot Q^2 \cdot \varepsilon_{\mathsf{RBR}},
\]

where \(Q = Q_{\mathsf{MsgHash}} + Q_{\mathsf{BAVCHash}} + Q_{\mathsf{FSHash}_1} + Q_{\mathsf{FSHash}_2} + Q_{\mathsf{FSHash}_3} + 10\) and \(\varepsilon_{\mathsf{RBR}}\) is from Theorem 8.2.

*Proof.* Due to Theorem 8.2, in FS[R\(\alpha\)-IP] (where the underlying IP system R\(\alpha\)-IP proceeds in the QICM), we can define \(S = \{0\}\) and \(\ell = 5\) (where we slightly abuse the notation since the subscript of challenges starts from \(-1\)). For this \(S\), \(\mathsf{chall}_0\) is derived with an RBR soundness error 0 from one call to the random oracle BAVCHash. Therefore, this theorem follows from Lemma 8.7 by using \(S = \{0\}\), \(\ell = 5\), \(\ell_1 = 1\), \(N = 1\), \(\ell_{\mathsf{out}} = 2\lambda\), and the given \(Q\).

<!-- PDF page 80 -->

**Soundness of FS[R\(\alpha\)-IP] \(\Rightarrow\) EUF-KO security of ReSolveD-\(\alpha\).** We recall a lemma used in the lossy-key argument and provide the proof of the EUF-KO security.

**Lemma 8.8 ([BBB<sup>+</sup>25]).** Let \(G : \mathcal{X} \to \mathcal{Y}\) be a PRG. For any (potentially unbounded) distinguisher \(\mathcal{A}\),

\[
\Pr_{y \leftarrow\$ \mathsf{im}(G)} \left[ \mathcal{A}(G, y) = 1 \right] \le \frac{\lvert \mathsf{dom}(G) \rvert}{\lvert \mathsf{im}(G) \rvert} \cdot \Pr_{x \leftarrow\$ \mathsf{dom}(G)} \left[ \mathcal{A}(G, G(x)) = 1 \right] .
\]

**Theorem 8.4 (EUF-KO Security of ReSolveD-\(\alpha\) against Quantum Adversary).** In ReSolveD-\(\alpha\), consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries,
- \(\mathsf{E}''\) is an ideal cipher realizing PRG in RSD.SampleNoise, with \(Q_{\mathsf{E}''}\) queries,
- MatHash is a random oracle in RSD.SampleMatrix, with \(Q_{\mathsf{MatHash}}\) queries,
- MsgHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{MsgHash}}\) queries,
- CoinHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{CoinHash}}\) queries,
- BAVCHash is a random oracle in BAVC.Commit, with \(Q_{\mathsf{BAVCHash}}\) queries,
- \(\mathsf{FSHash}_1\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_1}\) queries,
- \(\mathsf{FSHash}_2\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_2}\) queries,
- \(\mathsf{FSHash}_3\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_3}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\mathcal{O}' = \mathcal{O} \setminus \{\mathsf{E}'', \mathsf{MatHash}, \mathsf{CoinHash}\}\) and \(Q_{\mathcal{O}'} = Q_{\mathcal{O}} \setminus \{Q_{\mathsf{E}''}, Q_{\mathsf{MatHash}}, Q_{\mathsf{CoinHash}}\}\). For any quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) quantum queries respectively to the oracles in \(\mathcal{O}\),

\[
\begin{aligned}
&\mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathcal{O},\mathsf{ReSolveD}\text{-}\alpha}(Q_{\mathcal{O}}) \\
&\le \left(1 - \frac{\ell_{\mathsf{bs}}^{w}}{2^{m-k}}\right)^{-1} \cdot \left(\mathsf{AdvSnd}_{\mathcal{A}}^{\mathcal{O}',\mathsf{FS[R\alpha\text{-}IP]}}(Q_{\mathcal{O}'}) + \mathsf{AdvInj}_{\mathcal{A}_{\mathsf{Inj}}}^{\mathsf{E},\mathsf{PRG}'}(Q_{\mathsf{E}} + L, L) + \mathsf{AdvRSD}_{\mathcal{A}_{\mathsf{RSD}}}(m, k, w)\right) \\
&\quad + \mathsf{AdvPRG}_{\mathcal{A}_{\mathsf{PRG}}}^{\mathsf{E}'',\mathsf{PRG}''}(Q_{\mathsf{E}''}) + \left(\frac{\left\lfloor \frac{\lambda}{\ell_{\mathsf{bs}}} \right\rfloor + 1}{\lambda} - \frac{1}{\ell_{\mathsf{bs}}}\right) + \left(2 + 5 \cdot \left(1 - \frac{\ell_{\mathsf{bs}}^{w}}{2^{m-k}}\right)^{-1}\right) \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right),
\end{aligned}
\]

where \(\mathsf{AdvSnd}_{\mathcal{A}}^{\mathcal{O}',\mathsf{FS[R\alpha\text{-}IP]}}(Q_{\mathcal{O}'})\) is from Theorem 8.3, \(\varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\) is from Lemma 8.12,

- \(\mathsf{PRG}' : (\boldsymbol{x}, \mathsf{iv}, t) \in \{0,1\}^{\lambda} \times \{0,1\}^{120} \times \{0,1\}^{8} \mapsto \mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, t; 2\lambda) \in \{0,1\}^{2\lambda}\) is an \(\mathsf{E}\)-based almost injective PRG (Conjecture 8.1), and
- \(\mathsf{PRG}'' : \boldsymbol{x} \in \{0,1\}^{\lambda} \mapsto \mathsf{PRG}(\boldsymbol{x}, 0^{120}, 0^{8}; m \cdot \lambda) \in \{0,1\}^{m \cdot \lambda}\) is an \(\mathsf{E}''\)-based PRG (Theorem 8.8).

*Proof.* We prove this theorem using the following hybrid argument.

- \(\mathsf{G}_0\). This is the real EUF-KO security game.

\[
\Pr\left[\mathsf{G}_0(Q_{\mathcal{O}}) = 1\right] = \mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathcal{O},\mathsf{ReSolveD}\text{-}\alpha}(Q_{\mathcal{O}}).\tag{23}
\]

<!-- PDF page 81 -->

- \(\mathsf{G}_1\). This game is identical to the previous one, except that at the very beginning, it samples uniform \((\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{H}_B)\), uses the compressed oracle technique to locally emulate the random oracle MatHash in RSD.SampleMatrix for \(\mathcal{A}\) at the only position \(\mathsf{seed}_{\mathsf{pk}}\) so that

\[
\boldsymbol{H} = [\boldsymbol{I} \Vert \boldsymbol{H}_B] = \mathsf{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}}),
\]

and sends \(\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{H} \cdot \boldsymbol{e})\) to \(\mathcal{A}\). These two games are perfectly indistinguishable due to the compressed oracle technique.

\[
\Pr\left[\mathsf{G}_0(Q_{\mathcal{O}}) = 1\right] = \Pr\left[\mathsf{G}_1(Q_{\mathcal{O}}) = 1\right].\tag{24}
\]

- \(\mathsf{G}_2\). This game is identical to the previous one, except that it uses uniformly regular noise \(\boldsymbol{e}\) rather than computing it from \(\mathsf{seed}_{\mathsf{sk}}\). We use a reduction to the PRG security of \(\mathsf{PRG}''\) (called in RSD.SampleNoise) against an adversary \(\mathcal{A}_{\mathsf{PRG}}\) to prove that

\[
\left\lvert \Pr\left[\mathsf{G}_1(Q_{\mathcal{O}}) = 1\right] - \Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}) = 1\right] \right\rvert \le \mathsf{AdvPRG}_{\mathcal{A}_{\mathsf{PRG}}}^{\mathsf{E}'',\mathsf{PRG}''}(Q_{\mathsf{E}''}) + \left(\frac{\left\lfloor \frac{\lambda}{\ell_{\mathsf{bs}}} \right\rfloor + 1}{\lambda} - \frac{1}{\ell_{\mathsf{bs}}}\right) + 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right).\tag{25}
\]

Assume that Eq. (25) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{PRG}}\) that internally runs \(\mathcal{A}\) to break the PRG security:

1. Given the quantum oracle access to \(\mathsf{E}''\), \(\mathcal{A}_{\mathsf{PRG}}\) uses \(\mathsf{E}''\) for \(\mathcal{A}\)'s quantum queries to \(\mathsf{E}''\).
2. \(\mathcal{A}_{\mathsf{PRG}}\) locally emulates the oracles in \(\mathcal{O} \setminus \{\mathsf{E}''\}\) for \(\mathcal{A}\). Let BadOra be the event that this emulation is not perfect.
3. Given some PRG challenge \(y\), \(\mathcal{A}_{\mathsf{PRG}}\) uses \(y\) as \(\boldsymbol{r}\) in RSD.SampleNoise to proceed as in \(\mathsf{G}_1\).
4. \(\mathcal{A}_{\mathsf{PRG}}\) receives \((\mathsf{msg}, \sigma)\) from \(\mathcal{A}\) and outputs ReSolveD-\(\alpha\).Verify\((\mathsf{pk}, \mathsf{msg}, \sigma) \overset{?}{=} \mathsf{accept}\).

\(\mathcal{A}_{\mathsf{PRG}}\) makes at most \(Q_{\mathsf{E}''}\) queries to \(\mathsf{E}''\). If \(\mathcal{A}_{\mathsf{PRG}}\) is given \(y = \mathsf{PRG}''(\mathsf{seed}_{\mathsf{sk}})\) for some uniform \(\mathsf{seed}_{\mathsf{sk}}\) as in the real PRG game, the execution is \(\mathsf{G}_1\) conditioned on \(\lnot\mathsf{BadOra}\):

\[
\Pr_{\mathsf{seed}_{\mathsf{sk}}}\left[\mathcal{A}_{\mathsf{PRG}}^{\mathsf{E}''}(\mathsf{PRG}''(\mathsf{seed}_{\mathsf{sk}})) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \Pr\left[\mathsf{G}_1(Q_{\mathcal{O}}) = 1\right].
\]

If \(\mathcal{A}_{\mathsf{PRG}}\) is given some uniform \(y\), the execution is \(\mathsf{G}_2\) conditioned on \(\lnot\mathsf{BadOra}\) with statistical distance \(\frac{\lfloor \frac{\lambda}{\ell_{\mathsf{bs}}} \rfloor + 1}{\lambda} - \frac{1}{\ell_{\mathsf{bs}}}\) due to the modulo \(\ell_{\mathsf{bs}}\) in RSD.SampleNoise:

\[
\Pr_{y}\left[\mathcal{A}_{\mathsf{PRG}}^{\mathsf{E}''}(y) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}) = 1\right] + \left(\frac{\left\lfloor \frac{\lambda}{\ell_{\mathsf{bs}}} \right\rfloor + 1}{\lambda} - \frac{1}{\ell_{\mathsf{bs}}}\right).
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}\) and \(\mathsf{E}'\) (each of which has \(\lvert \mathcal{X} \rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[\mathsf{BadOra}\right] \le 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we have that \(\mathcal{A}_{\mathsf{PRG}}\) breaks the PRG security conditioned on \(\lnot\mathsf{BadOra}\) so that Eq. (25) holds.

- \(\mathsf{G}_3\). This game is identical to the previous one, except that it sends uniform \(\mathsf{pk}\) to \(\mathcal{A}\). We use a reduction to the RSD security against an adversary \(\mathcal{A}_{\mathsf{RSD}}\) to prove

\[
\left\lvert \Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}) = 1\right] - \Pr\left[\mathsf{G}_3(Q_{\mathcal{O}}) = 1\right] \right\rvert \le \mathsf{AdvRSD}_{\mathcal{A}_{\mathsf{RSD}}}(m, k, w) + 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right).\tag{26}
\]

Assume that Eq. (26) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{RSD}}\) that internally runs \(\mathcal{A}\) to break the RSD security:

<!-- PDF page 82 -->

1. Given some RSD challenge \((\boldsymbol{H}_B, \boldsymbol{y})\), \(\mathcal{A}_{\mathsf{RSD}}\) samples uniform \(\mathsf{seed}_{\mathsf{pk}}\), uses the compressed oracle technique to locally emulate MatHash for \(\mathcal{A}\) at the only position \(\mathsf{seed}_{\mathsf{pk}}\) so that

\[
\boldsymbol{H} = [\boldsymbol{I} \Vert \boldsymbol{H}_B] = \mathsf{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}}),
\]

and sends \(\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{H} \cdot \boldsymbol{e})\) to \(\mathcal{A}\).
2. \(\mathcal{A}_{\mathsf{RSD}}\) locally emulates the oracles in \(\mathcal{O}'\) for \(\mathcal{A}\). Let BadOra be the event that this emulation is not perfect.
3. \(\mathcal{A}_{\mathsf{RSD}}\) receives \((\mathsf{msg}, \sigma)\) from \(\mathcal{A}\) and outputs ReSolveD-\(\alpha\).Verify\((\mathsf{pk}, \mathsf{msg}, \sigma) \overset{?}{=} \mathsf{accept}\).

If \(\mathcal{A}_{\mathsf{RSD}}\) is given \(\boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e}\), the execution is \(\mathsf{G}_2\) conditioned on \(\lnot\mathsf{BadOra}\):

\[
\Pr\left[\mathsf{GameRSD}^{0}_{\mathcal{A}_{\mathsf{RSD}}}(m, k, w) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}) = 1\right].
\]

Otherwise (i.e., \(\boldsymbol{y}\) is uniform), the execution is \(\mathsf{G}_3\) conditioned on \(\lnot\mathsf{BadOra}\):

\[
\Pr\left[\mathsf{GameRSD}^{1}_{\mathcal{A}_{\mathsf{RSD}}}(m, k, w) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \Pr\left[\mathsf{G}_3(Q_{\mathcal{O}}) = 1\right].
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}\), \(\mathsf{E}'\), and \(\mathsf{E}''\) (each of which has \(\lvert \mathcal{X} \rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[\mathsf{BadOra}\right] \le 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we have that \(\mathcal{A}_{\mathsf{RSD}}\) breaks the RSD security conditioned on \(\lnot\mathsf{BadOra}\), leading to a contradiction and proving Eq. (26).

- \(\mathsf{G}_4\). This game is identical to the previous one, except that it in addition returns 0 if \(\mathsf{pk} = (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}) \in \mathcal{L}_{\mathcal{R}}\) for the language \(\mathcal{L}_{\mathcal{R}}\) of the relation

\[
\mathcal{R} = \left\{ (\boldsymbol{y}, \boldsymbol{e}) : \boldsymbol{y} = \boldsymbol{H} \cdot \boldsymbol{e} \;\middle\vert\; \begin{array}{l} \boldsymbol{H} = \mathsf{RSD.SampleMatrix}(\mathsf{seed}_{\mathsf{pk}}), \\ \boldsymbol{e} \text{ is regular} \end{array} \right\}.
\]

By definition, we have

\[
\Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] = \Pr\left[\mathsf{G}_3(Q_{\mathcal{O}}) = 1 \land \mathsf{pk} \notin \mathcal{L}_{\mathcal{R}}\right].\tag{27}
\]

As the RSD encoding \(G_{\boldsymbol{H}} : \boldsymbol{e} \mapsto \boldsymbol{H} \cdot \boldsymbol{e}\) is a PRG for any uniform, regular \(\boldsymbol{e}\) and any public, *fixed* \(\boldsymbol{H} = [\boldsymbol{I} \Vert \boldsymbol{H}_B]\) where \(\boldsymbol{H}_B\) is uniform, we construct a PRG adversary \(\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) =\)

<!-- PDF page 83 -->

\(\mathcal{A}_{\mathsf{RSD}}(\boldsymbol{H}, \boldsymbol{y})\) from \(\mathcal{A}_{\mathsf{RSD}}\), which distinguishes \(\mathsf{G}_2\) and \(\mathsf{G}_3\). Using this adversary, we have

\[
\begin{aligned}
&\Pr\left[\mathsf{G}_3(Q_{\mathcal{O}}) = 1\right] \\
&= \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{codom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] && \text{(By the definitions of } \mathsf{G}_3 \text{ and } \mathcal{A}_{\mathsf{PRG}}\text{)} \\
&= \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{codom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) = 1 \land \mathsf{pk} \in \mathcal{L}_{\mathcal{R}} \;\middle\vert\; \lnot\mathsf{BadOra}\right] \\
&\quad + \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{codom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) = 1 \land \mathsf{pk} \notin \mathcal{L}_{\mathcal{R}} \;\middle\vert\; \lnot\mathsf{BadOra}\right] \\
&&& \text{(By the law of total probability)} \\
&= \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{codom}(G_{\boldsymbol{H}})}\left[\mathsf{pk} \in \mathcal{L}_{\mathcal{R}}\right] \cdot \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{codom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) = 1 \;\middle\vert\; \lnot\mathsf{BadOra} \land \mathsf{pk} \in \mathcal{L}_{\mathcal{R}}\right] \\
&&& \text{(By the independence between } \lnot\mathsf{BadOra} \text{ and } \mathsf{pk} \in \mathcal{L}_{\mathcal{R}}\text{)} \\
&\quad + \Pr\left[\mathsf{G}_3(Q_{\mathcal{O}}) = 1 \land \mathsf{pk} \notin \mathcal{L}_{\mathcal{R}}\right] && \text{(By the definitions of } \mathsf{G}_3 \text{ and } \mathcal{A}_{\mathsf{PRG}}\text{)} \\
&= \frac{\lvert \mathsf{im}(G_{\boldsymbol{H}}) \rvert}{\lvert \mathsf{codom}(G_{\boldsymbol{H}}) \rvert} \cdot \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{codom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) = 1 \;\middle\vert\; \lnot\mathsf{BadOra} \land \mathsf{pk} \in \mathcal{L}_{\mathcal{R}}\right] \\
&\quad + \Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] && \text{(By Eq. (27))} \\
&= \frac{\lvert \mathsf{im}(G_{\boldsymbol{H}}) \rvert}{\lvert \mathsf{codom}(G_{\boldsymbol{H}}) \rvert} \cdot \Pr_{\boldsymbol{y} \leftarrow\$ \mathsf{im}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, \boldsymbol{y}) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] + \Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] \\
&\le \frac{\lvert \mathsf{im}(G_{\boldsymbol{H}}) \rvert}{\lvert \mathsf{codom}(G_{\boldsymbol{H}}) \rvert} \cdot \frac{\lvert \mathsf{dom}(G_{\boldsymbol{H}}) \rvert}{\lvert \mathsf{im}(G_{\boldsymbol{H}}) \rvert} \cdot \Pr_{\boldsymbol{e} \leftarrow\$ \mathsf{dom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, G_{\boldsymbol{H}}(\boldsymbol{e})) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] \\
&&& \text{(By Lemma 8.8 for such a PRG adversary that } \lnot\mathsf{BadOra} \text{ must hold)} \\
&\quad + \Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] \\
&= \frac{\ell_{\mathsf{bs}}^{w}}{2^{m-k}} \cdot \Pr_{\boldsymbol{e} \leftarrow\$ \mathsf{dom}(G_{\boldsymbol{H}})}\left[\mathcal{A}_{\mathsf{PRG}}(G_{\boldsymbol{H}}, G_{\boldsymbol{H}}(\boldsymbol{e})) = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] + \Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] \\
&= \frac{\ell_{\mathsf{bs}}^{w}}{2^{m-k}} \cdot \Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}) = 1\right] + \Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right]. && \text{(By the definitions of } \mathsf{G}_2 \text{ and } \mathcal{A}_{\mathsf{PRG}}\text{)}
\end{aligned}
\]

Combining the above inequality with Eq. (26), we have an upper bound

\[
\begin{aligned}
&\Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}) = 1\right] \\
&\le \left(1 - \frac{\ell_{\mathsf{bs}}^{w}}{2^{m-k}}\right)^{-1} \cdot \left(\Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] + \mathsf{AdvRSD}_{\mathcal{A}_{\mathsf{RSD}}}(m, k, w) + 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\right).
\end{aligned}\tag{28}
\]

- \(\mathsf{G}_5\). This game is identical to the previous one, except that it receives \((\mathsf{msg}, \sigma)\) from \(\mathcal{A}\), runs ReSolveD-\(\alpha\).Verify\((\mathsf{pk}, \mathsf{msg}, \sigma)\) but uses its sampled \((\boldsymbol{H}, \boldsymbol{y})\) therein without using \(\mathsf{pk}\), uses the internal results in this verification to construct a signature \(\sigma'\) of the form (as per Eq. (18)) in FS[R\(\alpha\)-IP], and outputs whatever the following modified verifier of FS[R\(\alpha\)-IP] outputs on \(\mathsf{pk}' = (\boldsymbol{H}, \boldsymbol{y})\), \(\mathsf{msg}\), and \(\sigma'\). This game works as follows:
  - It parses the signature of \(\mathcal{A}\) as:

    \[
    \sigma = (\mathsf{iv}, (\boldsymbol{c}_{\alpha})_{\alpha \in [1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \mathsf{ctr}, \mathsf{decom}_I, \mathsf{chall}_3)
    \]

    and uses these values in the constructed \(\sigma'\).
  - It uses \((\mathsf{com}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}\) reconstructed from \(\mathsf{decom}_I\) (as per BAVC.Verify) for the commitments \((\mathsf{com}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}\) in the constructed \(\sigma'\).
  - It uses the value \(\tilde{\boldsymbol{Q}}\) computed at the step 7 of ReSolveD-\(\alpha\).Verify for the value \(\tilde{\boldsymbol{V}}\) in the constructed \(\sigma'\).
  - It uses the value \(\tilde{a}_0\) computed at the step 10 of ReSolveD-\(\alpha\).Verify for the value \(\tilde{a}_0\) in the constructed \(\sigma'\).

<!-- PDF page 84 -->

  - The modified verifier is identical to the verifier of FS[R\(\alpha\)-IP], except that it will not output \(\mathsf{reject}\) for the two cases for the message \(\mathsf{pmsg}_0\) (see Item 4).

By the above \(((\mathsf{com}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}, \tilde{\boldsymbol{V}}, \tilde{a}_0)\), it is trivial that this modified verifier never outputs \(\mathsf{reject}\) for \(\mathsf{pmsg}_2\), \(\mathsf{pmsg}_3\), and \(\mathsf{pmsg}_4\). As a result, this game (i.e., the modified verifier with the given \((\mathsf{pk}', \mathsf{msg}, \sigma')\)) outputs 1 if and only if ReSolveD-\(\alpha\).Verify\((\mathsf{pk}, \mathsf{msg}, \sigma) \overset{?}{=} \mathsf{accept}\) (i.e., the previous game outputs 1). We have

\[
\Pr\left[\mathsf{G}_4(Q_{\mathcal{O}}) = 1\right] = \Pr\left[\mathsf{G}_5(Q_{\mathcal{O}}) = 1\right].\tag{29}
\]

We stress that, in the games subsequent to (including) this game, the modifier verifier need not call MatHash in RSD.SampleMatrix to spawn \(\boldsymbol{H}\), which is locally sampled by the games.

- \(\mathsf{G}_6\). This game is identical to the previous one, except that its modified verifier additionally outputs \(\mathsf{reject}\) for the case (i) in the message \(\mathsf{pmsg}_0\) (see Item 4). This modification makes this game return 0 for the case (i) in \(\mathsf{pmsg}_0\). We use a reduction to the almost injectivity of \(\mathsf{PRG}'\) (in LeafHash to compute \((\mathsf{com}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}\)) against an adversary \(\mathcal{A}_{\mathsf{Inj}}\) to prove

\[
\left\lvert \Pr\left[\mathsf{G}_5(Q_{\mathcal{O}}) = 1\right] - \Pr\left[\mathsf{G}_6(Q_{\mathcal{O}}) = 1\right] \right\rvert \le \mathsf{AdvInj}_{\mathcal{A}_{\mathsf{Inj}}}^{\mathsf{E},\mathsf{PRG}'}(Q_{\mathsf{E}} + L, L) + 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right).\tag{30}
\]

Due to the definition of the case (i), we define an event CollPre that there exist \(\alpha \in [0,\tau)\) and \(i \in [0,N_{\alpha})\) such that \(\mathsf{com}_i^{\alpha}\) has at least two pre-images. We observe that \(\mathsf{G}_5\) and \(\mathsf{G}_6\) are in the same probability space, and the two games proceed identically conditioned on the event \(\lnot\)CollPre. Using the well-known difference lemma [Sho04], we have

\[
\left\lvert \Pr\left[\mathsf{G}_5(Q_{\mathcal{O}}) = 1\right] - \Pr\left[\mathsf{G}_6(Q_{\mathcal{O}}) = 1\right] \right\rvert \le \Pr\left[\mathsf{CollPre}\right].
\]

Assume that Eq. (30) does not hold for contradiction and construct the following quantum adversary \(\mathcal{A}_{\mathsf{Inj}}\) that internally runs \(\mathcal{A}\) to break the almost injectivity:

1. Given the quantum oracle access to \(\mathsf{E}\), \(\mathcal{A}_{\mathsf{Inj}}\) uses \(\mathsf{E}\) for \(\mathcal{A}\)'s quantum queries to \(\mathsf{E}\).
2. \(\mathcal{A}_{\mathsf{Inj}}\) locally emulates the oracles in \(\mathcal{O} \setminus \{\mathsf{E}\}\) for \(\mathcal{A}\). Let BadOra be the event that this emulation is not perfect.
3. \(\mathcal{A}_{\mathsf{Inj}}\) follows \(\mathsf{G}_6\) with the adversary \(\mathcal{A}\) to reconstruct \((\mathsf{com}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}\) and sends

\[
(\mathsf{iv}, \{(0, \mathsf{com}_i^{\alpha})\}_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}),
\]

where \(\mathsf{iv}\) is included in \(\mathcal{A}\)'s signature \(\sigma\), to the challenger of the almost injectivity game.

During this reconstruction, \(\mathcal{A}_{\mathsf{Inj}}\) can make at most \(L\) more quantum queries to \(\mathsf{E}\) so that there are at most \(Q_{\mathsf{E}} + L\) quantum queries to \(\mathsf{E}\). Conditioned on \(\lnot\)BadOra, such a game is the almost injective game so that \(\Pr\left[\mathsf{CollPre} \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \mathsf{AdvInj}_{\mathcal{A}_{\mathsf{Inj}}}^{\mathsf{E},\mathsf{PRG}'}(Q_{\mathsf{E}} + L, L)\). From the emulation loss of Lemma 8.12 for \(\mathsf{E}'\) and \(\mathsf{E}''\) (each of which has \(\lvert \mathcal{X} \rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[\mathsf{BadOra}\right] \le 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the above results, we prove a contradiction so that Eq. (30) holds.

- \(\mathsf{G}_7\). This game is identical to the previous one, except that its modified verifier additionally outputs \(\mathsf{reject}\) for the case (ii) in the message \(\mathsf{pmsg}_0\) (see Item 4). Note that this hybrid is perfectly indistinguishable from the previous one as the reconstructed \((\mathsf{com}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})}\) follow BAVC.Verify and have at most one \(\mathsf{com}_{i_{\alpha}}^{\alpha}\) (which is given in the adversary's \(\mathsf{decom}_I\)) with no pre-image for each \(\alpha \in [0,\tau)\). Therefore, the case (ii) never happens so that

\[
\Pr\left[\mathsf{G}_6(Q_{\mathcal{O}}) = 1\right] = \Pr\left[\mathsf{G}_7(Q_{\mathcal{O}}) = 1\right].\tag{31}
\]

<!-- PDF page 85 -->

**Game** \(\mathsf{GameRP}_{\mathcal{A}}^{b}(Q, R)\)

1: \(\mathcal{O}_0 \leftarrow\$ \mathcal{F}_{X,Y}, \mathcal{O}_1 := \mathcal{O}_0\) \
2: \(y' \leftarrow\$ \mathcal{A}^{\mathcal{O}_b}()\) \
3: **for** \(i \in [R]\) : \
4: &emsp;\((z, x, y) \leftarrow\$ \mathsf{Orac}(y')\) \
5: &emsp;\(\mathcal{O}_1 \leftarrow\$ \mathcal{O}_1[x \mapsto y]\) \
6: &emsp;\(y' \leftarrow\$ \mathcal{A}^{\mathcal{O}_b}(z)\) \
7: **return** \(b' := (y' = 1)\)

\(\mathsf{Orac}(y')\)

1: Parse \(y'\) as a distribution \(p\) over \(X \times \{0,1\}^{*}\) \
2: \((x, x') \leftarrow\$ p\) \
3: \(y \leftarrow\$ Y\) \
4: **return** \((x, x'), x, y\)

**Figure 8:** The adaptive reprogramming game in QROM.

- \(\mathsf{G}_8\). This game is identical to the previous one, except that it locally emulates the random oracle CoinHash (i.e., returning uniform \((r, \mathsf{iv})\)) using the compressed oracle technique for \(\mathcal{A}\). Since the modified verifier does not invoke CoinHash, this game is perfectly indistinguishable from the previous one. Notice that the verifier run by this game is identical to the FS[R\(\alpha\)-IP] verifier, which is explicitly given \(\boldsymbol{H}\) and does not call MatHash in RSD.SampleMatrix. This game is the soundness game of FS[R\(\alpha\)-IP] given the oracles in \(\mathcal{O}'\). Therefore, we have

\[
\Pr\left[\mathsf{G}_7(Q_{\mathcal{O}}) = 1\right] = \Pr\left[\mathsf{G}_8(Q_{\mathcal{O}}) = 1\right] = \mathsf{AdvSnd}_{\mathcal{A}}^{\mathcal{O}',\mathsf{FS[R\alpha\text{-}IP]}}(Q_{\mathcal{O}'}).\tag{32}
\]

Based on Eq. (23), Eq. (24), Eq. (25), Eq. (28), Eq. (29), Eq. (30), Eq. (31), and Eq. (32), we can prove this theorem.

**Quantum-list unpredictability of VOLE.Commit.** This quantum-list unpredictability is to ensure that the quantum adversary, given the access to QROMs, cannot predict the honestly generated commitment, based on which the Fiat-Shamir challenge \(\mathsf{chall}_1\) will be computed. It will be used to prove the EUF-CMA security.

**Lemma 8.9 (Adaptive Reprogramming in QROM [LGX25]).** Let \(X\) and \(Y\) be two finite sets. Let \(\mathcal{A}\) be any stateful quantum adversary making at most \(Q\) quantum queries to \(\mathcal{O}_b\) as per the adaptive reprogramming game \(\mathsf{GameRP}_{\mathcal{A}}^{b}(Q, R)\) in Fig. 8 for \(b \in \{0,1\}\). Let \(p_X^i\) be the \(i\)-th marginal distribution over \(X\) parsed by \(\mathsf{Orac}\), \(p_{X,\max}^i = \mathbb{E}(\max_x p_X^i(x))\) be the expectation taken over \(\mathcal{A}\)'s behavior until the \(i\)-th query to \(\mathsf{Orac}\), and \(p_{X,\max} \ge p_{X,\max}^i\) for any \(i \in [R]\). We have

\[
\left\lvert \Pr\left[\mathsf{GameRP}_{\mathcal{A}}^{0}(Q, R) = 1\right] - \Pr\left[\mathsf{GameRP}_{\mathcal{A}}^{1}(Q, R) = 1\right] \right\rvert \le 2\sqrt{2} \cdot \sqrt{R \cdot Q \cdot p_{X,\max}}.
\]

**Definition 8.3 (Quantum-List Unpredictability [BBB<sup>+</sup>25]).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\mathcal{B}^{\mathcal{O}}\) be an algorithm using these oracles. \(\mathcal{B}^{\mathcal{O}}\) is \((Q_{\mathcal{O}}, Q, \varepsilon)\)-quantum-list-unpredictable if for any stateful quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\),

\[
\mathsf{AdvUP}_{\mathcal{A}}^{\mathcal{O},\mathcal{B}}(Q_{\mathcal{O}}, Q) = \left\lvert \Pr\left[\mathsf{GameUP}_{\mathcal{A}}^{\mathcal{O},\mathcal{B},0}(Q_{\mathcal{O}}, Q) = 1\right] - \Pr\left[\mathsf{GameUP}_{\mathcal{A}}^{\mathcal{O},\mathcal{B},1}(Q_{\mathcal{O}}, Q) = 1\right] \right\rvert \le \varepsilon,
\]

where the quantum-list unpredictability game \(\mathsf{GameUP}_{\mathcal{A}}^{\mathcal{O},\mathcal{B},b}\) for \(b \in \{0,1\}\) is defined in Fig. 9.

**Lemma 8.10 (Quantum-List Unpredictability of VOLE.Commit).** Consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash, with \(Q_{\mathsf{E}}\) queries,

<!-- PDF page 86 -->

**Game** \(\mathsf{GameUP}_{\mathcal{A}}^{\mathcal{O},\mathcal{B},b}(Q_{\mathcal{O}}, Q)\)

1: \(\lvert x \rangle \leftarrow\$ \mathcal{A}^{\mathcal{O}}()\), where \(\lvert x \rangle\) is a quantum register holding a superposition of a \(Q\)-element list \(x = (x_i)_{i \in [Q]}\), which guesses the output of \(\mathcal{B}\) \
2: \(c \leftarrow\$ \mathcal{B}^{\mathcal{O}}()\) \
3: \(b' := 1\) \
4: **if** \(b = 1\) : \
5: &emsp;Apply a binary measurement to \(\lvert x \rangle\) to test the membership \(b'' := (c \in x)\) in superposition \
6: &emsp;**if** \(b'' = 1\) : \(b' := 0\) \
7: **if** \(b' = 1\) : \(b' \leftarrow\$ \mathcal{A}^{\mathcal{O}}(\lvert x \rangle, c)\) \
8: **return** \(b'\)

**Figure 9:** The quantum-list unpredictability game.

- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries,
- BAVCHash is a random oracle in BAVC.Commit, with \(Q_{\mathsf{BAVCHash}}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\chi\) be a uniform distribution over \(\{0,1\}^{\lambda}\). For any quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) quantum queries respectively to the oracles in \(\mathcal{O}\) and having \(Q\) guesses in \(\lvert x \rangle\),

\[
\begin{aligned}
&\mathsf{AdvUP}_{\mathcal{A}}^{\mathcal{O},\mathsf{VOLE.Commit}}(Q_{\mathcal{O}}, Q) \\
&\le 2 \cdot \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathsf{E}',\mathsf{CCR}}\left(Q_{\mathsf{E}'} + \frac{3L}{2} + 2\lceil \log L \rceil + 5, 2\lceil \log L \rceil + 5, \chi\right) + \frac{(2\lceil \log L \rceil + 5)^2}{2^{\lambda-1}} \\
&\quad + \mathsf{AdvPRG}_{\mathcal{A}_{\mathsf{PRG}}}^{\mathsf{E},\mathsf{PRG}'}(Q_{\mathsf{E}}) + 2\sqrt{2} \cdot \frac{\sqrt{Q_{\mathsf{BAVCHash}} + 1}}{2^{\lambda}} + \frac{2\sqrt{Q}}{2^{\lambda}} + \frac{Q}{2^{2\lambda}} + 4 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right),
\end{aligned}
\]

where \(\varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\) is from Lemma 8.12,

- \(\mathsf{PRG}' : \boldsymbol{x} \in \{0,1\}^{\lambda} \mapsto \mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, 0^8; 2\lambda) \in \{0,1\}^{2\lambda}\) is an \(\mathsf{E}\)-based PRG for some fixed \(\mathsf{iv}\) (Theorem 8.8), and
- \(\mathsf{CCR} : \boldsymbol{x} \in \{0,1\}^{\lambda} \mapsto \mathsf{TCCR}(\boldsymbol{x}, \boldsymbol{s}, \mathsf{iv}) \in \{0,1\}^{\lambda}\) is an \(\mathsf{E}'\)-based CCR hash function for some fixed \(\boldsymbol{s}\) and (uniform) \(\mathsf{iv}\) (Theorem 8.13).

*Proof.* We introduce the following hybrid argument.

- \(\mathsf{G}_0\). This game is the real quantum-list unpredictability game.

\[
\Pr\left[\mathsf{G}_0(Q_{\mathcal{O}}, Q) = 1\right] = \Pr\left[\mathsf{GameUP}_{\mathcal{A}}^{\mathcal{O},\mathcal{B},0}(Q_{\mathcal{O}}, Q) = 1\right].\tag{33}
\]

- \(\mathsf{G}_1\). This game is identical to the previous one, except that in VOLE.Commit, it replaces the leftmost leaf seed \(\mathsf{seed}_0^0\) (which lies in the leftmost punctured path \(0^h\) in a possibly not full pseudorandom correlated GGM tree [GYW<sup>+</sup>23] of the height \(h = \lceil \log L \rceil\)) and the at most \(h\) off-path nodes adjacent to the path \(0^h\) by random values in \(\{0,1\}^{\lambda}\). We use a reduction to the CCR for NNQs (see Lemma 3.1) against an adversary \(\mathcal{A}_{\mathsf{NNQ}}\) to prove

\[
\begin{aligned}
&\left\lvert \Pr\left[\mathsf{G}_0(Q_{\mathcal{O}}, Q) = 1\right] - \Pr\left[\mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1\right] \right\rvert \\
&\le 2 \cdot \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathsf{E}',\mathsf{CCR}}\left(Q_{\mathsf{E}'} + \frac{3L}{2} + 2\lceil \log L \rceil + 5, 2\lceil \log L \rceil + 5, \chi\right) + \frac{(2\lceil \log L \rceil + 5)^2}{2^{\lambda-1}} + \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right).
\end{aligned}\tag{34}
\]

Assume that Eq. (34) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{NNQ}}\) that internally runs \(\mathcal{A}\) to break the CCR for NNQs:

<!-- PDF page 87 -->

1. Given the quantum oracle access to \(\mathsf{E}'\), \(\mathcal{A}_{\mathsf{NNQ}}\) uses \(\mathsf{E}'\) for \(\mathcal{A}\)'s quantum queries to \(\mathsf{E}'\).
2. \(\mathcal{A}_{\mathsf{NNQ}}\) locally emulates the oracles in \(\{\mathsf{E}, \text{BAVCHash}\}\) for \(\mathcal{A}\). Let BadOra be the event that this emulation is not perfect.
3. Given the access to the NNQ oracle \(\mathcal{O}_{\mathsf{NNQ}}\), \(\mathcal{A}_{\mathsf{NNQ}}\) proceeds as follows:
   - \(\mathcal{A}_{\mathsf{NNQ}}\) queries \(\mathcal{O}_{\mathsf{NNQ}}\) with \(q_0 : \mathsf{sum}_0 := 0^{\lambda}\), \(q'_0 : l := \mathtt{const}_0\), and \(q''_0 : r := \mathtt{const}_1\).
   - For each \(i \in [h-1]\), \(\mathcal{A}_{\mathsf{NNQ}}\) queries \(\mathcal{O}_{\mathsf{NNQ}}\) with \(q_{i+1} : \mathsf{sum}_{i+1} := Q(\mathsf{sum}_i, 1)\) and \(q'_{i+1} ::= \mathsf{off}_{i+1} := \mathsf{sum}_{i+1} \oplus \mathsf{sum}_i\).
   - \(\mathcal{A}_{\mathsf{NNQ}}\) queries \(\mathcal{O}_{\mathsf{NNQ}}\) with \(q_h : x := \mathsf{sum}_{h-1} \oplus l\) and \(q'_h : x' := \mathsf{sum}_{h-1} \oplus r\).
   - \(\mathcal{A}_{\mathsf{NNQ}}\) queries \(\mathcal{O}_{\mathsf{NNQ}}\) with \(q_{h+1} : \mathsf{seed}_0^0 := Q(x, 0)\) and \(q'_{h+1} : \mathsf{off}_h := Q(x', 0)\).
4. \(\mathcal{A}_{\mathsf{NNQ}}\) uses the returned \(\mathsf{seed}_0^0\) and \(\{\mathsf{off}_i\}_{i \in [1,h]}\) to reconstruct all \((\mathsf{seed}_i^{\alpha})_{i \in [0,N_{\alpha})}\) as per the tree expansion in VOLE.Commit and honestly follows the rest of computation to obtain \(c\) as the output of VOLE.Commit.
5. \(\mathcal{A}_{\mathsf{NNQ}}\) outputs whatever the quantum-list unpredictability game outputs.

\(\mathcal{A}_{\mathsf{NNQ}}\) makes \(2h + 5\) NNQs to its given NNQ oracle and, in the step 4 as above, at most \(\frac{3L}{2}\) more queries to \(\mathsf{E}'\) to run CCR to obtain the leaf seeds \((\mathsf{seed}_i^{\alpha})_{\alpha \in [0,\tau), i \in [0,N_{\alpha})} \setminus \{\mathsf{seed}_0^0\}\) rooted with the off-path nodes \(\{\mathsf{off}_i\}_{i \in [1,h]}\) adjacent to the path \(0^h\).

If \(\mathcal{O}_{\mathsf{NNQ}} = \mathsf{Real}_{\mathsf{CCR},\Delta}^{\mathsf{E}'}\), the distribution of \(c\) (for \(\boldsymbol{r} = \Delta \leftarrow\$ \chi\)) is that in the previous game conditioned on \(\lnot\)BadOra:

\[
\Pr\left[\mathcal{A}_{\mathsf{NNQ}}^{\mathsf{E}',\mathsf{Real}_{\mathsf{CCR},\Delta}^{\mathsf{E}'}}() = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \Pr\left[\mathsf{G}_0(Q_{\mathcal{O}}, Q) = 1\right].
\]

If \(\mathcal{O}_{\mathsf{NNQ}} = \mathsf{Ideal}_{\mathsf{CCR}}^{\mathsf{E}'}\), the leftmost leaf seed and the at most \(h\) off-path nodes are as uniform as in this game, leading to the distribution of \(c\) in this game conditioned on \(\lnot\)BadOra:

\[
\Pr\left[\mathcal{A}_{\mathsf{NNQ}}^{\mathsf{E}',\mathsf{Ideal}_{\mathsf{CCR}}^{\mathsf{E}'}}() = 1 \;\middle\vert\; \lnot\mathsf{BadOra}\right] = \Pr\left[\mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1\right].
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}\) (which has \(\lvert \mathcal{X} \rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of BAVCHash from the compressed oracle technique, we have \(\Pr\left[\mathsf{BadOra}\right] \le \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we prove a contradiction against Lemma 3.1 for the specified \(\mathcal{A}_{\mathsf{NNQ}}\), showing that Eq. (34) holds.

- \(\mathsf{G}_2\). This game is identical to the previous one, except that in VOLE.Commit, it replaces the leftmost commitment \(\mathsf{com}_0^0\) by a random value in \(\{0,1\}^{2\lambda}\). We use a reduction to the PRG security of \(\mathsf{PRG}'\) (called in LeafHash) against an adversary \(\mathcal{A}_{\mathsf{PRG}}\) to prove that

\[
\left\lvert \Pr\left[\mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1\right] - \Pr\left[\mathsf{G}_2(Q_{\mathcal{O}}, Q) = 1\right] \right\rvert \le \mathsf{AdvPRG}_{\mathcal{A}_{\mathsf{PRG}}}^{\mathsf{E},\mathsf{PRG}'}(Q_{\mathsf{E}}) + \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right).\tag{35}
\]

Assume that Eq. (35) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{PRG}}\) that invokes \(\mathcal{A}\) to break the PRG security:

1. Given the quantum oracle access to \(\mathsf{E}\), \(\mathcal{A}_{\mathsf{PRG}}\) uses \(\mathsf{E}\) for \(\mathcal{A}\)'s quantum queries to \(\mathsf{E}\).
2. \(\mathcal{A}_{\mathsf{PRG}}\) locally emulates the oracles in \(\{\mathsf{E}', \text{BAVCHash}\}\) for \(\mathcal{A}\). Let BadOra be the event that this emulation is not perfect.
3. Given some PRG challenge \(y\), \(\mathcal{A}_{\mathsf{PRG}}\) uses \(y\) as \(\mathsf{com}_0^0\) to proceed as in \(\mathsf{G}_1\).
4. \(\mathcal{A}_{\mathsf{PRG}}\) outputs whatever the quantum-list unpredictability game outputs.

<!-- PDF page 88 -->

\(\mathcal{A}_{\mathsf{PRG}}\) makes at most \(Q_{\mathsf{E}}\) queires to \(\mathsf{E}\). If \(\mathcal{A}_{\mathsf{PRG}}\) is given \(y = \mathsf{PRG}'(\mathsf{seed}_0^0)\) for some uniform \(\mathsf{seed}_0^0\) as in the real PRG game, the execution is \(\mathsf{G}_1\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr_{\mathsf{seed}_0^0}\left[ \mathcal{A}_{\mathsf{PRG}}^{\mathsf{E}}(\mathsf{PRG}'(\mathsf{seed}_0^0)) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1 \right] .
\]

If \(\mathcal{A}_{\mathsf{PRG}}\) is given some uniform \(y\), the execution is \(\mathsf{G}_2\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr_{y}\left[ \mathcal{A}_{\mathsf{PRG}}^{\mathsf{E}}(y) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q) = 1 \right] .
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}'\) (which has \(\lvert\mathcal{X}\rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of BAVCHash from the compressed oracle technique, we have \(\Pr\left[ \mathsf{BadOra} \right] \le \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we have that \(\mathcal{A}_{\mathsf{PRG}}\) breaks the PRG security conditioned on \(\neg\mathsf{BadOra}\) so that Eq. (35) holds.

- \(\mathsf{G}_3\). This game is identical to the previous one, except that in VOLE.Commit, it replaces the output commitment \(\mathsf{com}\) by a random value in \(\{0,1\}^{2\lambda}\). We use a reduction to the adaptive reprogramming game (Fig. 8) against an adversary \(\mathcal{A}_{\mathsf{RP}}\) to prove

\[
\left\lvert \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \le 2\sqrt{2} \cdot \frac{\sqrt{Q_{\mathsf{BAVCHash}} + 1}}{2^{\lambda}} + 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) . \tag{36}
\]

Assume that Eq. (36) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{RP}}\) that internally runs \(\mathcal{A}\) as a subroutine (where \(\mathcal{O}_0 = \mathsf{BAVCHash}\) in the game):

1. Given the quantum oracle access to \(\mathcal{O}_b\), \(\mathcal{A}_{\mathsf{RP}}\) uses \(\mathcal{O}_b\) for \(\mathcal{A}\)'s quantum queries to BAVCHash.
2. \(\mathcal{A}_{\mathsf{RP}}\) locally emulates the oracles in \(\{\mathsf{E}, \mathsf{E}'\}\) for \(\mathcal{A}\). Let \(\mathsf{BadOra}\) be the event that this emulation is not perfect.
3. When it is time to compute the output \(c\) of VOLE.Commit, \(\mathcal{A}_{\mathsf{RP}}\) defines a distribution \(y'\) over \(X = \{0,1\}^{2\lambda L} \times \{0,1\}^{120}\) such that the first \(2\lambda\) bits (i.e., \(\mathsf{com}_0^0\)) is uniform while the other part is fixed to \(((\mathsf{com}_i^\alpha)_{\alpha \in [0,\tau), i \in [0,N_\alpha)} \setminus \{\mathsf{com}_0^0\}, \mathsf{iv})\), receives

   \[
   x = ((\mathsf{com}_i^\alpha)_{\alpha \in [0,\tau), i \in [0,N_\alpha)}, \mathsf{iv}),
   \]

   and queries \(\mathcal{O}_b\) with \(x\) to obtain \(\mathsf{com}\) as a part of \(c\).
4. \(\mathcal{A}_{\mathsf{RP}}\) outputs whatever the quantum-list unpredictability game outputs.

\(\mathcal{A}_{\mathsf{RP}}\) makes at most \(Q_{\mathsf{BAVCHash}} + 1\) adaptive quantum queries to \(\mathcal{O}_b\). If \(b = 0\), \(\mathcal{O}_0 = \mathsf{BAVCHash}\) implies that the view of \(\mathcal{A}\) is identically distributed as in \(\mathsf{G}_2\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameRP}^0_{\mathcal{A}_{\mathsf{RP}}}(Q_{\mathsf{BAVCHash}} + 1, 1) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q) = 1 \right] .
\]

If \(b = 1\), \(\mathcal{O}_1\) is identically distributed as in \(\mathsf{G}_3\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameRP}^1_{\mathcal{A}_{\mathsf{RP}}}(Q_{\mathsf{BAVCHash}} + 1, 1) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q) = 1 \right] .
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}\) and \(\mathsf{E}'\) (each of which has \(\lvert\mathcal{X}\rvert \ge \frac{\lambda}{2}\) due to the implementation), we have \(\Pr\left[ \mathsf{BadOra} \right] \le 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we prove a contradiction against Lemma 8.9 for \(Q = Q_{\mathsf{BAVCHash}} + 1\), \(R = 1\), and \(p_{X,\max} \le \frac{1}{2^{2\lambda}}\), showing that Eq. (36) holds.

<!-- PDF page 89 -->

- \(\mathsf{G}_4\). This game is identical to the previous one, except that it applies the binary measurement at the step 5 to test the membership \(b'' := (\mathsf{VOLE.Commit}(r, \boldsymbol{s}, \mathsf{iv}) \in x)\) in superposition but does not perform the step 6. Let \(\varepsilon\) be the probability that this measurement returns \(b'' = 1\) (which will be analyzed in the end of this proof). From the gentle measurement lemma, the original state and post-measurement state of the quantum register \(\lvert x\rangle\) have a disturbance at most \(2\sqrt{\varepsilon}\), which upper bounds the advantage of \(\mathcal{A}\). As a result, we have

\[
\left\lvert \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \le 2\sqrt{\varepsilon}. \tag{37}
\]

- \(\mathsf{G}_5\). This game is identical to the previous one, except that it further performs the step 6. It is the ideal quantum-list unpredictability game. Moreover, this game proceeds in the same probability space as the previous game so that \(\varepsilon\) is equivalently defined and quantitatively identical. Since this game and the previous game are identical unless the binary measurement returns \(b'' = 1\), the difference lemma [Sho04] gives

\[
\begin{aligned}
& \left\lvert \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{G}_5(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \\
& = \left\lvert \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{GameUP}^{\mathcal{O},\mathcal{B},1}_{\mathcal{A}}(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \le \varepsilon.
\end{aligned} \tag{38}
\]

Finally, we consider how to bound \(\varepsilon\) in the probability space underlying \(\mathsf{G}_5\). To maximize \(\varepsilon\), we without loss of generality assume that each of the \(Q\) guesses in \(x\) is stored in its own quantum sub-register so that \(\lvert x\rangle = \otimes_{i \in [Q]} \lvert x_i\rangle\) (where each \(\lvert x_i\rangle\) is a computational basis state). For any fixed output \(c\) of VOLE.Commit, the projector \(P_c^{\mathsf{No}}\) meaning \(c\) not in any sub-register is

\[
P_c^{\mathsf{No}} = \bigotimes_{i \in [Q]} (I - \lvert c\rangle\langle c\rvert)_i
\]

and the projector \(P_c^{\mathsf{Yes}} = I^{\otimes Q} - P_c^{\mathsf{No}}\) corresponds to \(c\) in some sub-register. Applying the binary measurement to \(\lvert x\rangle\), we have for any fixed \(c\),

\[
\begin{aligned}
\Pr\left[ b'' = 1 \;\middle\vert\; c \right] &= \langle x\rvert P_c^{\mathsf{Yes}} \lvert x\rangle \\
&= 1 - \langle x\rvert P_c^{\mathsf{No}} \lvert x\rangle \\
&= 1 - \prod_{i \in [Q]} \langle x_i\rvert (I - \lvert c\rangle\langle c\rvert) \lvert x_i\rangle \\
&= 1 - \prod_{i \in [Q]} (1 - \lvert\langle x_i \mid c\rangle\rvert^2) \\
&= 1 - \prod_{i \in [Q]} (1 - \delta_{x_i,c}) \qquad \text{(Since } \lvert x_i\rangle \text{ and } \lvert c\rangle \text{ are computational basis states)} \\
&= \mathbb{1}(c \in x)
\end{aligned}
\]

where the Kronecker delta \(\delta_{x_i,c} = 1\) if \(x_i = c\) and \(\delta_{x_i,c} = 0\) otherwise. Therefore,

\[
\begin{aligned}
\varepsilon = \Pr\left[ b'' = 1 \right] &= \sum_c \Pr\left[ b'' = 1 \;\middle\vert\; c \right] \cdot \Pr\left[ c \right] \\
&\le \sum_c \Pr\left[ b'' = 1 \;\middle\vert\; c \right] \cdot \frac{1}{2^{2\lambda}} \qquad \text{(Since the uniform } \mathsf{com} \in \{0,1\}^{2\lambda} \text{ is a part of } c\text{)} \\
&= \frac{1}{2^{2\lambda}} \cdot \sum_c \mathbb{1}(c \in x) \\
&\le \frac{Q}{2^{2\lambda}}. \qquad \text{(Since the sum counts the distinct elements in } x\text{)}
\end{aligned}
\]

Using this bound with Eq. (33), Eq. (34), Eq. (35), Eq. (36), Eq. (37), and Eq. (38), we can prove the target bound. \(\square\)

<!-- PDF page 90 -->

**Game** \(\mathsf{GameMH}^{\mathcal{O},\mathsf{VOLE.Commit},b}_{\mathcal{A}}(Q_{\mathcal{O}}, Q)\)

1: **for** \(i \in [Q]\) : \
2: &emsp;\((\mu^i, \boldsymbol{s}^i) \xleftarrow{\$} \{0,1\}^{2\lambda} \times \{0,1\}^{\lambda}\) \
3: &emsp;\((r^i, \mathsf{iv}^i) \xleftarrow{\$} \{0,1\}^{\lambda} \times \{0,1\}^{120}\) \
4: &emsp;\((\mathsf{com}^i, \mathsf{decom}^i, (\boldsymbol{c}^i_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}^i, \boldsymbol{V}^i) \xleftarrow{\$} \mathsf{VOLE.Commit}(r^i, \mu^i, \boldsymbol{s}^i, \mathsf{iv}^i)\) \
5: &emsp;\(\mathsf{chall}^i_3 \xleftarrow{\$} \{0,1\}^{\lambda - w_{\mathsf{grind}}} \Vert 0^{w}_{\mathsf{grind}}\) such that \(I^i := \mathsf{VOLE.ChalDecAll}(\mathsf{chall}^i_3)\) does not abort \(\mathsf{BAVC.Open}\) \
6: &emsp;\(\mathsf{decom}^i_{I^i} := \mathsf{BAVC.Open}(\mathsf{decom}^i, I^i)\) \
7: &emsp;**if** \(b = 1\) : \
8: &emsp;&emsp;\(((\boldsymbol{c}^i_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}^i) \xleftarrow{\$} (\mathbb{F}_2^{\ell_{\mathsf{vole}}})^{\tau}\) \
9: &emsp;\(\mathcal{A}^{\mathcal{O}}(\mathsf{com}^i, (\boldsymbol{c}^i_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}^i, \mathsf{chall}^i_3, \mathsf{decom}^i_{I^i})\) \
10: \(b' \xleftarrow{\$} \mathcal{A}^{\mathcal{O}}()\) \
11: **return** \(b'\)

**Figure 10:** The multi-hiding game of VOLE.Commit.

**EUF-KO security of ReSolveD-\(\alpha\) \(\Rightarrow\) EUF-CMA security of ReSolveD-\(\alpha\).** We finish the picture by proving the multi-hiding property of the commitment scheme and putting all things established before together to prove the EUF-CMA security.

**Lemma 8.11 (Multi-Hiding of VOLE.Commit).** Consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash and VOLE.ConvertToVOLE, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\chi\) be a uniform distribution over \(\{0,1\}^{\lambda}\). For any stateful quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) quantum queries respectively to the oracles in \(\mathcal{O}\),

\[
\begin{aligned}
& \mathsf{AdvMH}^{\mathcal{O},\mathsf{VOLE.Commit}}_{\mathcal{A}}(Q_{\mathcal{O}}, Q) \\
& = \left\lvert \Pr\left[ \mathsf{GameMH}^{\mathcal{O},\mathsf{VOLE.Commit},0}_{\mathcal{A}}(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{GameMH}^{\mathcal{O},\mathsf{VOLE.Commit},1}_{\mathcal{A}}(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \\
& \le Q \cdot \left( 2 \cdot \mathsf{AdvCCR}^{\mathsf{E}',\mathsf{CCR}}_{\mathcal{A}_{\mathsf{CCR}}}\left( Q_{\mathsf{E}'} + \frac{3L}{2} + (2\lceil \log L \rceil + 5) \cdot \tau, (2\lceil \log L \rceil + 5) \cdot \tau, \chi \right) \right. \\
& \qquad \left. + \frac{(2\lceil \log L \rceil + 5)^2 \cdot \tau^2}{2^{\lambda - 1}} + \tau \cdot \mathsf{AdvPRG}^{\mathsf{E},\mathsf{PRG}'}_{\mathcal{A}_{\mathsf{PRG}}}(Q_{\mathsf{E}}) + 2 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) \right),
\end{aligned}
\]

where the multi-hiding game \(\mathsf{GameMH}^{\mathcal{O},\mathsf{VOLE.Commit},b}_{\mathcal{A}}(Q_{\mathcal{O}}, Q)\) for \(b \in \{0,1\}\) is defined in Fig. 10, \(\varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\) is from Lemma 8.12,

- \(\mathsf{PRG}' : \boldsymbol{x} \in \{0,1\}^{\lambda} \mapsto \mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, 0^8; 2\lambda) \Vert \mathsf{PRG}(\boldsymbol{x}, \mathsf{iv}, t; \ell_{\mathsf{vole}}) \in \{0,1\}^{2\lambda} \times \mathbb{F}_2^{\ell_{\mathsf{vole}}}\) is an \(\mathsf{E}\)-based PRG for some fixed \(\mathsf{iv}\) and \(t\) (Theorem 8.8), and
- \(\mathsf{CCR} : \boldsymbol{x} \in \{0,1\}^{\lambda} \mapsto \mathsf{TCCR}(\boldsymbol{x}, \boldsymbol{s}, \mathsf{iv}) \in \{0,1\}^{\lambda}\) is an \(\mathsf{E}'\)-based CCR hash function for some fixed \(\boldsymbol{s}\) and (uniform) \(\mathsf{iv}\) (Theorem 8.13).

*Proof.* For clarity, we introduce the following hybrid argument for \(Q = 1\) and omit the superscript \(i\) in these hybrids. We will see how to generalize it for any \(Q \ge 1\) in the end.

<!-- PDF page 91 -->

- \(\mathsf{G}_0\). This is the real multi-hiding game.

\[
\Pr\left[ \mathsf{G}_0(Q_{\mathcal{O}}, Q) = 1 \right] = \Pr\left[ \mathsf{GameMH}^{\mathcal{O},\mathsf{VOLE.Commit},0}_{\mathcal{A}}(Q_{\mathcal{O}}, Q) = 1 \right] . \tag{39}
\]

- \(\mathsf{G}_1\). This game is identical to the previous one, except that for each \(\alpha \in [0,\tau)\), it replaces the punctured leaf seed \(\mathsf{seed}^\alpha_{\Delta_\alpha}\) by a random value in \(\{0,1\}^{\lambda}\). Similar to the game hop from \(\mathsf{G}_0\) to \(\mathsf{G}_1\) in the proof of Lemma 8.10, we use a reduction to the CCR for NNQs against an adversary \(\mathcal{A}_{\mathsf{NNQ}}\), which makes at most \((2\lceil \log L \rceil + 5) \cdot \tau\) NNQs to its given NNQ oracle and at most \(\frac{3L}{2}\) more queries to \(\mathsf{E}'\) to emulate the output of VOLE.Commit for its internally used \(\mathcal{A}\) against the multi-hiding game. As a result,

\[
\begin{aligned}
& \left\lvert \Pr\left[ \mathsf{G}_0(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \\
& \le 2 \cdot \mathsf{AdvCCR}^{\mathsf{E}',\mathsf{CCR}}_{\mathcal{A}_{\mathsf{CCR}}}\left( Q_{\mathsf{E}'} + \frac{3L}{2} + (2\lceil \log L \rceil + 5) \cdot \tau, (2\lceil \log L \rceil + 5) \cdot \tau, \chi \right) \\
& \quad + \frac{(2\lceil \log L \rceil + 5)^2 \cdot \tau^2}{2^{\lambda - 1}} + \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) .
\end{aligned} \tag{40}
\]

- \(\mathsf{G}_2\). This game is identical to the previous one, except that for each \(\alpha \in [0,\tau)\), it replaces the punctured commitment \(\mathsf{com}^\alpha_{\Delta_\alpha}\) along with the VOLE payload \(\boldsymbol{u}_\alpha\) by a random value in \(\{0,1\}^{2\lambda} \times \mathbb{F}_2^{\ell_{\mathsf{vole}}}\). As the pre-image \(\mathsf{seed}^\alpha_{\Delta_\alpha}\) of \(\mathsf{com}^\alpha_{\Delta_\alpha}\) (modulo PRG in LeafHash) and the \(i = \Delta_\alpha\) additive term (modulo PRG in VOLE.ConvertToVOLE) in \(\boldsymbol{u}_\alpha = \sum_{i \in [N_\alpha]} \mathsf{PRG}(\mathsf{seed}^\alpha_i, \mathsf{iv}, i)\), which follows from VOLE.ConvertToVOLE, is hidden from the adversary and independent of other pre-images, a reduction to the PRG security of \(\mathsf{PRG}'\) shows that

\[
\begin{aligned}
& \left\lvert \Pr\left[ \mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \\
& = \left\lvert \Pr\left[ \mathsf{G}_1(Q_{\mathcal{O}}, Q) = 1 \right] - \Pr\left[ \mathsf{GameMH}^{\mathcal{O},\mathsf{VOLE.Commit},1}_{\mathcal{A}}(Q_{\mathcal{O}}, Q) = 1 \right] \right\rvert \\
& \le \tau \cdot \mathsf{AdvPRG}^{\mathsf{E},\mathsf{PRG}'}_{\mathcal{A}_{\mathsf{PRG}}}(Q_{\mathsf{E}}) + \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right),
\end{aligned} \tag{41}
\]

where the first equality comes from that \(\boldsymbol{c}_\alpha = \boldsymbol{u}_0 \oplus \boldsymbol{u}_\alpha\) for each \(\alpha \in [1,\tau)\) is uniform in this game so that \(((\boldsymbol{c}^i_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}^i)\) is as uniform as in the ideal multi-hiding game when \(Q = 1\).

To generalize the above hybrid argument for any \(Q \ge 1\), we can use it for each \(i \in [Q]\) as each execution has independent randomness, arriving at the target bound by a factor of \(Q\). \(\square\)

**Theorem 8.5 (EUF-CMA Security of ReSolveD-\(\alpha\) against Quantum Adversary).** In ReSolveD-\(\alpha\), consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash and VOLE.ConvertToVOLE, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries,
- \(\mathsf{E}''\) is an ideal cipher realizing PRG in RSD.SampleNoise, with \(Q_{\mathsf{E}''}\) queries,
- MatHash is a random oracle in RSD.SampleMatrix, with \(Q_{\mathsf{MatHash}}\) queries,
- MsgHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{MsgHash}}\) queries,
- CoinHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{CoinHash}}\) queries,
- BAVCHash is a random oracle in BAVC.Commit, with \(Q_{\mathsf{BAVCHash}}\) queries,
- \(\mathsf{FSHash}_1\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_1}\) queries,
- \(\mathsf{FSHash}_2\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_2}\) queries,

<!-- PDF page 92 -->

- \(\mathsf{FSHash}_3\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_3}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\mathcal{O}' = \{\mathsf{E}, \mathsf{E}', \mathsf{BAVCHash}\}\) and \(Q_{\mathcal{O}'} = \{Q_{\mathsf{E}} + Q_{\mathsf{sig}} \cdot 2L \cdot \lceil \frac{2\lambda + \ell_{\mathsf{vole}}}{\lambda} \rceil, Q_{\mathsf{E}'} + \frac{Q_{\mathsf{sig}} \cdot 3L}{2}, Q_{\mathsf{BAVCHash}} + Q_{\mathsf{sig}}\}\). Let \(\mathcal{O}'' = \{\mathsf{E}, \mathsf{E}'\}\) and \(Q_{\mathcal{O}''} = \{Q_{\mathsf{E}} + Q_{\mathsf{sig}} \cdot 2L \cdot \lceil \frac{2\lambda + \ell_{\mathsf{vole}}}{\lambda} \rceil, Q_{\mathsf{E}'} + \frac{Q_{\mathsf{sig}} \cdot 3L}{2}\}\). For any quantum adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) quantum queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q_{\mathsf{sig}}\) queries to the signature oracle \(\mathsf{OSig}_{\mathsf{sk}}\),

\[
\begin{aligned}
& \mathsf{AdvEUFCMA}^{\mathcal{O},\text{ReSolveD-}\alpha}_{\mathcal{A}}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) \\
& \le \frac{Q_{\mathsf{sig}}^2}{2^{\lambda}} + Q_{\mathsf{sig}} \cdot \mathsf{AdvUP}^{\mathcal{O}',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1}) + 2\sqrt{2} \cdot \sqrt{\frac{Q_{\mathsf{sig}} \cdot (Q_{\mathsf{FSHash}_2} + Q_{\mathsf{sig}})}{2^{5\lambda + 64}}} \\
& \quad + 2\sqrt{2} \cdot \sqrt{\frac{Q_{\mathsf{sig}} \cdot (Q_{\mathsf{FSHash}_3} + Q_{\mathsf{sig}})}{2^{3\lambda + 64}}} + \mathsf{AdvMH}^{\mathcal{O}'',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{MH}}}(Q_{\mathcal{O}''}, Q_{\mathsf{sig}}) \\
& \quad + (Q_{\mathsf{sig}} + 7) \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) + \mathsf{AdvEUFKO}^{\mathcal{O},\text{ReSolveD-}\alpha}_{\mathcal{A}}(Q_{\mathcal{O}}),
\end{aligned}
\]

where \(\mathsf{AdvEUFKO}^{\mathcal{O},\text{ReSolveD-}\alpha}_{\mathcal{A}}(Q_{\mathcal{O}})\) is from Theorem 8.4, \(\mathsf{AdvUP}^{\mathcal{O}',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1})\) is from Lemma 8.10, \(\mathsf{AdvMH}^{\mathcal{O}'',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{MH}}}(Q_{\mathcal{O}''}, Q_{\mathsf{sig}})\) is from Lemma 8.11, and \(\varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\) is from Lemma 8.12.

*Proof.* We introduce the following hybrid argument.

- \(\mathsf{G}_0\). This is the real EUF-CMA security game.

\[
\Pr\left[ \mathsf{G}_0(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] = \mathsf{AdvEUFCMA}^{\mathcal{O},\text{ReSolveD-}\alpha}_{\mathcal{A}}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}). \tag{42}
\]

- \(\mathsf{G}_1\). This game is identical to the previous one, except that the signature oracle \(\mathsf{OSig}_{\mathsf{sk}}\) uses random \((r, \mathsf{iv})\) instead of those from CoinHash. The indistinguishability between this game and the previous game follows from the random oracle CoinHash for independently uniform \(\rho\)'s. Taking a union bound over all possible pairwise collision of \(\rho \in \{0,1\}^{\lambda}\), we have

\[
\left\lvert \Pr\left[ \mathsf{G}_0(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] - \Pr\left[ \mathsf{G}_1(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \right\rvert \le \frac{Q_{\mathsf{sig}}^2}{2^{\lambda}}. \tag{43}
\]

- \(\mathsf{G}_2\). This game is identical to the previous one, except that
  - All random oracles are emulated by the compressed oracle technique [Zha19].
  - When \(\mathsf{OSig}_{\mathsf{sk}}\) queries the random oracle \(\mathsf{FSHash}_1\) on \((\mathsf{com}, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)})\), this game will apply a binary measurement to the compressed oracle database to test whether this query has been recorded in the database. If true, this game outputs 0; otherwise, it programs \(\mathsf{FSHash}_1\) to output a uniformly sampled \(\mathsf{chall}_1\).

  We consider the following subroutine hybrid argument for the games \(\{\mathsf{G}_{1,i}\}_{i \in [Q_{\mathsf{sig}}+1]}\), where the game \(\mathsf{G}_{1,i}\) applies the binary measurement and runs according to the measurement result as in \(\mathsf{G}_2\) for the first \(i\) queries to \(\mathsf{OSig}_{\mathsf{sk}}\). It is obvious that \(\mathsf{G}_{1,0} = \mathsf{G}_1\) and \(\mathsf{G}_{1,Q_{\mathsf{sig}}} = \mathsf{G}_2\). Thus, \(\mathsf{G}_{1,i}\) and \(\mathsf{G}_{1,i+1}\) differ only for the \((i+1)\)-th query. We use a reduction to the quantum-list unpredictability game (Fig. 9) against an adversary \(\mathcal{A}_{\mathsf{UP}}\) to prove

\[
\begin{aligned}
& \left\lvert \Pr\left[ \mathsf{G}_{1,i}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] - \Pr\left[ \mathsf{G}_{1,i+1}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \right\rvert \\
& \le \mathsf{AdvUP}^{\mathcal{O}',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1}) + \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right).
\end{aligned} \tag{44}
\]

  Assume that Eq. (44) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{UP}}\) that uses \(\mathcal{A}\) to break the quantum-list unpredictability:

<!-- PDF page 93 -->

1. Given the quantum oracle access to \(\mathcal{O}'\), \(\mathcal{A}_{\mathsf{UP}}\) uses \(\mathcal{O}'\) for \(\mathcal{A}\)'s quantum queries to \(\mathcal{O}'\).
2. \(\mathcal{A}_{\mathsf{UP}}\) locally emulates the oracles in \(\mathcal{O} \setminus \mathcal{O}'\) (which includes \(\mathsf{FSHash}_1\) using the compressed oracle technique) for \(\mathcal{A}\). Let \(\mathsf{BadOra}\) be the event that this emulation is not perfect.
3. \(\mathcal{A}_{\mathsf{UP}}\) emulates the execution of \(\mathsf{G}_{1,i}\) for \(\mathcal{A}\) except that for the \((i+1)\)-th query to \(\mathsf{OSig}_{\mathsf{sk}}\), it outputs the quantum register \(\lvert x\rangle\) consisting of all sub-registers for the compressed oracle database inputs of \(\mathsf{FSHash}_1\). When \(\mathcal{A}_{\mathsf{UP}}\) is given \(c\), it uses this value for the \((i+1)\)-th signature output by \(\mathsf{OSig}_{\mathsf{sk}}\), and honestly computes the remaining \(Q_{\mathsf{sig}} - i - 1\) signatures for \(\mathcal{A}\) as in \(\mathsf{G}_{1,i}\).
4. \(\mathcal{A}_{\mathsf{UP}}\) outputs whatever its emulated game against \(\mathcal{A}\) outputs.

Here, \(\mathcal{A}_{\mathsf{UP}}\) makes at most \(Q_{\mathsf{E}} + Q_{\mathsf{sig}} \cdot 2L \cdot \lceil \frac{2\lambda + \ell_{\mathsf{vole}}}{\lambda} \rceil\) queries to \(\mathsf{E}\) (by the construction of PRG), at most \(Q_{\mathsf{E}'} + Q_{\mathsf{sig}} \cdot \frac{3L}{2}\) queries to \(\mathsf{E}'\), and at most \(Q_{\mathsf{BAVCHash}} + Q_{\mathsf{sig}}\) queries to BAVCHash. Moreover, the number of sub-registers in \(\lvert x\rangle\) is at most \(Q_{\mathsf{FSHash}_1}\). If \(b = 0\), \(\mathcal{A}_{\mathsf{UP}}\) proceeds in the game \(\mathsf{GameUP}^{\mathcal{O}',\mathsf{VOLE.Commit},0}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1})\) and \(\mathcal{A}\) works as in the game \(\mathsf{G}_{1,i}\) (where no binary measurement or programming for the \((i+1)\)-th query is needed in either the emulated game of \(\mathcal{A}_{\mathsf{UP}}\) or the game \(\mathsf{G}_{1,i}\)) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameUP}^{\mathcal{O}',\mathsf{VOLE.Commit},0}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_{1,i}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

If \(b = 1\), \(\mathcal{A}_{\mathsf{UP}}\) is in the game \(\mathsf{GameUP}^{\mathcal{O}',\mathsf{VOLE.Commit},1}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1})\). Conditioned on \(b'' = 0\), the programming in \(\mathsf{G}_{1,i+1}\) must succeed and result in \(\mathsf{chall}_1\) as uniform as the one from the compressed oracle technique in the emulated game of \(\mathcal{A}_{\mathsf{UP}}\). That is, the emulated game of \(\mathcal{A}_{\mathsf{UP}}\) is identically distributed as \(\mathsf{G}_{1,i+1}\) under this condition as long as \(\neg\mathsf{BadOra}\) occurs. Conditioned on \(b'' = 1\), both the quantum-list unpredictability game and the game \(\mathsf{G}_{1,i+1}\) output 0 as long as \(\neg\mathsf{BadOra}\) occurs. Thus,

\[
\Pr\left[ \mathsf{GameUP}^{\mathcal{O}',\mathsf{VOLE.Commit},1}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_{1,i+1}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}''\) (which has \(\lvert\mathcal{X}\rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[ \mathsf{BadOra} \right] \le \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we prove a contradiction against Lemma 8.10 parameterized by \((Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1})\) conditioned on \(\neg\mathsf{BadOra}\) so that Eq. (44) holds. Taking a union bound over all \(i\)'s, it follows from \(\mathsf{G}_{1,0} = \mathsf{G}_1\) and \(\mathsf{G}_{1,Q_{\mathsf{sig}}} = \mathsf{G}_2\) that

\[
\begin{aligned}
& \left\lvert \Pr\left[ \mathsf{G}_1(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] - \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \right\rvert \\
& \le Q_{\mathsf{sig}} \cdot \mathsf{AdvUP}^{\mathcal{O}',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{UP}}}(Q_{\mathcal{O}'}, Q_{\mathsf{FSHash}_1}) + Q_{\mathsf{sig}} \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) .
\end{aligned} \tag{45}
\]

- \(\mathsf{G}_3\). This game is identical to the previous one, except that when \(\mathsf{OSig}_{\mathsf{sk}}\) queries the random oracle \(\mathsf{FSHash}_2\), it is reprogrammed to output a uniform \(\mathsf{chall}_2\). We use a reduction to the adaptive reprogramming game (Fig. 8) against an adversary \(\mathcal{A}_{\mathsf{RP}}\) to prove

\[
\left\lvert \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] - \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \right\rvert \le 2\sqrt{2} \cdot \sqrt{\frac{Q_{\mathsf{sig}} \cdot (Q_{\mathsf{FSHash}_2} + Q_{\mathsf{sig}})}{2^{5\lambda + 64}}} + 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) . \tag{46}
\]

Assume that Eq. (46) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{RP}}\) that internally runs \(\mathcal{A}\) as a subroutine (where \(\mathcal{O}_0 = \mathsf{FSHash}_2\)):

1. Given the quantum oracle access to \(\mathcal{O}_b\), \(\mathcal{A}_{\mathsf{RP}}\) directly uses \(\mathcal{O}_b\) for \(\mathcal{A}\)'s quantum queries to \(\mathsf{FSHash}_2\).

<!-- PDF page 94 -->

2. \(\mathcal{A}_{\mathsf{RP}}\) locally emulates the oracles in \(\mathcal{O} \setminus \{\mathsf{FSHash}_2\}\) for \(\mathcal{A}\). Let \(\mathsf{BadOra}\) be the event that this emulation is not perfect.
3. In each of the \(\mathsf{OSig}_{\mathsf{sk}}\) calls, when it is time to compute \(\mathsf{chall}_2\), \(\mathcal{A}_{\mathsf{RP}}\) defines a distribution \(y'\) over \(X = \{0,1\}^{5\lambda+64} \times \{0,1\}^{\lambda+\mathtt{B}} \times \{0,1\}^{(\lambda+\mathtt{B})\lambda} \times \mathbb{F}_2^{\ell_{\mathsf{wit}}}\) and with the parameter \((\boldsymbol{u}, \boldsymbol{V}, \boldsymbol{d})\) according to VOLE.Commit, such that the first \(5\lambda + 64\) bits (i.e., \(\mathsf{chall}_1\)) is uniform while the other part is fixed to

   \[
   \begin{aligned}
   \tilde{\boldsymbol{u}} &:= \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}), \\
   \tilde{\boldsymbol{V}} &:= \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V}), \\
   \boldsymbol{d} &:= \boldsymbol{d},
   \end{aligned}
   \]

   receives \(x = (\mathsf{chall}_1, \tilde{\boldsymbol{u}}, \tilde{\boldsymbol{V}}, \boldsymbol{d})\), and queries \(\mathcal{O}_b\) with \(x\) to obtain \(\mathsf{chall}_2\).
4. \(\mathcal{A}_{\mathsf{RP}}\) outputs whatever its emulated game against \(\mathcal{A}\) outputs.

\(\mathcal{A}_{\mathsf{RP}}\) can make at most \(Q_{\mathsf{FSHash}_2} + Q_{\mathsf{sig}}\) adaptive quantum queries to \(\mathcal{O}_b\). If \(b = 0\), the oracle \(\mathcal{O}_0 = \mathsf{FSHash}_2\) shows that the view of \(\mathcal{A}\) is identically distributed as in \(\mathsf{G}_2\) conditioned on \(\neg\mathsf{BadOra}\)

\[
\Pr\left[ \mathsf{GameRP}^0_{\mathcal{A}_{\mathsf{RP}}}(Q_{\mathsf{FSHash}_2} + Q_{\mathsf{sig}}, Q_{\mathsf{sig}}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_2(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

If \(b = 1\), \(\mathcal{O}_1\) is reprogrammed as in \(\mathsf{G}_3\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameRP}^1_{\mathcal{A}_{\mathsf{RP}}}(Q_{\mathsf{FSHash}_2} + Q_{\mathsf{sig}}, Q_{\mathsf{sig}}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}\), \(\mathsf{E}'\), and \(\mathsf{E}''\) (each of which has \(\lvert\mathcal{X}\rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[ \mathsf{BadOra} \right] \le 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we prove a contradiction against Lemma 8.9 for \(Q = Q_{\mathsf{FSHash}_2} + Q_{\mathsf{sig}}\), \(R = Q_{\mathsf{sig}}\), and \(p_{X,\max} \le \frac{1}{2^{5\lambda+64}}\) conditioned on \(\neg\mathsf{BadOra}\).

- \(\mathsf{G}_4\). This game is identical to the previous one, except that when \(\mathsf{OSig}_{\mathsf{sk}}\) queries the random oracle \(\mathsf{FSHash}_3\), it is reprogrammed to output a uniform \(\mathsf{chall}_3\). We use a reduction to the adaptive reprogramming game (Fig. 8) against an adversary \(\mathcal{A}_{\mathsf{RP}}\) to prove

\[
\left\lvert \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] - \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \right\rvert \le 2\sqrt{2} \cdot \sqrt{\frac{Q_{\mathsf{sig}} \cdot (Q_{\mathsf{FSHash}_3} + Q_{\mathsf{sig}})}{2^{3\lambda + 64}}} + 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) . \tag{47}
\]

Assume that Eq. (47) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{RP}}\) that internally runs \(\mathcal{A}\) as a subroutine (where \(\mathcal{O}_0 = \mathsf{FSHash}_3\)):

1. Given the quantum oracle access to \(\mathcal{O}_b\), \(\mathcal{A}_{\mathsf{RP}}\) directly uses \(\mathcal{O}_b\) for \(\mathcal{A}\)'s quantum queries to \(\mathsf{FSHash}_3\).
2. \(\mathcal{A}_{\mathsf{RP}}\) locally emulates the oracles in \(\mathcal{O} \setminus \{\mathsf{FSHash}_3\}\) for \(\mathcal{A}\). Let \(\mathsf{BadOra}\) be the event that this emulation is not perfect.
3. In each of the \(\mathsf{OSig}_{\mathsf{sk}}\) calls, when it is time to compute \(\mathsf{chall}_3\), \(\mathcal{A}_{\mathsf{RP}}\) defines a distribution \(y'\) over \(X = \{0,1\}^{3\lambda+64} \times \mathbb{F}_{2^\lambda} \times \mathbb{F}_{2^\lambda} \times \{0,1\}^{32}\) and with the parameter \((\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \boldsymbol{H}, \boldsymbol{y}, \mathsf{ctr})\) such that the first \(3\lambda + 64\) bits (i.e., \(\mathsf{chall}_2\)) is uniform, the value of \((\tilde{a}_1, \tilde{a}_0)\) is distributed as in \(\mathsf{QS.RSDProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \boldsymbol{H}, \boldsymbol{y}, \mathsf{chall}_2)\), and \(\mathsf{ctr} := \mathsf{ctr}\), receives \(x = (\mathsf{chall}_2, \tilde{a}_1, \tilde{a}_0, \mathsf{ctr})\), and queries \(\mathcal{O}_b\) with \(x\) to obtain \(\mathsf{chall}_3\).
4. \(\mathcal{A}_{\mathsf{RP}}\) outputs whatever its emulated game against \(\mathcal{A}\) outputs.

<!-- PDF page 95 -->

\(\mathcal{A}_{\mathsf{RP}}\) can make at most \(Q_{\mathsf{FSHash}_3} + Q_{\mathsf{sig}}\) adaptive quantum queries to \(\mathcal{O}_b\). If \(b = 0\), the oracle \(\mathcal{O}_0 = \mathsf{FSHash}_3\) shows that the view of \(\mathcal{A}\) is identically distributed as in \(\mathsf{G}_3\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameRP}^0_{\mathcal{A}_{\mathsf{RP}}}(Q_{\mathsf{FSHash}_3} + Q_{\mathsf{sig}}, Q_{\mathsf{sig}}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_3(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

If \(b = 1\), \(\mathcal{O}_1\) is reprogrammed as in \(\mathsf{G}_4\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameRP}^1_{\mathcal{A}_{\mathsf{RP}}}(Q_{\mathsf{FSHash}_3} + Q_{\mathsf{sig}}, Q_{\mathsf{sig}}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}\), \(\mathsf{E}'\), and \(\mathsf{E}''\) (each of which has \(\lvert\mathcal{X}\rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[ \mathsf{BadOra} \right] \le 3 \cdot \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we prove a contradiction against Lemma 8.9 for \(Q = Q_{\mathsf{FSHash}_3} + Q_{\mathsf{sig}}\), \(R = Q_{\mathsf{sig}}\), and \(p_{X,\max} \le \frac{1}{2^{3\lambda+64}}\) conditioned on \(\neg\mathsf{BadOra}\).

- \(\mathsf{G}_5\). This game is identical to the previous one, except that for each \(\mathsf{OSig}_{\mathsf{sk}}\) query, it samples uniform \(((\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u})\), reconstructs \((\Delta, \boldsymbol{Q})\) from uniform \(\mathsf{chall}_3\) (until \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}, \lambda) = 0^{w}_{\mathsf{grind}}\)) and \(\mathsf{decom}_I\), and reversely computes \(\boldsymbol{V} := \boldsymbol{Q} \oplus \Delta \cdot \boldsymbol{u}\) for the output signature. We use a reduction to the multi-hiding game (Fig. 10) against an adversary \(\mathcal{A}_{\mathsf{MH}}\) to prove that

\[
\left\lvert \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] - \Pr\left[ \mathsf{G}_5(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \right\rvert \le \mathsf{AdvMH}^{\mathcal{O}'',\mathsf{VOLE.Commit}}_{\mathcal{A}_{\mathsf{MH}}}(Q_{\mathcal{O}''}, Q_{\mathsf{sig}}) + \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right) . \tag{48}
\]

Assume that Eq. (48) does not hold for contradiction. We can construct the quantum adversary \(\mathcal{A}_{\mathsf{MH}}\) that uses \(\mathcal{A}\) to break the multi-hiding of VOLE.Commit:

1. Given the quantum oracle access to \(\mathcal{O}''\), \(\mathcal{A}_{\mathsf{MH}}\) uses \(\mathcal{O}''\) for \(\mathcal{A}\)'s quantum queries to \(\mathcal{O}''\).
2. \(\mathcal{A}_{\mathsf{MH}}\) locally emulates the oracles in \(\mathcal{O} \setminus \mathcal{O}''\) for \(\mathcal{A}\). Let \(\mathsf{BadOra}\) be the event that this emulation is not perfect.
3. For each \(\mathsf{OSig}_{\mathsf{sk}}\) query, \(\mathcal{A}_{\mathsf{MH}}\) receives \((\mathsf{com}, (\boldsymbol{c}_\alpha)_{\alpha \in [1,\tau)}, \boldsymbol{u}, \mathsf{chall}_3, \mathsf{decom}_I)\) from the multi-hiding game, reconstructs \((\Delta, \boldsymbol{Q})\) using \(\mathsf{chall}_3\) and \(\mathsf{decom}_I\), and reversely computes \(\boldsymbol{V} := \boldsymbol{Q} \oplus \Delta \cdot \boldsymbol{u}\) for the output signature.
4. \(\mathcal{A}_{\mathsf{MH}}\) outputs whatever its emulated game against \(\mathcal{A}\) outputs.

\(\mathcal{A}_{\mathsf{MH}}\) makes at most \(Q_{\mathsf{E}} + Q_{\mathsf{sig}} \cdot 2L \cdot \lceil \frac{2\lambda + \ell_{\mathsf{vole}}}{\lambda} \rceil\) queries to \(\mathsf{E}\) (by the construction of PRG) and at most \(Q_{\mathsf{E}'} + Q_{\mathsf{sig}} \cdot \frac{3L}{2}\) queries to \(\mathsf{E}'\). If \(b = 0\), the emulated game of \(\mathcal{A}_{\mathsf{MH}}\) runs as \(\mathsf{G}_4\) conditioned on \(\neg\mathsf{BadOra}\) since in each \(\mathsf{OSig}_{\mathsf{sk}}\) query, (i) \((\mu, \boldsymbol{s})\) is independently uniform over \(\{0,1\}^{2\lambda} \times \{0,1\}^{\lambda}\) for the unique signed message (without loss of generality), (ii) \(\mathsf{chall}_3\) is uniformly sampled until \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}, \lambda) = 0^{w}_{\mathsf{grind}}\), and (iii) \(\boldsymbol{V}\) is correctly defined for the VOLE correlation by Lemma 8.1 for each of its columns. So,

\[
\Pr\left[ \mathsf{GameMH}^{\mathcal{O}'',\mathsf{VOLE.Commit},0}_{\mathcal{A}_{\mathsf{MH}}}(Q_{\mathcal{O}''}, Q_{\mathsf{sig}}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_4(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

If \(b = 1\), the ideal multi-hiding game leads to the same distribution of \(\mathsf{G}_5\) conditioned on \(\neg\mathsf{BadOra}\):

\[
\Pr\left[ \mathsf{GameMH}^{\mathcal{O}'',\mathsf{VOLE.Commit},1}_{\mathcal{A}_{\mathsf{MH}}}(Q_{\mathcal{O}''}, Q_{\mathsf{sig}}) = 1 \;\middle\vert\; \neg\mathsf{BadOra} \right] = \Pr\left[ \mathsf{G}_5(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] .
\]

From the emulation loss of Lemma 8.12 for \(\mathsf{E}''\) (which has \(\lvert\mathcal{X}\rvert \ge \frac{\lambda}{2}\) due to the implementation) and the perfect emulation of random oracles from the compressed oracle technique, we have \(\Pr\left[ \mathsf{BadOra} \right] \le \varepsilon_{\mathsf{SR}}\left(\frac{\lambda}{2}\right)\). Using the contradiction assumption and the above results, we prove a contradiction against Lemma 8.11 for \(Q_{\mathcal{O}''}\) and \(Q = Q_{\mathsf{sig}}\) conditioned on \(\neg\mathsf{BadOra}\).

<!-- PDF page 96 -->

- \(\mathsf{G}_6\). This game is identical to the previous one, except that for each \(\mathsf{OSig}_{\mathsf{sk}}\) query, it samples uniform \(\tilde{\boldsymbol{u}}\), computes \(\tilde{\boldsymbol{V}} := \tilde{\boldsymbol{Q}} \oplus \Delta \cdot \tilde{\boldsymbol{u}}\) for the reconstructed \((\Delta, \boldsymbol{Q})\), and uniformly resamples \(\boldsymbol{u}[\ell_{\mathsf{wit}} + \lambda, \ell_{\mathsf{wit}} + 2\lambda + \mathtt{B})\) and \(\boldsymbol{V}[\ell_{\mathsf{wit}} + \lambda, \ell_{\mathsf{wit}} + 2\lambda + \mathtt{B})\) to be consistent with \(\tilde{\boldsymbol{u}} = \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u})\) and \(\tilde{\boldsymbol{V}} = \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V})\).

  This game has the same distribution as the previous one since (i) \(\boldsymbol{u}[\ell_{\mathsf{wit}} + \lambda, \ell_{\mathsf{wit}} + 2\lambda + \mathtt{B})\) and \(\boldsymbol{V}[\ell_{\mathsf{wit}} + \lambda, \ell_{\mathsf{wit}} + 2\lambda + \mathtt{B})\) in both games are uniform, and (ii) VOLEHash is \(\mathbb{F}_2^{\ell_{\mathsf{wit}}+\lambda}\)-hiding.

\[
\Pr\left[ \mathsf{G}_5(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] = \Pr\left[ \mathsf{G}_6(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] . \tag{49}
\]

- \(\mathsf{G}_7\). This game is identical to the previous one, except that for each \(\mathsf{OSig}_{\mathsf{sk}}\) query, it samples uniform \(\tilde{a}_1\) and \(\tilde{a}_0\), and uniformly resamples \(\boldsymbol{u}[\ell_{\mathsf{wit}}, \ell_{\mathsf{wit}}+\lambda)\) and \(\boldsymbol{V}[\ell_{\mathsf{wit}}, \ell_{\mathsf{wit}}+\lambda)\) to be consistent with \(\tilde{\boldsymbol{u}} = \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u})\), \(\tilde{\boldsymbol{V}} = \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V})\), \(\tilde{a}_1 = \mathsf{ZKHash}(\mathsf{chall}_2, [\boldsymbol{a}_1, \tilde{u}])\), and \(\tilde{a}_0 = \mathsf{ZKHash}(\mathsf{chall}_2, [\boldsymbol{a}_0, \tilde{v}])\).

  This game has the same distribution as the previous one since (i) \(\boldsymbol{u}[\ell_{\mathsf{wit}}, \ell_{\mathsf{wit}} + \lambda)\) and \(\boldsymbol{V}[\ell_{\mathsf{wit}}, \ell_{\mathsf{wit}} + \lambda)\) in both games are uniform, and (ii) ZKHash is \(\mathbb{F}_2^{\ell_{\mathsf{wit}}}\)-hiding.

\[
\Pr\left[ \mathsf{G}_6(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] = \Pr\left[ \mathsf{G}_7(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] . \tag{50}
\]

- \(\mathsf{G}_8\). This game is identical to the previous one, except that for each \(\mathsf{OSig}_{\mathsf{sk}}\) query, it samples uniform \(\boldsymbol{d}\). This game has the same distribution as the previous one since \(\boldsymbol{u}[0, \ell_{\mathsf{wit}})\) is already uniform in \(\mathsf{G}_5\) and independent of any other value in the signature computation. Thus,

\[
\begin{aligned}
\Pr\left[ \mathsf{G}_7(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] &= \Pr\left[ \mathsf{G}_8(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) = 1 \right] \\
&= \mathsf{AdvEUFKO}^{\mathcal{O},\text{ReSolveD-}\alpha}_{\mathcal{A}}(Q_{\mathcal{O}}),
\end{aligned} \tag{51}
\]

  where the last equality follows from the fact that in \(\mathsf{G}_8\), for each \(\mathsf{OSig}_{\mathsf{sk}}\) query, the output signature can be simulated without \(\mathsf{sk}\) as in the EUF-KO security game.

According to Eq. (42), Eq. (43), Eq. (45), Eq. (46), Eq. (47), Eq. (48), Eq. (49), Eq. (50), and Eq. (51), we obtain this theorem. \(\square\)

### 8.3 Security Proof in the ROM and ICM

Although the classical security is trivially implied by the quantum security, we can have more dedicated proofs against a classical adversary. In this setting, we use the following proof ideas of [BBD<sup>+</sup>23a], the version 1.1 of FAEST, which is not based on the lossy-key argument.

**Theorem 8.6 (EUF-KO Security of ReSolveD-\(\alpha\) against Classical Adversary).** In ReSolveD-\(\alpha\), consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries,
- \(\mathsf{E}''\) is an ideal cipher realizing PRG in RSD.SampleNoise, with \(Q_{\mathsf{E}''}\) queries,
- MatHash is a random oracle in RSD.SampleMatrix, with \(Q_{\mathsf{MatHash}}\) queries,
- MsgHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{MsgHash}}\) queries,
- CoinHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{CoinHash}}\) queries,
- BAVCHash is a random oracle in BAVC.Commit, with \(Q_{\mathsf{BAVCHash}}\) queries,
- \(\mathsf{FSHash}_1\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_1}\) queries,

<!-- PDF page 97 -->

**Game** \(\mathsf{GameVOLEExtBind}_{\mathcal{A}}^{\mathcal{O},\mathsf{VOLE},\mathsf{Ext}}(Q_{\mathcal{O}})\)

1: \((\mathsf{com}, (\boldsymbol{c}_{\alpha})_{\alpha \in [1,\tau)}, \mathsf{iv}) \leftarrow_{\$} \mathcal{A}^{\mathcal{O}}()\) \
2: \((\boldsymbol{u}^{*}_{\alpha}, \boldsymbol{V}^{*}_{\alpha})_{\alpha \in [0,\tau)} \leftarrow_{\$} \mathsf{Ext}(\mathcal{L}_{\mathcal{O}}, \mathsf{com}, (\boldsymbol{c}_{\alpha})_{\alpha \in [1,\tau)}, \mathsf{iv})\) \
3: \((\mathsf{chall}_3, \mathsf{decom}_I) \leftarrow_{\$} \mathcal{A}^{\mathcal{O}}()\) such that \(I := \) VOLE.ChalDecAll\((\mathsf{chall}_3)\) \
4: \(\forall \alpha \in [0,\tau) : (\delta_{\alpha,0}, \ldots, \delta_{\alpha,n_\alpha-1}) := (\Delta_\alpha[0], \ldots, \Delta_\alpha[n_\alpha - 1])\) \
5: \((\overline{\mathsf{com}}, \boldsymbol{Q}_0, \ldots, \boldsymbol{Q}_{\tau-1}) \leftarrow_{\$} \) VOLE.Reconstruct\((\mathsf{chall}, \mathsf{decom}_I, (\boldsymbol{c}_{\alpha})_{\alpha \in [1,\tau)}, \mathsf{iv}, \mu, \boldsymbol{s})\) \
6: **return** \(0\) **if** \
7: &emsp;(a) VOLE.Reconstruct returns \(\perp\) or \(\overline{\mathsf{com}} \neq \mathsf{com}\), or \
8: &emsp;(b) \(\forall \alpha \in [0,\tau) : \boldsymbol{Q}_\alpha = \boldsymbol{V}^{*}_\alpha \oplus \left[\delta_{\alpha,0} \cdot (\boldsymbol{u}^{*}_\alpha \oplus \boldsymbol{c}_\alpha), \ldots, \delta_{\alpha,n_{\alpha-1}} \cdot (\boldsymbol{u}^{*}_\alpha \oplus \boldsymbol{c}_\alpha)\right]\), where \(\boldsymbol{c}_0 = 0\) \
9: **return** \(1\)

**Figure 11:** The extractable binding game of \(\mathsf{VOLE} = (\)VOLE.Commit, VOLE.Reconstruct\()\).

- FSHash\(_2\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_2}\) queries,
- FSHash\(_3\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_3}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\mathcal{O}' = \{\mathsf{E}, \mathsf{E}', \mathsf{BAVCHash}\}\) and \(Q_{\mathcal{O}'} = \{Q_{\mathsf{E}}, Q_{\mathsf{E}'}, Q_{\mathsf{BAVCHash}}\}\). For any classical adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) classical queries respectively to the oracles in \(\mathcal{O}\),

\[
\begin{aligned}
\mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathcal{O},\text{ReSolveD-}\alpha}(Q_{\mathcal{O}}) \le{} & \frac{(Q_{\mathsf{BAVCHash}} + Q_{\mathsf{FSHash}_1})^2}{2^{2\lambda}} + \frac{(Q_{\mathsf{FSHash}_1} + Q_{\mathsf{FSHash}_2})^2}{2^{5\lambda+64}} \\
& + \frac{(Q_{\mathsf{FSHash}_2} + Q_{\mathsf{FSHash}_3})^2}{2^{3\lambda+64}} + \frac{Q_{\mathsf{FSHash}_3}^2}{2^{\lambda}} \\
& + Q_{\mathsf{FSHash}_1} \cdot \mathsf{AdvVOLEExtBind}_{\mathcal{A}_{\mathsf{VOLE}}}^{\mathcal{O}',\mathsf{VOLE},\mathsf{Ext}}(Q_{\mathcal{O}'}) \\
& + Q_{\mathsf{FSHash}_1} \cdot Q_{\mathsf{FSHash}_2} \cdot \varepsilon_{\mathsf{vole}} \cdot \binom{\tau}{2} + Q_{\mathsf{FSHash}_2} \cdot \varepsilon_{\mathsf{zk}} + Q_{\mathsf{FSHash}_3} \cdot \frac{2}{2^{\lambda}} \\
& + \mathsf{AdvRSD}_{\mathcal{A}_{\mathsf{RSD}}}(m,k,w) \\
& + \mathsf{AdvPRG}_{\mathcal{A}_{\mathsf{PRG}}}^{\mathsf{E}'',\mathsf{PRG}''}(Q_{\mathsf{E}''}) + \left( \frac{\left\lfloor \frac{\lambda}{\ell_{\mathsf{bs}}} \right\rfloor + 1}{\lambda} - \frac{1}{\ell_{\mathsf{bs}}} \right),
\end{aligned}
\]

where the extractable binding game \(\mathsf{GameVOLEExtBind}_{\mathcal{A}_{\mathsf{VOLE}}}^{\mathcal{O}',\mathsf{VOLE},\mathsf{Ext}}(Q_{\mathcal{O}'})\) is defined in Fig. 11, and the advantage

\[
\mathsf{AdvVOLEExtBind}_{\mathcal{A}_{\mathsf{VOLE}}}^{\mathcal{O}',\mathsf{VOLE},\mathsf{Ext}}(Q_{\mathcal{O}'}) = \Pr\left[ \mathsf{GameVOLEExtBind}_{\mathcal{A}_{\mathsf{VOLE}}}^{\mathcal{O}',\mathsf{VOLE},\mathsf{Ext}}(Q_{\mathcal{O}'}) = 1 \right].
\]

**Theorem 8.7 (EUF-CMA Security of ReSolveD-\(\alpha\) against Classical Adversary).** In ReSolveD-\(\alpha\), consider the following ideal-model oracles and their respective numbers of queries:

- \(\mathsf{E}\) is an ideal cipher realizing PRG in LeafHash and VOLE.ConvertToVOLE, with \(Q_{\mathsf{E}}\) queries,
- \(\mathsf{E}'\) is an ideal cipher realizing TCCR in BAVC.Commit, with \(Q_{\mathsf{E}'}\) queries,
- \(\mathsf{E}''\) is an ideal cipher realizing PRG in RSD.SampleNoise, with \(Q_{\mathsf{E}''}\) queries,
- MatHash is a random oracle in RSD.SampleMatrix, with \(Q_{\mathsf{MatHash}}\) queries,
- MsgHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{MsgHash}}\) queries,

<!-- PDF page 98 -->

- CoinHash is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{CoinHash}}\) queries,
- BAVCHash is a random oracle in BAVC.Commit, with \(Q_{\mathsf{BAVCHash}}\) queries,
- FSHash\(_1\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_1}\) queries,
- FSHash\(_2\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_2}\) queries,
- FSHash\(_3\) is a random oracle in ReSolveD-\(\alpha\).Sign, with \(Q_{\mathsf{FSHash}_3}\) queries.

Let \(\mathcal{O}\) be a list of the above ideal-model oracles and \(\mathcal{Q}_{\mathcal{O}}\) be a list of their respective numbers of queries. Let \(\mathcal{O}' = \{\mathsf{E}, \mathsf{E}'\}\) and \(Q_{\mathcal{O}'} = \{Q_{\mathsf{E}} + Q_{\mathsf{sig}} \cdot 2L \cdot \left\lceil \frac{2\lambda + \ell_{\mathsf{vole}}}{\lambda} \right\rceil, Q_{\mathsf{E}'} + \frac{Q_{\mathsf{sig}} \cdot 3L}{2}\}\). For any classical adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q_{\mathsf{sig}}\) queries to the signature oracle \(\mathsf{OSig}_{\mathsf{sk}}\),

\[
\begin{aligned}
& \mathsf{AdvEUFCMA}_{\mathcal{A}}^{\mathcal{O},\text{ReSolveD-}\alpha}(Q_{\mathcal{O}}, Q_{\mathsf{sig}}) \\
\le{} & Q_{\mathsf{sig}} \cdot \left( \frac{Q_{\mathsf{sig}} + Q_{\mathsf{CoinHash}}}{2^{\lambda}} + \frac{Q_{\mathsf{sig}} + Q_{\mathsf{FSHash}_1}}{2^{2\lambda+128}} + \frac{Q_{\mathsf{sig}} + Q_{\mathsf{BAVCHash}}}{2^{2\lambda}} \right. \\
& \quad + 2 \cdot \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathsf{E}',\mathsf{CCR}} \left( Q_{\mathsf{E}'} + \frac{3L}{2} + 2\lceil \log L \rceil + 5, 2\lceil \log L \rceil + 5, \chi \right) + \frac{(2\lceil \log L \rceil + 5)^2}{2^{\lambda-1}} \\
& \quad \left. + \frac{Q_{\mathsf{sig}} + Q_{\mathsf{FSHash}_2}}{2^{5\lambda+64}} + \frac{Q_{\mathsf{sig}} + Q_{\mathsf{FSHash}_3}}{2^{3\lambda+64}} \right) \\
& + \mathsf{AdvMH}_{\mathcal{A}_{\mathsf{MH}}}^{\mathcal{O}',\mathsf{VOLE.Commit}}(Q_{\mathcal{O}'}, Q_{\mathsf{sig}}) \\
& + \mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathcal{O},\text{ReSolveD-}\alpha}(Q_{\mathcal{O}}),
\end{aligned}
\]

where \(\mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathcal{O},\text{ReSolveD-}\alpha}(Q_{\mathcal{O}})\) is from Theorem 8.6, and

- CCR \(: \boldsymbol{x} \in \{0,1\}^{\lambda} \mapsto\) TCCR\((\boldsymbol{x}, \boldsymbol{s}, \mathsf{iv}) \in \{0,1\}^{\lambda}\) is an \(\mathsf{E}'\)-based CCR hash function for some fixed \(\boldsymbol{s}\) and (uniform) \(\mathsf{iv}\) (Theorem 8.12).

**Proof sketch.** For the EUF-KO bound in Theorem 8.6, we need the analysis of the collision between random-oracle inputs and the extractable binding property of the VOLE commitment (Fig. 11). This extractable binding property can only exist in the classical setting, where it is feasible to observe all oracle queries. Assuming that all random-oracle inputs have no collision, we can prove that (VOLE.Commit, VOLE.Reconstruct) satisfies the property by defining Ext to use these non-colluding inputs to reconstruct the VOLE outputs of the prover as in our proof against the quantum adversary, but no longer use the inefficient enumeration of all pre-images. Then, we have the same probability analysis of the RBR soundness in the quantum proof since these bad events occur regardless of the classical or quantum adversary. However, we do not use the reduction from RBR soundness to soundness but take a simple union bound over all random-oracle queries for these bad events. Putting these arguments with the underlying RSD security and the PRG security for secret \(\mathsf{seed}_{\mathsf{sk}}\), we arrive at the EUF-KO bound against the classical adversary.

For the EUF-CMA bound in Theorem 8.7, the proof is similar to its counterpart in the QROM and QICM in that it replaces the real signature oracle by a simulated oracle without the secret key to reduce the EUF-CMA security to the EUF-KO security. The main difference between the quantum and classical security is whether the local emulation of (Q)ICM can be perfect or not due to the quantum/classical access. Furthermore, we can directly analyze the successful programming and do not rely on the reprogramming lemma. Based on the above strategies, we have the following security theorems in the classical setting. We stress that, in the classical setting, we do not rely on Conjecture 8.1 as in the quantum setting but can provably construct an almost injective PRG in the ideal cipher model as in Theorem 8.9.

<!-- PDF page 99 -->

### 8.4 Proofs of Subroutine Lemmas and Theorems

In this subsection, we provide formal proofs for the lemmas and theorems used in the previous proofs for completeness.

#### 8.4.1 Local Emulation of Ideal Cipher

**Lemma 8.12 (Simulating a Quantum SPRP).** Let \(\mathcal{X}\) and \(\mathcal{K}\) be finite sets, and let \(E : \mathcal{K} \times \mathcal{X} \to \mathcal{X}\) be an ideal cipher. Let \(q\) be a query bound. Then there exists a construction \(\widehat{E}_r\) built from a random string \(r\) and \(\Theta(\log_2^2 \lvert\mathcal{X}\rvert)\) rounds of the Morris-Rogaway sometimes-recurse (SR) shuffle [MR14], each round using a \(2q\)-wise independent hash function \(\mathcal{K} \times \mathcal{X} \to \mathcal{X}\), such that:

1. (Resource.) Implementing the \(\Theta(\log_2^2 \lvert\mathcal{X}\rvert)\) round functions requires a random string \(r\) of length

   \[
   \Theta\big(q \log_2^2 \lvert\mathcal{X}\rvert \cdot \log_2(\lvert\mathcal{X}\rvert\lvert\mathcal{K}\rvert)\big) \text{ bits.}
   \]

2. (Classical security.) For any (classical) \((p, q)\)-bounded distinguisher \(D\),

   \[
   \left\lvert \Pr\big[D^{E,E^{-1}} \Rightarrow 1\big] - \Pr\big[D^{\widehat{E}_r,\widehat{E}_r^{-1}} \Rightarrow 1\big] \right\rvert \le \frac{1}{\lvert\mathcal{X}\rvert}.
   \]

3. (Quantum security.) For any quantum distinguisher \(D\) making \(q\) superposition queries,

   \[
   \left\lvert \Pr\big[D^{\lvert E\rangle} \Rightarrow 1\big] - \Pr\big[D^{\lvert \widehat{E}_r\rangle} \Rightarrow 1\big] \right\rvert \le \varepsilon_{\mathrm{SR}}(\lvert\mathcal{X}\rvert),
   \]

   where \(\varepsilon_{\mathrm{SR}}(\lvert\mathcal{X}\rvert)\) is the quantum strong PRP (SPRP) advantage of the SR shuffle of Morris and Rogaway [MR14], as lifted to the quantum setting by [Zha25].

*Proof.* **Step 1: SR construction and classical gap.** By [MR14, Theorem 4], the sometimes-recurse (SR) shuffle can convert \(t = \Theta(\log_2^2 \lvert\mathcal{X}\rvert - \log_2 \lvert\mathcal{X}\rvert \cdot \log_2 \varepsilon)\) independent random functions \(F_1, \ldots, F_t : \mathcal{K} \times \mathcal{X} \to \mathcal{X}\) and \(t\) round-keys into a \(t\)-round block cipher construction \(\widehat{E}_r\) such that the classical SPRP advantage against \(E\) is at most \(\varepsilon\), independently of the adversary's computational power. Setting \(\varepsilon = 1/\lvert\mathcal{X}\rvert\) yields \(t = \Theta(\log_2^2 \lvert\mathcal{X}\rvert)\) rounds. The total number of round-key bits is \(\Theta(\log_2^3 \lvert\mathcal{X}\rvert)\).

**Step 2: Implementing the round functions.** In the classical setting, each \(F_i : \mathcal{K} \times \mathcal{X} \to \mathcal{X}\) is implemented as a \(q\)-wise independent hash function (sufficient to fool any \(q\)-query distinguisher [Zha21, Sect. 5.4]). In the quantum setting, each \(F_i\) must be a \(2q\)-wise independent hash function instead [Zha12]. In both cases, the change in degree has no asymptotic effect on the \(\Theta(\cdot)\) notation for the resource count.

Storing \(\Theta(\log_2^2 \lvert\mathcal{X}\rvert)\) such functions, each requiring \(\Theta(q \cdot (\log_2 \lvert\mathcal{K}\rvert + \log_2 \lvert\mathcal{X}\rvert))\) random bits to describe, the total length of the shared random string is

\[
\lvert r\rvert = \Theta\big(q \log_2^2 \lvert\mathcal{X}\rvert \cdot \log_2(\lvert\mathcal{X}\rvert\lvert\mathcal{K}\rvert)\big).
\]

**Step 3: Classical security (Item 2).** By the SR theorem [MR14, Theorem 4], with \(\varepsilon = 1/\lvert\mathcal{X}\rvert\), the classical SPRP advantage between \(\widehat{E}_r\) and the ideal cipher \(E\) is at most \(1/\lvert\mathcal{X}\rvert\), establishing Item 2.

**Step 4: Quantum security (Item 3).** By [Zha25], a classically secure full-domain SPRP (such as the SR construction with quantum-degree-doubled round functions from Step 2) can be lifted to a quantum-secure SPRP. Concretely, [Zha25] guarantees the existence of a quantum SPRP advantage bound, which we denote \(\varepsilon_{\mathrm{SR}}(\lvert\mathcal{X}\rvert)\), for the SR construction. As noted in [Zha25], the explicit form of \(\varepsilon_{\mathrm{SR}}(\lvert\mathcal{X}\rvert)\) cannot be extracted from the current version of [MR14]; we therefore leave it as a named quantity. This establishes Item 3. \(\square\)

<!-- PDF page 100 -->

#### 8.4.2 Proof of Lemma 3.1

**Lemma 3.1 (CCR for Natural and Non-trivial Queries).** Let \(\mathcal{O}\) be a list of ideal-model oracles, \(Q_{\mathcal{O}}\) be a list of the respective numbers of the ideal-model queries, and \(\mathsf{H}^{\mathcal{O}} : \{0,1\}^{\ell} \to \{0,1\}^{\ell}\) be a \((Q'_{\mathcal{O}}, Q, \chi, \varepsilon)\)-CCR hash function using these oracles, where \(Q'_{\mathcal{O}} = Q_{\mathcal{O}} + (Q, \ldots, Q)\) corresponds to \(Q\) more queries for each oracle in \(\mathcal{O}\). For any adversary \(\mathcal{A}\) making at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) and at most \(Q\) NNQs to its second oracle (the real-world oracle \(\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}\) or the ideal-world oracle \(\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}\)), where each NNQ only depends on the results of the previous NNQs (with the initial NNQ only depending on an empty result),

\[
\begin{aligned}
& \left\lvert \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] - \Pr_{S \leftarrow_{\$} \chi, c \leftarrow_{\$} \mathcal{U}}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}}() = 1 \right] \right\rvert \\
\le{} & 2 \cdot \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q'_{\mathcal{O}}, Q, \chi) + \frac{Q^2 \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell+1}},
\end{aligned}
\]

where \(\mathcal{U}\) is the uniform distribution of some proper unspecified length, and \(c\) is the random coin used for Type 4 NNQs in \(\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}\).

*Proof.* We prove this lemma from the following two lemmas.

**Lemma 8.13.** Let \(\mathsf{coll}_{\mathsf{real}}\) be the event that, during the interaction between \(\mathcal{A}\) and its given oracles, there exists two defined results \(x, x' \in \{0,1\}^{\ell}\) such that \(x = x'\). It holds that

\[
\Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathsf{coll}_{\mathsf{real}} \right] \le \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q_{\mathcal{O}}, Q, \chi) + \frac{Q^2 \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell+1}}.
\]

*Proof.* For some \(f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}\), define a hybrid oracle \(\mathsf{Hyb}_{f',\Delta}^{\mathcal{O}}\) that is identical to \(\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}\) except that it executes a Type 3 NNQ by defining \(x_i := f'(x_j)\) and executes a Type 4 NNQ by defining \(x_i := f'(x_j \oplus \Delta) \oplus b_j \cdot \Delta\). In other words, \(\mathsf{Hyb}_{f',\Delta}^{\mathcal{O}}\) replaces the \(\mathsf{H}_S^{\mathcal{O}}\) calls in \(\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}\) by \(f'\) calls. Let \(\mathsf{coll}_{\mathsf{hyb}}\) be the event that, during the interaction between \(\mathcal{A}\) and \((\mathcal{O}, \mathsf{Hyb}_{f',\Delta}^{\mathcal{O}})\), there exist two defined results \(x, x' \in \{0,1\}^{\ell}\) such that \(x = x'\).

First, we proceed to prove that

\[
\left\lvert \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathsf{coll}_{\mathsf{real}} \right] - \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}} \right] \right\rvert \le \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q_{\mathcal{O}}, Q, \chi). \tag{52}
\]

For contradiction, we assume that Eq. (52) does not hold for a deterministic polynomial-time \(\mathcal{A}\). We show that the following adversary \(\mathcal{A}_{\mathsf{CCR}}\) can use \(\mathcal{A}\) to break the CCR security of \(\mathsf{H}^{\mathcal{O}}\):

1. Given the quantum oracle access to \(\mathcal{O}\), \(\mathcal{A}_{\mathsf{CCR}}\) uses \(\mathcal{O}\) for \(\mathcal{A}\)'s quantum queries to \(\mathcal{O}\).
2. \(\mathcal{A}_{\mathsf{CCR}}\) samples \(\Delta \leftarrow_{\$} \chi\). Upon receiving an NNQ \(q_i\) from \(\mathcal{A}\), \(\mathcal{A}_{\mathsf{CCR}}\) proceeds as follows:
   - If \(q_i\) is a Type 1 or Type 2 NNQ, \(\mathcal{A}_{\mathsf{CCR}}\) executes it as required.
   - If \(q_i\) is a Type 3 NNQ with input \(x_j\), \(\mathcal{A}_{\mathsf{CCR}}\) queries the CCR oracle with \((x_j, 0)\), receives a response \(r\), and defines the result of \(q_i\) to \(r\).
   - If \(q_i\) is a Type 4 NNQ with input \((x_j, b_j)\), \(\mathcal{A}_{\mathsf{CCR}}\) queries the CCR oracle with \((x_j \oplus \Delta, 0)\), receives a response \(r\), and defines the result of \(q_i\) to \(r \oplus b_j \cdot \Delta\).
3. \(\mathcal{A}_{\mathsf{CCR}}\) terminates when \(\mathcal{A}\) terminates. It outputs 1 if there exist two defined results \(x, x'\) such that \(x = x'\); otherwise it outputs 0.

\(\mathcal{A}_{\mathsf{CCR}}\) makes at most \(Q_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) due to at most \(Q_{\mathcal{O}}\) queries of \(\mathcal{A}\), and at most \(Q\) queries to the CCR oracle due to at most \(Q\) NNQs. Furthermore, \(\mathcal{A}_{\mathsf{CCR}}\) is polynomial-time since \(\mathcal{A}\) is polynomial-time.

<!-- PDF page 101 -->

If \(\mathcal{A}_{\mathsf{CCR}}\) is given \(\mathcal{O}_{\mathsf{H},S}^{\mathcal{O},\mathsf{ccr}}\) as the second oracle for \(S \leftarrow_{\$} \chi\), \(\mathcal{A}\) works as if it is given \(\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}\) as the second oracle. Thus, during this emulated interaction between \(\mathcal{A}\) and its given oracles, \(\mathsf{coll}_{\mathsf{real}}\) happens with the same probability as in the case where \(\mathcal{A}\) interacts with \((\mathcal{O}, \mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}})\). Although \(\mathcal{A}\) does not know the key \(S\) in the emulation (in contrast to a public \(S\) in \(\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}\)), this does not affect the probability of \(\mathsf{coll}_{\mathsf{real}}\) since every NNQ only depends on the previous NNQ responses. One can consider the event \(\mathsf{coll}_{\mathsf{real}}\) in the emulated and the real cases under the same probability space, i.e., the identical literal values of \(\Delta\) and (unknown) \(S\) in both two cases. Since \(\mathcal{A}\) is deterministic, an induction from the first NNQ queried by \(\mathcal{A}\) shows that the responses are the *same* in the two cases given the same \(\Delta\) and \(S\). Depending on these responses, the occurrence of \(\mathsf{coll}_{\mathsf{real}}\) is the same. Thus,

\[
\Pr_{S \leftarrow_{\$} \chi}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},\mathcal{O}_{\mathsf{H},S}^{\mathcal{O},\mathsf{ccr}}}() = 1 \right] = \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathsf{coll}_{\mathsf{real}} \right].
\]

If \(\mathcal{A}_{\mathsf{CCR}}\) is given \(f^{*} \leftarrow_{\$} \mathcal{F}_{\ell+1,\ell}\) as the second oracle, \(\mathcal{A}\) will interact with an emulated second oracle that perfectly works as \(\mathsf{Hyb}_{f',\Delta}^{\mathcal{O}}\) for the random function \(f'(\cdot) := f^{*}(\cdot, 0)\). Thus,

\[
\Pr_{f^{*} \leftarrow_{\$} \mathcal{F}_{\ell+1,\ell}}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},f^{*}}() = 1 \right] = \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}} \right].
\]

By the contradiction assumption, \(\mathcal{A}_{\mathsf{CCR}}\) breaks the CCR property of \(\mathsf{H}^{\mathcal{O}}\).

Second, we prove in the following induction that

\[
\Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}} \right] \le \frac{Q^2 \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell+1}}. \tag{53}
\]

As the base case, Eq. (53) trivially holds for only one NNQ. Then, assume that Eq. (53) holds for exact \(1 \le Q'-1 \le Q-1\) NNQs and consider the \(Q'\)-th NNQ that defines a result \(x \in \{0,1\}^{\ell}\). Let \(\mathsf{coll}_{\mathsf{hyb}}(i)\) be the event that, during the interaction between \(\mathcal{A}\) and its given oracles, there exist two results \(x, x' \in \{0,1\}^{\ell}\) such that \(x = x'\) in the first \(i\) NNQs. \(\mathsf{coll}_{\mathsf{hyb}} = \mathsf{coll}_{\mathsf{hyb}}(Q)\) and

\[
\begin{aligned}
& \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \right] \\
={} & \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \mid \mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \cdot \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \\
& + \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \mid \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \cdot \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \\
={} & \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \\
& + \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \mid \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \cdot \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \\
\le{} & \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] + \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \mid \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right].
\end{aligned}
\]

For each result \(x' \in \{0,1\}^{\ell}\) defined in the previous \(Q'-1\) NNQs, it *syntactically* holds that

\[
x \oplus x' = \left( \bigoplus_{j \in \mathcal{J}} f'(x_j) \right) \oplus \left( \bigoplus_{k \in \mathcal{K}} f'(x_k \oplus \Delta) \right) \oplus b \cdot \Delta \oplus \bigoplus_{\tau \in \mathcal{T}} b_\tau \cdot \tau
\]

as \(x, x'\) can be written as a linear combination of NNQs. Note that the non-triviality of NNQ ensures that the case "\(\mathcal{J} = \mathcal{K} = \varnothing\) and \(b = 0\) and each \(b_\tau = 0\)" is impossible. Conditioned on \(\neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1)\), there are two cases for such \(x\) and \(x'\):

- \(\mathcal{J} = \mathcal{K} = \varnothing\) and \(b = 0\) and at least one \(b_\tau \neq 0\). By the definition of \(\mathcal{T}\), \(x \oplus x' \neq 0\).

<!-- PDF page 102 -->

- At least one \(\mathcal{J}, \mathcal{K} \neq \varnothing\) or \(b \neq 0\). This case is essentially identical to the case that at least one \(\mathcal{J}, \mathcal{K} \neq \varnothing\) since \(b \neq 0\) implies that \(\mathcal{K}\) is not trivially empty, given that (i) \(b \neq 0\) implies at least one syntactical term of the form \(f'(x_k \oplus \Delta)\) for some \(k \in \mathcal{K}\), and (ii) any \(x_k\) for \(k \in \mathcal{K}\) is distinct conditioned on \(\neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1)\) (i.e., any additive term \(f'(x_k \oplus \Delta)\) in \(\mathcal{K}\) cannot be canceled due to previous collisions).

  The probability of \(x = x'\) in this case equals the probability of that a random string (from at least one non-empty \(\mathcal{J}, \mathcal{K}\)) lies in the space spanned by linearly independent strings in \(\mathcal{T}\) (for any Boolean coefficients \(\{b_\tau\}_{\tau \in \mathcal{T}}\)). This probability is bounded by \(2^{\lvert\mathcal{T}\rvert}/2^{\ell}\).

Combining the two cases, we can see that \(x = x'\) occurs with the probability at most \(2^{\lvert\mathcal{T}\rvert}/2^{\ell}\). Taking a union bound over all \(x'\)'s in the previous \(Q'-1\) NNQs,

\[
\Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \mid \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \le \frac{(Q'-1) \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell}}.
\]

Using the induction assumption, we have that

\[
\begin{aligned}
\Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \right] \le{} & \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \\
& + \Pr_{\Delta \leftarrow_{\$} \chi, f' \leftarrow_{\$} \mathcal{F}_{\ell,\ell}}\left[ \mathsf{coll}_{\mathsf{hyb}}(Q') \mid \neg\mathsf{coll}_{\mathsf{hyb}}(Q'-1) \right] \\
\le{} & \frac{(Q'-1)^2 \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell+1}} + \frac{(Q'-1) \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell}} < \frac{Q'^2 \cdot 2^{\lvert\mathcal{T}\rvert}}{2^{\ell+1}}
\end{aligned}
\]

This induction shows that Eq. (53) holds. This lemma follows from Eq. (52) and Eq. (53). \(\square\)

**Lemma 8.14.** Let \(\mathcal{U}\) and \(c\) be defined as per Lemma 3.1. Let \(\mathsf{coll}_{\mathsf{real}}\) be the event defined as per Lemma 8.13. It holds that

\[
\begin{aligned}
& \left\lvert \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] - \Pr_{S \leftarrow_{\$} \chi, c \leftarrow_{\$} \mathcal{U}}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}}() = 1 \right] \right\rvert \\
\le{} & \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q'_{\mathcal{O}}, Q, \chi) + \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathsf{coll}_{\mathsf{real}} \right].
\end{aligned}
\]

*Proof.* Assume that this lemma does not hold for some deterministic polynomial-time \(\mathcal{A}\). The following adversary \(\mathcal{A}_{\mathsf{CCR}}\) can use \(\mathcal{A}\) to break the CCR security of \(\mathsf{H}^{\mathcal{O}}\).

1. Given the quantum oracle access to \(\mathcal{O}\), \(\mathcal{A}_{\mathsf{CCR}}\) uses \(\mathcal{O}\) for \(\mathcal{A}\)'s quantum queries to \(\mathcal{O}\).
2. \(\mathcal{A}_{\mathsf{CCR}}\) samples \(S \leftarrow_{\$} \chi\). Upon receiving an NNQ \(q_i\) from \(\mathcal{A}\), \(\mathcal{A}_{\mathsf{CCR}}\) proceeds as follows:
   - If \(q_i\) is a Type 1/2/3 NNQ, \(\mathcal{A}_{\mathsf{CCR}}\) executes it as required.
   - If \(q_i\) is a Type 4 NNQ with input \((x_j, b_j)\) and \(x_j\) was not shown in previous NNQs, \(\mathcal{A}_{\mathsf{CCR}}\) queries the CCR oracle with \((x_j \oplus S, b_j)\), receives a response \(r\), and defines the result of \(q_i\) to \(r\). If \(q_i\) is a Type 4 NNQ with input \((x_j, b_j)\) and \(x_j\) was shown in some previous NNQ, \(\mathcal{A}_{\mathsf{CCR}}\) samples \(s \leftarrow_{\$} \{0,1\}^{\ell}\) and defines the result of \(q_i\) to \(s\).
3. \(\mathcal{A}_{\mathsf{CCR}}\) terminates when \(\mathcal{A}\) terminates and outputs whatever \(\mathcal{A}\) outputs.

\(\mathcal{A}_{\mathsf{CCR}}\) makes at most \(Q'_{\mathcal{O}}\) queries respectively to the oracles in \(\mathcal{O}\) due to at most \(Q_{\mathcal{O}}\) queries of \(\mathcal{A}\) plus at most \(Q\) queries per oracle in \(\mathcal{O}\) resulting from Type 3 NNQs, and at most \(Q\) queries to the CCR oracle due to at most \(Q\) NNQs. \(\mathcal{A}_{\mathsf{CCR}}\) is polynomial-time.

Consider that \(\mathcal{A}_{\mathsf{CCR}}\) is given \(\mathcal{O}_{\mathsf{H},\Delta}^{\mathcal{O},\mathsf{ccr}}\) as the second oracle for some \(\Delta \leftarrow_{\$} \chi\). We analyze the event \(\mathsf{coll}_{\mathsf{real}}\) during the interaction between \(\mathcal{A}\) and \(\mathcal{O}\) plus the second oracle either emulated by \(\mathcal{A}_{\mathsf{CCR}}\) or the oracle \(\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}\) under the same probability space. That is, the randomness \(\Delta\) and \(S\) take the *same* values in both cases, respectively (note that, in the emulated case, \(\mathsf{coll}_{\mathsf{real}}\) does

<!-- PDF page 103 -->

not depend on the randomness \(s\) in the presence of any colliding \(x_j \in \{0,1\}^{\ell}\); otherwise, there will be a circularity).

For any given deterministic \(\mathcal{A}\), the first NNQ is the same regardless of the oracle given to it. Assume that the event \(\mathsf{coll}_{\mathsf{real}}\) does not occur. By the assumption, an induction based on the same values of \(\Delta\) and \(S\) shows that every defined result and every queried NNQ are the *same* in the two cases. Thus, for any fixed \(\Delta\) and \(S\), the event \((\mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1) \wedge \neg\mathsf{coll}_{\mathsf{real}}\) occurs if and only if the event \((\mathcal{A}^{\mathcal{A}_{\mathsf{CCR}}}() = 1) \wedge \neg\mathsf{coll}_{\mathsf{real}}\) occurs. Since, in the emulation, \(\mathcal{A}_{\mathsf{CCR}}\) outputs 1 if and only if \(\mathcal{A}\) outputs 1, the event \((\mathcal{A}^{\mathcal{A}_{\mathsf{CCR}}}() = 1) \wedge \neg\mathsf{coll}_{\mathsf{real}}\) occurs if and only if \((\mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},\mathcal{O}_{\mathsf{H},\Delta}^{\mathcal{O},\mathsf{ccr}}}() = 1) \wedge \neg\mathsf{coll}_{\mathsf{real}}\) occurs. It follows from the difference lemma [Sho04] that

\[
\left\lvert \Pr_{\Delta \leftarrow_{\$} \chi}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},\mathcal{O}_{\mathsf{H},\Delta}^{\mathcal{O},\mathsf{ccr}}}() = 1 \right] - \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] \right\rvert \le \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathsf{coll}_{\mathsf{real}} \right]. \tag{54}
\]

If \(\mathcal{A}_{\mathsf{CCR}}\) is given \(f^{*} \leftarrow_{\$} \mathcal{F}_{\ell+1,\ell}\), we have

\[
\Pr_{f^{*} \leftarrow_{\$} \mathcal{F}_{\ell+1,\ell}}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},f^{*}}() = 1 \right] = \Pr_{S \leftarrow_{\$} \chi, c \leftarrow_{\$} \mathcal{U}}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}}() = 1 \right]. \tag{55}
\]

for the following reasons. First, if there is no collision in the execution of Type 4 NNQs, the unique \(x_j\)'s ensure that the outputs of the random function \(f^{*}\) (when \(\mathcal{A}\) is given the second oracle emulated by \(\mathcal{A}_{\mathsf{CCR}}\)) are uniform and pairwise independent as those uniformly sampled (when \(\mathcal{A}\) is given \(\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}\) as the second oracle). Second, if there exists at least one collision, the result defined by the first NNQ with the conflicting \(x_j\) is still uniform as per \(f^{*}\). For the subsequent results with respect to the same \(x_j\), their uniformness and pairwise independence are ensured by the fresh sampling of \(\mathcal{A}_{\mathsf{CCR}}\).

Using the contradiction assumption and Eq. (54), Eq. (55), we have

\[
\begin{aligned}
& \left\lvert \Pr_{\Delta \leftarrow_{\$} \chi}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},\mathcal{O}_{\mathsf{H},\Delta}^{\mathcal{O},\mathsf{ccr}}}() = 1 \right] - \Pr_{f^{*} \leftarrow_{\$} \mathcal{F}_{\ell+1,\ell}}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},f^{*}}() = 1 \right] \right\rvert \\
={} & \left\lvert \left( \Pr_{\Delta \leftarrow_{\$} \chi}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},\mathcal{O}_{\mathsf{H},\Delta}^{\mathcal{O},\mathsf{ccr}}}() = 1 \right] - \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] \right) \right. \\
& \quad \left. + \left( \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] - \Pr_{S \leftarrow_{\$} \chi, c \leftarrow_{\$} \mathcal{U}}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}}() = 1 \right] \right) \right\rvert \\
\ge{} & \left\lvert \left\lvert \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] - \Pr_{S \leftarrow_{\$} \chi, c \leftarrow_{\$} \mathcal{U}}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Ideal}_{\mathsf{H}_S}^{\mathcal{O}}}() = 1 \right] \right\rvert \right. \\
& \quad \left. - \left\lvert \Pr_{\Delta \leftarrow_{\$} \chi}\left[ \mathcal{A}_{\mathsf{CCR}}^{\mathcal{O},\mathcal{O}_{\mathsf{H},\Delta}^{\mathcal{O},\mathsf{ccr}}}() = 1 \right] - \Pr_{\Delta,S \leftarrow_{\$} \chi}\left[ \mathcal{A}^{\mathcal{O},\mathsf{Real}_{\mathsf{H}_S,\Delta}^{\mathcal{O}}}() = 1 \right] \right\rvert \right\rvert > \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q'_{\mathcal{O}}, Q, \chi),
\end{aligned}
\]

which contradicts the CCR security of \(\mathsf{H}^{\mathcal{O}}\). \(\square\)

This lemma follows from Lemma 8.13, Lemma 8.14, and the trivial fact that

\[
\mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q'_{\mathcal{O}}, Q, \chi) \ge \mathsf{AdvCCR}_{\mathcal{A}_{\mathsf{CCR}}}^{\mathcal{O},\mathsf{H}}(Q_{\mathcal{O}}, Q, \chi)
\]

since \(\mathcal{A}_{\mathsf{CCR}}\) can make more queries to the oracles in \(\mathcal{O}\). \(\square\)

#### 8.4.3 (Quantum) Security of the CTR-based PRG

**Quantum pseudorandomness of CTR-based PRG.** We first show the quantum pseudorandomness security bound of \(G^{E}(k, \mathsf{iv}, t) := E(k, \mathsf{iv}\Vert t)\Vert E(k, (\mathsf{iv}\Vert t) + 1)\Vert ...\Vert E(k, (\mathsf{iv}\Vert t) + \ell - 1)\), in the quantum ideal cipher model.

<!-- PDF page 104 -->

**Theorem 8.8 (Quantum pseudorandomness security bound of CTR-based PRG).** Fix \(\mathsf{iv}\) and \(t\) in arbitrary. For any quanutm adversary \(\mathcal{A}^{E}\) making \(T\) queries to the quantum ideal cipher \(E : \{0,1\}^{\lambda} \times \{0,1\}^{n} \mapsto \{0,1\}^{n}\), its advantage on distinguishing \(G^{E}(k, \mathsf{iv}, t)\) output and random strings is bounded by

\[
\begin{aligned}
& \left\lvert \Pr\left[k \leftarrow_{\$} \{0,1\}^{\lambda} : \mathcal{A}^{E}(G^{E}(k, \mathsf{iv}, t)) = 1\right] \right. \\
& \quad \left. - \Pr\left[z \leftarrow_{\$} \{0,1\}^{\ell n} : \mathcal{A}^{E}(y) = 1\right] \right\rvert \le O\left(\frac{T}{2^{\lambda/2}} + \frac{\ell^3}{2^n}\right).
\end{aligned} \tag{56}
\]

*Proof.* We introduce a random permutation \(\mathbf{RP} : \{0,1\}^{n} \mapsto \{0,1\}^{n}\) and define \(\mathbf{RP}\)-based "idealized" PRG variant \(G^{\mathbf{RP}}(k, \mathsf{iv}, t) := \mathbf{RP}(\mathsf{iv}\Vert t)\Vert\mathbf{RP}((\mathsf{iv}\Vert t) + 1)\Vert ...\Vert\mathbf{RP}((\mathsf{iv}\Vert t) + \ell - 1)\). It is well-known that

\[
\begin{aligned}
& \left\lvert \Pr\left[k \leftarrow_{\$} \{0,1\}^{\lambda} : \mathcal{A}^{E}(G^{E}(k, \mathsf{iv}, t)) = 1\right] \right. \\
& \quad \left. - \Pr\left[k \leftarrow_{\$} \{0,1\}^{\lambda} : \mathcal{A}^{E}(G^{\mathbf{RP}}(k, \mathsf{iv}, t)) = 1\right] \right\rvert \le O\left(\frac{T}{2^{\lambda/2}}\right).
\end{aligned} \tag{57}
\]

Further introduce a random function \(\mathbf{RF} : \{0,1\}^{n} \mapsto \{0,1\}^{n}\) and consider \(\mathbf{RF}\)-based PRG \(G^{\mathbf{RF}}(k, \mathsf{iv}, t) := \mathbf{RF}(\mathsf{iv}\Vert t)\Vert\mathbf{RF}((\mathsf{iv}\Vert t) + 1)\Vert ...\Vert\mathbf{RF}((\mathsf{iv}\Vert t) + \ell - 1)\). Since \(G^{\mathbf{RP}}(k, \mathsf{iv}, t)\), resp. \(G^{\mathbf{RF}}(k, \mathsf{iv}, t)\), makes \(\ell\) calls to \(\mathbf{RP}\), resp. \(\mathbf{RF}\), the quantum PRF-PRP switch lemma indicates that

\[
\begin{aligned}
& \left\lvert \Pr\left[k \leftarrow_{\$} \{0,1\}^{\lambda} : \mathcal{A}^{E}(G^{\mathbf{RP}}(k, \mathsf{iv}, t)) = 1\right] \right. \\
& \quad \left. - \Pr\left[k \leftarrow_{\$} \{0,1\}^{\lambda} : \mathcal{A}^{E}(G^{\mathbf{RF}}(k, \mathsf{iv}, t)) = 1\right] \right\rvert \le O\left(\frac{\ell^3}{2^n}\right).
\end{aligned} \tag{58}
\]

Summing over Eqs. (57) and (58) yields the claim. \(\square\)

**Classical and quantum almost injectivity of CTR-based PRG.** The security of the scheme relies on the so-called almost injectivity of the PRG, meaning informally that an adversary cannot produce a PRG output that has multiple preimages. In this section, we formalize this notion and prove it in the ideal cipher model. Since the proof relies on the quantum ideal cipher model, the definition is also presented only in this model.

**Proof for classical almost injectivity.** The security of the scheme relies on the so-called almost injectivity of the PRG, meaning informally that an adversary cannot produce a PRG output that has multiple preimages. In this section, we formalize this notion and prove it in the ideal cipher model. Since the proof relies on the quantum ideal cipher model, the definition is also presented only in this model.

**Definition 8.4.** Consider an IV-based tweakable PRG \(G^{E} : \{0,1\}^{\lambda} \times \{0,1\}^{\lambda} \times \{0,1\}^{\lambda} \mapsto \{0,1\}^{\ell\lambda}\). For any adversary \(\mathcal{A}^{E}\), we define the injectivity game \(\mathsf{Inj}_{G,\mathcal{A}}\), which runs in two phases:

1. The adversary \(\mathcal{A}^{E}\) interacts with the ideal cipher \(E\), and outputs an IV \(\mathsf{iv} \in \{0,1\}^{\lambda}\) and \(D\) tuples \((t_1, y_1), \ldots, (t_D, y_D)\).
2. The game \(\mathsf{Inj}_{G,\mathcal{A}}\) outputs 1 if there exists at least one tuple \((t_j, y_j)\) among the \(D\) tuples such that there exist two distinct PRG seeds \(k, k' \in \{0,1\}^{\lambda}\) both producing \(y_j\) under \(t_j\), i.e., \(G^{E}(k, \mathsf{iv}, t_j) = G^{E}(k', \mathsf{iv}, t_j) = y_j\). Otherwise, the game \(\mathsf{Inj}_{G,\mathcal{A}}\) outputs 0.

   The advantage of adversary \(\mathcal{A}\) in breaking the almost injectivity of \(G\) is defined as

   \[
   \mathbf{Adv}_{G}^{\mathsf{Inj}}(\mathcal{A}) := \Pr\left[\mathsf{Inj}_{G,\mathcal{A}} = 1\right]. \tag{59}
   \]

<!-- PDF page 105 -->

We then prove that \(G^{E}(k, \mathsf{iv}, t) := E(k, \mathsf{iv}\Vert t)\Vert E(k, (\mathsf{iv}\Vert t) + 1)\Vert ...\Vert E(k, (\mathsf{iv}\Vert t) + \ell - 1)\) is quantum almost injective in the quantum ideal cipher model.

**Theorem 8.9 (Almost Injectivity Bound for CTR-based PRG).** Consider any adversary \(\mathcal{A}^{E}\) that makes \(T\) queries to the ideal cipher \(E : \{0,1\}^{\lambda} \times \{0,1\}^{n} \to \{0,1\}^{n}\) and outputs \(D\) tuples \((t_1, y_1), \ldots, (t_D, y_D)\) in the first phase of \(\mathsf{Inj}_{G,\mathcal{A}}\). Then

\[
\mathbf{Adv}_{G}^{\mathsf{Inj}}(\mathcal{A}) \le \frac{2T^2(\ell^{\ell} + 1) + \ell T 2^{\lambda} + D 2^{\lambda}}{2^{\ell(n-1)}}. \tag{60}
\]

For the case \(\ell n = 2\lambda\), the above bound simplifies to

\[
\mathbf{Adv}_{G}^{\mathsf{Inj}}(\mathcal{A}) \le \frac{2^{\ell+1} T^2(\ell^{\ell} + 1)}{2^{2\lambda}} + \frac{2^{\ell}(\ell T + D)}{2^{\lambda}}. \tag{61}
\]

*Proof.* Given an adversary \(\mathcal{A}\) for the game \(\mathsf{Inj}_{G,\mathcal{A}}\), we construct an adversary \(\mathcal{B}^{E}\) that maintains a query list \(\mathcal{Q}_E\) and runs \(\mathcal{A}\) as follows. When \(\mathcal{A}\) queries \(E(L, u)\), \(\mathcal{B}^{E}\) queries its own oracle \(E(L, u) \to v\), forwards the answer \(v\) to \(\mathcal{A}\), and adds the query record \((L, u, v)\) to \(\mathcal{Q}_E\). \(\square\)

*Proof.* Given an adversary \(\mathcal{A}\) for the game \(\mathsf{Inj}_{G,\mathcal{A}}\), we construct an adversary \(\mathcal{B}^{E}\) that maintains a query list \(\mathcal{Q}_E\) and runs \(\mathcal{A}\) as follows. When \(\mathcal{A}\) queries \(E(L, u)\), \(\mathcal{B}^{E}\) queries its oracle \(E(L, u) \to v\), forwards the reply \(v\) to \(\mathcal{A}\), and adds the record \((L, u, v)\) to \(\mathcal{Q}_E\).

When \(\mathcal{A}\) queries \(E^{-1}(L, v)\), \(\mathcal{B}^{E}\) queries its oracle \(E^{-1}(L, v) \to u\), forwards the reply \(u\) to \(\mathcal{A}\), and adds the record \((L, u, v)\) to \(\mathcal{Q}_E\).

Then, if the number of records under key \(L\) in \(\mathcal{Q}_E\) reaches \(2^{\lambda}/2\), \(\mathcal{B}\) issues all remaining \(2^{\lambda}/2\) unseen queries under \(L\). That is, for all \((L, u) \in \{0,1\}^{\lambda} \times \{0,1\}^{n}\), if \(\mathcal{Q}_E\) does not already contain a record of the form \((L, u, \star)\), \(\mathcal{B}\) makes an additional query \(E(L, u) \to v\) and appends \((L, u, v)\) to \(\mathcal{Q}_E\).

We now analyze the execution of the game \(\mathsf{Inj}_{G,\mathcal{B}}\). It is easy to see that if \(\mathcal{A}\) makes \(T\) queries to \(E\) during phase one, then \(\mathcal{B}\) makes at most \(2T\) queries to \(E\) in phase one.<sup>3</sup>

An execution of \(\mathsf{Inj}_{G,\mathcal{A}}\) is called *bad* if, after completion, there exist \(2\ell\) triples in \(\mathcal{Q}_E\) with identical plaintexts and ciphertexts but distinct keys, i.e., of the form \((L, u, v_1), (L', u, v_1), (L, u+1, v_2), (L', u+1, v_2), \ldots, (L, u+\ell-1, v_\ell), (L', u+\ell-1, v_\ell)\) with \(L \neq L'\).

Given two such starting records \((L, u, v_1)\) and \((L', u, v_1)\), of which there are \(\binom{2T}{2} \le 2T^2\) possible pairs, the subsequent \(2\ell - 2\) records are uniquely determined. For any pair \(((L, u+i, v_i), (L', u+i, v_i))\), we consider the following cases:

- Case where \((L, u+i, v_i)\) appears later than \((L', u+i, v_i)\):
  - If \((L, u+i, v_i)\) is generated by \(\mathcal{B}\) forwarding a query \(E(L, u+i)\) from \(\mathcal{A}\), then by construction of \(\mathcal{B}\), at the time of the query, the number of records under key \(L\) in \(\mathcal{Q}_E\) is at most \(2^n/2\). Thus the response \(E(L, u+i)\) is chosen uniformly from at least \(2^n - 2^n/2 \ge 2^n/2\) values, so the probability that \(E(L, u+i) = v_i\) is at most \(2/2^n\).
  - If \((L, u+i, v_i)\) is generated by an additional query \(E(L, u+i)\) from \(\mathcal{B}\), then the response is again uniform over \(2^n/2\) values, so the probability that \(E(L, u+i) = v_i\) is at most \(2/2^n\).
  - If \((L, u+i, v_i)\) is generated by \(\mathcal{B}\) forwarding an inverse query \(E^{-1}(L, v_i)\) from \(\mathcal{A}\), then similarly, the number of records under \(L\) is at most \(2^n/2\), so the response \(E^{-1}(L, v_i)\) is uniform over at least \(2^n/2\) values, and the probability that \(E^{-1}(L, v_i) = u+i\) is at most \(2/2^n\).
- The case where \((L', u+i, v_i)\) appears later than \((L, u+i, v_i)\) is symmetric.

<sup>3</sup>The reason is that \(T\) queries by \(\mathcal{A}\) can "fill" at most \(\frac{T}{2^{\lambda-1}} = \frac{2T}{2^{\lambda}}\) keys \(L\) to the point where \(\mathcal{B}\) must complete \(2^{\lambda}/2\) queries. Thus \(\mathcal{B}\) completes at most \(\frac{2T}{2^{\lambda}} \times \frac{2^{\lambda}}{2} = T\) queries, which together with \(\mathcal{A}\)'s \(T\) queries sum to \(2T\).

<!-- PDF page 106 -->

In all cases, the probability that \(\mathcal{B}\) successfully forms such a pair \(((L, u+i, v_i), (L', u+i, v_i))\) is bounded by \(1/2^{n-1}\). Taking the union bound over \(\ell\) positions and summing over the \(2T^2\) initial pairs yields

\[
\Pr\left[\mathsf{Inj}_{G,\mathcal{B}} \text{ is bad}\right] \le \frac{2T^2}{2^{\ell(n-1)}}. \tag{62}
\]

An execution of \(\mathsf{Inj}_{G,\mathcal{B}}\) is called *good* if \(\mathcal{Q}_E\) contains no such families of triples. It follows that

\[
\begin{aligned}
\Pr\left[\mathsf{Inj}_{G,\mathcal{B}} = 1\right] \le{}& \Pr\left[\mathsf{Inj}_{G,\mathcal{B}} \text{ is bad}\right] \\
&+ \Pr\left[\mathsf{Inj}_{G,\mathcal{B}} = 1 \mid \mathsf{Inj}_{G,\mathcal{B}} \text{ is good}\right].
\end{aligned} \tag{63}
\]

In a good execution of \(\mathsf{Inj}_{G,\mathcal{B}}\), let \(\mathcal{Q}_E = \big((L_1, u_1, v_1), \ldots, (L_T, u_T, v_T)\big)\) be the list of queries after phase one. Under this condition, the ideal cipher \(E\) satisfies

\[
E(L_1, u_1) = v_1 \wedge \cdots \wedge E(L_T, u_T) = v_T.
\]

We write \(E \vdash \mathcal{Q}_E\) for this condition.

Let \(\mathcal{S} = \big\{(t_1, y_1), \ldots, (t_D, y_D)\big\}\) be the set output by \(\mathcal{A}\). Then

\[
\begin{aligned}
&\Pr\left[\mathsf{Inj}_{G,\mathcal{B}} = 1 \mid \mathsf{Inj}_{G,\mathcal{B}} \text{ is good}\right] \\
&\le \sum_{\substack{(k,k',(t,y)) \in \{0,1\}^{\lambda} \times \{0,1\}^{\lambda} \times \mathcal{S} \\ k \ne k'}} \Pr\left[G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y \mid \mathsf{Inj}_{G,\mathcal{B}} \text{ is good} \wedge E \vdash \mathcal{Q}_E\right].
\end{aligned} \tag{64}
\]

The sum contains at most \((D2^{\lambda})^2\) distinct tuples \((k, k', (t, y))\).

For any such tuple, the event \(G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\) depends on \(2\ell\) entries of \(E\):

\[
\begin{aligned}
&E(k, \mathsf{iv}\Vert t) = E(k', \mathsf{iv}\Vert t) = y[1] \\
\wedge\ & E(k, (\mathsf{iv}\Vert t) + 1) = E(k', (\mathsf{iv}\Vert t) + 1) = y[2] \\
\wedge\ & \ldots \\
\wedge\ & E(k, (\mathsf{iv}\Vert t) + \ell - 1) = E(k', (\mathsf{iv}\Vert t) + \ell - 1) = y[\ell].
\end{aligned}
\]

Under \(E \vdash \mathcal{Q}_E\), some of these entries are fixed by \(\mathcal{Q}_E\). However, under the goodness condition, the \(\ell\) equations

\[
\begin{aligned}
&E(k, \mathsf{iv}\Vert t) = E(k', \mathsf{iv}\Vert t), \\
&E(k, (\mathsf{iv}\Vert t) + 1) = E(k', (\mathsf{iv}\Vert t) + 1), \\
&\ldots, \\
&E(k, (\mathsf{iv}\Vert t) + \ell - 1) = E(k', (\mathsf{iv}\Vert t) + \ell - 1)
\end{aligned} \tag{65}
\]

cannot all hold simultaneously.

We classify tuples \((k, k', (\mathsf{iv}, t, y))\) into four types based on which entries are fixed:

- **Type 1 (Pair Conflict):** There exists an index \(i \in \{0, \ldots, \ell-1\}\) such that \(\mathcal{Q}_E\) contains two records \((k, (\mathsf{iv}\Vert t) + i, v)\) and \((k', (\mathsf{iv}\Vert t) + i, v')\) with \(v \ne v'\). Then under \(E \vdash \mathcal{Q}_E\), we have \(E(k, (\mathsf{iv}\Vert t) + i) \ne E(k', (\mathsf{iv}\Vert t) + i)\), so (65) cannot hold. Thus

  \[
  \Pr\left[\exists \text{ Type 1 tuple } (k, k', (t, y)) : G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\right] = 0. \tag{66}
  \]

- **Type 2 (\(\alpha\)-Paired), \(\alpha = 1, \ldots, \ell-1\):** There exist \(\alpha\) indices \(i_1, \ldots, i_\alpha \in \{0, \ldots, \ell-1\}\) such that:

<!-- PDF page 107 -->

- For each \(i \in \{i_1, \ldots, i_\alpha\}\), \(\mathcal{Q}_E\) contains both \((k, (\mathsf{iv}\Vert t) + i, y[i+1])\) and \((k', (\mathsf{iv}\Vert t) + i, y[i+1])\), so under \(E \vdash \mathcal{Q}_E\), \(E(k, (\mathsf{iv}\Vert t) + i) = E(k', (\mathsf{iv}\Vert t) + i) = y[i+1]\).
- For each \(i \in \{0, \ldots, \ell-1\} \setminus \{i_1, \ldots, i_\alpha\}\), \(\mathcal{Q}_E\) is missing at least one of \((k, (\mathsf{iv}\Vert t) + i, \star)\) or \((k', (\mathsf{iv}\Vert t) + i, \star)\), so at least one of \(E(k, (\mathsf{iv}\Vert t) + i)\) or \(E(k', (\mathsf{iv}\Vert t) + i)\) is unassigned.

Since at least \(\ell - \alpha\) positions are unassigned,

\[
\Pr\left[\bigwedge_{\substack{i \in \{0,\ldots,\ell-1\} \\ i \notin \{i_1,\ldots,i_\alpha\}}} E(k, (\mathsf{iv}\Vert t) + i) = y[i+1] \wedge E(k', (\mathsf{iv}\Vert t) + i) = y[i+1] \;\middle|\; E \vdash \mathcal{Q}_E\right] \le \left(\frac{1}{2^{n-1}}\right)^{\ell-\alpha}. \tag{67}
\]

To count such \(\alpha\)-paired tuples, we define an \(\alpha\)-paired query sequence for a set \(\{i_1, \ldots, i_\alpha\}\) as \(2\alpha\) records of the form

\[
\begin{aligned}
&(L, u + i_1, v_1),\ (L', u + i_1, v_1), \\
&(L, u + i_2, v_2),\ (L', u + i_2, v_2), \\
&\ldots, \\
&(L, u + i_\alpha, v_\alpha),\ (L', u + i_\alpha, v_\alpha).
\end{aligned}
\]

For any such index set, there are at most \(\binom{2T}{2} \le 2T^2\) pairs of queries among \(\mathcal{B}\)'s \(2T\) queries that could form such a sequence. The probability that any pair actually forms such a sequence is at most \(1/2^{\alpha(n-1)}\). By linearity of expectation,

\[
\mathbb{E}\left[\text{number of } \{i_1, \ldots, i_\alpha\}\text{-}\alpha\text{-paired sequences}\right] \le \frac{2T^2}{2^{\alpha(n-1)}}. \tag{68}
\]

There are at most \(\binom{\ell}{\alpha} \le \ell^{\alpha}\) index sets, so

\[
\mathbb{E}\left[\text{number of } \alpha\text{-paired sequences}\right] \le \frac{2T^2 \ell^{\alpha}}{2^{\alpha(n-1)}}. \tag{69}
\]

The number of \(\alpha\)-paired tuples is at most the number of such sequences. Thus

\[
\begin{aligned}
&\Pr\left[\exists\ \alpha\text{-paired tuple } (k, k', (t, y)) : G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\right] \\
&\le \sum_{M} \Pr\left[\text{number of } \alpha\text{-paired sequences} = M\right] \cdot M \cdot \left(\frac{1}{2^{n-1}}\right)^{\ell-\alpha} \\
&\le \mathbb{E}\left[\text{number of } \alpha\text{-paired sequences}\right] \cdot \frac{1}{2^{(\ell-\alpha)(n-1)}} \\
&\le \frac{2T^2 \ell^{\alpha}}{2^{\ell(n-1)}}.
\end{aligned} \tag{70}
\]

Summing over \(\alpha\) yields

\[
\begin{aligned}
&\Pr\left[\exists \text{ Type 2 tuple } (k, k', (t, y)) : G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\right] \\
&\le \sum_{\alpha=1}^{\ell-1} \frac{2T^2 \ell^{\alpha}}{2^{\ell(n-1)}} \le \frac{2T^2 \ell^{\ell}}{2^{\ell(n-1)}}.
\end{aligned} \tag{71}
\]

- **Type 3 (\(\beta\)-Partial), \(\beta = 1, \ldots, \ell-1\):** There exist \(\beta\) indices \(i_1, \ldots, i_\beta \in \{0, \ldots, \ell-1\}\) such that:

<!-- PDF page 108 -->

- For each \(i \in \{i_1, \ldots, i_\beta\}\), \(\mathcal{Q}_E\) contains exactly one of \((k, (\mathsf{iv}\Vert t) + i, y[i+1])\) or \((k', (\mathsf{iv}\Vert t) + i, y[i+1])\), so one value is fixed to \(y[i+1]\) and the other is unassigned.
- For all other \(i\), neither entry is in \(\mathcal{Q}_E\), so both are unassigned.

There are \(2\ell - \beta\) unassigned positions, so

\[
\Pr\left[\bigwedge_{i=0}^{\ell-1} E(k, (\mathsf{iv}\Vert t) + i) = y[i+1] \wedge E(k', (\mathsf{iv}\Vert t) + i) = y[i+1] \;\middle|\; E \vdash \mathcal{Q}_E\right] \le \left(\frac{1}{2^{n-1}}\right)^{2\ell-\beta} \le \frac{1}{2^{\ell(n-1)}}. \tag{72}
\]

Each Type 3 tuple corresponds to at least one query in \(\mathcal{Q}_E\), with up to \(\ell\) possible positions and at most \(2^{\lambda}\) choices for \(k'\). Thus the number of Type 3 tuples is at most \(\ell T 2^{\lambda}\), and

\[
\Pr\left[\exists \text{ Type 3 tuple } (k, k', (t, y)) : G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\right] \le \frac{\ell T 2^{\lambda}}{2^{\ell(n-1)}}. \tag{73}
\]

- **Type 4 (Blank):** For all \(i \in \{0, \ldots, \ell-1\}\), neither \((k, (\mathsf{iv}\Vert t) + i, \star)\) nor \((k', (\mathsf{iv}\Vert t) + i, \star)\) appears in \(\mathcal{Q}_E\). For each such tuple and each \(i\),

  \[
  \begin{aligned}
  \Pr\left[E(k, (\mathsf{iv}\Vert t) + i) = y[i+1] \mid E \vdash \mathcal{Q}_E\right] &\le \frac{1}{2^{n-1}}, \\
  \Pr\left[E(k', (\mathsf{iv}\Vert t) + i) = y[i+1] \mid E \vdash \mathcal{Q}_E\right] &\le \frac{1}{2^{n-1}}.
  \end{aligned}
  \]

  Thus the probability that \(G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\) is at most \(1/2^{2\ell(n-1)}\). There are at most \((D2^{\lambda})^2\) such tuples, so

  \[
  \begin{aligned}
  &\Pr\left[\exists \text{ Type 4 tuple } (k, k', (t, y)) : G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y\right] \\
  &\le \left(\frac{D2^{\lambda}}{2^{\ell(n-1)}}\right)^2.
  \end{aligned} \tag{74}
  \]

Summing (66), (71), (73), and (74) gives

\[
\begin{aligned}
&\Pr\left[\exists (k, k', (t, y)) : G(k, \mathsf{iv}, t) = G(k', \mathsf{iv}, t) = y \mid E \vdash \mathcal{Q}_E\right] \\
&\le 0 + \frac{2T^2 \ell^{\ell}}{2^{\ell(n-1)}} + \frac{\ell T 2^{\lambda}}{2^{\ell(n-1)}} + \frac{D^2 2^{2\lambda}}{2^{2\ell(n-1)}} \\
&\le \frac{2T^2 \ell^{\ell} + \ell T 2^{\lambda} + D^2 2^{2\lambda}}{2^{\ell(n-1)}}.
\end{aligned} \tag{75}
\]

Combining with the bad-event bound (62) yields the final bound (60). \(\square\)

\[
\Pr\left[\mathsf{Inj}_{G,\mathcal{B}} \text{ is bad}\right] \le \frac{2T^2}{2^{\ell(n-1)}}. \tag{76}
\]

Equation (76) bounds the probability that \(\mathcal{A}\) can find records in its query list that violate injectivity. We thus obtain the following corollary.

**Theorem 8.10.** Let \(\mathcal{A}^E\) be any adversary that makes \(T\) queries to the ideal cipher \(E : \{0,1\}^{\lambda} \times \{0,1\}^n \to \{0,1\}^n\) and produces a query list \(\mathcal{Q}_E\). Then

\[
\Pr\left[\mathcal{A}^E \Rightarrow \mathcal{Q}_E,\ \exists \big((L, u+i, v_i), (L', u+i, v_i)\big)_{i=0}^{\ell-1} \in \mathcal{Q}_E^{2\ell}\right] \le \frac{2T^2}{2^{\ell(n-1)}}. \tag{77}
\]

For the case \(\ell n = 2\lambda\), the bound simplifies to

\[
\mathbf{Adv}_G^{\mathsf{Inj}}(\mathcal{A}) \le \frac{2^{\ell+1} T^2}{2^{2\lambda}}. \tag{78}
\]

<!-- PDF page 109 -->

**Intuition for quantum almost injectivity.** The quantum analogue of almost injectivity can be obtained by modifying Definition 8.4 to allow the adversary \(\mathcal{A}^{\vert E\rangle}\) having access to the ideal cipher implemented as a quantum oracle—but \(\mathcal{A}^{\vert E\rangle}\) still produce classical outputs IV \(\mathsf{iv} \in \{0,1\}^{\lambda}\) and \(D\) tuples \((t_1, y_1), \ldots, (t_D, y_D)\). Denote this security game by \(\mathsf{QInj}_{G,\mathcal{A}}\), and define

\[
\mathbf{Adv}_G^{\mathsf{QInj}}(\mathcal{A}) := \Pr\left[\mathsf{QInj}_{G,\mathcal{A}} = 1\right]. \tag{79}
\]

Regarding the PRG construction \(G^E(k, \mathsf{iv}, t) := E(k, \mathsf{iv}\Vert t)\Vert E(k, (\mathsf{iv}\Vert t)+1)\Vert \ldots \Vert E(k, (\mathsf{iv}\Vert t)+\ell-1)\), we have the following conjecture on its quantum almost injective bound.

**Conjecture 8.1 (Quantum Almost Injectivity Bound for CTR-based PRG).** Consider any adversary \(\mathcal{A}^{\vert E\rangle}\) that makes \(T\) superposition queries to the quantum ideal cipher \(E : \{0,1\}^{\lambda} \times \{0,1\}^n \to \{0,1\}^n\) and outputs \(D\) tuples \((t_1, y_1), \ldots, (t_D, y_D)\) in the first phase of \(\mathsf{QInj}_{G,\mathcal{A}}\). Then

\[
\mathbf{Adv}_G^{\mathsf{QInj}}(\mathcal{A}) \le O\left(\frac{T^4}{2^n} + \frac{\ell T 2^{\lambda} + D2^{\lambda}}{2^{\ell(n-1)}}\right). \tag{80}
\]

For the case \(\ell n = c = 2\lambda\), the above bound simplifies to

\[
\mathbf{Adv}_G^{\mathsf{QInj}}(\mathcal{A}) \le O\left(\frac{T^4}{2^n} + \frac{2^{\ell}(\ell T + D)}{2^{\lambda}}\right). \tag{81}
\]

A similar conjecture has been made in FAESTv2 [BBB+26]. However, in FAESTv2, the authors heuristically treat ideal-cipher queries and PRG queries as the same and ignore backward queries, which may potentially be used by the adversary to break the almost injective PRG. Based on this treatment, they give a concrete security bound for a specific attack (see [BBB+26, page 71]). This bound does not explicitly consider the quantum setting. In contrast, we provide more intuitions to justify this almost injectiveness in the QICM as follows.

We serve intuitions for this conjectured bound below. The classical bound given in Eq. (60) consists of two terms \(\frac{2T^2(\ell^{\ell}+1)}{2^{\ell(n-1)}}\) and \(\frac{\ell T 2^{\lambda} + D2^{\lambda}}{2^{\ell(n-1)}}\): the former reflects the probability that the classical adversary \(\mathcal{A}^E\) "finds" (and thus can output) such two keys \(k, k'\) using his \(T\) (classical) ideal cipher queries, while the latter reflects the probability that without enough knowledge, \(\mathcal{A}^E\) succeeds in "guessing" such two keys \(k, k'\). Intuitively, the latter only depends on the randomness of the ideal cipher and thus should be the same in the quantum setting.

To bound the former in the quantum setting, note that \(\mathcal{A}^{\vert E\rangle}\) outputs such two keys \(k, k'\) (using his \(T\) quantum ideal cipher queries) only if \(\mathcal{A}^{\vert E\rangle}\) can output two distinct inputs \((k, x)\) and \((k', x')\) such that \(k \ne k'\), \(x = x'\) and \(E(k, x) = E(k', x')\). The probability is easy to bound in the classical setting, and a recent work of Cojocaru et al. [CHL+25] proved theorem lifting evasiveness w.r.t. classical ideal ciphers to that w.r.t. quantum ideal ciphers.

**Theorem 8.11 ([CHL+25], Theorem 4.1).** Let \(\mathcal{A}^{E,E^{-1}}\) be a quantum algorithm that makes \(T\) quantum queries to an (invertible) ideal cipher oracle \(E\) and \(R\) is a relation on \((\{0,1\}^b)^m \times (\{0,1\}^b)^m\). Then there exists an algorithm \(\mathcal{B}^{E,E^{-1}}\) making at most \(m\) classical queries such that

\[
\begin{aligned}
&\Pr_E\left[\mathcal{B}^E \Rightarrow \big((k_1, x_1), ..., (k_m, x_m)\big) : \Big(\big((k_1, x_1), ..., (k_m, x_m)\big), \big(E(k_1, x_1), ..., E(k_m, x_m)\big)\Big) \in R\right] \\
&\ge \frac{\left(1 - \frac{m^2}{2^b}\right)}{(8T+1)^{2m}} \cdot \Pr_E\left[\mathcal{A}^{\vert E\rangle} \Rightarrow \big((k_1, x_1), ..., (k_m, x_m)\big) : \right. \\
&\qquad\qquad \left. \Big(\big((k_1, x_1), ..., (k_m, x_m)\big), \big(E(k_1, x_1), ..., E(k_m, x_m)\big)\Big) \in R\right].
\end{aligned} \tag{82}
\]

By these, let \(R_{pair}\) be the relation such that

\[
\Big(\big((k_1, x_1), (k_2, x_2)\big), \big(E(k_1, x_1), E(k_2, x_2)\big)\Big) \in R_{pair} \text{ iff. } k_1 \ne k_2 \wedge x_1 = x_2 \wedge E(k_1, x_1) = E(k_2, x_2).
\]

<!-- PDF page 110 -->

With 2 queries, it clearly holds

\[
\Pr_E\left[\mathcal{B}^E \Rightarrow \big((k_1, x_1), (k_2, x_2)\big) : \Big(\big((k_1, x_1), (k_2, x_2)\big), \big(E(k_1, x_1), E(k_2, x_2)\big)\Big) \in R_{pair}\right] = O\left(\frac{1}{2^n}\right).
\]

It thus holds

\[
Pr_E\left[\mathcal{A}^{\vert E\rangle} \Rightarrow \big((k_1, x_1), (k_2, x_2)\big) : \Big(\big((k_1, x_1), (k_2, x_2)\big), \big(E(k_1, x_1), E(k_2, x_2)\big)\Big) \in R_{pair}\right] = O\left(\frac{T^4}{2^n}\right).
\]

Using this to replace the first term in Eq. (60) yields Eq. (80).

### 8.4.4 TCCR Security

**Non-quantum TCCR security.** We prove the following theorem.

**Theorem 8.12 (Non-Quantum Single-User TCCR Security of TCCR).** In the ideal cipher model, the hash function \(H^E\) defined above is \((q_E, q_C, \rho, \varepsilon)\)-tweakable circular correlation robust (single-user), where

\[
\varepsilon \le \frac{4q_E \mu}{2^{\rho}} + \frac{q_C(\mu - 1)}{2^n}, \tag{83}
\]

and \(\mu\) is the maximum number of construction queries on any fixed tweak (so \(\mu \le q_C\)).

*Proof.* Fix a deterministic distinguisher \(\mathcal{D}\) that makes at most \(q_E\) queries to the ideal cipher \(E/E^{-1}\) and at most \(q_C\) queries to the construction oracle. In the real world, the construction oracle is \(\widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}\) for \(\Gamma \leftarrow \mathcal{R}\). In the ideal world, the construction oracle is a uniform random function \(\widehat{f} : \{0,1\}^{\lambda} \times \{0,1\}^{n-8} \times \{0,1\} \to \{0,1\}^{2n}\).

**Transcript.** Let \(Q_E\) be the transcript of ideal cipher queries, consisting of entries \((k, x, y)\) recording \(E(k, x) = y\). Let \(Q_O\) be the transcript of construction queries, consisting of entries \((w, t, b, z)\) recording \(\widehat{\mathcal{O}}(w, t, b) = z\), where \(z = (z_L, z_R) \in \{0,1\}^{2n}\). Let \(\Gamma\) denote the key. The full transcript is \(\tau = (Q_E, Q_O, \Gamma)\).

**Bad Transcripts.** We say a transcript \(\tau = (Q_E, Q_O, \Gamma)\) is *bad* if either of the following conditions holds:

- **(B-1)** There exists \((w, t, b, z) \in Q_O\) and \((k, x, y) \in Q_E\) such that one of the following four sub-cases occurs:

  1. (a) \(k = k(w_R, t)\) and \(x = p_0(w_L)\);
  2. (b) \(k = k(w_R, t)\) and \(x = p_1(w_L)\);
  3. (c) \(k = k(w_R, t)\) and \(y = z_L \oplus (0^8 \parallel (w_L \oplus \Gamma_L)) \oplus b \cdot \tilde{\Gamma}_L\);
  4. (d) \(k = k(w_R, t)\) and \(y = z_R \oplus (0^8 \parallel (w_L \oplus \Gamma_L)) \oplus b \cdot \tilde{\Gamma}_R\).

- **(B-2)** There exist *distinct* \((w, t, b, z), (w', t', b', z') \in Q_O\) with \(w_R = w'_R\) and \(t = t'\) such that either:

  1. (a) \(w_L \oplus b \cdot \tilde{\Gamma}_L \oplus z_L = w'_L \oplus b' \cdot \tilde{\Gamma}_L \oplus z'_L\);
  2. (b) \(w_L \oplus b \cdot \tilde{\Gamma}_R \oplus z_R = w'_L \oplus b' \cdot \tilde{\Gamma}_R \oplus z'_R\) (in the \(n < \lambda \le 2n\) case).

**Bounding Pr[(B-1)] in the ideal world.** We bound each case of (B-1) for every pair \(((w, t, b, z), (k, x, y)) \in Q_O \times Q_E\).

**Case (a):** \(k = k(w_R, t) \wedge x = p_0(w_L)\). This is equivalent to

\[
\big(w_R \oplus \Gamma_R \parallel t \parallel 0^{2n-\lambda-8} = k\big) \ \wedge\ \big([0]_8 \parallel (w_L \oplus \Gamma_L) = x\big). \tag{84}
\]

<!-- PDF page 111 -->

From the first condition we recover \(\Gamma_R = \mathrm{left}_{\lambda-(n-8)}(k) \oplus w_R\). From the second condition, \(w_L \oplus \Gamma_L = \mathrm{right}_{n-8}(x)\), hence \(\Gamma_L = \mathrm{right}_{n-8}(x) \oplus w_L\). Thus \(\Gamma\) is fully determined by \((k, x)\), and the probability over \(\Gamma \leftarrow \mathcal{R}\) is at most \(2^{-\rho}\).

**Case (b):** \(k = k(w_R, t) \wedge x = p_1(w_L)\). By an identical argument, substituting \([1]_8\) for \([0]_8\): \(\Gamma_R\) is recovered from the key equation, and \(\Gamma_L = \mathrm{right}_{n-8}(x) \oplus w_L\) from the plaintext equation. The probability is bounded by \(2^{-\rho}\).

**Case (c):** \(k = k(w_R, t) \wedge y = z_L \oplus (0^8 \parallel (w_L \oplus \Gamma_L)) \oplus b \cdot \tilde{\Gamma}_L\). We consider two sub-cases based on \(b\).

*Sub-case \(b = 0\):* The condition becomes

\[
\big(w_R \oplus \Gamma_R \parallel t \parallel 0^{2n-\lambda-8} = k\big) \ \wedge\ \big(y = z_L \oplus (0^8 \parallel (w_L \oplus \Gamma_L))\big).
\]

From the first equation we get \(\Gamma_R\). From the second:

\[
(0^8 \parallel (w_L \oplus \Gamma_L)) = z_L \oplus y,
\]

so \(\Gamma_L = \mathrm{right}_{n-8}(z_L \oplus y) \oplus w_L\). Hence \(\Gamma\) is fully determined and the probability is \(\le 2^{-\rho}\).

*Sub-case \(b = 1\):* The condition becomes

\[
\big(w_R \oplus \Gamma_R \parallel t \parallel 0^{2n-\lambda-8} = k\big) \ \wedge\ \big(y = z_L \oplus (0^8 \parallel (w_L \oplus \Gamma_L)) \oplus \tilde{\Gamma}_L\big).
\]

From the first equation we get \(\Gamma_R = \mathrm{left}_{\lambda-(n-8)}(k) \oplus w_R\). From the second:

\[
(0^8 \parallel w_L) \oplus (0^8 \parallel \Gamma_L) \oplus \tilde{\Gamma}_L = z_L \oplus y.
\]

Recall that \(\tilde{\Gamma}_L = \mathrm{left}_n(\Gamma \parallel 0^{2n-\lambda})\), which equals the first \(n\) bits of \(\Gamma\). Whereas \(\Gamma_L\) provides the first \(n-8\) bits of \(\Gamma\). Therefore, the first \(n-8\) bits of \(\Gamma\) can be recovered from this equation, by which \(\Gamma\) is fully determined as well. This case thus also holds with probability \(\le 2^{-\rho}\).

**Case (d):** \(k = k(w_R, t) \wedge y = z_R \oplus (0^8 \parallel (w_L \oplus \Gamma_L)) \oplus b \cdot \tilde{\Gamma}_R\).

The analysis is similar to Case (c) (yet simpler). When \(b = 0\), \(\Gamma_R\) is determined from the key equation, and \(\Gamma_L = \mathrm{right}_{n-8}(z_R \oplus y) \oplus w_L\) from the output equation. When \(b = 1\), \(\Gamma_R\) is again determined from the key equation, and the output equation

\[
(0^8 \parallel (w_L \oplus \Gamma_L)) \oplus \tilde{\Gamma}_R = z_R \oplus y
\]

uniquely determines \(\Gamma_L\), because \(\tilde{\Gamma}_R = \mathrm{right}_n(\Gamma \parallel 0^{2n-\lambda})\) contains \(\Gamma_L\)-dependent bits as well as \(\Gamma_R\)-dependent bits (which are already known). In all sub-cases, the probability is \(\le 2^{-\rho}\).

We now sum over all pairs. For \(t \in \{0,1\}^{n-8}\), define

\[
Q_E[t] := \{(k, x, y) \in Q_E \mid \text{the tweak field of } k \text{ equals } t\}.
\]

Then by the union bound:

\[
\begin{aligned}
\Pr[\text{(B-1)}] &\le \sum_{(w,t,b,z) \in Q_O} \frac{4 \cdot \lvert Q_E[t] \rvert}{2^{\rho}} \\
&= \sum_{t \in \{0,1\}^{n-8}} \sum_{(w,t,b,z) \in Q_O} \frac{4 \cdot \lvert Q_E[t] \rvert}{2^{\rho}} \\
&\le \mu \sum_{t \in \{0,1\}^{n-8}} \frac{4 \cdot \lvert Q_E[t] \rvert}{2^{\rho}} = \frac{4\mu q_E}{2^{\rho}}.
\end{aligned} \tag{85}
\]

<!-- PDF page 112 -->

**Bounding Pr[(B-2)] in the ideal world.** Consider distinct \((w, t, b, z), (w', t', b', z') \in Q_O\) with \(w_R = w'_R\) and \(t = t'\). In the ideal world, \(z_L, z_R, z'_L, z'_R\) are uniform and independent random values.

*Sub-case (a):* We need

\[
w_L \oplus b \cdot \tilde{\Gamma}_L \oplus z_L = w'_L \oplus b' \cdot \tilde{\Gamma}_L \oplus z'_L,
\]

or equivalently \(z_L \oplus z'_L = w_L \oplus w'_L \oplus (b \oplus b') \cdot \tilde{\Gamma}_L\). Conditioned on \(\Gamma\), the values \(z_L\) and \(z'_L\) are independent and uniform over \(\{0,1\}^n\). Hence the probability that this equation holds is exactly \(2^{-n}\).

*Sub-case (b):* Similarly, for the \(R\) side,

\[
w_L \oplus b \cdot \tilde{\Gamma}_R \oplus z_R = w'_L \oplus b' \cdot \tilde{\Gamma}_R \oplus z'_R.
\]

Since \(z_R, z'_R\) are independent and uniform, the probability is \(2^{-n}\).

Let \(C_t\) denote the number of construction queries with fixed tweak \(t\). By union bound:

\[
\begin{aligned}
\Pr[\text{(B-2)}] &\le \sum_{t \in \{0,1\}^{n-8}} \binom{C_t}{2} \cdot \frac{2}{2^n} \\
&\le \sum_{t \in \{0,1\}^{n-8}} \frac{C_t(\mu - 1)}{2} \cdot \frac{2}{2^n} = \frac{q_C(\mu - 1)}{2^n}.
\end{aligned} \tag{86}
\]

**Analysis of Good Transcripts.** Fix a good transcript \(\tau = (Q_E, Q_O, \Gamma)\). We compare the probabilities that \(\tau\) occurs in the real and ideal worlds.

*Ideal world.* The probability of obtaining \(\tau\) is:

\[
\Pr_{\mathsf{id}}[\tau] = \frac{1}{2^{\rho}} \cdot \prod_{j=1}^{m} \prod_{\ell=1}^{q_{E,j}} \frac{1}{2^n - \ell + 1} \cdot \frac{1}{2^{2n \cdot q_C}},
\]

where \(m\) is the number of distinct keys appearing in \(Q_E\), and \(q_{E,j}\) is the number of entries under the \(j\)-th key.

*Real world.* The probability is:

\[
\Pr_{\mathsf{re}}[\tau] = \frac{1}{2^{\rho}} \cdot \prod_{j=1}^{m} \prod_{\ell=1}^{q_{E,j}} \frac{1}{2^n - \ell + 1} \cdot p_O,
\]

where

\[
p_O := \Pr\left[\forall (w, t, b, z) \in Q_O : \widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w, t, b) = z \;\middle|\; E \vdash Q_E\right].
\]

For each construction query \((w_i, t_i, b_i, z_i)\), define:

\[
p_i := \Pr\left[\widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w_i, t_i, b_i) = z_i \;\middle|\; E \vdash Q_E \ \wedge\ \forall j < i : \widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w_j, t_j, b_j) = z_j\right].
\]

Recall that \(\widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w_i, t_i, b_i) = z_i\) requires:

\[
\begin{aligned}
z_{i,L} &= E(k(w_{i,R}, t_i), p_0(w_{i,L})) \oplus (0^8 \parallel (w_{i,L} \oplus \Gamma_L)) \oplus b_i \cdot \tilde{\Gamma}_L, && (87) \\
z_{i,R} &= E(k(w_{i,R}, t_i), p_1(w_{i,L})) \oplus (0^8 \parallel (w_{i,L} \oplus \Gamma_L)) \oplus b_i \cdot \tilde{\Gamma}_R. && (88)
\end{aligned}
\]

Since the transcript is good, (B-1) does not occur, so neither \(E(k(w_{i,R}, t_i), p_0(w_{i,L}))\) nor \(E(k(w_{i,R}, t_i), p_1(w_{i,L}))\) is already in \(Q_E\), nor are their inverses. Moreover, (B-2) does not occur, so these values are not determined by previous construction queries.

The ideal cipher \(E\) is a random permutation for each key. At the time of the \(i\)-th construction query, for each of the two \(E\) calls under \(k_i\), there are at most \(q_E + i - 1\) already-determined

<!-- PDF page 113 -->

input-output pairs. Hence each evaluation is uniform over at least \(2^n - q_E - i + 1\) possible values, giving

\[
p_i \ge \frac{1}{(2^n - q_E - i + 1)^2} \ge \frac{1}{2^{2n}}.
\]

Thus \(p_O = \prod_{i=1}^{q_C} p_i \ge 2^{-2n \cdot q_C}\), and we obtain

\[
\frac{\Pr_{\mathsf{re}}[\tau]}{\Pr_{\mathsf{id}}[\tau]} \ge 1.
\]

By the H-coefficient lemma [Pat09, CS14], the distinguishing advantage is bounded by

\[
\mathsf{Adv} \le \Pr[\text{(B-1)}] + \Pr[\text{(B-2)}] \le \frac{4\mu q_E}{2^{\rho}} + \frac{q_C(\mu - 1)}{2^n}.
\]

This completes the proof. \(\square\)

**Subroutine lemmas for the non-quantum proof.** For completeness, we provide self-contained statements and proofs of all supporting lemmas that verify the recovery arguments used in the main proof.

**Lemma 8.15 (H-Coefficient Lemma [Pat09, CS14]).** Let \(\mathcal{D}\) be a deterministic distinguisher interacting with either the real world or the ideal world. Let \(T_{\mathsf{re}}\) and \(T_{\mathsf{id}}\) denote the probability distributions on transcripts induced by the real and ideal worlds, respectively. Partition the set of attainable transcripts into \(\mathcal{T}_1\) (good) and \(\mathcal{T}_2\) (bad). If there exists \(\varepsilon_1 \in [0, 1)\) such that for all \(\tau \in \mathcal{T}_1\),

\[
\frac{\Pr[T_{\mathsf{re}} = \tau]}{\Pr[T_{\mathsf{id}} = \tau]} \ge 1 - \varepsilon_1,
\]

then the distinguishing advantage is bounded by

\[
\Delta(T_{\mathsf{re}}, T_{\mathsf{id}}) \le \varepsilon_1 + \Pr[T_{\mathsf{id}} \in \mathcal{T}_2].
\]

*Proof.* See [CS14, Section 3.3] for the standard proof. \(\square\)

**Lemma 8.16 (Real-World Conditional Probability for Good Transcripts).** For a good transcript \(\tau\) in the \(n < \lambda \le 2n\) case, for each construction query \(i\),

\[
p_i := \Pr\left[\widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w_i, t_i, b_i) = z_i \mid E \vdash Q_E \wedge \forall j < i : \widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w_j, t_j, b_j) = z_j\right] \ge \frac{1}{(2^n - q_E - i + 1)^2}.
\]

*Proof.* The event \(\widehat{\mathcal{O}}^{\mathsf{tccr}}_{\Gamma}(w_i, t_i, b_i) = z_i\) is equivalent to:

\[
\begin{aligned}
E(k_i, p_{0,i}) &= z_{i,L} \oplus (0^8 \parallel (w_{i,L} \oplus \Gamma_L)) \oplus b_i \cdot \tilde{\Gamma}_L, && (89) \\
E(k_i, p_{1,i}) &= z_{i,R} \oplus (0^8 \parallel (w_{i,L} \oplus \Gamma_L)) \oplus b_i \cdot \tilde{\Gamma}_R, && (90)
\end{aligned}
\]

where \(k_i := k(w_{i,R}, t_i)\), \(p_{0,i} := p_0(w_{i,L})\), \(p_{1,i} := p_1(w_{i,L})\).

Since the transcript is good, (B-1) does not occur. Hence neither \((k_i, p_{0,i})\) nor \((k_i, p_{1,i})\) appears as a forward query in \(Q_E\), nor do the corresponding inverse entries appear. Furthermore, (B-2) does not occur, so these \(E\) values are not forced by previous construction queries.

The ideal cipher \(E\) is a random permutation for each key. At the time of the \(i\)-th construction query, for each of the two \(E\) calls, there are at most \(q_E + i - 1\) already-determined input-output pairs under \(k_i\). Hence each evaluation is uniform over at least \(2^n - q_E - i + 1\) possible values, giving probability at least \(1/(2^n - q_E - i + 1)\) for each \(E\) call. Since the two calls are on the same key \(k_i\) but with distinct inputs \(p_{0,i} \ne p_{1,i}\) (they differ in the first 8 bits), they are independent uniform choices from the remaining permutation domain. Therefore,

\[
p_i \ge \frac{1}{(2^n - q_E - i + 1)^2} \ge \frac{1}{2^{2n}} \quad (\text{assuming } q_E \ll 2^n). \ \square
\]

<!-- PDF page 114 -->

**Corollary 8.1 (Overall Advantage Bound).** The overall distinguishing advantage for the single-user TCCR security of TCCR in the non-quantum ideal cipher model is

\[
\mathsf{Adv}^{\mathsf{tccr}}_{H^E}(q_E, q_C) \le \frac{4\mu q_E}{2^{\rho}} + \frac{q_C(\mu - 1)}{2^n}.
\]

**Quantum Q1 TCCR security.** We will prove the following theorem step-by-step in the subsequent paragraphs.

**Theorem 8.13 (Quantum Q1 TCCR Security Bound for TCCR).** The hash function TCCR is \((T, D, \chi, \varepsilon)\)-quantum TCCR, where

\[
\mathsf{AdvTCCR}^{E,\mathsf{TCCR}}_{\mathcal{A}_{\mathsf{TCCR}}}(T, D, \chi) \le O\left(\frac{D\sqrt{T}}{2^{\rho}} + \frac{T\sqrt{D}}{2^{\rho}} + \frac{D}{2^{\lambda-n}}\right), \tag{91}
\]

where \(\rho\) is the min-entropy of the key distribution \(\chi\), \(D\) is the number of classical construction queries, and \(T\) is the total number of quantum ideal cipher queries.

**Toolkit for quantum proofs.** We recall the necessary quantum cryptography primitives, following the same presentation as in the original quantum proof.

**Notations and definitions.** We define the swap operator \(\mathsf{swap}_{a,b} : \mathcal{X} \to \mathcal{X}\) as

\[
\mathsf{swap}_{a,b}(x) = \begin{cases} a, & \text{if } x = b, \\ b, & \text{if } x = a, \\ x, & \text{otherwise.} \end{cases}
\]

Given a function \(F : \{0,1\}^{\ell} \to \{0,1\}^{\ell}\), we let \(\vert F\rangle\) denote the appropriate quantum oracle \(\vert x\rangle\vert y\rangle \to \vert x\rangle\vert y \oplus F(x)\rangle\) for making quantum queries to \(F\).

**A reprogramming lemma.** For a function \(F : \{0,1\}^{\ell} \to \{0,1\}^n\) and a set \(B \subset \{0,1\}^{\ell} \times \{0,1\}^n\) such that each \(x \in \{0,1\}^{\ell}\) is the first element of at most one tuple in \(B\), define

\[
F^{(B)}(x) := \begin{cases} y & \text{if } (x, y) \in B, \\ F(x) & \text{otherwise.} \end{cases}
\]

**Lemma 8.17 (Reprogramming Lemma [ABKM22]).** Let \(\mathcal{D}\) be a quantum distinguisher in the following experiment:

**Phase 1:** \(\mathcal{D}\) outputs descriptions of a function \(F_0 = F : \{0,1\}^{\ell} \to \{0,1\}^n\) and a randomized algorithm \(\mathcal{B}\) whose output is a set \(B \subset \{0,1\}^{\ell} \times \{0,1\}^n\) where each \(x \in \{0,1\}^{\ell}\) is the first element of at most one tuple in \(B\). Let \(B_1 = \{x \mid \exists y : (x, y) \in B\}\) and \(\varepsilon = \max_{x \in \{0,1\}^{\ell}}\{\Pr_{B \leftarrow \mathcal{B}}[x \in B_1]\}\).

**Phase 2:** \(\mathcal{B}\) is run to obtain \(B\). Let \(F_1 = F^{(B)}\). A uniform bit \(b\) is chosen, and \(\mathcal{D}\) is given quantum access to \(F_b\).

**Phase 3:** \(\mathcal{D}\) loses access to \(F_b\), and receives the randomness \(r\) used to invoke \(\mathcal{B}\) in phase 2. Then \(\mathcal{D}\) outputs a guess \(b'\).

For any \(\mathcal{D}\) making \(q\) queries in expectation when its oracle is \(F_0\), it holds that

\[
\left\lvert \Pr[\mathcal{D} \text{ outputs } 1 \mid b = 1] - \Pr[\mathcal{D} \text{ outputs } 1 \mid b = 0] \right\rvert \le 2q \cdot \sqrt{\varepsilon}.
\]

<!-- PDF page 115 -->

**Quantum ideal cipher and resampling.** Define \(\mathcal{E}(m,n)\) to be the space of all keyed permutations where the key \(k \in \{0,1\}^m\) and the input \(x \in \{0,1\}^n\). In the quantum ideal cipher model (QICM), we treat the underlying block cipher as an ideal cipher \(E \leftarrow \mathcal{E}(m,n)\). A quantum distinguisher in the QICM can apply the unitary operators

\[
\lvert k\rangle \lvert x\rangle \lvert y\rangle \mapsto \lvert k\rangle \lvert x\rangle \lvert E_k(x) \oplus y\rangle, \tag{92}
\]

\[
\lvert k\rangle \lvert x\rangle \lvert y\rangle \mapsto \lvert k\rangle \lvert x\rangle \lvert E_k^{-1}(x) \oplus y\rangle. \tag{93}
\]

**Lemma 8.18** (Resampling Lemma [ABMS26]). Let \(\mathcal{D} = (\mathcal{D}_0, \mathcal{D}_1)\) be a quantum distinguisher interacting with the following experiment:
**Phase 1:** Choose a uniform ideal cipher \(E \in \mathcal{E}(m,n)\) and give \(\mathcal{D}\) quantum access to \(E\) and \(E^{-1}\). Then \(\mathcal{D}_0\) outputs a distribution \(D\) over \(\{0,1\}^{m+2n}\).
**Phase 2:** Sample \((k_0, s_0, s_1) \in \{0,1\}^m \times \{0,1\}^n \times \{0,1\}^n\) according to \(D\). Define \(E^{(0)} = E\) and \(E^{(1)}\) as

\[
E^{(1)}_{k^*}(x) = \begin{cases} E_{k^*}(x), & \text{if } k^* \neq k_0, \\ E_{k^*} \circ \mathsf{swap}_{s_0,s_1}(x), & \text{if } k^* = k_0, \end{cases}
\]

where \(\mathsf{swap}_{s_0,s_1}\) is the transposition swapping \(s_0\) and \(s_1\). A uniform bit \(b \in \{0,1\}\) is chosen, and \(\mathcal{D}\) is given \(k_0, s_0, s_1\) along with quantum access to \(E^{(b)}\). Finally, \(\mathcal{D}\) outputs a guess \(b'\).
For a distribution \(D\) on \(\{0,1\}^{m+2n}\), define

\[
\varepsilon = \max_{(k_0^*, s_0^*, s_1^*) \in \{0,1\}^{m+2n}} D(k_0^*, s_0^*, s_1^*).
\]

Then for any distinguisher \(\mathcal{D}\) making at most \(q\) queries to \(E\) in Phase 1, it holds that

\[
\lvert \Pr[\mathcal{D} \text{ outputs } 1 \mid b = 1] - \Pr[\mathcal{D} \text{ outputs } 1 \mid b = 0] \rvert \le 4\sqrt{2^n \cdot q \cdot \varepsilon}.
\]

**Abstract model for the quantum proof.** We consider the case \(n < \lambda \le 2n\) (the case \(\lambda = n\) follows analogously with a single \(E\)-call per hash evaluation). For a key \(\Delta \in \{0,1\}^\lambda\), define \(\Delta_L := \mathrm{left}_{n-8}(\Delta)\) and \(\Delta_R := \mathrm{right}_{\lambda-(n-8)}(\Delta)\).

The TCCR construction oracle for TCCR returns:

\[
\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H},\Delta}(w, \mathsf{iv}, b) = z_L \parallel z_R,
\]

where, using the expanded \(2n\)-bit formulation:

\[
\begin{aligned}
z_L &= E\Big((w_R \oplus \Delta_R) \parallel \mathsf{iv} \parallel 0^{2n-\lambda-8},\ [0]_8 \parallel (w_L \oplus \Delta_L)\Big) \ \oplus\ (0^8 \parallel (w_L \oplus \Delta_L)) \ \oplus\ b \cdot \tilde{\Delta}_L, \\
z_R &= E\Big((w_R \oplus \Delta_R) \parallel \mathsf{iv} \parallel 0^{2n-\lambda-8},\ [1]_8 \parallel (w_L \oplus \Delta_L)\Big) \ \oplus\ (0^8 \parallel (w_L \oplus \Delta_L)) \ \oplus\ b \cdot \tilde{\Delta}_R.
\end{aligned} \tag{94}
\]

Here \(\tilde{\Delta}\) is the \(2n\)-bit expansion of \(\Delta\), and \(\tilde{\Delta}_L, \tilde{\Delta}_R\) are the left and right \(n\)-bit halves.

The two E calls share the *same* key:

\[
\mathsf{k}(w, \mathsf{iv}, \Delta) := (w_R \oplus \Delta_R) \parallel \mathsf{iv} \parallel 0^{2n-\lambda-8}.
\]

They are differentiated by their *plaintexts*:

\[
\mathsf{p}_0(w_L, \Delta_L) := [0]_8 \parallel (w_L \oplus \Delta_L), \tag{95}
\]

\[
\mathsf{p}_1(w_L, \Delta_L) := [1]_8 \parallel (w_L \oplus \Delta_L). \tag{96}
\]

<!-- PDF page 116 -->

**The modified cipher.** For any list \(T_j = \{(w_i, \mathsf{iv}_i, b_i, z_i)\}_{i=1}^{j}\) of classical construction query/answer pairs and key \(\Delta\), we define the *modified cipher* \(E_\Delta^{T_j}\) as follows.

Set \(E_\Delta^{T_0} = E\). For \(j \ge 1\):

\[
E_\Delta^{T_j}(x) = \begin{cases} E_k(x) & \text{if } k \neq \mathsf{k}(w_i, \mathsf{iv}_i, \Delta) \text{ for all } i \in [j], \\ E_{\Delta,k}^{T_j}(x) & \text{if } k = \mathsf{k}(w_i, \mathsf{iv}_i, \Delta) \text{ for some } i \in [j], \end{cases} \tag{97}
\]

where \(E_{\Delta,k}^{T_j}\) is constructed recursively: \(E_\Delta^{T_j}\) is obtained from \(E_\Delta^{T_{j-1}}\) by performing two swap operations on the relevant key \(k = \mathsf{k}(w_j, \mathsf{iv}_j, \Delta)\) to ensure consistency with the \(j\)-th construction query/answer pair. Concretely,

\[
E_\Delta^{T_j} = \mathsf{swap}_{s_{j,0}, s'_{j,0}} \circ \mathsf{swap}_{s_{j,1}, s'_{j,1}} \circ E_\Delta^{T_{j-1}}, \tag{98}
\]

where the swap points \(s_{j,0} = \mathsf{p}_0(w_{j,L}, \Delta_L)\) and \(s_{j,1} = \mathsf{p}_1(w_{j,L}, \Delta_L)\) are the two plaintext inputs, and \(s'_{j,0}, s'_{j,1}\) are chosen so that the modified cipher is consistent with the construction output \(z_j\). Specifically:

\[
s'_{j,0} := z_{j,L} \oplus (0^8 \parallel (w_{j,L} \oplus \Delta_L)) \oplus b_j \cdot \tilde{\Delta}_L, \tag{99}
\]

\[
s'_{j,1} := z_{j,R} \oplus (0^8 \parallel (w_{j,L} \oplus \Delta_L)) \oplus b_j \cdot \tilde{\Delta}_R. \tag{100}
\]

Since \(\mathsf{p}_0\) and \(\mathsf{p}_1\) are distinct (they differ in the first 8 bits), the two swap operations are on distinct domain elements under the same key, and they commute. For compactness, we write \(E^j\) in place of \(E^{T_j,\Delta}\) when \(T_j\) and \(\Delta\) are clear from context.

**Hybrid experiments.** We define a sequence of hybrid experiments

\[
H_0,\ H_0^1,\ H_0^2,\ H_0^3,\ H_0^4,\ H_1,\ H_1^1,\ \ldots,\ H_{D-1}^4,\ H_D, \tag{101}
\]

where each experiment begins by sampling uniform \(E \in \mathcal{E}(\lambda, n)\) and key \(\Delta \leftarrow \chi\).

**Experiment \(H_j\)** (for \(j = 0, \ldots, D\)):

1. Run \(\mathcal{A}\), answering its first \(j\) classical construction queries using \(f\) (a random function) and its quantum queries using \(\lvert E\rangle\). Stop immediately before the \((j+1)\)-st classical query. Let \(T_j\) be the transcript of the first \(j\) classical construction queries.

2. For the remainder of the execution, answer classical construction queries using \(\mathcal{O}^{\mathsf{tccr}}_{H^{E^{T_j,\Delta}},\Delta}\), and quantum queries using \(\lvert E^{T_j,\Delta}\rangle\).

**Experiment \(H_j^1\):**

1. Run \(\mathcal{A}\), answering its classical construction queries using \(f\) and quantum queries using \(\lvert E\rangle\), until \(\mathcal{A}\) makes its \((j+1)\)-st classical construction query (assumed forward without loss of generality). Let \(T_j\) be the transcript so far.

2. Define

\[
S := \big\{\mathsf{p}_0(w_{\ell,L}, \Delta_L),\ \mathsf{p}_1(w_{\ell,L}, \Delta_L) \ :\ \ell \in \{1, \ldots, j\} \ \wedge\ (w_{\ell,R}, \mathsf{iv}_\ell) = (w_{j+1,R}, \mathsf{iv}_{j+1})\big\}. \tag{102}
\]

   Choose uniform \(s \leftarrow_{\$} \{0,1\}^n \setminus S\), and define \(E^{(1)}\) as

\[
E^{(1)}_{k^*}(x) := \begin{cases} E_{k^*}(x) & \text{if } k^* \neq \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta), \\ E_{k^*} \circ \mathsf{swap}_{\mathsf{p}_0(w_{j+1,L}, \Delta_L), s}(x) & \text{if } k^* = \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta). \end{cases} \tag{103}
\]

   Continue running \(\mathcal{A}\), answering its remaining classical queries (including the \((j+1)\)-st) using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{(E^{(1)})^{T_j}},\Delta}\), and its quantum queries using \(\lvert (E^{(1)})^{T_j}\rangle\).

<!-- PDF page 117 -->

**Experiment \(H_j^2\):**

1. Run \(\mathcal{A}\) as in \(H_j^1\) step 1, up to the \((j+1)\)-st classical query.

2. Recall \(S\) from \(H_j^1\). Choose uniform \(s \leftarrow_{\$} \{0,1\}^n \setminus S\), and define \(E^{(2)}\) as

\[
E^{(2)}_{k^*}(x) := \begin{cases} E_{k^*}(x) & \text{if } k^* \neq \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta), \\ E_{k^*} \circ \mathsf{swap}_{\mathsf{p}_1(w_{j+1,L}, \Delta_L), s}(x) & \text{if } k^* = \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta). \end{cases} \tag{104}
\]

   Continue running \(\mathcal{A}\), answering its remaining classical queries using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{(E^{(2)})^{T_j}},\Delta}\), and its quantum queries using \(\lvert (E^{(2)})^{T_j}\rangle\).

**Experiment \(H_j^3\):**

1. Run \(\mathcal{A}\) as above. Let \(T_{j+1}\) be the list of classical queries through the \((j+1)\)-st, and \(T_j\) the subset of the first \(j\).

2. Construct \(E_{j+1} := E_\Delta^{T_{j+1}}\) (the modified cipher consistent with \(T_{j+1}\)). Continue running \(\mathcal{A}\), answering its remaining classical construction queries using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{E_{j+1}},\Delta}\) and quantum queries using \(\lvert E_{j+1}\rangle\).

**Experiment \(H_j^4\):**

1. Run \(\mathcal{A}\) as above, through the \((j+1)\)-st classical query. Let \(T_{j+1}\) be the transcript.

2. For the remainder, answer classical queries using \(\mathcal{O}^{\mathsf{tccr}}_{H^{E^{T_{j+1},\Delta}},\Delta}\) and quantum queries using \(\lvert E^{T_{j+1}}\rangle\).

**Distinguishability lemmas.** We establish bounds on the distinguishability of consecutive hybrids.

**Lemma 8.19.** \(\lvert \Pr[\mathcal{A}(H_j) = 1] - \Pr[\mathcal{A}(H_j^1) = 1]\rvert \le 4\sqrt{\frac{T}{2^\rho}}\).

**Lemma 8.20.** \(\lvert \Pr[\mathcal{A}(H_j^1) = 1] - \Pr[\mathcal{A}(H_j^2) = 1]\rvert \le 4\sqrt{\frac{T}{2^\rho}}\).

**Lemma 8.21.** \(H_j^2 = H_j^3\).

**Lemma 8.22.** \(\lvert \Pr[\mathcal{A}(H_j^3) = 1] - \Pr[\mathcal{A}(H_j^4) = 1]\rvert \le \frac{2}{2^{\lambda-n}}\).

**Lemma 8.23.** \(\lvert \Pr[\mathcal{A}(H_j^4) = 1] - \Pr[\mathcal{A}(H_{j+1}) = 1]\rvert \le 2\sqrt{2} \cdot T_{j+1} \cdot \sqrt{\frac{j+1}{2^\rho}}\), where \(T_{j+1}\) is the expected number of quantum queries \(\mathcal{A}\) makes between the \((j+1)\)-st and \((j+2)\)-nd classical queries.

**Proofs of the lemmas.** We now provide *complete* proofs for all five lemmas.

#### Proof of Lemma 8.19.

*Proof.* The hybrids \(H_j\) and \(H_j^1\) differ only in the quantum oracle provided after the \(j\)-th classical query: in \(H_j\) it is \(E\), while in \(H_j^1\) it is \(E^{(1)}\), which resamples the first plaintext point (\(\mathsf{p}_0\)) relevant to the \((j+1)\)-st construction query by swapping values.

We construct from \(\mathcal{A}\) a distinguisher \(\mathcal{D}\) for the resampling experiment of Lemma 8.18. \(\mathcal{D}\) operates as follows:

**Phase 1:** \(\mathcal{D}\) is given quantum access to an ideal cipher \(E\). It samples key \(\Delta \leftarrow \chi\) and runs \(\mathcal{A}\), answering its quantum queries with \(\lvert E\rangle\) and its classical construction queries using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{E},\Delta}\)

<!-- PDF page 118 -->

(computed via the ideal cipher), until \(\mathcal{A}\) submits its \((j+1)\)-st classical construction query \((w_{j+1}, \mathsf{iv}_{j+1}, b_{j+1})\).

At that point, \(\mathcal{D}\) constructs a distribution \(D\) on \(\{0,1\}^\lambda \times \{0,1\}^n \times \{0,1\}^n\) as follows. To sample \((k, s_0, s_1) \leftarrow D\):

1. Compute \(s_0 := \mathsf{p}_0(w_{j+1,L}, \Delta_L) = [0]_8 \parallel (w_{j+1,L} \oplus \Delta_L)\) and \(k := \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta) = (w_{j+1,R} \oplus \Delta_R) \parallel \mathsf{iv}_{j+1} \parallel 0^{2n-\lambda-8}\).

2. Construct

\[
S := \big\{\mathsf{p}_0(w_{\ell,L}, \Delta_L),\ \mathsf{p}_1(w_{\ell,L}, \Delta_L) \ :\ \ell \in \{1, \ldots, j\} \ \wedge\ (w_{\ell,R}, \mathsf{iv}_\ell) = (w_{j+1,R}, \mathsf{iv}_{j+1})\big\}. \tag{105}
\]

3. Sample uniform \(s_1 \leftarrow_{\$} \{0,1\}^n \setminus S\), and output \((k, s_0, s_1)\).

**Phase 2:** \(\mathcal{D}\) is given \((k, s_0, s_1) \leftarrow D\) and quantum oracle access to \(E^{(b)}\), \(b \in \{0,1\}\). \(\mathcal{D}\) continues running \(\mathcal{A}\), answering its remaining classical construction queries using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{(E^{(b)})^{T_j}_\Delta},\Delta}\) and quantum queries using \(\lvert (E^{(b)})^{T_j}_\Delta\rangle\). \(\mathcal{D}\) outputs whatever \(\mathcal{A}\) does.

*Simulation correctness.* In Phase 1, \(\mathcal{D}\) perfectly simulates \(H_j\) and \(H_j^1\) for \(\mathcal{A}\) until the \((j+1)\)-st classical query. If \(b = 0\), \(\mathcal{D}\) receives \(E^{(0)} = E\) (the original ideal cipher) and simulates \(H_j\). If \(b = 1\), \(\mathcal{D}\) receives \(E^{(1)}\) with the swap on \(\mathsf{p}_0(w_{j+1,L}, \Delta_L)\) and simulates \(H_j^1\).

*Parameter bound.* The key \(\Delta\) has min-entropy at least \(\rho\), and \(s_1\) is sampled from a set of size at least \(2^n - 2j\) (since each of up to \(j\) prior queries with matching \((w_R, \mathsf{iv})\) contributes at most 2 elements to \(S\)). When \(2j \le 2^n/2\), the quantity \(\varepsilon\) for Lemma 8.18 satisfies

\[
\varepsilon = \max_{(k^*, s_0^*, s_1^*)} \Pr_{(k, s_0, s_1) \leftarrow D}[(k, s_0, s_1) = (k^*, s_0^*, s_1^*)] \le \frac{1}{2^\rho \cdot (2^n - 2j)} \le \frac{2}{2^{\rho+n}}. \tag{106}
\]

Applying Lemma 8.18 yields

\[
\lvert \Pr[\mathcal{A}(H_j) = 1] - \Pr[\mathcal{A}(H_j^1) = 1]\rvert \le 4\sqrt{2^n \cdot T_{j+1} \cdot \frac{2}{2^{\rho+n}}} = 4\sqrt{\frac{2 \cdot T_{j+1}}{2^\rho}} \le 4\sqrt{\frac{T}{2^\rho}}. \tag{107}
\]

This completes the proof. \(\square\)

#### Proof of Lemma 8.20.

*Proof.* This lemma is the symmetric counterpart of Lemma 8.19, where the second plaintext point \(\mathsf{p}_1\) is resampled instead of \(\mathsf{p}_0\). The proof follows the identical structure:

We construct a distinguisher \(\mathcal{D}\) for Lemma 8.18 where:

1. In Phase 1, \(\mathcal{D}\) runs \(\mathcal{A}\) until the \((j+1)\)-st classical query \((w_{j+1}, \mathsf{iv}_{j+1}, b_{j+1})\).

2. \(\mathcal{D}\) sets \(s_0 := \mathsf{p}_1(w_{j+1,L}, \Delta_L) = [1]_8 \parallel (w_{j+1,L} \oplus \Delta_L)\) and \(k := \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta)\).

3. The set \(S\) is identical to that in the previous proof.

4. \(\mathcal{D}\) samples \(s_1 \leftarrow_{\$} \{0,1\}^n \setminus S\) and outputs \((k, s_0, s_1)\).

5. In Phase 2, \(\mathcal{D}\) simulates \(\mathcal{A}\) with the modified cipher.

The same bound applies: the key \(\Delta\) has min-entropy \(\rho\), and \(s_1\) is sampled from a set of size at least \(2^n - 2j\). Therefore

\[
\varepsilon \le \frac{2}{2^{\rho+n}}, \tag{108}
\]

and applying Lemma 8.18 gives

\[
\lvert \Pr[\mathcal{A}(H_j^1) = 1] - \Pr[\mathcal{A}(H_j^2) = 1]\rvert \le 4\sqrt{2^n \cdot T_{j+1} \cdot \frac{2}{2^{\rho+n}}} \le 4\sqrt{\frac{T}{2^\rho}}. \tag{109}
\]

\(\square\)

<!-- PDF page 119 -->

#### Proof of Lemma 8.21.

*Proof.* We show that \(H_j^2\) and \(H_j^3\) are identical experiments. In \(H_j^2\), the modified cipher \((E^{(2)})^{T_j}\) incorporates a single swap on \(\mathsf{p}_1(w_{j+1,L}, \Delta_L)\) under key \(\mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta)\), and then the classical construction queries are answered using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{(E^{(2)})^{T_j}},\Delta}\).

In \(H_j^3\), we directly construct \(E_\Delta^{T_{j+1}}\), which incorporates both swaps (for \(\mathsf{p}_0\) and \(\mathsf{p}_1\)) into the cipher. Crucially, in \(H_j^2\), the swap corresponding to \(\mathsf{p}_1\) was already applied to obtain \((E^{(2)})^{T_j}\) in Phase 2, and the swap for \(\mathsf{p}_0\) was applied in \(H_j^1\) (which is already accounted for). The construction oracle in \(H_j^2\), when answering the \((j+1)\)-st query, effectively completes the remaining consistency requirements, which is equivalent to directly computing \(E_\Delta^{T_{j+1}}\).

Formally, let \(E' := (E^{(2)})^{T_j}\) be the cipher in \(H_j^2\) after Phase 2. Then \(E'\) has swaps consistent with all entries in \(T_j\) plus the \(\mathsf{p}_1\) swap from \(H_j^2\). When the \((j+1)\)-st construction query is answered in \(H_j^2\), the response \(z_{j+1}\) is computed using \(\mathcal{O}^{\mathsf{tccr}}_{\mathsf{H}^{E'},\Delta}\), which internally evaluates \(E'(k, \mathsf{p}_0)\) and \(E'(k, \mathsf{p}_1)\). Since \(E'\) already has the \(\mathsf{p}_1\)-swap applied, both evaluations are consistent with the full transcript \(T_{j+1}\). This is precisely the same state achieved by \(E_\Delta^{T_{j+1}}\) in \(H_j^3\).

Therefore, for all subsequent classical and quantum queries, the oracle distributions are identical, establishing \(H_j^2 = H_j^3\). \(\square\)

#### Proof of Lemma 8.22.

*Proof.* \(H_j^3\) and \(H_j^4\) differ only in the response to the \((j+1)\)-st classical construction query. In \(H_j^4\), the \((j+1)\)-st response \(z_{j+1}\) is uniformly distributed in \(\{0,1\}^{2n}\) (expanded output). In \(H_j^3\), the response \(z_{j+1} = (z_{j+1,L}, z_{j+1,R})\) satisfies:

\[
z_{j+1,L} = y_0 \oplus (0^8 \parallel (w_{j+1,L} \oplus \Delta_L)) \oplus b_{j+1} \cdot \tilde{\Delta}_L, \tag{110}
\]

\[
z_{j+1,R} = y_1 \oplus (0^8 \parallel (w_{j+1,L} \oplus \Delta_L)) \oplus b_{j+1} \cdot \tilde{\Delta}_R, \tag{111}
\]

where \(y_0\) and \(y_1\) are obtained from the modified cipher: \(y_0 = (E^{(2)})^{T_j}(k, \mathsf{p}_0)\) and \(y_1 = (E^{(2)})^{T_j}(k, \mathsf{p}_1)\) for \(k = \mathsf{k}(w_{j+1}, \mathsf{iv}_{j+1}, \Delta)\).

In \(H_j^2\) (and thus \(H_j^3\)), \(y_0\) is uniformly distributed over a set of size at least \(2^n - 2j\) (the \(\mathsf{p}_0\) swap was applied in \(H_j^1\), and consistency with prior queries removes at most \(2j\) values). Similarly, \(y_1\) is uniform over a set of size at least \(2^n - 2j\) after the \(H_j^2\) swap. Since XOR with a constant is a bijection, each \(z\)-component is uniform over at least \(2^n - 2j\) values.

The true uniform distribution in \(H_j^4\) is over all \(2^{2n}\) values. However, since the TCCR oracle returns \(\lambda\) bits (truncated from \(2n\)), the relevant statistical distance per query is between \(\lambda\)-bit strings. When \(\lambda > n\), the left \(n\) bits contribute fully and the right \(\lambda - n\) bits contribute partially. The worst-case distance is bounded by:

\[
\lvert \Pr[\mathcal{A}(H_j^3) = 1] - \Pr[\mathcal{A}(H_j^4) = 1]\rvert \le \frac{2}{2^{\lambda-n}}, \tag{112}
\]

following the standard truncation analysis: the left \(n\) bits are nearly uniform for large \(n\), and the truncated right \(\lambda - n\) bits contribute at most \(2^{-(\lambda-n)}\) distinguishing power from uniformity. \(\square\)

#### Proof of Lemma 8.23.

*Proof.* \(H_j^4\) and \(H_{j+1}\) differ in the quantum oracle: \(H_j^4\) uses \(E_{j+1}\) (the modified cipher after \(j+1\) queries), while \(H_{j+1}\) uses \(E\) (the original ideal cipher) for quantum queries between the \((j+1)\)-st and \((j+2)\)-nd classical queries.

We construct a distinguisher \(\mathcal{D}\) for the reprogramming lemma (Lemma 8.17):

**Phase 1:** \(\mathcal{D}\) samples uniform \(E \in \mathcal{E}(\lambda, n)\) and key \(\Delta \leftarrow \chi\). It runs \(\mathcal{A}\), answering its quantum queries using \(\lvert E\rangle\) and its classical construction queries using random responses, until after it responds to \(\mathcal{A}\)'s \((j+1)\)-st classical query.

<!-- PDF page 120 -->

\(\mathcal{D}\) defines \(F : \{0,1\}^\lambda \times \{0,1\}^n \to \{0,1\}^n\) by \(F(k, x) = E_k(x)\). It also defines a randomized algorithm \(\mathcal{B}\) that, on input \(\Delta\) (sampled afresh from \(\chi\)), computes the set \(B\) of input/output pairs to be reprogrammed such that \(F^{(B)}(k, x) = (E_{j+1})_k(x)\) for all keys relevant to the first \(j+1\) construction queries.

For the \(i\)-th construction query (\(i \le j+1\)), the key is

\[
k_i := \mathsf{k}(w_i, \mathsf{iv}_i, \Delta) = (w_{i,R} \oplus \Delta_R) \parallel \mathsf{iv}_i \parallel 0^{2n-\lambda-8}.
\]

The two plaintexts are \(\mathsf{p}_0(w_{i,L}, \Delta_L)\) and \(\mathsf{p}_1(w_{i,L}, \Delta_L)\). For each such pair \((k_i, \mathsf{p}_a)\) (\(a \in \{0,1\}\)), reprogramming is needed to swap its image to the value consistent with the construction output \(z_i\).

**Phase 2:** \(\mathcal{B}\) is run to generate \(B\), and \(\mathcal{D}\) is given quantum access to \(F_b\). \(\mathcal{D}\) resumes running \(\mathcal{A}\), answering its quantum queries using \(F_b\). Phase 2 ends before \(\mathcal{A}\) makes its \((j+2)\)-nd classical query.

If \(b = 0\), \(\mathcal{D}\) provides \(F_0 = F = E\), simulating \(H_{j+1}\). If \(b = 1\), \(\mathcal{D}\) provides \(F_1 = F^{(B)} = E_{j+1}\), simulating \(H_j^4\).

*Computing \(\varepsilon\).* The reprogramming set \(B_1 = \{x \mid \exists y : (x, y) \in B\}\) contains at most \(2(j+1)\) points (two per construction query). For a fixed \((k^*, x^*)\), the event \((k^*, x^*) \in B_1\) means there exists \(i \in [j+1]\) such that:

\[
k^* = (w_{i,R} \oplus \Delta_R) \parallel \mathsf{iv}_i \parallel 0^{2n-\lambda-8} \ \wedge\ x^* \in \{\mathsf{p}_0(w_{i,L}, \Delta_L),\ \mathsf{p}_1(w_{i,L}, \Delta_L)\}. \tag{113}
\]

From the first equation, \(\Delta_R\) is uniquely determined (\(\Delta_R = \mathrm{left}_{\lambda-(n-8)}(k^*) \oplus w_{i,R}\)). From the second equation, \(\Delta_L\) is uniquely determined (\(\Delta_L = \mathrm{right}_{n-8}(x^*) \oplus w_{i,L}\)). Since \(\Delta\) has min-entropy \(\rho\), the probability that this occurs for a specific \(i\) is at most \(2^{-\rho}\). By the union bound over \(i \in [j+1]\):

\[
\varepsilon = \max_{(k^*, x^*)} \Pr_{\Delta \leftarrow \chi}[(k^*, x^*) \in B_1] \le \frac{2(j+1)}{2^\rho}. \tag{114}
\]

Applying Lemma 8.17 yields:

\[
\lvert \Pr[\mathcal{A}(H_j^4) = 1] - \Pr[\mathcal{A}(H_{j+1}) = 1]\rvert \le 2\, T_{j+1} \cdot \sqrt{\frac{2(j+1)}{2^\rho}} = 2\sqrt{2} \cdot T_{j+1} \cdot \sqrt{\frac{j+1}{2^\rho}}. \tag{115}
\]

This completes the proof. \(\square\)

**Assembling the hybrid argument.** Using the five lemmas above, we bound the total distinguishing advantage between \(H_0\) and \(H_D\):

\[
\begin{aligned}
&\bigl\lvert \Pr[\mathcal{A}(H_0) = 1] - \Pr[\mathcal{A}(H_D) = 1]\bigr\rvert \\
&\le \sum_{j=0}^{D-1} \left(4\sqrt{\frac{T}{2^\rho}} + 4\sqrt{\frac{T}{2^\rho}} + 0 + \frac{2}{2^{\lambda-n}} + 2\sqrt{2} \cdot T_{j+1} \cdot \sqrt{\frac{j+1}{2^\rho}}\right) \\
&\le \sum_{j=0}^{D-1} \left(8\sqrt{\frac{T_{j+1}}{2^\rho}} + \frac{2}{2^{\lambda-n}} + 2\sqrt{2} \cdot T_{j+1} \cdot \sqrt{\frac{j+1}{2^\rho}}\right) \\
&\le O\left(\frac{D\sqrt{T}}{2^{\rho/2}} + \frac{T\sqrt{D}}{2^{\rho/2}} + \frac{D}{2^{\lambda-n}}\right),
\end{aligned} \tag{116}
\]

where \(T = \sum_{j=0}^{D-1} T_{j+1}\) is the total number of quantum queries.

<!-- PDF page 121 -->

Simplifying to the standard asymptotic form, we obtain the final bound:

\[
\mathsf{AdvTCCR}^{E,\mathsf{TCCR}}_{\mathcal{A}_{\mathsf{TCCR}}}(T, D, \chi) \le O\left(\frac{D\sqrt{T}}{2^\rho} + \frac{T\sqrt{D}}{2^\rho} + \frac{D}{2^{\lambda-n}}\right).
\]

This completes the proof of Theorem 8.13.

**Additional lemma: classical indistinguishability detail.**

**Lemma 8.24** (Classical Indistinguishability for the New Construction). For \(j = 0, \ldots, D\), the statistical distance between the \((j+1)\)-st construction query response in \(H_j^3\) and \(H_j^4\) is bounded by \(2/2^{\lambda-n}\).

*Proof.* In \(H_j^3\), after the two resampling steps (\(H_j^1\) and \(H_j^2\)) and the swap consistency step, the \((j+1)\)-st response \(z_{j+1}\) has its left component \(z_{j+1,L}\) derived from a value \(y_0\) that is uniform over a set of size at least \(2^n - 2j\), and its right component \(z_{j+1,R}\) derived from \(y_1\) that is uniform over a set of size at least \(2^n - 2j\).

Specifically, \(y_0 = (E^{(1)})^{T_j}(k, \mathsf{p}_0(w_{j+1,L}, \Delta_L))\) and \(y_1 = (E^{(2)})^{T_j}(k, \mathsf{p}_1(w_{j+1,L}, \Delta_L))\). After the two swaps:

- \(y_0\) is uniform over \(\{0,1\}^n \setminus S_0\), where \(\lvert S_0\rvert \le 2j\).
- \(y_1\) is uniform over \(\{0,1\}^n \setminus S_1\), where \(\lvert S_1\rvert \le 2j\).

The construction response is then:

\[
z_{j+1,L} = y_0 \oplus (0^8 \parallel (w_{j+1,L} \oplus \Delta_L)) \oplus b_{j+1} \cdot \tilde{\Delta}_L, \tag{117}
\]

\[
z_{j+1,R} = y_1 \oplus (0^8 \parallel (w_{j+1,L} \oplus \Delta_L)) \oplus b_{j+1} \cdot \tilde{\Delta}_R. \tag{118}
\]

In \(H_j^4\), \(z_{j+1}\) is uniform over \(\{0,1\}^{2n}\) (before truncation to \(\lambda\) bits). The statistical distance per component from uniformity is at most \(2j/2^n\). Since we ultimately truncate to \(\lambda\) bits, the effective distinguishing power from the deviation in the right \(\lambda - n\) bits is bounded by \(2/2^{\lambda-n}\). \(\square\)

## References

[ABB<sup>+</sup>26] Carlos Aguilar Melchor, Slim Bettaieb, Loïc Bidoux, Thibauld Feneuil, Philippe Gaborit, Nicolas Gama, Shay Gueron, James Howe, Andreas Hülsing, David Joseph, Antoine Joux, Mukul Kulkarni, Edoardo Persichetti, Tovohery H. Randrianarisoa, Matthieu Rivain, and Dongze Yue. SDitHv2 — Syndrome Decoding in the Head. Technical report, National Institute of Standards and Technology, 2026. available at `https://csrc.nist.gov/Projects/pqc-dig-sig/round-3-additional-signatures`.

[ABBS25] Amit Agarwal, Carsten Baum, Lennart Braun, and Peter Scholl. Low-bandwidth mixed arithmetic in VOLE-based ZK from low-degree PRGs. In Serge Fehr and Pierre-Alain Fouque, editors, *Advances in Cryptology – EUROCRYPT 2025, Part IV*, volume 15604 of *Lecture Notes in Computer Science*, pages 396–426, Madrid, Spain, May 4–8, 2025. Springer, Cham, Switzerland.

[ABC<sup>+</sup>26] Gorjan Alagic, Maxime Bros, Pierre Ciadoux, Quynh Dang, Thinh Hung Dang, John Kelsey, Jacob Lichtinger, Yi-Kai Liu, Carl Miller, Dustin Moody, Rene Peralta, Ray Perlner, Angela Robinson, Hamilton Silberg, Daniel Smith-Tone, and Noah Waller. Status report on the second round of the additional digital signature schemes for the NIST post-quantum cryptography standardization process. NIST Internal Report NIST IR 8610, National Institute of Standards and Technology, Gaithersburg, MD, May 2026.

<!-- PDF page 122 -->

[ABKM22] Gorjan Alagic, Chen Bai, Jonathan Katz, and Christian Majenz. Post-quantum security of the Even-Mansour cipher. In Orr Dunkelman and Stefan Dziembowski, editors, *Advances in Cryptology – EUROCRYPT 2022, Part III*, volume 13277 of *Lecture Notes in Computer Science*, pages 458–487, Trondheim, Norway, May 30 – June 3, 2022. Springer, Cham, Switzerland.

[ABMS26] Gorjan Alagic, Chen Bai, Christian Majenz, and Kaiyan Shi. Post-quantum security of block cipher constructions. Cryptology ePrint Archive, Paper 2026/209, 2026.

[ADI<sup>+</sup>17] Benny Applebaum, Ivan Damgård, Yuval Ishai, Michael Nielsen, and Lior Zichron. Secure arithmetic computation with constant computational overhead. In Jonathan Katz and Hovav Shacham, editors, *Advances in Cryptology – CRYPTO 2017, Part I*, volume 10401 of *Lecture Notes in Computer Science*, pages 223–254, Santa Barbara, CA, USA, August 20–24, 2017. Springer, Cham, Switzerland.

[AFS03] Daniel Augot, Matthieu Finiasz, and Nicolas Sendrier. A fast provably secure cryptographic hash function. Cryptology ePrint Archive, Report 2003/230, 2003.

[AFS05] Daniel Augot, Matthieu Finiasz, and Nicolas Sendrier. A family of fast syndrome based cryptographic hash functions. In *International Conference on Cryptology in Malaysia*, pages 64–83. Springer, 2005.

[Bar94] Sergey Barg. Some new NP-complete coding problems. *Problems of Information Transmission*, 30(3):209–214, 1994.

[BBB<sup>+</sup>25] Carsten Baum, Ward Beullens, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Christian Majenz, Shibam Mukherjee, Emmanuela Orsini, Sebastian Ramacher, Christian Rechberger, Lawrence Roy, and Peter Scholl. Shorter, tighter, FAESTer: Optimizations and improved (QROM) analysis for VOLE-in-the-head signatures. In Yael Tauman Kalai and Seny F. Kamara, editors, *Advances in Cryptology – CRYPTO 2025, Part VI*, volume 16005 of *Lecture Notes in Computer Science*, pages 124–156, Santa Barbara, CA, USA, August 17–21, 2025. Springer, Cham, Switzerland.

[BBB<sup>+</sup>26] Carsten Baum, Lennart Braun, Ward Beullens, Cyprien Delpech de Saint Guilhem, Michael Klooß, Christian Majenz, Shibam Mukherjee, Emmanuela Orsini, Sebastian Ramacher, Christian Rechberger, Lawrence Roy, and Peter Scholl. FAESTv2. Technical report, National Institute of Standards and Technology, 2026. available at `https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures`.

[BBD<sup>+</sup>23a] Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Christian Majenz, Shibam Mukherjee, Emmanuela Orsini, Sebastian Ramacher, Christian Rechberger, Lawrence Roy, and Peter Scholl. FAEST. Technical report, National Institute of Standards and Technology, 2023. available at `https://csrc.nist.gov/Projects/pqc-dig-sig/round-1-additional-signatures`.

[BBD<sup>+</sup>23b] Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, and Peter Scholl. Publicly verifiable zero-knowledge and post-quantum signatures from VOLE-in-the-head. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 581–615, Santa Barbara, CA, USA, August 20–24, 2023. Springer, Cham, Switzerland.

<!-- PDF page 123 -->

[BBM<sup>+</sup>24] Carsten Baum, Ward Beullens, Shibam Mukherjee, Emmanuela Orsini, Sebastian Ramacher, Christian Rechberger, Lawrence Roy, and Peter Scholl. One tree to rule them all: Optimizing GGM trees and OWFs for post-quantum signatures. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024, Part I*, volume 15484 of *Lecture Notes in Computer Science*, pages 463–493, Kolkata, India, December 9–13, 2024. Springer, Singapore, Singapore.

[BCC<sup>+</sup>24] Dung Bui, Eliana Carozza, Geoffroy Couteau, Dahmun Goudarzi, and Antoine Joux. Faster signatures from MPC-in-the-head. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024, Part I*, volume 15484 of *Lecture Notes in Computer Science*, pages 396–428, Kolkata, India, December 9–13, 2024. Springer, Singapore, Singapore.

[BCG<sup>+</sup>19a] Elette Boyle, Geoffroy Couteau, Niv Gilboa, Yuval Ishai, Lisa Kohl, Peter Rindal, and Peter Scholl. Efficient two-round OT extension and silent non-interactive secure computation. In Lorenzo Cavallaro, Johannes Kinder, XiaoFeng Wang, and Jonathan Katz, editors, *ACM CCS 2019: 26th Conference on Computer and Communications Security*, pages 291–308, London, UK, November 11–15, 2019. ACM Press.

[BCG<sup>+</sup>19b] Elette Boyle, Geoffroy Couteau, Niv Gilboa, Yuval Ishai, Lisa Kohl, and Peter Scholl. Efficient pseudorandom correlation generators: Silent OT extension and more. In Alexandra Boldyreva and Daniele Micciancio, editors, *Advances in Cryptology – CRYPTO 2019, Part III*, volume 11694 of *Lecture Notes in Computer Science*, pages 489–518, Santa Barbara, CA, USA, August 18–22, 2019. Springer, Cham, Switzerland.

[BCG<sup>+</sup>22] Elette Boyle, Geoffroy Couteau, Niv Gilboa, Yuval Ishai, Lisa Kohl, Nicolas Resch, and Peter Scholl. Correlated pseudorandomness from expand-accumulate codes. In Yevgeniy Dodis and Thomas Shrimpton, editors, *Advances in Cryptology – CRYPTO 2022, Part II*, volume 13508 of *Lecture Notes in Computer Science*, pages 603–633, Santa Barbara, CA, USA, August 15–18, 2022. Springer, Cham, Switzerland.

[BCGI18] Elette Boyle, Geoffroy Couteau, Niv Gilboa, and Yuval Ishai. Compressing vector OLE. In David Lie, Mohammad Mannan, Michael Backes, and XiaoFeng Wang, editors, *ACM CCS 2018: 25th Conference on Computer and Communications Security*, pages 896–912, Toronto, ON, Canada, October 15–19, 2018. ACM Press.

[Ber10] Daniel J. Bernstein. Grover vs. McEliece. In Nicolas Sendrier, editor, *The Third International Workshop on Post-Quantum Cryptography, PQCRYPTO 2010*, pages 73–80, Darmstadt, Germany, May 25–28, 2010. Springer Berlin Heidelberg, Germany.

[BFKL94] Avrim Blum, Merrick L. Furst, Michael J. Kearns, and Richard J. Lipton. Cryptographic primitives based on hard learning problems. In Douglas R. Stinson, editor, *Advances in Cryptology – CRYPTO’93*, volume 773 of *Lecture Notes in Computer Science*, pages 278–291, Santa Barbara, CA, USA, August 22–26, 1994. Springer Berlin Heidelberg, Germany.

[BGI16] Elette Boyle, Niv Gilboa, and Yuval Ishai. Function secret sharing: Improvements and extensions. In Edgar R. Weippl, Stefan Katzenbeisser, Christopher Kruegel, Andrew C. Myers, and Shai Halevi, editors, *ACM CCS 2016: 23rd Conference on Computer and Communications Security*, pages 1292–1303, Vienna, Austria, October 24–28, 2016. ACM Press.

<!-- PDF page 124 -->

[BJMM12] Anja Becker, Antoine Joux, Alexander May, and Alexander Meurer. Decoding random binary linear codes in \(2^{n/20}\): How \(1 + 1 = 0\) improves information set decoding. In David Pointcheval and Thomas Johansson, editors, *Advances in Cryptology – EUROCRYPT 2012*, volume 7237 of *Lecture Notes in Computer Science*, pages 520–536, Cambridge, UK, April 15–19, 2012. Springer Berlin Heidelberg, Germany.

[BMvT78] Elwyn R. Berlekamp, Robert J. McEliece, and Henk C. A. van Tilborg. On the inherent intractability of certain coding problems (corresp.). *IEEE Trans. Inf. Theory*, 24(3):384–386, 1978.

[BØ23] Pierre Briaud and Morten Øygarden. A new algebraic approach to the regular syndrome decoding problem and implications for PCG constructions. In Carmit Hazay and Martijn Stam, editors, *Advances in Cryptology – EUROCRYPT 2023, Part V*, volume 14008 of *Lecture Notes in Computer Science*, pages 391–422, Lyon, France, April 23–27, 2023. Springer, Cham, Switzerland.

[CCH<sup>+</sup>19] Ran Canetti, Yilei Chen, Justin Holmgren, Alex Lombardi, Guy N. Rothblum, Ron D. Rothblum, and Daniel Wichs. Fiat-Shamir: from practice to theory. In Moses Charikar and Edith Cohen, editors, *51st Annual ACM Symposium on Theory of Computing*, pages 1082–1090, Phoenix, AZ, USA, June 23–26, 2019. ACM Press.

[CCJ23] Eliana Carozza, Geoffroy Couteau, and Antoine Joux. Short signatures from regular syndrome decoding in the head. In Carmit Hazay and Martijn Stam, editors, *Advances in Cryptology – EUROCRYPT 2023, Part V*, volume 14008 of *Lecture Notes in Computer Science*, pages 532–563, Lyon, France, April 23–27, 2023. Springer, Cham, Switzerland.

[CGW<sup>+</sup>24] Hongrui Cui, Chun Guo, Xiao Wang, Chenkai Weng, Kang Yang, and Yu Yu. AES-based CCR hash with high security and its application to zero-knowledge proofs. Cryptology ePrint Archive, Report 2024/1271, 2024.

[CHL<sup>+</sup>25] Alexandru Cojocaru, Minki Hhan, Qipeng Liu, Takashi Yamakawa, and Aaram Yun. Quantum lifting for invertible permutations and ideal ciphers. In Yael Tauman Kalai and Seny F. Kamara, editors, *Advances in Cryptology – CRYPTO 2025, Part II*, volume 16001 of *Lecture Notes in Computer Science*, pages 481–512, Santa Barbara, CA, USA, August 17–21, 2025. Springer, Cham, Switzerland.

[CLY<sup>+</sup>24] Hongrui Cui, Hanlin Liu, Di Yan, Kang Yang, Yu Yu, and Kaiyi Zhang. ReSolveD: Shorter signatures from regular syndrome decoding and VOLE-in-the-head. In Qiang Tang and Vanessa Teague, editors, *PKC 2024: 27th International Conference on Theory and Practice of Public Key Cryptography, Part I*, volume 14601 of *Lecture Notes in Computer Science*, pages 229–258, Sydney, NSW, Australia, April 15–17, 2024. Springer, Cham, Switzerland.

[CS14] Shan Chen and John P. Steinberger. Tight security bounds for key-alternating ciphers. In Phong Q. Nguyen and Elisabeth Oswald, editors, *Advances in Cryptology – EUROCRYPT 2014*, volume 8441 of *Lecture Notes in Computer Science*, pages 327–350, Copenhagen, Denmark, May 11–15, 2014. Springer Berlin Heidelberg, Germany.

[DI14] Erez Druk and Yuval Ishai. Linear-time encodable codes meeting the gilbert-varshamov bound and their cryptographic applications. In Moni Naor, editor, *ITCS 2014: 5th Conference on Innovations in Theoretical Computer Science*, pages 169–182, Princeton, NJ, USA, January 12–14, 2014. Association for Computing Machinery.

<!-- PDF page 125 -->

[DR00] Joan Daemen and Vincent Rijmen. The block cipher rijndael. In Jean-Jacques Quisquater and Bruce Schneier, editors, *Smart Card Research and Applications*, volume 1820 of *Lecture Notes in Computer Science*, pages 277–284. Springer, 2000.

[ES24] Andre Esser and Paolo Santini. Not just regular decoding: Asymptotics and improvements of regular syndrome decoding attacks. In Leonid Reyzin and Douglas Stebila, editors, *Advances in Cryptology – CRYPTO 2024, Part VI*, volume 14925 of *Lecture Notes in Computer Science*, pages 183–217, Santa Barbara, CA, USA, August 18–22, 2024. Springer, Cham, Switzerland.

[Eur03] European NESSIE cryptography evaluation project. New european schemes for signatures, integrity, and encryption. `https://www.cryptoscam.info/old-projects/nessie/`, (2000–2003).

[FJR22] Thibauld Feneuil, Antoine Joux, and Matthieu Rivain. Syndrome decoding in the head: Shorter signatures from zero-knowledge proofs. In Yevgeniy Dodis and Thomas Shrimpton, editors, *Advances in Cryptology – CRYPTO 2022, Part II*, volume 13508 of *Lecture Notes in Computer Science*, pages 541–572, Santa Barbara, CA, USA, August 15–18, 2022. Springer, Cham, Switzerland.

[FO99] Eiichiro Fujisaki and Tatsuaki Okamoto. How to enhance the security of public-key encryption at minimum cost. In Hideki Imai and Yuliang Zheng, editors, *PKC’99: 2nd International Workshop on Theory and Practice in Public Key Cryptography*, volume 1560 of *Lecture Notes in Computer Science*, pages 53–68, Kamakura, Japan, March 1–3, 1999. Springer Berlin Heidelberg, Germany.

[FS87] Amos Fiat and Adi Shamir. How to prove yourself: Practical solutions to identification and signature problems. In Andrew M. Odlyzko, editor, *Advances in Cryptology – CRYPTO’86*, volume 263 of *Lecture Notes in Computer Science*, pages 186–194, Santa Barbara, CA, USA, August 1987. Springer Berlin Heidelberg, Germany.

[GKW<sup>+</sup>20] Chun Guo, Jonathan Katz, Xiao Wang, Chenkai Weng, and Yu Yu. Better concrete security for half-gates garbling (in the multi-instance setting). In Daniele Micciancio and Thomas Ristenpart, editors, *Advances in Cryptology – CRYPTO 2020, Part II*, volume 12171 of *Lecture Notes in Computer Science*, pages 793–822, Santa Barbara, CA, USA, August 17–21, 2020. Springer, Cham, Switzerland.

[GKWY20] Chun Guo, Jonathan Katz, Xiao Wang, and Yu Yu. Efficient and secure multiparty computation from fixed-key block ciphers. In *2020 IEEE Symposium on Security and Privacy*, pages 825–841, San Francisco, CA, USA, May 18–21, 2020. IEEE Computer Society Press.

[GMR85] Shafi Goldwasser, Silvio Micali, and Charles Rackoff. The knowledge complexity of interactive proof-systems (extended abstract). In *17th Annual ACM Symposium on Theory of Computing*, pages 291–304, Providence, RI, USA, May 6–8, 1985. ACM Press.

[GMW87] Oded Goldreich, Silvio Micali, and Avi Wigderson. How to play any mental game or A completeness theorem for protocols with honest majority. In Alfred Aho, editor, *19th Annual ACM Symposium on Theory of Computing*, pages 218–229, New York City, NY, USA, May 25–27, 1987. ACM Press.

[GMW91] Oded Goldreich, Silvio Micali, and Avi Wigderson. Proofs that yield nothing but their validity or all languages in NP have zero-knowledge proof systems. *Journal of the ACM*, 38(3):691–729, July 1991.

<!-- PDF page 126 -->

[Gol01] Oded Goldreich. *Foundations of Cryptography: Basic Tools*, volume 1. Cambridge University Press, Cambridge, UK, 2001.

[Gro96] Lov K. Grover. A fast quantum mechanical algorithm for database search. In *28th Annual ACM Symposium on Theory of Computing*, pages 212–219, Philadephia, PA, USA, May 22–24, 1996. ACM Press.

[GWYY25] Chun Guo, Xiao Wang, Kang Yang, and Yu Yu. On tweakable correlation robust hashing against key leakages. *Designs, Codes and Cryptography*, 93(8):3375–3412, 2025.

[GYW<sup>+</sup>23] Xiaojie Guo, Kang Yang, Xiao Wang, Wenhao Zhang, Xiang Xie, Jiang Zhang, and Zheli Liu. Half-tree: Halving the cost of tree expansion in COT and DPF. In Carmit Hazay and Martijn Stam, editors, *Advances in Cryptology – EUROCRYPT 2023, Part I*, volume 14004 of *Lecture Notes in Computer Science*, pages 330–362, Lyon, France, April 23–27, 2023. Springer, Cham, Switzerland.

[HOSS18] Carmit Hazay, Emmanuela Orsini, Peter Scholl, and Eduardo Soria-Vazquez. TinyKeys: A new approach to efficient multi-party computation. In Hovav Shacham and Alexandra Boldyreva, editors, *Advances in Cryptology – CRYPTO 2018, Part III*, volume 10993 of *Lecture Notes in Computer Science*, pages 3–33, Santa Barbara, CA, USA, August 19–23, 2018. Springer, Cham, Switzerland.

[Ins25] Institute of Commercial Cryptography Standards (ICCS). Call for proposals for the next-generation public-key cryptographic algorithms. Official Announcement of the Next-generation Commercial Cryptographic Algorithms Program (NGCC), October 2025. Accessed: 2026-04-09.

[KKL<sup>+</sup>05] Jongsung Kim, Guil Kim, Sangjin Lee, Jongin Lim, and Junghwan Song. Related-key attacks on reduced rounds of shacal-2. In Anne Canteaut and Kapaleeswaran Viswanathan, editors, *Progress in Cryptology - INDOCRYPT 2004*, pages 175–190, Berlin, Heidelberg, 2005. Springer Berlin Heidelberg.

[KSS10] Jonathan Katz, Ji Sun Shin, and Adam Smith. Parallel and concurrent security of the HB and HB+ protocols. *Journal of Cryptology*, 23(3):402–421, July 2010.

[KW03] Jonathan Katz and Nan Wang. Efficiency improvements for signature schemes with tight security reductions. In Sushil Jajodia, Vijayalakshmi Atluri, and Trent Jaeger, editors, *ACM CCS 2003: 10th Conference on Computer and Communications Security*, pages 155–164, Washington, DC, USA, October 27–30, 2003. ACM Press.

[LB88] Pil Joong Lee and Ernest F. Brickell. An observation on the security of McEliece’s public-key cryptosystem. In C. G. Günther, editor, *Advances in Cryptology – EUROCRYPT’88*, volume 330 of *Lecture Notes in Computer Science*, pages 275–280, Davos, Switzerland, May 25–27, 1988. Springer Berlin Heidelberg, Germany.

[LGX25] Heming Liao, Jiangxia Ge, and Rui Xue. Non-adaptive one-way to hiding not only implies adaptive quantum reprogramming, but also does better. Cryptology ePrint Archive, Report 2025/1998, 2025.

[LWY<sup>+</sup>25] Hanlin Liu, Xiao Wang, Kang Yang, Longhui Yin, and Yu Yu. AGB 2.0: Refined algebraic attack against regular syndrome decoding for PCG applications. Cryptology ePrint Archive, Report 2025/1476, 2025.

<!-- PDF page 127 -->

[LWYY24] Hanlin Liu, Xiao Wang, Kang Yang, and Yu Yu. The hardness of LPN over any integer ring and field for PCG applications. In Marc Joye and Gregor Leander, editors, *Advances in Cryptology – EUROCRYPT 2024, Part VI*, volume 14656 of *Lecture Notes in Computer Science*, pages 149–179, Zurich, Switzerland, May 26–30, 2024. Springer, Cham, Switzerland.

[MM11] Daniele Micciancio and Petros Mol. Pseudorandom knapsacks and the sample complexity of LWE search-to-decision reductions. In Phillip Rogaway, editor, *Advances in Cryptology – CRYPTO 2011*, volume 6841 of *Lecture Notes in Computer Science*, pages 465–484, Santa Barbara, CA, USA, August 14–18, 2011. Springer Berlin Heidelberg, Germany.

[MO15] Alexander May and Ilya Ozerov. On computing nearest neighbors with applications to decoding of binary linear codes. In Elisabeth Oswald and Marc Fischlin, editors, *Advances in Cryptology – EUROCRYPT 2015, Part I*, volume 9056 of *Lecture Notes in Computer Science*, pages 203–228, Sofia, Bulgaria, April 26–30, 2015. Springer Berlin Heidelberg, Germany.

[MR14] Ben Morris and Phillip Rogaway. Sometimes-recurse shuffle - almost-random permutations in logarithmic expected time. In Phong Q. Nguyen and Elisabeth Oswald, editors, *Advances in Cryptology – EUROCRYPT 2014*, volume 8441 of *Lecture Notes in Computer Science*, pages 311–326, Copenhagen, Denmark, May 11–15, 2014. Springer Berlin Heidelberg, Germany.

[MS04] Alfred Menezes and Nigel P. Smart. Security of signature schemes in a multi-user setting. *Designs, Codes and Cryptography*, 33(3):261–274, 2004.

[Nat01] National Institute of Standards and Technology. Advanced Encryption Standard (AES). Federal Information Processing Standards Publication (FIPS) NIST FIPS 197-upd1, Department of Commerce, Washington, D.C., 2001. Updated May 9, 2023.

[Nat15] National Institute of Standards and Technology. Secure Hash Standard (SHS). Federal Information Processing Standards Publication FIPS PUB 180-4, National Institute of Standards and Technology, Gaithersburg, MD, August 2015.

[Nat24] National Institute of Standards and Technology. NIST proposes to standardize a wider variant of AES. Computer Security Resource Center, NIST, December 2024.

[ND15] National Institute of Standards and Technology and Morris J. Dworkin. SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. Federal Information Processing Standards Publication 202, National Institute of Standards and Technology, Gaithersburg, MD, August 2015.

[NIS22] NIST. Call for additional digital signature schemes for the post-quantum cryptography standardization process. Technical report, National Institute of Standards and Technology, 2022.

[OTX24] Ying Ouyang, Deng Tang, and Yanhong Xu. Code-based zero-knowledge from VOLE-in-the-head and their applications: Simpler, faster, and smaller. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024, Part V*, volume 15488 of *Lecture Notes in Computer Science*, pages 436–470, Kolkata, India, December 9–13, 2024. Springer, Singapore, Singapore.

<!-- PDF page 128 -->

[Pat09] Jacques Patarin. The “coefficients H” technique (invited talk). In Roberto Maria Avanzi, Liam Keliher, and Francesco Sica, editors, *SAC 2008: 15th Annual International Workshop on Selected Areas in Cryptography*, volume 5381 of *Lecture Notes in Computer Science*, pages 328–345, Sackville, New Brunswick, Canada, August 14–15, 2009. Springer Berlin Heidelberg, Germany.

[Pra62] Eugene Prange. The use of information sets in decoding cyclic codes. *IRE Trans. Inf. Theory*, 8(5):5–9, 1962.

[Roy22] Lawrence Roy. SoftSpokenOT: Quieter OT extension from small-field silent VOLE in the minicrypt model. In Yevgeniy Dodis and Thomas Shrimpton, editors, *Advances in Cryptology – CRYPTO 2022, Part I*, volume 13507 of *Lecture Notes in Computer Science*, pages 657–687, Santa Barbara, CA, USA, August 15–18, 2022. Springer, Cham, Switzerland.

[Saa07] Markku-Juhani Olavi Saarinen. Linearization attacks against syndrome based hashes. In K. Srinathan, C. Pandu Rangan, and Moti Yung, editors, *Progress in Cryptology - INDOCRYPT 2007: 8th International Conference in Cryptology in India*, volume 4859 of *Lecture Notes in Computer Science*, pages 1–9, Chennai, India, December 9–13, 2007. Springer Berlin Heidelberg, Germany.

[SAB<sup>+</sup>20] Peter Schwabe, Roberto Avanzi, Joppe Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Gregor Seiler, and Damien Stehlé. CRYSTALS-KYBER. Technical report, National Institute of Standards and Technology, 2020. available at `https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions`.

[Sho04] Victor Shoup. Sequences of games: a tool for taming complexity in security proofs. Cryptology ePrint Archive, Report 2004/332, 2004.

[Ste88] Jacques Stern. A method for finding codewords of small weight. In Gérard D. Cohen and Jacques Wolfmann, editors, *Coding Theory and Applications, 3rd International Colloquium, Toulon, France, November 2-4, 1988, Proceedings*, volume 388 of *Lecture Notes in Computer Science*, pages 106–113. Springer, 1988.

[WWY<sup>+</sup>25] Tianrui Wang, Anyu Wang, Kang Yang, Hanlin Liu, Yu Yu, Jun Zhang, and Xiaoyun Wang. A hybrid algorithm for the regular syndrome decoding problem. In Goichiro Hanaoka and Bo-Yin Yang, editors, *Advances in Cryptology – ASIACRYPT 2025, Part IV*, volume 16248 of *Lecture Notes in Computer Science*, pages 466–497, Melbourne, VIC, Australia, December 8–12, 2025. Springer, Singapore, Singapore.

[YSWW21] Kang Yang, Pratik Sarkar, Chenkai Weng, and Xiao Wang. QuickSilver: Efficient and affordable zero-knowledge proofs for circuits and polynomials over any field. In Giovanni Vigna and Elaine Shi, editors, *ACM CCS 2021: 28th Conference on Computer and Communications Security*, pages 2986–3001, Virtual Event, Republic of Korea, November 15–19, 2021. ACM Press.

[YWZ20] Kang Yang, Xiao Wang, and Jiang Zhang. More efficient MPC from improved triple generation and authenticated garbling. In Jay Ligatti, Xinming Ou, Jonathan Katz, and Giovanni Vigna, editors, *ACM CCS 2020: 27th Conference on Computer and Communications Security*, pages 1627–1646, Virtual Event, USA, November 9–13, 2020. ACM Press.

<!-- PDF page 129 -->

[YYW<sup>+</sup>25] Yu Yu, Kang Yang, Xiao Wang, Anyu Wang, Tianrui Wang, Hanlin Liu, Xinpeng Hao, and Juanru Li. Estimator of LPN problems over any finite fields and power-of-two rings for PCG and MPC applications. `https://lpnestimator.com`, 2025. Accessed: 2026-06-18.

[ZFY23] Jiang Zhang, Dengguo Feng, and Di Yan. NEV: Faster and smaller NTRU encryption using vector decoding. In Jian Guo and Ron Steinfeld, editors, *Advances in Cryptology – ASIACRYPT 2023, Part VII*, volume 14444 of *Lecture Notes in Computer Science*, pages 157–189, Guangzhou, China, December 4–8, 2023. Springer, Singapore, Singapore.

[Zha12] Mark Zhandry. How to construct quantum random functions. In *53rd Annual Symposium on Foundations of Computer Science*, pages 679–687, New Brunswick, NJ, USA, October 20–23, 2012. IEEE Computer Society Press.

[Zha19] Mark Zhandry. How to record quantum queries, and applications to quantum indifferentiability. In Alexandra Boldyreva and Daniele Micciancio, editors, *Advances in Cryptology – CRYPTO 2019, Part II*, volume 11693 of *Lecture Notes in Computer Science*, pages 239–268, Santa Barbara, CA, USA, August 18–22, 2019. Springer, Cham, Switzerland.

[Zha21] Mark Zhandry. Redeeming reset indifferentiability and applications to post-quantum security. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021, Part I*, volume 13090 of *Lecture Notes in Computer Science*, pages 518–548, Singapore, December 6–10, 2021. Springer, Cham, Switzerland.

[Zha25] Mark Zhandry. A Note on Quantum-Secure PRPs. *Quantum*, 9:1696, 2025.

[ZYF<sup>+</sup>20] Jiang Zhang, Yu Yu, Shuqin Fan, Zhenfeng Zhang, and Kang Yang. Tweaking the asymmetry of asymmetric-key cryptography on lattices: KEMs and signatures of smaller sizes. In Aggelos Kiayias, Markulf Kohlweiss, Petros Wallden, and Vassilis Zikas, editors, *PKC 2020: 23rd International Conference on Theory and Practice of Public Key Cryptography, Part II*, volume 12111 of *Lecture Notes in Computer Science*, pages 37–65, Edinburgh, UK, May 4–7, 2020. Springer, Cham, Switzerland.

## A Proving Knowledge of Secret Keys for NEV-KEM

NEV is a lattice-based key encapsulation mechanism [ZFY23]. In this section, we describe a method to prove the knowledge of secret key that corresponds to a given public key in NEV. We first recall the syntax and definition of the public/secret key pair in NEV, then demonstrate how to prove it using VOLEitH. This section serves as an example of the extensibility of VOLEitH when proving relations expressible as systems of low-degree multivariate polynomials.

### A.1 Definition of NEV

We recall only the part of NEV that is needed for proving knowledge of a secret key corresponding to a public key. The full NEV-KEM construction is obtained from the passively secure NEV-PKE by applying the Fujisaki-Okamoto transform with implicit rejection [FO99, ZFY23]. The same transform is also applied to the optimized variant \(\mathsf{NEV\text{-}PKE}'\) to obtain \(\mathsf{NEV\text{-}KEM}'\). In particular, the KEM key generation first runs the corresponding PKE key generation algorithm to obtain a pair \((pk', sk')\), and then stores additional KEM material in the secret key. These

<!-- PDF page 130 -->

additional values do not change the algebraic public/secret key relation. Thus, for the purpose of proving the knowledge of secret key, it suffices to prove the public/secret key relation of the underlying IND-CPA encryption scheme.

Let

\[
R = \mathbb{Z}[x]/(x^n + 1), \qquad R_q = \mathbb{Z}_q[x]/(x^n + 1),
\]

where \(n\) is a power of two and \(q\) is an odd prime. The plaintext space is \(\{0, 1\}^{\ell}\). Let \(k\) be the largest integer such that \(k \mid n\) and \(n/k \ge \ell\). NEV sets

\[
v = 1 - x^{n/k} \in R_q^*, \qquad v^{-1} = \frac{q+1}{2}\left(1 + x^{n/k} + \cdots + x^{(k-1)n/k}\right) \in R_q^*.
\]

The distribution \(B_\eta\) is the centered binomial distribution with parameter \(\eta\), sampled coefficient-wise for ring elements. The distribution \(T_\sigma\) is the ternary distribution over \(\{-1, 0, 1\}\) with probabilities \(\Pr[1] = \Pr[-1] = \sigma\) and \(\Pr[0] = 1 - 2\sigma\). In particular, \(B_1 = T_{1/4}\). We describe the key generation algorithms of NEV-PKE and \(\mathsf{NEV\text{-}PKE}'\) in Algorithms 1 and 2.

**Algorithm 1** \(\mathsf{NEV\text{-}PKE.KeyGen}\)

**Input:** Parameters \((n, q, k, \ell, \chi_f, \chi_g)\) and \(v = 1 - x^{n/k} \in R_q^*\). \
**Output:** A public key \(pk = h\) and a secret key \(sk = f\). \
1: Sample \(f' \leftarrow \chi_f\) and \(g \leftarrow \chi_g\) coefficient-wise such that \(f := vf' + 1\) is invertible in \(R_q\). \
2: Compute \(h := g/f = g \cdot f^{-1}\) in \(R_q\). \
3: **return** \((pk, sk) := (h, f) \in R_q \times R_q\).

**Algorithm 2** \(\mathsf{NEV\text{-}PKE}'\mathsf{.KeyGen}\)

**Input:** Parameters \((n, q, k, \ell, \chi_f, \chi_g)\) and \(v = 1 - x^{n/k} \in R_q^*\). \
**Output:** A public key \(pk = h\) and a secret key \(sk = f\). \
1: Sample \(f' \leftarrow \chi_f\) and \(g \leftarrow \chi_g\) coefficient-wise such that \(f := f' + v^{-1}\) is invertible in \(R_q\). \
2: Compute \(h := g/f = g \cdot f^{-1}\) in \(R_q\). \
3: **return** \((pk, sk) := (h, f) \in R_q \times R_q\).

We recall the selected parameter sets of [ZFY23] in Table 22.

**Table 22:** Recommended parameters for the NEV parameter sets used in the public/secret key relation.

| Parameter set | \(n\) | \(q\) | \(\ell\) | \(k\) | \(v\) | \((\chi_f, \chi_g)\) | \((\chi_r, \chi_e)\) | \((\lvert pk\rvert, \lvert ct\rvert)\) | Dec. failure | LWE est. \((sk, ct)\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NEV-512 | 512 | 769 | 256 | 2 | \(1 - x^{256}\) | \((B_1, B_1)\) | \((B_1, T_{1/6})\) | \((615, 615)\) | \(2^{-138}\) | \((145, 141)\) |
| \(\mathsf{NEV}'\text{-}512\) | 512 | 769 | 256 | 2 | \(1 - x^{256}\) | \((B_1, B_1)\) | \((B_1, B_1)\) | \((615, 615)\) | \(2^{-200}\) | \((145, 145)\) |
| NEV-1024 | 1024 | 769 | 256 | 4 | \(1 - x^{256}\) | \((B_1, B_1)\) | \((B_1, T_{1/6})\) | \((1229, 1229)\) | \(2^{-152}\) | \((292, 281)\) |
| \(\mathsf{NEV}'\text{-}1024\) | 1024 | 769 | 256 | 4 | \(1 - x^{256}\) | \((B_1, B_1)\) | \((B_1, B_1)\) | \((1229, 1229)\) | \(2^{-200}\) | \((292, 292)\) |

### A.2 Expressing Public/Secret Key Relation as Polynomials

As VOLEitH utilizes QuickSilver as its underlying proof system and QuickSilver excels at proving systems of low-degree polynomials, we first express the public/secret key relation of NEV-PKE and \(\mathsf{NEV\text{-}PKE}'\) in this form.

**NEV-PKE.** In Algorithm 1, the secret-key multiplier is \(f = vf' + 1\), and the public key satisfies \(h = g/f\) in \(R_q\). Equivalently, a prover who knows the secret key can prove that there exist small polynomials \(f', g \in R\) such that

\[
h(vf' + 1) = g \pmod q
\]

<!-- PDF page 131 -->

in \(R_q\). Since \(h\) and \(v\) are public, this is a system of linear equations over \(\mathbb{Z}_q\) in the coefficient variables of \(f'\) and \(g\).

**NEV-PKE\('\).** In Algorithm 2, the optimized variant instead sets \(f = f' + v^{-1}\). Thus the corresponding public/secret key relation is the existence of small polynomials \(f', g \in R\) such that

\[
h(f' + v^{-1}) = g \pmod q
\]

in \(R_q\). Again, because \(h\) and \(v^{-1}\) are public constants, this gives only linear constraints over \(\mathbb{Z}_q\) on the coefficients of \(f'\) and \(g\).

Therefore, both variants require committing to the coefficients of the same two witness polynomials \((f', g)\). For all parameter sets in Table 22, the key distributions are \((\chi_f, \chi_g) = (B_1, B_1)\), so every committed coefficient must lie in \(\{-1, 0, 1\}\). Over \(\mathbb{Z}_q\), this support condition for each coefficient \(z\) is the degree-3 equation

\[
z(z - 1)(z + 1) = 0.
\]

Consequently, the public/secret key relation for both NEV-PKE and \(\mathsf{NEV\text{-}PKE}'\) is expressed as a combination of linear equations and degree-3 coefficient-range equations, which is well suited to the VOLEitH proof system.

### A.3 Estimating the Proof Size

Although in \(\mathsf{ReSolveD}\text{-}\alpha\), we only utilize VOLEitH to prove degree-2 relations over \(\mathbb{F}_2\), VOLEitH can be generalized to proving arbitrary low-degree polynomials over prime fields. Only the QuickSilver component needs to be tweaked. Here we provide estimations of proving the knowledge of secret keys for NEV, using the formalization described above.

Since we only need to commit to the coefficients of \(f', g\), we have \(\ell_{\mathsf{wit}} = 2n\). By working in a larger prime field \(\mathbb{F}_q\), we can choose a smaller field extension degree \(d_{\mathsf{ext}}\) such that \(\lvert \mathbb{F}_{q^{d_{\mathsf{ext}}}} \rvert \ge 2^{\lambda}\). Moreover, since the polynomial system has maximum degree of 3, we need two random \(\mathbb{F}_{q^{d_{\mathsf{ext}}}}\) IT-MACs as masks. Moreover, to minimize proof size, we can use a random vector over \(\mathbb{F}_{q^{d_{\mathsf{ext}}}}\) as the linear universal hash function instead of VOLEHash. Therefore, we can tweak Equation (6) to get the proof size estimate as shown in Equation (119).

\[
\begin{aligned}
\text{Size} = {} & \underbrace{2n \cdot \log(q)}_{\text{Fixing witness}} + \underbrace{(\tau - 1)(2n + 3d_{\mathsf{ext}}) \cdot \log(q)}_{\boldsymbol{c}_{1,\ldots,\tau-1}} + \underbrace{(T_{\mathsf{open}} + 2\tau)\lambda}_{\text{BAVC Opening}} \\
& + \underbrace{2d_{\mathsf{ext}} \cdot \log(q)}_{\text{QuickSilver}} + \underbrace{d_{\mathsf{ext}} \cdot \log(q)}_{\text{SoftSpoken}} + \underbrace{\lambda}_{\mathsf{chall}_3} + \underbrace{120}_{\mathsf{iv}} + \underbrace{32}_{\text{Counter}}
\end{aligned}
\tag{119}
\]

Using Equation (119), we estimate the concrete proof sizes for the NEV parameter sets in Table 23. The NEV-512 parameter sets correspond to 128-bit security, so we use the FAEST-128s VOLEitH parameters \((\lambda, \tau, w_{\mathsf{grind}}, T_{\mathsf{open}}) = (128, 11, 7, 102)\). The NEV-1024 parameter sets correspond to 256-bit security, so we use our \(\mathsf{ReSolveD}\text{-}\alpha\text{-}256\mathsf{s}\) VOLEitH parameters from Table 4, namely \((\lambda, \tau, w_{\mathsf{grind}}, T_{\mathsf{open}}) = (256, 22, 12, 224)\). In the estimate, \(\log(q)\) is instantiated as \(\lceil \log_2(q) \rceil\) bits per field element.

<!-- PDF page 132 -->

**Table 23:** Estimated VOLEitH proof sizes for proving knowledge of an NEV secret key.

| Parameter Set | \(\lambda\) | \(\tau\) | \(w_{\mathsf{grind}}\) | \(T_{\mathsf{open}}\) | \(d_{\mathsf{ext}}\) | Size (bits) | Size (bytes) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| NEV-512 | 128 | 11 | 7 | 102 | 14 | 133,412 | 16,677 |
| \(\mathsf{NEV}'\text{-}512\) | 128 | 11 | 7 | 102 | 14 | 133,412 | 16,677 |
| NEV-1024 | 256 | 22 | 12 | 224 | 27 | 537,396 | 67,175 |
| \(\mathsf{NEV}'\text{-}1024\) | 256 | 22 | 12 | 224 | 27 | 537,396 | 67,175 |
