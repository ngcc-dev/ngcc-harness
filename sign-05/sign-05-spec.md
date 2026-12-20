<!-- PDF page 1 -->

# Chinith: Algorithm Specifications of Signature Schemes SM4th, uBlockith, and Vistrutith

Weihan Li<sup>1</sup>, Yuchen Wang<sup>1</sup>, Zhelei Zhou<sup>1</sup>, Cheng Hong<sup>1</sup>, and Tao Wei<sup>1</sup>

Ant Group, Hangzhou, China

`{liweihan.lwh, tianwu.wyc, zhouzhelei.zzl, vince.hc, lenx.wei}@antgroup.com`

June 30, 2026

<!-- PDF page 2 -->

## Contents

Chinith: Algorithm Specifications of Signature Schemes SM4th, uBlockith, and Vistrutith 1 \
Weihan Li, Yuchen Wang, Zhelei Zhou, Cheng Hong, and Tao Wei

1 Introduction 4 \
2 Algorithm Description: An Overview 5 \
&emsp;2.1 Notations 5 \
&emsp;2.2 Generating VOLE Correlations from VOLE Commitments 6 \
&emsp;2.3 Zero-Knowledge Proof Phase 7 \
&emsp;2.4 Putting Things Together 8 \
3 Design Rationale 9 \
&emsp;3.1 Mathematical Hard Problems and Hardness Assumptions 9 \
&emsp;3.2 Parameters and Criterion for Parameter Selection 9 \
&emsp;3.3 Analysis of Failure Probability 14 \
&emsp;3.4 Statements of Differences 15 \
&emsp;3.5 Statements of Additional Functionalities 16 \
4 Algorithm Description: Cryptographic Primitives 16 \
&emsp;4.1 The SM4 Block Cipher 16 \
&emsp;&emsp;4.1.1 The Key Expansion Routine of SM4 18 \
&emsp;&emsp;4.1.2 The Encryption Routine of SM4 19 \
&emsp;4.2 The uBlock Block Cipher 19 \
&emsp;&emsp;4.2.1 The Key Expansion Routine of uBlock 21 \
&emsp;&emsp;4.2.2 The Encryption Routine of uBlock 22 \
&emsp;4.3 The Ballet Block Cipher 22 \
&emsp;4.4 The Vistrutah Block Cipher 23 \
&emsp;&emsp;4.4.1 The Encryption Routine of Vistrutah 25 \
&emsp;4.5 Pseudo-Random Generators 26 \
&emsp;4.6 Linear Universal Hash Functions 29 \
5 Algorithm Description: General Building Blocks 31 \
&emsp;5.1 VOLE-in-the-Head Functions 32 \
&emsp;&emsp;5.1.1 Batch All-but-One Vector Commitments 32 \
&emsp;&emsp;5.1.2 Seed Expansions and Conversion to VOLE 35 \
&emsp;&emsp;5.1.3 Construction of VOLE Commitments 38 \
&emsp;5.2 Zero-Knowledge Operations over VOLE Commitments 40 \
6 Algorithm Description: the SM4th Signature Scheme 40 \
&emsp;6.1 Zero-Knowledge Building Blocks for SM4th 42 \
&emsp;&emsp;6.1.1 Building Blocks for Non-EM Variants 45 \
&emsp;6.2 Witness Extension 50 \
&emsp;6.3 Deriving Constraints for the Key Expansion 51 \
&emsp;6.4 Deriving Constraints for the Encryption 53 \
&emsp;6.5 Constraints for the OWF 55 \
&emsp;6.6 Construction of SM4th 59 \
&emsp;&emsp;6.6.1 Key Generation 59 \
&emsp;&emsp;6.6.2 Signing 59 \
&emsp;&emsp;6.6.3 Verifying 62 \
7 Algorithm Description: the uBlockith Signature Scheme 63 \
&emsp;7.1 Zero-Knowledge Building Blocks for uBlockith 63 \
&emsp;7.2 Witness Extension 63 \
&emsp;7.3 Deriving Constraints for the Key Expansion 65 \
&emsp;7.4 Deriving Constraints for the Encryption 65 \
&emsp;7.5 Constraints for the OWF 67 \
&emsp;7.6 Construction of uBlockith 70

<!-- PDF page 3 -->

&emsp;&emsp;7.6.1 Key Generation 70 \
&emsp;&emsp;7.6.2 Signing 70 \
&emsp;&emsp;7.6.3 Verifying 72 \
8 Algorithm Description: the Vistrutith Signature Scheme 72 \
&emsp;8.1 Zero-Knowledge Building Blocks for Vistrutith 73 \
&emsp;8.2 Witness Extension 82 \
&emsp;8.3 Deriving Constraints for the Encryption 83 \
&emsp;8.4 Complete OWF Constraints 89 \
&emsp;8.5 Construction of Vistrutith 91 \
&emsp;&emsp;8.5.1 Key Generation 91 \
&emsp;&emsp;8.5.2 Signing 92 \
&emsp;&emsp;8.5.3 Verifying 93 \
9 Security Statements and Analysis 93 \
&emsp;9.1 Theoretical Security 93 \
&emsp;&emsp;9.1.1 Security Targets and Model 93 \
&emsp;&emsp;9.1.2 Building Blocks 95 \
&emsp;&emsp;9.1.3 Security Analysis of Block Ciphers as OWFs 98 \
&emsp;&emsp;9.1.4 Security Analysis of VOLE Commitments 99 \
&emsp;&emsp;9.1.5 Existentially Unforgeable against Chosen Message Attacks in the ROM 101 \
&emsp;&emsp;9.1.6 Existentially Unforgeable against Chosen Message Attacks in the QROM 102 \
&emsp;&emsp;9.1.7 Query Complexity Analysis in Bits 103 \
&emsp;9.2 Practical Security against Known Attacks 110 \
&emsp;&emsp;9.2.1 Brute Force the Public Key 110 \
&emsp;&emsp;9.2.2 Brute Force the PRG and Multi-Key Attacks 110 \
&emsp;&emsp;9.2.3 Attack Soundness of the ZK Protocol 111 \
10 Performance Evaluation 112 \
&emsp;10.1 Performance Analysis 112 \
&emsp;10.2 Detailed Configuration of Implementation Platforms 113 \
&emsp;10.3 Acceleration Techniques 114 \
&emsp;&emsp;10.3.1 Acceleration Techniques of PRGs 114 \
&emsp;&emsp;10.3.2 Acceleration Techniques of Field Operations 116 \
&emsp;10.4 Performance Test Results 117 \
11 Feature Statements 121 \
&emsp;11.1 Features Required by ICCS 121 \
&emsp;11.2 Additional Advantages 122 \
&emsp;11.3 Limitations 122

<!-- PDF page 4 -->

## 1 Introduction

This document describes and specifies Chinith<sup>1</sup>, including SM4th, uBlockith and Vistrutith, a family of signature schemes based on block ciphers and zero-knowledge proofs (ZKPs) [1] following the “in-the-head” paradigm, targeting 128-bit, 256-bit, and 512-bit classical security, respectively. These schemes are designed to achieve post-quantum security using only information-theoretic and symmetric-key cryptographic primitives. Their security is bound to the security of the Chinese national standard SM3 hash function [2] and the underlying block ciphers. In particular, the block ciphers employed in Chinith include the 128-bit-block Chinese national standard SM4 [3], as well as the 256-bit-block uBlock [4] and Ballet [5], which are solely designed by Chinese researchers and were the only two first-prize winners in the block-cipher category of the Chinese Cryptographic Algorithm Design Competition<sup>2</sup>. For 512-bit-block algorithms, since no suitable Chinese-designed block ciphers were available at the moment, we therefore selected Vistrutah [6], and will switch to a Chinese-designed 512-bit block cipher if one becomes available in the future.

Let \(E_{\boldsymbol{k}}(\boldsymbol{x})\) be a one-way function (OWF) with input binary vector \(\boldsymbol{x}\) and secret input \(\boldsymbol{k}\). In our case, it can be the encryption algorithm of a block cipher with key \(\boldsymbol{k}\) and plaintext \(\boldsymbol{x}\). A signature is generated by a ZKP, in which the signer acts as the prover and proves to the receiver (*i.e.*, verifier) that it knows \(\boldsymbol{k}\) such that \(E_{\boldsymbol{k}}(\boldsymbol{x}) = \boldsymbol{y}\) for public \(\boldsymbol{x}, \boldsymbol{y}\) and \(E(\cdot)\). Such a ZKP is typically originally a public-coin interactive argument and can be converted into non-interactive via the Fiat-Shamir transformation [7], where the public-coin challenges are generated by hashing each-round transcripts with the hashes modeled as random oracles. Here, the public key is \((\boldsymbol{x}, \boldsymbol{y})\), the secret key is \((\boldsymbol{x}, \boldsymbol{k})\), and the signature is the ZKP proof with the message embedded in the first-round transcript. Technically, the ZKPs are built based on the *Vector Oblivious Linear Evaluation in the Head* (VOLEitH) [8, 9] framework, and specifically, a variant of the QuickSilver protocol [10].

For security, our signature schemes achieve the standard property of existential unforgeability against chosen-message attacks (EUF-CMA). Further, two security proofs are presented, with one in the random oracle model (ROM) and the other in the quantum-accessible random oracle model (QROM). Importantly, the bound of the proof in QROM remains close to that in ROM, apart from the expected losses from quantum search and collision-finding.

**Related works and comparisons.** Our signature schemes are similar to other post-quantum signature schemes via the “in-the-Head” techniques. The original work is PICNIC [11], which is constructed from MPC-in-the-Head (MPCith) [12] and using LowMC as OWF [13]. The MPCith framework is later improved by the threshold-computation-in-the-head (TCitH) [14] framework. Subsequent works combine the MPCith/TCitH framework with various OWFs to build signatures with different trade-offs, such as Banquet [15] from AES, Mirath [16] from the Min-Rank problem, MQOM [17] from the multivariate quadratic problem, PERK [18] from the permuted kernel problem, and RYDE [19] or SDitH [20] from syndrome decoding. Recently, VOLEitH [9] is proposed, which can lead to smaller signatures sizes due to the more efficient repetition method to achieve target soundness, such as FAEST [21] from AES and ReSolveD [22] from syndrome decoding.

There also exist other post-quantum signatures based on different assumptions and techniques, such as lattice-based Dilithium [23], Falcon [24], and HAWK [25], code-based CROSS [26] and LESS [27], multivariate-based MAYO [28], isogeny-based SQIsign [29], and solely hash-based SPHINCS<sup>+</sup> [30]. Our signatures achieve different trade-offs in security and performance.

Compared to them, our most promising feature is that the security of our signature schemes relies solely on symmetric ciphers and does not depend on any number-theoretic or structured hardness assumptions. Among the related works, FAEST and SPHINCS<sup>+</sup> also achieve this property. However, this advantage comes at the cost that our scheme (as well as FAEST and SPHINCS<sup>+</sup>) is expected to have worse performance than those schemes based on structured hardness assumptions. Nevertheless, our schemes feature smaller signature sizes, faster signing time and comparable verification time compared with the standardized SLH-DSA version of SPHINCS<sup>+</sup>.

<sup>1</sup> CHINese block ciphers In The Head

<sup>2</sup> https://www.cacrnet.org.cn/site/content/854.html

<!-- PDF page 5 -->

**Outline of this document.** In Section 2, we present an overview of the algorithms, which illustrates the main ideas of the design. Section 3 gives the rationales for the design, including assumptions and hard problems, parameters, and their criteria.

Section 4 introduces the cryptographic primitives used our schemes, including block ciphers, PRGs, and universal hashes. Section 5 specifies several general building blocks of all signature schemes, including VOLE commitments and zero-knowledge operations over VOLE commitments.

Section 6, Section 7, and Section 8 propose the concrete construction of SM4th, uBlockith, and Vistrutith, respectively.

Section 9 analyzes the security of our schemes, including theoretical security, concrete security, and practical security against known attacks. Section 10 provides the performance evaluation, including signature-size analysis, implementation platforms, intersection-set acceleration techniques, and performance results. Finally, in Section 11, we summarize the features of our schemes.

## 2 Algorithm Description: An Overview

This section provides a high-level overview of the proposed signature schemes. Let \(E\) be a public block-cipher-based OWF. In the standard OWF, the public key is defined as \(\mathsf{pk} = (\boldsymbol{x}, \boldsymbol{y})\) with \(\boldsymbol{y} = E_{\boldsymbol{k}}(\boldsymbol{x})\), where \(\boldsymbol{x}\) is public and \(\boldsymbol{k}\) is secret. In the Even–Mansour OWF, the public key is again \(\mathsf{pk} = (\boldsymbol{x}, \boldsymbol{y})\) with \(\boldsymbol{y} = E_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\), where \(\boldsymbol{x}\) is the public block-cipher key and \(\boldsymbol{k}\) is the secret input block. In the concrete algorithms below, the secret key is encoded as \(\mathsf{sk} = (\boldsymbol{x}, \boldsymbol{k})\), so the second component is always the secret witness/key component. A signature is generated via ZKP, where the signer acts as the prover and proves to the receiver (or verifier) that it knows \(\boldsymbol{k}\) satisfying the corresponding OWF relation for public \(\boldsymbol{x}\), \(\boldsymbol{y}\), and \(E(\cdot)\).

The proposed signatures use a variant of QuickSilver [10] as the underlying ZKP. Such ZKPs assume a preprocessing phase to generate a sub-field VOLE correlation, which, saying of length \(\ell\), is defined by a random bit vector \(\boldsymbol{u} \in \mathbb{F}_2^{\ell}\), a random field-element vector \(\boldsymbol{v} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{\ell}\), a random global key \(\Delta \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), and local keys \(\boldsymbol{q} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{\ell}\) such that for \(i \in [\ell]\),

\[
q_i = u_i \cdot \Delta + v_i . \tag{1}
\]

The values \(u_i\) and \(v_i\) should be known only to the prover, while \(\Delta\) should be picked by the verifier, and \(q_i\) should be given to the verifier. In our signature schemes, such VOLE correlations are produced by the VOLEitH technique [9], where the prover generates \(u_i, v_i\) and commits to them using a VOLE commitment. After receiving these commitments, the verifier picks and returns a random \(\Delta\). Then, the prover opens the commitment such that the verifier learns the \(q_i\) values satisfying Equation (1) without anything extra.

VOLE correlations in Equation (1) can be alternatively seen as the prover committing a bit \(u_i\) with commitment \(q_i\) and openings \(u_i\) and \(v_i\). This commitment scheme is (perfectly) hiding due to the mask \(v_i\), and is (computationally) binding because opening to a different \(u_i'\) means the prover knows \(\Delta = (v_i - q_i + u_i' \Delta)/(u_i' - u_i)\), which happens with a probability of \(2^{-\lambda}\). The commitment scheme has linear homomorphism such that if \(q_i\) and \(q_j\) are commitments to \(u_i\) and \(u_j\), respectively, then \(q_i + q_j\) is exactly the commitment to \(u_i + u_j\). Further, \(q_i \cdot q_j = u_i u_j \cdot \Delta^2 + (u_i v_j + u_j v_i)\Delta + v_i v_j\) can be seen as a degree-2 commitment to \(u_i \cdot u_j\) such that the degree-2 term stores the secret and the degree-1 or degree-0 term is used for masking.

This section is outlined as follows. Section 2.2 describes how to generate and open VOLE commitments. Section 2.3 introduces the interactive zero-knowledge proof phase given VOLE correlations. In Section 2.4, we show how VOLE commitments and ZKP are combined into an non-interactive zero-knowledge argument.

### 2.1 Notations

Let \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) denote a finite field with \(2^{\lambda_{\mathbb{F}}}\) elements, where \(\lambda_{\mathbb{F}}\) is an integer. Let \(f(x) \in \mathbb{F}[x]\) denote a polynomial over \(\mathbb{F}\) in the variable \(x\). We construct \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) explicitly as \(\mathbb{F}_2[z]/f(z)\), where \(f(z) \in \mathbb{F}_2[z]\) is an irreducible polynomial of degree \(\lambda_{\mathbb{F}}\). We sometimes also use \(\mathrm{GF}(2^{\lambda_{\mathbb{F}}})\), *i.e.*, *Galois Field*, to represent such finite fields alternatively with an implicit irreducible polynomial.

<!-- PDF page 6 -->

Normal lowercase letters such as \(a\) mean integers or field elements, according to the context. Bold lowercase letters such as \(\boldsymbol{a} = (a_0, \ldots, a_{n-1}) \in \mathbb{F}^n\) denote vectors of length \(n\). Bold uppercase letters like \(\boldsymbol{A}\) denote matrices. Normal lowercase letters may represent integers or vectors, especially constant ones. For vector \(\boldsymbol{a}\), \(a[i]\) or \(a_i\) means its \(i\)-th entry, and \(\boldsymbol{a}[i \mathinner{..} j]\) means the sub-vector constructed from \(a[i]\) to \(a[j]\). We use \(\boldsymbol{a} \in (\mathbb{F}^m)^n\) to represent that \(\boldsymbol{a}\) is split into \(m\) sub-vectors each of length \(n\), *i.e.*, \(\boldsymbol{a} = (\boldsymbol{a}_0, \ldots, \boldsymbol{a}_m)\). Let \(\boldsymbol{a}[i]\) to denote the \(i\)-th sub-vector \(\boldsymbol{a}_i\).

We use \(\cdot\) to represent multiplications between field elements or scalar multiplications between field elements and vectors. We use \(\log a\) to denote the base-2 logarithm of an integer \(a\). The set \(\{1, \ldots, n\}\) is denoted by \([n]\) for integer \(n\). We use \([m, n]\) and \([m, n)\) to represent the sets \(\{m, m+1, \ldots, n\}\) and \(\{m, m+1, \ldots, n-1\}\) for non-negative integers \(m < n\), respectively. The symbol \(\oplus\) represents the bitwise exclusive-OR (XOR) operation over vectors. Additionally, \(\boldsymbol{v} \lll i\) denotes the circular left shift of a binary vector \(\boldsymbol{v}\) by \(i\) positions; \(\boldsymbol{v}(\lll i)_{32}\) means that \(\boldsymbol{c}\) is partitioned into 32-bit blocks, and each 32-bit block is circularly left-shifted by 8 positions independently.

### 2.2 Generating VOLE Correlations from VOLE Commitments

**Generating VOLE correlations from all-but-one vector commitments.** We describe how to produce a VOLE correlation of length \(\ell\) over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) via a all-but-one vector commitment, where the prover commits to \(N\) seeds via a single hash commitment, and can later open \(N-1\) seeds with a communication complexity of \(O(\log N)\) and a concrete communication of \((\log N + 2) \cdot \lambda_{\mathbb{F}}\) bits. This all-but-one vector commitment is built from the Goldreich-Goldwasser-Micali (GGM) [31] tree technique, which builds a complete binary tree with \(N = 2^{\lambda_{\mathbb{F}}}\) leaves, where, starting from the root node with a random \(N_{\mathsf{block}}\)-bit seed, the two children of any node are defined by evaluating the parent seed with a length-doubling PRG that outputs two new seeds. Each random bits of these \(N\) leaves are used as the randomness in a BAVC.LeafCommit algorithm, to derive a new seed \(\mathsf{sd}\) and a leaf commitment \(\mathsf{com}\). The seed \(\mathsf{sd}\) is then expanded into \(\ell\) bits via another PRG, contributing to both \(\boldsymbol{u}\) and \(\boldsymbol{v}\) in Equation (1). More concretely, suppose the \(N\) committed seeds \(\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1}\) are expanded to \(N\) bit strings \(\boldsymbol{r}_0, \ldots, \boldsymbol{r}_{N-1} \in \{0,1\}^{\ell}\). Then, \(\boldsymbol{u}\) and \(\boldsymbol{v}\) are defined as

\[
\boldsymbol{u} = \sum_{i \in [0,N)} \boldsymbol{r}_i, \quad \boldsymbol{v} = \sum_{i \in [0,N)} i \cdot \boldsymbol{r}_i, \tag{2}
\]

where the multiplication is over the field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\).

Consider a verifier who learns seeds \(\mathsf{sd}_i\) for all \(i \neq j^*\) for some index \(j^* \in [0, N)\). Note that as \(N = 2^{\lambda_{\mathbb{F}}}\), \(j^*\) can be uniquely mapped into a field element \(\Delta \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Then, the verifier can compute

\[
\boldsymbol{q} = \sum_{i \in [0,N)} (j^* - i) \cdot \boldsymbol{r}_i = j^* \cdot \sum_{i \in [0,N)} \boldsymbol{r}_i - \sum_{i \in [0,N)} i \cdot \boldsymbol{r}_i = j^* \cdot \boldsymbol{u} - \boldsymbol{v} . \tag{3}
\]

Note that the field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) has 2-linearity, so Equation (3) is consistent with Equation (1).

**Generating \(\tau\) small VOLE correlations from batch all-but-one vector commitments.** There exists one efficiency problem of the “one-tree” approach above: directly generating VOLE correlations over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) requires \(O(2^{\lambda_{\mathbb{F}}})\) calls of PRG, which is exponential and unacceptable. To solve this problem, VOLEitH first generates multiple VOLE instances over smaller finite fields and then combines them into ones over the target large field. Specifically, VOLEith creates \(\tau_0\) VOLE instances over field \(\mathbb{F}_{2^{k_0}}\) and \(\tau_1\) VOLE instances over field \(\mathbb{F}_{2^{k_1}}\). If the prover commits the *same* \(\boldsymbol{u}\) in each instance, and \(\tau_0 k_0 + \tau_1 k_1 = \lambda_{\mathbb{F}} - w_{\mathsf{grind}}\), then these smaller VOLE instances can be concatenated to a large VOLE correlation in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). More details can be found in this section later.

The vector commitment above can be directly constructed by independent \(\tau = \tau_0 + \tau_1\) GGM trees, but the concrete communication would be increased to \(\tau \cdot (\log N + n_{\mathsf{leafcom}}) \cdot N_{\mathsf{block}}\) bits, where \(n_{\mathsf{leafcom}} N_{\mathsf{block}}\) is the length of a leaf commitment. We use the batch all-but-one vector commitment (BAVC) technique [32] to optimize the communication. Specifically, the prover interleaves multiple vector commitments such that the \(i\)-th leaves of multiple trees become neighbors instead of the original neighbored \(i\)-th and \((i+1)\)-th leaves of a single tree. When opening all-but-\(\tau\) leaves, the concrete communication depends on how much the \(\tau\) active paths in the interleaved GGM

<!-- PDF page 7 -->

tree overlap. In the best case, when the \(\tau\) unopened leaves form an aligned subtree of size \(\tau\), the number of revealed internal seeds is \(\log(L/\tau)\). For equal-length vectors, where \(L = \tau N\), this becomes \(\log N\), and hence the total communication is \((\log N + \tau n_{\mathsf{leafcom}}) \cdot N_{\mathsf{block}}\) bits. If the \(\tau\) unopened leaves do not align perfectly into such a subtree, the opening size would be larger. In the worst case, the \(\tau\) active paths in the interleaved GGM tree have little overlap, so the one-tree BAVC opening provides essentially no asymptotic improvement over using \(\tau\) independent trees, with a total communication \((\tau \log N + \tau n_{\mathsf{leafcom}}) \cdot N_{\mathsf{block}}\) bits. In our setting, the \(\tau\) unopened leaves are determined by the verifier’s challenge, and therefore the actual BAVC opening size is a random variable depending on the overlap pattern of the corresponding active paths in the interleaved tree.

To control the concrete communication, VOLEith introduces a threshold parameter \(T_{\mathsf{open}}\), which upper-bounds the number of internal seeds that may be revealed in a valid opening. Concretely, after deriving a challenge, the prover computes the associated set of unopened leaves and the resulting opening size. If this size is at most \(T_{\mathsf{open}}\), the prover proceeds normally; otherwise, the challenge is discarded and a fresh one is derived. Based on the Fiat-Shamir transformation, this retry step can be implemented non-interactively by appending a counter to the transcript and re-hashing until a challenge satisfying the threshold is obtained. This rejection sampling technique reduces the signature size and does not affect the security [32].

**From \(\tau\) small VOLEs to a large VOLE.** Without loss of generality, suppose the parties hold \(\tau\) independent small-field VOLE correlations \(\{(\boldsymbol{q}_i, \Delta_i, \boldsymbol{u}_i, \boldsymbol{v}_i)\}_{i \in [\tau]}\), where \(\boldsymbol{u}_i \in \mathbb{F}_2^{\ell}\), \(\boldsymbol{v}_i \in \mathbb{F}_{2^k}^{\ell}\), and \(\boldsymbol{q}_i = \boldsymbol{u}_i \cdot \Delta_i + \boldsymbol{v}_i\). For convenience, we represent each \(\boldsymbol{v}_i\) as a binary matrix \(\boldsymbol{V}_i \in \{0,1\}^{\ell \times k}\) instead of a vector over \(\mathbb{F}_{2^k}\), where the \(j\)-th row is the bit decomposition of the \(j\)-th element of \(\boldsymbol{v}_i\).

Let the bit decomposition of \(\Delta_i \in \mathbb{F}_{2^k}\) be \((\delta_0^{(i)}, \ldots, \delta_{k-1}^{(i)}) \in \{0,1\}^k\). Then the verifier’s output can be written as an \(\ell \times k\) binary matrix \(\boldsymbol{Q}_i = (\boldsymbol{u}_i \cdot \delta_0^{(i)} \parallel \cdots \parallel \boldsymbol{u}_i \cdot \delta_{k-1}^{(i)}) + \boldsymbol{V}_i\), where \(\parallel\) denotes the horizontal concatenation of column vectors.

To concatenate these \(\tau\) small VOLEs into a single VOLE over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) with \(\lambda = \tau k\), it is necessary that all correlations use the same binary vector \(\boldsymbol{u}\). Let us choose \(\boldsymbol{u} = \boldsymbol{u}_0\). For each \(i \in [\tau - 1]\), the prover sends the correction value \(\boldsymbol{c}_i = \boldsymbol{u}_i - \boldsymbol{u}_0\). Using \(\boldsymbol{c}_i\), the verifier can adjust its local view by computing \(\boldsymbol{u}_0 = \boldsymbol{u}_i - \boldsymbol{c}_i\) so that the \(i\)-th VOLE is now interpreted with respect to the common vector \(\boldsymbol{u} = \boldsymbol{u}_0\). Denote the corrected instances by \(\{(\boldsymbol{u}, \boldsymbol{V}_i, \boldsymbol{Q}_i, \Delta_i)\}_{i \in [\tau]}\).

The prover and verifier then form the concatenated matrices \(\boldsymbol{V} = (\boldsymbol{V}_0 \parallel \cdots \parallel \boldsymbol{V}_{\tau-1}) \in \{0,1\}^{(\ell \times k) \parallel (\ell \times k) \cdots \parallel (\ell \times k)}\), and \(\boldsymbol{Q} = (\boldsymbol{Q}_0 \parallel \cdots \parallel \boldsymbol{Q}_{\tau-1}) \in \{0,1\}^{(\ell \times k) \parallel (\ell \times k) \cdots \parallel (\ell \times k)}\), or equivalently, \(\boldsymbol{V}, \boldsymbol{Q} \in \{0,1\}^{\ell \times \tau k}\) and hence \(\boldsymbol{V}, \boldsymbol{Q} \in \{0,1\}^{\ell \times \lambda}\). They also concatenate the bit decompositions of the \(\Delta_i\)’s to define \(\Delta = (\delta_0^{(0)}, \ldots, \delta_{k-1}^{(0)}, \delta_0^{(1)}, \ldots, \delta_{k-1}^{(1)}, \ldots, \delta_0^{(\tau-1)}, \ldots, \delta_{k-1}^{(\tau-1)}) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Viewing the \(j\)-th row of \(\boldsymbol{V}\) and \(\boldsymbol{Q}\) as an element of \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), we obtain a single large-field VOLE correlation \(\boldsymbol{Q}[j] = \boldsymbol{V}[j] + \boldsymbol{u}[j] \cdot \Delta\) for \(j \in [\ell]\). Thus, \(\tau\) VOLE instances over \(\mathbb{F}_{2^k}\) are combined into one VOLE instance over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\).

**VOLE consistency check.** A malicious prover may send inconsistent correlation value \(\boldsymbol{c}_i\). To guarantee the consistency, the prover must additionally prove that the same \(\boldsymbol{u}\) is used across all instances. This is done using the VOLE consistency check from [21, 33], where the verifier challenges the prover to open a random linear universal hash function applied to \(\boldsymbol{u}\) and \(\boldsymbol{V}\). To this end, let \(\boldsymbol{H}\) be the linear hash matrix related to the verifier’s challenge. Then, the prover sends \(\tilde{\boldsymbol{u}} = \boldsymbol{H}\boldsymbol{u}\) to the verifier. As the verifier knows \(\boldsymbol{Q}\) and \(\Delta\), after receiving \(\tilde{\boldsymbol{u}}\), it can compute \(\tilde{\boldsymbol{Q}} = \boldsymbol{H}\boldsymbol{Q}\) and \(\tilde{\boldsymbol{V}} = \tilde{\boldsymbol{Q}} - \Delta \cdot \tilde{\boldsymbol{u}}\), and finally checks if \(\tilde{\boldsymbol{Q}}[j] = \tilde{\boldsymbol{u}}[j] \cdot \Delta + \tilde{\boldsymbol{V}}[j]\) for \(j \in [\ell]\).

**Padding the extended witness due to VOLE consistency check.** The above description assumes \(\boldsymbol{u}\) is of length \(\ell\) bits, which is the same as the extended witness for the OWF. To achieve zero knowledge, the extended witness would be increased by a masked sub-witness of length \((\lambda_{\mathbb{F}} + B)\) bits, as the VOLE consistency check reveals a \((\lambda_{\mathbb{F}} + B)\)-bit linear combination of \(\boldsymbol{u}\) to the verifier.

### 2.3 Zero-Knowledge Proof Phase

After generating the VOLE correlations, the prover (or signer) and verifier (or receiver) would invoke the interactive ZKP phase based on QuickSilver [10] to prove the knowledge of secret key consistent with the public key. Below, we assume that the prover and verifier hold random VOLE

<!-- PDF page 8 -->

correlations \(\{(q_i, \Delta, u_i, v_i)\}_{i \in [\ell]}\) such that \(q_i, v_i, \Delta \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), \(u \in \mathbb{F}_2\), and \(q_i = u_i \cdot \Delta + v_i\). The proof phase proceeds in three main stages.

**Witness extension.** The prover takes the secret key \(\mathsf{sk} = (\boldsymbol{x}, \boldsymbol{k})\) as inputs, and executes the block cipher key expansion and encryption routines to compute \(\boldsymbol{y} = E_{\boldsymbol{k}}(\boldsymbol{x})\). Specified bits related to the S-box inputs and outputs are extracted during the execution, and are then recorded as the extended witness \(\boldsymbol{w} \in \{0,1\}^{\ell}\). After extracting \(\boldsymbol{w}\), the prover commits to it by sending \(\boldsymbol{d} = \boldsymbol{u} + \boldsymbol{w}\) to the verifier. This allows the verifier to update the VOLE commitments to \(\boldsymbol{w}\), *i.e.*, \(q_i' = q_i + d_i \cdot \Delta = w_i \cdot \Delta + v_i\) for all \(i \in [\ell]\).

**Evaluating constraints.** Next, the parties evaluate all constraints over the committed extended witness. Suppose there are \(C\) constraints determined by functions \(f_1, \ldots, f_C\), where each function can be represented as a degree-\(d\) circuit. Then, the goal of the ZKP is showing that for all \(i \in [\ell]\), \(f_i(\boldsymbol{w}) = 0\). The circuit evaluation follows a gate-by-gate manner. As the circuit is public and the VOLE commitments have linear homomorphism, the prover and verifier can evaluate constraitns for addition gates freely. For multiplication gates, the prover sees its \((w_i, v_i)\) as the coefficients of a secret degree-1 polynomial \(\rho_i(X) = w_i X + v_i\). Then, multiplying two VOLE commitments for \(w_i, w_j\) is done by multiplying the polynomials \(\rho_i(X)\rho_j(X)\), obtaining a degree-2 secret polynomial. Meanwhile, the verifier can multiply its VOLE values \(q_i\) and \(q_j\) by computing \(q_i \cdot q_j = \rho_i(\Delta) \cdot \rho_j(\Delta)\). As the polynomial degree increases, the prover needs to additionally send terms \(w_i v_j + w_j v_i\) and \(v_i v_j\) to the verifier for the consistency check. The above procedure can be generalized for any low-degree polynomials, as long as the secrets are aligned (by increasing degrees if necessary) in the highest coefficient. The highest degree among \(f_i(\boldsymbol{X})\) is a parameter in our schemes.

**Proving constraints.** After evaluating all constraints gate-by-gate over the VOLE-committed extended witness, the prover must convince the verifier that every constraint output equals zero, without leaking any information about the witness itself. Recall that each constraint (supposing degree-2), when evaluated over VOLE commitments, yields a secret polynomial of the form \(\rho(X) = a_0 + a_1 X + z X^2\), where the leading coefficient \(z\) vanishes if and only if the constraint is satisfied. The prover holds the plaintext coefficient vectors \((a_0, a_1)\), while the verifier holds \(\rho(\Delta)\).

To batch all \(C\) constraints \(\{(a_0^{(i)}, a_1^{(i)}), \rho_i(\Delta)\}\) into a single one, the verifier picks a random challenge \(\mathsf{chall}\). The prover then invokes another linear universal hash (called as \(\mathsf{ZKHash}\)) with \(\mathsf{chall}\) as a public seed to compress each coefficient vector into a single field element: intuitively, \(\mathsf{ZKHash}\) evaluates a degree-\(\ell\) polynomial over the entries of \(\{(a_0^{(i)}, a_1^{(i)})\}_{i \in [\ell]}\) at a random point derived from \(\mathsf{chall}\), producing 2 compact hash outputs \(\tilde{a}_0, \tilde{a}_1 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). The verifier applies \(\mathsf{ZKHash}\) to obtain a corresponding value \(\tilde{q} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). By the linearity of both \(\mathsf{ZKHash}\) and the underlying VOLE structure, it holds that \(\tilde{q} = \tilde{a}_0 + \tilde{a}_1 \cdot \Delta\) if and only if every constraint output vanishes (*i.e.*, \(z = 0\)). The verifier accepts if \(\tilde{q} - \tilde{a}_1 \cdot \Delta\) matches the prover-supplied \(\tilde{a}_0\). This proving phase can be naturally generalized into the high-degree case such that for degree-\(d\) constraints, the prover computes \(\tilde{a}_0, \ldots, \tilde{a}_{d-1}\) from \(\{(a_0^{(i)}, a_1^{(i)}, \ldots, a_{d-1}^{(i)})\}_{i \in [\ell]}\) and sends \(\tilde{a}_1, \ldots, \tilde{a}_{d-1}\) to the verifier, and the verifier checks if \(\tilde{q} - \tilde{a}_{d-1} \cdot \Delta^{d-1} \cdots - \tilde{a}_1 \cdot \Delta\) matches the prover-supplied \(\tilde{a}_0\).

**Padding the extended witness due to \(\mathsf{ZKHash}\).** Like the VOLE consistency check, to achieve zero knowledge, the extended witness would be increased by a masked sub-witness of length \((d-1) \cdot \lambda_{\mathbb{F}}\) bits, as the \(\mathsf{ZKHash}\) reveals a \((d-1) \cdot \lambda_{\mathbb{F}}\)-bit linear combination of \(\{(a_0^{(i)}, a_1^{(i)}, \ldots, a_{d-1}^{(i)})\}_{i \in [\ell]}\).

### 2.4 Putting Things Together

In our construction, VOLE commitments and the QuickSilver-style ZKP are combined into a 3-challenge interactive argument. At a high level, the protocol consists of the following stages.

First, the prover and verifier generate VOLE-based commitments and correction values. The verifier then sends the first challenge \(\mathsf{chall}_1\), which is used to derive the VOLE consistency check. After receiving \(\mathsf{chall}_1\), the prover answers this check and, at the same time, commits to the extended witness derived from the secret key and the OWF evaluation. Next, the verifier sends a second challenge \(\mathsf{chall}_2\). Using this challenge, the prover evaluates the OWF constraints over the VOLE-committed witness and generates the proof for the OWF ZKP phase.

<!-- PDF page 9 -->

Finally, the verifier sends the third challenge \(\mathsf{chall}_3\), *i.e.*, \(\Delta\), which determines which parts of the VOLE commitment must be opened. The prover returns the requested VOLE opening information, and the verifier checks both the VOLE consistency and the correctness of the compressed constraint proof. If all checks pass, the verifier accepts.

To obtain a non-interactive signature scheme, we apply the Fiat–Shamir transformation in the random oracle model. Instead of receiving challenges from the verifier, the signer derives them by hashing the transcript incrementally. More precisely, letting \(\mu\) be the hash of the signature message and the public key, the challenges are defined as \(\mathsf{chall}_i = H(\mathsf{chall}_{i-1} \parallel \mathsf{msg}_i)\), where \(\mathsf{msg}_i\) denotes the prover’s \(i\)-th message and \(\mathsf{chall}_0 \leftarrow \mu\).

A straightforward Fiat–Shamir transcript would include all prover messages. However, some parts of the early messages can be reconstructed from the final challenge \(\mathsf{chall}_3\) together with the VOLE opening. Therefore, the signature can be represented more compactly by keeping only the information that is not reconstructible, while still allowing the verifier to recompute the full transcript, reconstruct all challenges, and verify that the resulting transcript is consistent.

## 3 Design Rationale

This section describes the parameters for our signature schemes, including the main parameter \(\mathsf{param}\), the OWF parameter \(\mathsf{param}_{\mathsf{OWF}}\), and the VOLE parameter \(\mathsf{param}_{\mathsf{VOLE}}\).

### 3.1 Mathematical Hard Problems and Hardness Assumptions

**Mathematical hard problems.** Our signature schemes do not rely on any number-theoretic or structured hardness assumptions. We only assume the security of block ciphers as PRGs and OWFs, as well as hash functions as PRFs and random oracles.

**Hardness assumptions.** We make the following hardness assumptions in the proposed signatures.

First, we rely on the PRP and key-recovery security of the underlying block ciphers in both the classical and quantum models, with the latter one estimated according to [34, 35]. We also assume that block ciphers and the Even-Mansour constructions [36] of block ciphers have one-wayness properties, which have been implied in previous works [37, 38].

Second, we rely on the security of PRG-based leaf commitments in the VOLE commitments, which assume the collision-resistance of \(2\lambda\)-bit outputs of block ciphers for the security paramter \(\lambda\). This leaf commitment is adapted from FAEST-EM variants for better performance, which can be changed as standard hash functions or the universal-hash-based leaf commitment in non-EM variants of FAEST [21].

Finally, to make the ZKP non-interactive, we rely on the ROM and QROM. Although idealized models, they are widely used in cryptography, including the NIST selected standardized post-quantum signature schemes ML-DSA, Falcon [24], and SLH-DSA [30].

### 3.2 Parameters and Criterion for Parameter Selection

This section introduces the parameters used in our signature schemes and the criterion for parameter selection. There are four sets of parameters, the main parameter \(\mathsf{param}\), the OWF parameter \(\mathsf{param}_{\mathsf{OWF}}\), the VOLE parameter \(\mathsf{param}_{\mathsf{VOLE}}\), and other parameters \(\mathsf{param}_{\mathsf{other}}\) including hashes and IVs. The first three sets of parameters are determined by the main parameter \(\mathsf{param}\).

**Main parameter.** The main parameter \(\mathsf{param}\), which determines \(\mathsf{param}_{\mathsf{OWF}}\) and \(\mathsf{param}_{\mathsf{VOLE}}\), is

\[
\mathsf{param} = (\lambda, \lambda_{\mathsf{Q}}, \lambda_{\mathbb{F}}, \tau, w_{\mathsf{grind}}, T_{\mathsf{open}}, d, B, \mathrm{OWF}, \ell, \lambda_{\mathsf{iv}}, N_{\mathsf{block}}) .
\]

The meanings of these parameters are given below with a further description below.

- \(\lambda\), security parameter targeting for a specified classical security, as required by ICCS.
- \(\lambda_{\mathsf{Q}}\), security parameter targeting for a specified quantum security, as required by ICCS.

<!-- PDF page 10 -->

- \(\lambda_{\mathbb{F}}\), the logarithm of the field size. This is determined by \(\lambda\) and \(\lambda_{\mathsf{Q}}\) and the round-by-round soundness of signature schemes.
- \(\tau\), the total number of sub-GGM trees in the BAVC technique, as introduced in Section 2.2.
- \(w_{\mathsf{grind}}\). Grinding (a lightweight proof-of-work), a technique practically applied in ZKPs and blockchain, is used to make the Fiat–Shamir challenge grinding expensive for a malicious prover. After committing, the prover must find a nonce such that hashing it with the transcript state yields an output with a number of \(w_{\mathsf{grind}}\) leading zeros before deriving Fiat–Shamir randomness. Any change to commitments forces repeating this work, while the verifier checks the nonce with a single hash. A grinding parameter \(w_{\mathsf{grind}}\) is estimated to provide \(w_{\mathsf{grind}}\)-bit security.
- \(T_{\mathsf{open}}\), the upper bound of the number of revealed seeds in the opening of BAVC, as introduced in Section 2.2.
- \(d\), the highest degree of polynomial constraints in the ZKP for OWFs. This is determined by the proving method for OWFs, and we choose the method with the optimized signature size.
- \(B\), used for extra length padding for the VOLE consistency check. This is fixed as 16 to meet the target security,
- OWF. The OWF is either \(y = E_k(x)\) (the standard variant) or \(y = E_x(k) \oplus k\) (the EM variant), where \(E\) is the encryption function of a specified block cipher. \((x, y)\) are the public key, and the concrete secret-key encoding is \((x, k)\) so that the second component is the secret witness/key component. The signer proves that it knows the witness \(k\) such that \(y = E_k(x)\) or \(y = E_x(k) \oplus k\) holds for public inputs \((x, y, E)\) via a ZKP.
- \(\ell\), the extended witness length for the underlying ZKP, which is determined by the OWF and the proving method.
- \(\lambda_{\mathsf{iv}}\), the length of initialization vectors (IVs), which is no more than the block size of PRGs.
- \(N_{\mathsf{block}}\), the block size used in PRGs.

Table 1 lists the concrete values of the main parameters \(\mathsf{param}\), and the computed sizes of public key, secret key and signature for all proposed variants of SM4th, uBlockith, and Vistrutith. Specifically, the key words of variants and their meanings are as follows.

- SM4th, uBlockith, or Vistrutith: the block cipher used as the OWF in the scheme.
- “EM” or no “EM”: whether the scheme adopts the EM or non-EM construction as the OWF.
- “s” or “f”: whether the variant focuses on *s*maller signatures or *f*aster running times.
- “128”, “256”, or “512”: the targeted classical security level, in bits.
- “lo” or “ti”: whether the variant targets the loose or tight security requirements.

Below we give necessary explanations.

*Choice of loose and tight variants with different fields, \(\lambda_{\mathsf{iv}}\), and PRGs.* For SM4th with 128-bit classical security, we give two sets of schemes, loose (-lo) variants and tight (-ti) variants, with different \(\lambda_{\mathsf{iv}}\), PRGs, and finite fields. The tight variants achieve the bit-security requirements of ICCS strictly from the theoretical perspective. Meanwhile, the loose variants aim for the practical security, achieving bit-security requirements of ICCS against the best-known concrete attacks.

SM4th-lo uses SM4 as PRGs with \(\lambda_{\mathsf{iv}} = 128\), and SM4th-ti uses Ballet as PRGs with \(\lambda_{\mathsf{iv}} = 256\), where the size-\(\lambda_{\mathsf{iv}}\) IV contributes to the plaintext of block-cipher-based PRGs. The choices of block ciphers are flexible, *e.g.*, SM4th-ti can use PRGs with block sizes no less than 160 bits. Meanwhile, SM4th-lo uses a 128-bit finite field in contrast to SM4th-ti using a larger 160-bit finite field.

The reason for introducing these two variants is to satisfy the signing-query bound and the quantum concrete security of ICCS, which requires that:

1. The upper bound of signing queries is \(Q_{\mathsf{sig}} = 2^{80}\).
2. Each pair of keys can be used at most \(2^{64}\) times.
3. The concrete security (in bits) in the quantum model corresponding to the classical 128-bit security should be 80 bits.

For SM4-based PRGs with \(\lambda_{\mathsf{iv}} = 128\), IV collisions are bounded by the birthday paradox. Consequently, a single key supports at most roughly \(2^{64}\) signatures before the collision probability becomes non-negligible. To meet the ICCS target of \(Q_{\mathsf{sig}} = 2^{80}\), the *loose variants* retain the native

<!-- PDF page 11 -->

SM4 PRG and interpret the \(2^{80}\) signing queries in a multi-key EUF-CMA setting, for example, with \(2^{16}\) keys each used for at most \(2^{64}\) signatures. The total query budget is therefore distributed across many independently generated keys, satisfying ICCS requirements.

In contrast, the *tight variants* achieve single-key security by setting \(\lambda_{\mathsf{iv}} = 256\) and using Ballet as the PRG. This enables the full \(Q_{\mathsf{sig}} = 2^{80}\) bound to be supported under a single key with negligible IV-collision probability.

Thus, the loose variants preserve the SM4-only PRG design, while the tight variants provide a single-key interpretation of the ICCS signing-query requirement.

For the field size, our theoretical security proof in the QROM contains a term of the form \(Q^2/2^{\lambda_{\mathbb{F}}}\) in the round-by-round soundness error of the ZKP, where \(Q\) denotes the number of random-oracle queries and \(\lambda_{\mathbb{F}}\) is the bit size of the finite field. This term comes from the probability that the adversary guesses a bad value of \(\Delta\) in the VOLE correlation of Equation (1). Therefore, **in the tight variants, we set \(\lambda_{\mathbb{F}} = 160\), so that this proof term remains near the 80-bit quantum-security target for the considered query regime. For the loose variants, we instead use \(\lambda_{\mathbb{F}} = 128\), and** consider the concrete security against best known attacks. Currently, we are not aware of any quantum attack of guessing \(\Delta\) that performs better than the Grover algorithm. A concrete Grover attack against the 128-bit field would have to search over a 128-bit space of possible \(\Delta\) values, which requires about \(2^{64}\) Grover iterations. Moreover, each Grover iteration has to evaluate the corresponding predicate, which in our setting involves an invocation of SM3. Using the same depth-limited cost model as in [34, 39, 40], we estimate the depth-limited cost of this Grover search is approximately \(2^{160}/\mathsf{MAXDEPTH}\) (Details can be found in Section 9.2.3). For the concrete value \(\mathsf{MAXDEPTH} = 2^{56}\) used in our evaluation, the resulting attack cost is approximately \(2^{104}\), which satisfies the requirements of 80-bit quantum security. We therefore use \(\lambda_{\mathbb{F}} = 128\) for the loose variants to obtain a more efficient scheme, while retaining the 160-bit field in the tight variants if a tighter theoretic QROM bound is desired.

*Choice of \(\tau\), \(w_{\mathsf{grind}}\), and \(T_{\mathsf{open}}\).* These parameters are chosen jointly for the BAVC opening and Fiat–Shamir challenge space. Let \(m = \lambda_{\mathbb{F}} - w_{\mathsf{grind}}\). For a fixed \(\tau\), the implementation splits the \(m\) challenge-index bits almost evenly among the \(\tau\) sub-GGM trees by setting \(k = \lfloor m/\tau \rfloor + 1\), \(\tau_1 = m \bmod \tau\), and \(\tau_0 = \tau - \tau_1\). Thus \(\tau_1\) trees have depth \(k\) and \(\tau_0\) trees have depth \(k - 1\), so that \(\tau_1 k + \tau_0 (k - 1) = m\) and the total challenge-index space is \(\prod_i N_i = 2^{\lambda_{\mathbb{F}} - w_{\mathsf{grind}}}\). The parameter \(w_{\mathsf{grind}}\) gives the grinding cost: the signer searches for a nonce such that the last \(w_{\mathsf{grind}}\) challenge bits are zero, giving an expected cost of about \(2^{w_{\mathsf{grind}}}\) hash trials for any changed transcript, while verification checks the recorded nonce with one hash. Finally, \(T_{\mathsf{open}}\) is selected as the fixed upper bound on the number of sibling seeds included in the BAVC opening. If \(n_h\) denotes the number of nodes in the union of the opened root-to-leaf paths, the implementation accepts only openings satisfying \(n_h - 2\tau + 1 \le T_{\mathsf{open}}\). In summary, smaller \(\tau\) reduces the signature size, while larger \(\tau\) leads to faster running times. Smaller \(T_{\mathsf{open}}\) reduces the signature size, whereas larger \(T_{\mathsf{open}}\) increases the acceptance probability of the grinding loop. All these concrete values are chosen to balance signature size and signing/verifying cost for each parameter set.

Our concrete choices follow the same tuning principle as FAEST: we keep the small-GGM tree depths close to the corresponding FAEST instances, and then choose \(T_{\mathsf{open}}\) so that the expected number of signing attempts remains in the same range. For the 128-bit loose variants, we adapt the parameters from FAEST. For the SM4-based 128-bit tight schemes, after enlarging the proof field to \(\lambda_{\mathbb{F}} = 160\), keeping the original FAEST values \(\tau = 11\) and \(\tau = 16\) would make the BAVC leaf budget much larger. We therefore increase \(\tau\) so that the maximum tree depth is preserved: the small variants use \(\tau = 14\), for which \(\lambda_{\mathbb{F}} - w_{\mathsf{grind}} = 153\) is split into trees of depth at most 11, matching the FAEST-128s depth, while the fast variants use \(\tau = 21\), for which the maximum depth is 8, matching the FAEST-128f depth. We keep \(w_{\mathsf{grind}} = 7\) for SM4th-s and \(w_{\mathsf{grind}} = 8\) for SM4th-f variants. With these choices, we set \(T_{\mathsf{open}} = 131\) for SM4th-d3-128s and \(T_{\mathsf{open}} = 132\) for SM4th-EM-d2-128s, giving an expected signing-retry cost comparable to FAEST-128s. For the fast variants, we set \(T_{\mathsf{open}} = 138\) for SM4th-d3-128f and \(T_{\mathsf{open}} = 140\) for SM4th-EM-d2-128f, giving an expected retry cost comparable to FAEST-128f.

For the uBlock-based 256-bit schemes, we keep the FAEST-256-style BAVC split directly. The small variants use \(\tau = 22\) and \(w_{\mathsf{grind}} = 6\), so we have \(\tau_1 = 8\), \(\tau_0 = 14\), and \(k = 12\), giving trees

<!-- PDF page 12 -->

**Table 1:** Concrete values of the main parameter param, where “s” means a variant with smaller signature sizes but slower running times, and “f” means a variant with faster running times and larger signature sizes

| Scheme | OWF \(E_k(x)\) or \(E_x(k) \oplus k\) | \((\lambda, \lambda_{\mathsf{Q}})\) | \(\lambda_{\mathbb{F}}\) | \(\ell\) | \(\tau\) | \(w_{\mathrm{grind}}\) | \(T_{\mathrm{open}}\) | \(B\) | \(d\) | \(\lambda_{\mathsf{iv}}\) | \(N_{\mathsf{block}}\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SM4th-d3-128s-lo | \(\mathrm{SM4}_k(x)\) | (128, 80) | 128 | 1808 | 11 | 7 | 102 | 16 | 3 | 128 | 128 |
| SM4th-d3-128f-lo | \(\mathrm{SM4}_k(x)\) | (128, 80) | 128 | 1808 | 16 | 8 | 110 | 16 | 3 | 128 | 128 |
| SM4th-EM-d2-128s-lo | \(\mathrm{SM4}_x(k) \oplus k\) | (128, 80) | 128 | 1024 | 11 | 7 | 103 | 16 | 2 | 128 | 128 |
| SM4th-EM-d2-128f-lo | \(\mathrm{SM4}_x(k) \oplus k\) | (128, 80) | 128 | 1024 | 16 | 8 | 112 | 16 | 2 | 128 | 128 |
| SM4th-d3-128s-ti | \(\mathrm{SM4}_k(x)\) | (128, 80) | 160 | 1808 | 14 | 7 | 131 | 16 | 3 | 256 | 256 |
| SM4th-d3-128f-ti | \(\mathrm{SM4}_k(x)\) | (128, 80) | 160 | 1808 | 21 | 8 | 138 | 16 | 3 | 256 | 256 |
| SM4th-EM-d2-128s-ti | \(\mathrm{SM4}_x(k) \oplus k\) | (128, 80) | 160 | 1024 | 14 | 7 | 132 | 16 | 2 | 256 | 256 |
| SM4th-EM-d2-128f-ti | \(\mathrm{SM4}_x(k) \oplus k\) | (128, 80) | 160 | 1024 | 21 | 8 | 140 | 16 | 2 | 256 | 256 |
| uBlockith-d3-256s | \(\mathrm{uBlock}_k(x)\) | (256, 128) | 256 | 4608 | 22 | 6 | 245 | 16 | 3 | 256 | 256 |
| uBlockith-d3-256f | \(\mathrm{uBlock}_k(x)\) | (256, 128) | 256 | 4608 | 32 | 8 | 246 | 16 | 3 | 256 | 256 |
| uBlockith-EM-d3-256s | \(\mathrm{uBlock}_x(k) \oplus k\) | (256, 128) | 256 | 3072 | 22 | 6 | 218 | 16 | 3 | 256 | 256 |
| uBlockith-EM-d3-256f | \(\mathrm{uBlock}_x(k) \oplus k\) | (256, 128) | 256 | 3072 | 32 | 8 | 234 | 16 | 3 | 256 | 256 |
| Vistrutith-d3-512s | \(\mathrm{Vistrutah}_k(x)\) | (512, 256) | 512 | 6912 | 44 | 5 | 480 | 16 | 3 | 256 | 512 |
| Vistrutith-d3-512f | \(\mathrm{Vistrutah}_k(x)\) | (512, 256) | 512 | 6912 | 64 | 8 | 481 | 16 | 3 | 256 | 512 |

of depth at most 12 and leaf budget \(8 \cdot 2^{12} + 14 \cdot 2^{11}\), matching the FAEST-256s depth. The fast variants use \(\tau = 32\) and \(w_{\mathsf{grind}} = 8\), so we have \(\tau_1 = 24\), \(\tau_0 = 8\), and \(k = 8\), giving leaf budget \(24 \cdot 2^8 + 8 \cdot 2^7\), matching the FAEST-256f depth. With these choices, we set \(T_{\mathsf{open}} = 245\) for uBlockith-d3-256s and \(T_{\mathsf{open}} = 246\) for uBlockith-d3-256f, near the high-acceptance region of the BAVC opening distribution. For the EM variants, the witness length and hence \(\widehat{\ell}\) are smaller, so we use the slightly tighter bounds \(T_{\mathsf{open}} = 218\) for uBlockith-EM-d3-256s and \(T_{\mathsf{open}} = 234\) for uBlockith-EM-d3-256f to further reduce signature size while keeping the expected retry cost practical and comparable to the corresponding FAEST-256-style variants.

For the 512-bit instantiation, the choices of \(\tau\), \(w_{\mathsf{grind}}\), and \(T_{\mathsf{open}}\) for Vistrutith then follow the same FAEST-style depth-preserving rule, using the FAEST-256 instances as the reference point. The small variant uses \(\tau = 44\), approximately twice the FAEST-256s value \(\tau = 22\), so that the maximum small-tree depth remains 12. We set \(w_{\mathsf{grind}} = 5\) for this variant because increasing it to 6 would only slightly reduce the leaf budget but would double the grinding cost, which is less attractive for the more expensive 512-bit field operations. The fast variant uses \(\tau = 64\), matching twice the FAEST-256f value \(\tau = 32\), and keeps \(w_{\mathsf{grind}} = 8\), giving trees of depth at most 8 and a much smaller BAVC leaf budget. Finally, \(T_{\mathsf{open}} = 480\) and \(T_{\mathsf{open}} = 481\) are chosen near the high-acceptance region of the BAVC opening distribution, so that the grinding loop is dominated mainly by the explicit \(2^{w_{\mathsf{grind}}}\) factor rather than by frequent BAVC aborts.

**One-way functions and their parameters.** We introduce OWFs used in SM4th, uBlockith, and Vistrutith and extra parameters \(\mathsf{param}_{\mathsf{OWF}}\) related to these OWFs.

Our signatures use \(y = E_k(x)\) as OWF where \(E\) is the encryption routine of the underlying block cipher, \(x\) is the plaintext, \(y\) is the ciphertext, and \(k\) is the key of corresponding block ciphers. The public key is \((x, y)\), and the concrete secret-key encoding is \((x, k)\). In SM4th-EM and uBlockith-EM, the one-way function is \(y = E_x(k) \oplus k\)<sup>3</sup>, where \(x\) is the key, and \(k\) is the plaintext of corresponding block ciphers. The public key is \((x, y)\), and the concrete secret-key encoding is

<sup>3</sup> As long as \(E_x(k)\) can be modeled as a random permutation, \(y = E_x(k) \oplus k\) is indeed a OWF. To the best of our knowledge, no attacks are known against full round SM4 [41] or uBlock [42] that would undermine this construction.

<!-- PDF page 13 -->

**Table 2:** Concrete values of the OWF parameter \(\mathsf{param}_{\mathsf{OWF}}\) for all parameter sets.

| Scheme | OWF | \(R\) | \(S_{\mathsf{ke}}\) | \(S_{\mathsf{enc}}\) | \(\ell_{\mathsf{ke}}\) | \(\ell_{\mathsf{enc}}\) | \(\ell\) | \(C\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SM4th-d3-128s-lo | \(\mathrm{SM4}_k(x)\) | 32 | 128 | 128 | 1024 | 784 | 1808 | 453 |
| SM4th-d3-128f-lo | \(\mathrm{SM4}_k(x)\) | 32 | 128 | 128 | 1024 | 784 | 1808 | 453 |
| SM4th-EM-d2-128s-lo | \(\mathrm{SM4}_x(k) \oplus k\) | 32 | 0 | 128 | 0 | 1024 | 1024 | 257 |
| SM4th-EM-d2-128f-lo | \(\mathrm{SM4}_x(k) \oplus k\) | 32 | 0 | 128 | 0 | 1024 | 1024 | 257 |
| SM4th-d3-128s-ti | \(\mathrm{SM4}_k(x)\) | 32 | 128 | 128 | 1024 | 784 | 1808 | 453 |
| SM4th-d3-128f-ti | \(\mathrm{SM4}_k(x)\) | 32 | 128 | 128 | 1024 | 784 | 1808 | 453 |
| SM4th-EM-d2-128s-ti | \(\mathrm{SM4}_x(k) \oplus k\) | 32 | 0 | 128 | 0 | 1024 | 1024 | 257 |
| SM4th-EM-d2-128f-ti | \(\mathrm{SM4}_x(k) \oplus k\) | 32 | 0 | 128 | 0 | 1024 | 1024 | 257 |
| uBlockith-d3-256s | \(\mathrm{uBlock}_k(x)\) | 24 | 384 | 1536 | 1792 | 2816 | 4608 | 4609 |
| uBlockith-d3-256f | \(\mathrm{uBlock}_k(x)\) | 24 | 384 | 1536 | 1792 | 2816 | 4608 | 4609 |
| uBlockith-EM-d3-256s | \(\mathrm{uBlock}_x(k) \oplus k\) | 24 | 0 | 1536 | 0 | 3072 | 3072 | 3073 |
| uBlockith-EM-d3-256f | \(\mathrm{uBlock}_x(k) \oplus k\) | 24 | 0 | 1536 | 0 | 3072 | 3072 | 3073 |
| Vistrutith-d3-512s | \(\mathrm{Vistrutah}_k(x)\) | 18 | 0 | 1152 | 0 | 6912 | 6912 | 2881 |
| Vistrutith-d3-512f | \(\mathrm{Vistrutah}_k(x)\) | 18 | 0 | 1152 | 0 | 6912 | 6912 | 2881 |

again \((x, k)\). As Vistrutah does not involve any non-linear operations in its key-schedule routine, we do not construct EM variants of Vistrutith.

Table 2 describes the parameters of these one-way functions used in ZKP, which is denoted as

\[
\mathsf{param}_{\mathsf{OWF}} = (R, S_{\mathsf{ke}}, S_{\mathsf{enc}}, \ell_{\mathsf{ke}}, \ell_{\mathsf{enc}}, \ell, C).
\]

The meanings of \(\mathsf{param}_{\mathsf{OWF}}\) are as follows.

- \(R\): the number of rounds for either the key expansion routine or the encryption routine;
- \(S_{\mathsf{ke}}\): the number of S-boxes in the key expansion routine;
- \(S_{\mathsf{enc}}\): the number of S-boxes in the encryption routine;
- \(\ell_{\mathsf{ke}}\): the length of extended witness in bits for the key expansion routine;
- \(\ell_{\mathsf{enc}}\): the length of extended witness in bits for the encryption routine;
- \(\ell\): the total length of extended witness in bits;
- \(C\): the number of constraints in OWFs.

**VOLE-in-the-head parameters.** Table 3 describes the VOLE-in-the-head parameter \(\mathsf{param}_{\mathsf{VOLE}}\), which is defined as

\[
\mathsf{param}_{\mathsf{VOLE}} = (\tau_1, \tau_0, k, L, \{N_i\}_{i=0}^{\tau-1}, B, \hat{\ell}, N_{\mathsf{block}}).
\]

The meanings of \(\mathsf{param}_{\mathsf{VOLE}}\) are as follows.

- \(\tau_1\): the number of *larger* small-VOLE instances, computed as \(\tau_1 = (\lambda_{\mathbb{F}} - w_{\mathsf{grind}}) \bmod \tau\);
- \(\tau_0\): the number of *smaller* small-VOLE instances, computed as \(\tau_0 = \tau - \tau_1\);
- \(k\): the bit-length of the larger small-VOLE instances, computed as \(k = \lfloor (\lambda_{\mathbb{F}} - w_{\mathsf{grind}})/\tau \rfloor + 1\), so that the bit-length of the smaller instances is \(k - 1\);
- \(N_i\): the field size of the \(i\)-th small-VOLE instance, equivalently the number of leaves in the \(i\)-th GGM tree, defined as

  \[
  N_i = \begin{cases} 2^k & \text{if } i < \tau_1, \\ 2^{k-1} & \text{otherwise;} \end{cases}
  \]

- \(L\): the total number of leaves across all GGM trees, given by

  \[
  L = \sum_{i=0}^{\tau-1} N_i = \tau_1 \cdot 2^k + \tau_0 \cdot 2^{k-1}.
  \]

Then, the VOLE challenge space is \(\prod_{i=0}^{\tau-1} N_i = 2^{\lambda_{\mathbb{F}} - w_{\mathsf{grind}}}\).

<!-- PDF page 14 -->

**Table 3:** Concrete values of the VOLE-in-the-head parameter \(\mathsf{param}_{\mathsf{VOLE}}\) for all parameter sets

| Scheme | \(\tau_1\) | \(\tau_0\) | \(k\) | \(L\) | \(\{N_i\}_{i=0}^{\tau-1}\) | \(B\) | \(\hat{\ell}\) | \(N_{\mathsf{block}}\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SM4th-d3-128s-lo | 0 | 11 | 12 | 22528 | \(11 \times 2^{11}\) | 16 | 2208 | 128 |
| SM4th-d3-128f-lo | 8 | 8 | 8 | 3072 | \(8 \times 2^8, 8 \times 2^7\) | 16 | 2208 | 128 |
| SM4th-EM-d2-128s-lo | 0 | 11 | 12 | 22528 | \(11 \times 2^{11}\) | 16 | 1296 | 128 |
| SM4th-EM-d2-128f-lo | 8 | 8 | 8 | 3072 | \(8 \times 2^8, 8 \times 2^7\) | 16 | 1296 | 128 |
| SM4th-d3-128s-ti | 13 | 1 | 11 | 27648 | \(13 \times 2^{11}, 1 \times 2^{10}\) | 16 | 2304 | 256 |
| SM4th-d3-128f-ti | 5 | 16 | 8 | 3328 | \(5 \times 2^8, 16 \times 2^7\) | 16 | 2304 | 256 |
| SM4th-EM-d2-128s-ti | 13 | 1 | 11 | 27648 | \(13 \times 2^{11}, 1 \times 2^{10}\) | 16 | 1360 | 256 |
| SM4th-EM-d2-128f-ti | 5 | 16 | 8 | 3328 | \(5 \times 2^8, 16 \times 2^7\) | 16 | 1360 | 256 |
| uBlockith-d3-256s | 8 | 14 | 12 | 61440 | \(8 \times 2^{12}, 14 \times 2^{11}\) | 16 | 5392 | 256 |
| uBlockith-d3-256f | 24 | 8 | 8 | 7168 | \(24 \times 2^8, 8 \times 2^7\) | 16 | 5392 | 256 |
| uBlockith-EM-d3-256s | 8 | 14 | 12 | 61440 | \(8 \times 2^{12}, 14 \times 2^{11}\) | 16 | 3856 | 256 |
| uBlockith-EM-d3-256f | 24 | 8 | 8 | 7168 | \(24 \times 2^8, 8 \times 2^7\) | 16 | 3856 | 256 |
| Vistrutith-d3-512s | 23 | 21 | 12 | 137216 | \(23 \times 2^{12}, 21 \times 2^{11}\) | 16 | 8464 | 512 |
| Vistrutith-d3-512f | 56 | 8 | 8 | 15360 | \(56 \times 2^8, 8 \times 2^7\) | 16 | 8464 | 512 |

- \(B\): the extra bit-length padding for the VOLE consistency check, fixed at \(B = 16\);
- \(\hat{\ell}\): the extended witness length including extra masks for the VOLE consistency check and ZKHash, computed as \(\hat{\ell} = \ell + d\lambda_{\mathbb{F}} + B\).
- \(N_{\mathsf{block}}\): the block size of the used block ciphers as PRGs.

**Hash functions.** Let \(\lambda\) denote the seed/security parameter, \(\lambda_{\mathbb{F}}\) denote the VOLE/QuickSilver field size, and \(\lambda_{\mathsf{iv}} = 128\) for SM4th-lo variants or 256 for all other variants. Our schemes use the following hash functions.

- \(\mathsf{H}_1 : \{0,1\}^* \to \{0,1\}^{2N_{\mathsf{block}}}\), the hash function for vector commitments.
- \(\mathsf{H}_2^0 : \{0,1\}^* \to \{0,1\}^{2\lambda}\), the hash function for deriving the message-dependent digest \(\mu\).
- \(\mathsf{H}_2^i\): hash functions for the Fiat-Shamir transformation, where \(i \in \{0,1,2,3\}\). Specifically,
  - \(\mathsf{H}_2^0 : \{0,1\}^* \to \{0,1\}^{2\lambda}\)
  - \(\mathsf{H}_2^1 : \{0,1\}^* \to \{0,1\}^{5\lambda_{\mathbb{F}}+64}\),
  - \(\mathsf{H}_2^2 : \{0,1\}^* \to \{0,1\}^{3\lambda_{\mathbb{F}}+64}\),
  - \(\mathsf{H}_2^3 : \{0,1\}^* \to \{0,1\}^{\lambda_{\mathbb{F}}}\).
- \(\mathsf{H}_3 : \{0,1\}^{4\lambda+\xi} \to \{0,1\}^{N_{\mathsf{block}}+\lambda_{\mathsf{iv}}}\), the hash function for root seed and pre-processing initialization vector (IV). \(\mathsf{H}_3\) is modeled as a PRF, with the last \(\xi\) bits as the key. We set \(\xi = \lambda + 128\).
- \(\mathsf{H}_4 : \{0,1\}^{\lambda_{\mathsf{iv}}} \to \{0,1\}^{\lambda_{\mathsf{iv}}}\), the hash function from pre-processing IV to IV.

These hash functions are instantiated with SM3 [2] of 256-bit output length or XOFs implemented by SM3 provided by ICCS<sup>4</sup>. We use \(\mathsf{H}(x; \ell)\) to specify the input \(x\) and the output length \(\ell\) in bits.

### 3.3 Analysis of Failure Probability

The only algorithmic failure event comes from the grinding step in the generation of \(\mathsf{chall}_3\). For each counter value, the hash output is modeled as uniform, and the grinding condition requires the last \(w_{\mathsf{grind}}\) bits to be zero. Hence one trial succeeds with probability \(2^{-w_{\mathsf{grind}}}\), and after at most \(T\) trials the failure probability is

\[
\Pr[\mathsf{Fail}] = \left(1 - 2^{-w_{\mathsf{grind}}}\right)^{T} \le \exp\left(-T/2^{w_{\mathsf{grind}}}\right).
\]

<sup>4</sup> https://niccs.org.cn/niccs/Download/API/API_PKC.zip

<!-- PDF page 15 -->

Taking SM4th-d3-128s variants as an example, \(w_{\mathsf{grind}} = 7\), so the expected number of trials is \(2^7 = 128\). Our implementation uses a 32-bit counter, then \(T = 2^{32}\) and \(\Pr[\mathsf{Fail}] \le \exp(-2^{25})\), which is very small. Note that the counter length is adjustable if a smaller probability is preferred, which only slightly affects the concrete signature sizes.

This failure event has no practical impact on correctness or security. It only introduces a variable signing time due to the distribution of the number of grinding trials.

### 3.4 Statements of Differences

Our signature schemes follow the high-level VOLE-in-the-head framework of FAEST, but differ from FAEST in several important aspects. FAEST instantiates its schemes with AES and aligns the main security parameter across the construction: for a \(\lambda\)-bit security level, it uses an AES variant with a \(\lambda\)-bit key as both the OWF and the PRG, performs the ZKP over \(\mathbb{F}_{2^\lambda}\), and chooses hash output lengths linear in \(\lambda\). In contrast, Chinith decouples these roles when necessary and replaces the AES-based components with primitives that are better aligned with Chinese cryptographic standards and with the algebraic structure required by our proofs.

First, we distinguish the proof field used by the loose and tight SM4-based instantiations. For all SM4-based instantiations, the seed and OWF security parameter remains \(\lambda = 128\), while the target quantum security is \(\lambda_Q = 80\). For the tight variants, we follow the strict theoretical proof, where the round-by-round soundness term is roughly of the form \(Q^2 \cdot 2^{-\lambda_{\mathbb{F}}}\), so a quantum adversary making \(Q \approx 2^{80}\) queries requires a challenge space of size about \(2^{160}\). We therefore set \(\lambda_{\mathbb{F}} = 160\) for the tight variants of SM4th and use \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) in VOLE, QuickSilver, ZKHash, and the Fiat-Shamir challenges that are interpreted as field elements. For the loose variants, we follow a concrete attack analysis to the soundness considering the concrete cost of Grover’s algorithm, and results show that it suffices to set \(\lambda_{\mathbb{F}} = 128\), keeping the proof field aligned with the OWF security parameter.

Second, we distinguish the lengths of IVs between the loose and tight variants. In FAEST, the AES-CTR-based PRG uses a 128-bit IV, which is natural for a 128-bit block cipher but only supports the existing divergence-based analysis up to about \(2^{64}\) signatures under one key. For the SM4-based loose variants, denoted by the suffix “lo”, we keep the SM4-based PRG and its 128-bit IV for better performance and compatibility with SM4 hardware acceleration. These variants therefore interpret the required \(Q_{\mathsf{sig}} = 2^{80}\) signing-query bound in a multi-key sense, for example as \(2^{16}\) independent keys each used for at most \(2^{64}\) signatures. For the tight variants, denoted by the suffix “ti”, we use 256-bit block cipher and IV, so that IV collisions remain negligible even for \(Q_{\mathsf{sig}} = 2^{80}\) under a single key. Thus, the loose variants prioritize efficiency under a multi-key interpretation, whereas the tight variants provide the desired single-key signing-query bound.

Third, we replace and redesign the OWF and PRG instantiations. For the 128-bit instantiations, SM4 provides the OWF, while SM4 is used as the PRG in the loose variants and Ballet is used as the PRG in the tight variants. For the 256-bit instantiations, uBlock is used as the OWF, while Ballet is used as a software-friendly PRG. For the 512-bit instantiations, we use Vistrutah, which provides a large-block primitive suitable for the target security level.

Fourth, we redesign the zero-knowledge constraint systems for the underlying block ciphers. FAEST is tailored to AES and its algebraic representation, whereas Chinith must handle the different nonlinear layers of SM4, uBlock, and Vistrutah. For SM4, we exploit the patched inversion representation of the SM4 S-box and give two proof strategies for optimized transmission costs: a non-EM variant based on a norm-style technique, and an EM variant that directly commits to S-box outputs and obtains degree-2 constraints. For uBlock, we use the low-degree Boolean structure of its S-boxes and a meet-in-the-middle style representation. For Vistrutah, we adapt AES-like patched-inversion techniques to a 512-bit-block setting.

Fifth, our hash functions are instantiated with SM3 or SM3-based extendable-output functions rather than SHAKE. Their output lengths are chosen according to their roles in the protocol: commitment hashes remain tied to the seed/security parameter \(\lambda\), while Fiat-Shamir challenges and VOLE/ZK hash seeds are tied to the proof field size \(\lambda_{\mathbb{F}}\). This distinction is especially important for SM4th, where \(\lambda = 128\) but \(\lambda_{\mathbb{F}} = 160\).

Finally, we adopt the PRG-based leaf commitments introduced for FAEST-EM and use them in both our EM and non-EM variants. This reduces the cost of leaf commitments and improves

<!-- PDF page 16 -->

performance, but it also requires an assumption that the output of the PRG is sufficiently binding as a commitment to its input seed. In the ideal-cipher heuristic, this assumption is expected to hold with the claimed concrete security because the commitment output has length \(2\lambda\), but it should still be stated separately from the standard PRG or PRP assumptions.

Overall, Chinith keeps the modular VOLE-in-the-head architecture of FAEST, but replaces and retunes the concrete primitives, field sizes, hash lengths, commitment mechanisms, and ZK constraint systems to match the selected block ciphers and the desired concrete security levels.

### 3.5 Statements of Additional Functionalities

This section specifies the additional functionalities required by NGGC of ICCS.

First, our signature schemes support messages with a length of up to \(2^{63}\) bits as long as the hash functions used as random oracles support inputs with a length no smaller than \(2^{64}\) bits. Many hash functions, including SM3 [2], satisfy this requirement. This is because the message, after being concatenated with the public key (with length less than 512 bytes in our case), would act as the input of a hash function. However, we note that the submitted C implementations expose a byte-array API and process these hash inputs as in-memory buffers before invoking the SM3/SM3-XOF based hash routines. Therefore, the practical maximum message length of the current implementations is bounded by the machine word size, address space, and available memory. A streaming implementation of the random-oracle wrappers would realize the full \(2^{63}\)-bit message bound without changing the mathematical scheme, public interface, key format, or signature format.

Second, our signature schemes support to sign for \(2^{64}\) times using one pair of keys. This is because: 1) there seems no way to perform a multi-target attack across multiple OWF instances; 2) the IVs are randomly sampled for each signature, which have sizes of no less than 128 bits.

## 4 Algorithm Description: Cryptographic Primitives

This section introduces the symmetric cryptographic primitives used in our signature schemes.

### 4.1 The SM4 Block Cipher

The SM4 algorithm [3] is a Chinese standard block cipher with a 128-bit block size and a 128-bit key size, running in \(R = 32\) rounds for both the key expansion and encryption/decryption routines. In SM4th, we ignore the decryption routine and use the encryption routine (along with the key expansion) as the OWF and PRG. SM4 uses the following building blocks.

**The SM4 S-box.** S-box is a non-linear function mapping 8 bits to 8 bits. It is originally given as a substitution table in Table 4. Its algebraic representation is analyzed in [43] with details below.

Given a \(\boldsymbol{x}\) of 8 bits, the S-box function \(S(\cdot) : \mathbb{F}_2^8 \to \mathbb{F}_2^8\) is defined as

\[
S(\boldsymbol{x}) = \boldsymbol{A} \cdot I(\boldsymbol{A} \cdot \boldsymbol{x} + \boldsymbol{c}) + \boldsymbol{c}. \tag{4}
\]

Here, \(I(\boldsymbol{x})\) is the patched inversion over \(\mathbb{F}_{2^8}\). It first transforms \(\boldsymbol{x}\) into a field element \(x \in \mathbb{F}_{2^8}\), and then outputs the inverse of \(x\) if \(x \neq 0\), otherwise outputs 0. The construction of \(\boldsymbol{A} \in \mathbb{F}_2^{8 \times 8}\) and \(\boldsymbol{c} \in \mathbb{F}_2^8\) are as follows:

\[
\boldsymbol{A} = \begin{pmatrix}
1 & 1 & 1 & 0 & 0 & 1 & 0 & 1 \\
1 & 1 & 1 & 1 & 0 & 0 & 1 & 0 \\
0 & 1 & 1 & 1 & 1 & 0 & 0 & 1 \\
1 & 0 & 1 & 1 & 1 & 1 & 0 & 0 \\
0 & 1 & 0 & 1 & 1 & 1 & 1 & 0 \\
0 & 0 & 1 & 0 & 1 & 1 & 1 & 1 \\
1 & 0 & 0 & 1 & 0 & 1 & 1 & 1 \\
1 & 1 & 0 & 0 & 1 & 0 & 1 & 1
\end{pmatrix}, \quad \boldsymbol{c} = (1, 1, 0, 0, 1, 0, 1, 1). \tag{5}
\]

<!-- PDF page 17 -->

The irreducible polynomial is

\[
m(t) = t^8 + t^7 + t^6 + t^5 + t^4 + t^2 + 1 \in \mathbb{F}_2[t]. \tag{6}
\]

In SM4th, we also need the inverse matrix of \(\boldsymbol{A}\), which is

\[
\boldsymbol{A}^{\mathbf{-1}} = \begin{pmatrix}
1 & 1 & 0 & 0 & 0 & 0 & 1 & 0 \\
0 & 1 & 1 & 0 & 0 & 0 & 0 & 1 \\
1 & 0 & 1 & 1 & 0 & 0 & 0 & 0 \\
0 & 1 & 0 & 1 & 1 & 0 & 0 & 0 \\
0 & 0 & 1 & 0 & 1 & 1 & 0 & 0 \\
0 & 0 & 0 & 1 & 0 & 1 & 1 & 0 \\
0 & 0 & 0 & 0 & 1 & 0 & 1 & 1 \\
1 & 0 & 0 & 0 & 0 & 1 & 0 & 1
\end{pmatrix} .\tag{7}
\]

**Table 4:** The SM4 S-box Substitution Table

| | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | A | B | C | D | E | F |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | `D6` | `90` | `E9` | `FE` | `CC` | `E1` | `3D` | `B7` | `16` | `B6` | `14` | `C2` | `28` | `FB` | `2C` | `05` |
| 1 | `2B` | `67` | `9A` | `76` | `2A` | `BE` | `04` | `C3` | `AA` | `44` | `13` | `26` | `49` | `86` | `06` | `99` |
| 2 | `9C` | `42` | `50` | `F4` | `91` | `EF` | `98` | `7A` | `33` | `54` | `0B` | `43` | `ED` | `CF` | `AC` | `62` |
| 3 | `E4` | `B3` | `1C` | `A9` | `C9` | `08` | `E8` | `95` | `80` | `DF` | `94` | `FA` | `75` | `8F` | `3F` | `A6` |
| 4 | `47` | `07` | `A7` | `FC` | `F3` | `73` | `17` | `BA` | `83` | `59` | `3C` | `19` | `E6` | `85` | `4F` | `A8` |
| 5 | `68` | `6B` | `81` | `B2` | `71` | `64` | `DA` | `8B` | `F8` | `EB` | `0F` | `4B` | `70` | `56` | `9D` | `35` |
| 6 | `1E` | `24` | `0E` | `5E` | `63` | `58` | `D1` | `A2` | `25` | `22` | `7C` | `3B` | `01` | `21` | `78` | `87` |
| 7 | `D4` | `00` | `46` | `57` | `9F` | `D3` | `27` | `52` | `4C` | `36` | `02` | `E7` | `A0` | `C4` | `C8` | `9E` |
| 8 | `EA` | `BF` | `8A` | `D2` | `40` | `C7` | `38` | `B5` | `A3` | `F7` | `F2` | `CE` | `F9` | `61` | `15` | `A1` |
| 9 | `E0` | `AE` | `5D` | `A4` | `9B` | `34` | `1A` | `55` | `AD` | `93` | `32` | `30` | `F5` | `8C` | `B1` | `E3` |
| A | `1D` | `F6` | `E2` | `2E` | `82` | `66` | `CA` | `60` | `C0` | `29` | `23` | `AB` | `0D` | `53` | `4E` | `6F` |
| B | `D5` | `DB` | `37` | `45` | `DE` | `FD` | `8E` | `2F` | `03` | `FF` | `6A` | `72` | `6D` | `6C` | `5B` | `51` |
| C | `8D` | `1B` | `AF` | `92` | `BB` | `DD` | `BC` | `7F` | `11` | `D9` | `5C` | `41` | `1F` | `10` | `5A` | `D8` |
| D | `0A` | `C1` | `31` | `88` | `A5` | `CD` | `7B` | `BD` | `2D` | `74` | `D0` | `12` | `B8` | `E5` | `B4` | `B0` |
| E | `89` | `69` | `97` | `4A` | `0C` | `96` | `77` | `7E` | `65` | `B9` | `F1` | `09` | `C5` | `6E` | `C6` | `84` |
| F | `18` | `F0` | `7D` | `EC` | `3A` | `DC` | `4D` | `20` | `79` | `EE` | `5F` | `3E` | `D7` | `CB` | `39` | `48` |

**The \(T(\cdot)\) function.** \(T(\cdot) : \mathbb{F}_2^{32} \to \mathbb{F}_2^{32}\) is a composite substitution function composed of S-boxes and a linear transformation \(L(\cdot) : \mathbb{F}_2^{32} \to \mathbb{F}_2^{32}\). Two linear transformations with slight differences, denoted as \(L'(\cdot)\) and \(L(\cdot)\), are used in the key expansion and encryption routines, respectively. The function \(T(\cdot)\) includes two phases as below.

- <u>S-box phases.</u> Assume the input is \(\boldsymbol{a} = (\boldsymbol{a}_0, \boldsymbol{a}_1, \boldsymbol{a}_2, \boldsymbol{a}_3) \in (\mathbb{F}_2^8)^4\), and the output is \(\boldsymbol{b} = (\boldsymbol{b}_0, \boldsymbol{b}_1, \boldsymbol{b}_2, \boldsymbol{b}_3) \in (\mathbb{F}_2^8)^4\). Then we have

  \[
  (\boldsymbol{b}_0, \boldsymbol{b}_1, \boldsymbol{b}_2, \boldsymbol{b}_3) = (S(\boldsymbol{a}_0), S(\boldsymbol{a}_1), S(\boldsymbol{a}_2), S(\boldsymbol{a}_3)).
  \]

  Define a function \(\mathsf{SubWord}(\cdot)\): \(\mathbb{F}_2^{32} \to \mathbb{F}_2^{32}\) such that \(\mathsf{SubWord}(\boldsymbol{a}) = \boldsymbol{b}\).

- <u>Linear transformations \(L(\cdot)\) and \(L'(\cdot)\).</u> Assume the input is \(\boldsymbol{b} = (\boldsymbol{b}_0, \boldsymbol{b}_1, \boldsymbol{b}_2, \boldsymbol{b}_3) \in (\mathbb{F}_2^8)^4\), and the output is \(\boldsymbol{c} = (\boldsymbol{c}_0, \boldsymbol{c}_1, \boldsymbol{c}_2, \boldsymbol{c}_3) \in (\mathbb{F}_2^8)^4\). In the encryption routine, we have

  \[
  \boldsymbol{c} = L(\boldsymbol{b}) = \boldsymbol{b} \oplus (\boldsymbol{b} \lll 2) \oplus (\boldsymbol{b} \lll 10) \oplus (\boldsymbol{b} \lll 18) \oplus (\boldsymbol{b} \lll 24). \tag{8}
  \]

  In the key expansion routine, we have

  \[
  \boldsymbol{c} = L'(\boldsymbol{b}) = \boldsymbol{b} \oplus (\boldsymbol{b} \lll 13) \oplus (\boldsymbol{b} \lll 23). \tag{9}
  \]

<!-- PDF page 18 -->

In SM4th, we also need the inversions of \(L(\cdot)\) and \(L'(\cdot)\):

\[
\begin{aligned}
\boldsymbol{b} = L^{-1}(\boldsymbol{c}) = \boldsymbol{c} &\oplus (\boldsymbol{c} \lll 2) \oplus (\boldsymbol{c} \lll 4) \oplus (\boldsymbol{c} \lll 8) \oplus (\boldsymbol{c} \lll 12) \oplus (\boldsymbol{c} \lll 14) \oplus (\boldsymbol{c} \lll 16) \\
&\oplus (\boldsymbol{c} \lll 18) \oplus (\boldsymbol{c} \lll 22) \oplus (\boldsymbol{c} \lll 24) \oplus (\boldsymbol{c} \lll 30)
\end{aligned} \tag{10}
\]

and

\[
\begin{aligned}
\boldsymbol{b} = L'^{-1}(\boldsymbol{c}) = \boldsymbol{c} &\oplus (\boldsymbol{c}\lll 2) \oplus (\boldsymbol{c}\lll 4) \oplus (\boldsymbol{c}\lll 8) \\
&\oplus (\boldsymbol{c}\lll 11) \oplus (\boldsymbol{c}\lll 12) \oplus (\boldsymbol{c}\lll 14) \oplus (\boldsymbol{c}\lll 17) \\
&\oplus (\boldsymbol{c}\lll 22) \oplus (\boldsymbol{c}\lll 23) \oplus (\boldsymbol{c}\lll 24) \oplus (\boldsymbol{c}\lll 30) \oplus (\boldsymbol{c}\lll 31).
\end{aligned} \tag{11}
\]

#### 4.1.1 The Key Expansion Routine of SM4

The key expansion algorithm SM4.KeyExpansion takes the SM4 initial key \(\boldsymbol{k} \in \{0,1\}^{128}\) as inputs, and outputs an expanded key \(\bar{\boldsymbol{k}} \in (\{0,1\}^{32})^{R+4}\), which is used in the encryption routine. SM4.KeyExpansion also uses the system parameters \(FK\) and fixed parameters \(CK\) as in Table 5.

**Table 5:** SM4 system parameters \(\{FK_i\}_{i\in[0,4)}\) and fixed parameters \(\{CK_i\}_{i\in[0,32)}\)

| \(i\) | 0 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- |
| \(FK_i\) | `0xA3B1BAC6` | `0x56AA3350` | `0x677D9197` | `0xB27022DC` |

| \(i\) | 0 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- |
| \(CK_i\) | `0x00070E15` | `0x1C232A31` | `0x383F464D` | `0x545B6269` |
| \(CK_{i+4}\) | `0x70777E85` | `0x8C939AA1` | `0xA8AFB6BD` | `0xC4CBD2D9` |
| \(CK_{i+8}\) | `0xE0E7EEF5` | `0xFC030A11` | `0x181F262D` | `0x343B4249` |
| \(CK_{i+12}\) | `0x50575E65` | `0x6C737A81` | `0x888F969D` | `0xA4ABB2B9` |
| \(CK_{i+16}\) | `0xC0C7CED5` | `0xDCE3EAF1` | `0xF8FF060D` | `0x141B2229` |
| \(CK_{i+20}\) | `0x30373E45` | `0x4C535A61` | `0x686F767D` | `0x848B9299` |
| \(CK_{i+24}\) | `0xA0A7AEB5` | `0xBCC3CAD1` | `0xD8DFE6ED` | `0xF4FB0209` |
| \(CK_{i+28}\) | `0x10171E25` | `0x2C333A41` | `0x484F565D` | `0x646B7279` |

**Algorithm** \(\mathsf{SM4.KeyExpansion}(\boldsymbol{k}, \{FK_i\}_{i\in[0,4)}, \{CK_i\}_{i\in[0,32)}, \mathsf{param})\)

**Input:** \(\boldsymbol{k} = (\boldsymbol{k}_0, \boldsymbol{k}_1, \boldsymbol{k}_2, \boldsymbol{k}_3) \in (\{0,1\}^{32})^4\) \
**Output:** \(\bar{\boldsymbol{k}} \in (\{0,1\}^{32})^{R+4}\) \
1: **new** \(\bar{\boldsymbol{k}} \in (\{0,1\}^{32})^{R+4}\) \
2: **new** \(\mathsf{tmp} \in \{0,1\}^{32}\) // temporary values \
3: **for** \(i \in [0..4)\) **do** \
4: &emsp; \(\bar{\boldsymbol{k}}[i] \leftarrow \boldsymbol{k}[i] \oplus FK_i\). \
5: **end for** \
6: **for** \(i \in [0 .. R)\) **do** \
7: &emsp; \(\mathsf{tmp} \leftarrow \bar{\boldsymbol{k}}[i+1] \oplus \bar{\boldsymbol{k}}[i+2] \oplus \bar{\boldsymbol{k}}[i+3] \oplus CK_i\) \
8: &emsp; \(\mathsf{tmp} \leftarrow \mathsf{SubWord}(\mathsf{tmp})\) \
9: &emsp; \(\mathsf{tmp} \leftarrow L'(\mathsf{tmp})\) // \(L'(\cdot)\) is defined in Equation (9) \
10: &emsp; \(\bar{\boldsymbol{k}}[i+4] \leftarrow \bar{\boldsymbol{k}}[i] \oplus \mathsf{tmp}\) \
11: **end for** \
12: **return** \(\bar{\boldsymbol{k}}\)

SM4.KeyExpansion takes the 128-bit initial key \(\boldsymbol{k} = (\boldsymbol{k}_0, \boldsymbol{k}_1, \boldsymbol{k}_2, \boldsymbol{k}_3)\) as input and derives a sequence of round keys. First, the initial words are mixed with the system parameters \(FK_i\). Then,

<!-- PDF page 19 -->

for each round \(i\), a temporary value is computed from the previous words and the constant \(CK_i\), followed by the nonlinear transformation SubWord and the linear transformation \(L'(\cdot)\). Finally, the next expanded key word is generated by XORing this result with \(\bar{\boldsymbol{k}}[i]\).

#### 4.1.2 The Encryption Routine of SM4

The encryption algorithm SM4.Encryption takes the plaintext \(\boldsymbol{in} \in \{0,1\}^{128}\) as inputs, and outputs the ciphertext \(\boldsymbol{out} \in \{0,1\}^{128}\). Specifically, it takes a 128-bit plaintext \(\boldsymbol{in}\) and the expanded key \(\bar{\boldsymbol{k}}\) as input, and outputs a 128-bit ciphertext \(\boldsymbol{out}\). It first initializes the internal state \(\boldsymbol{z}\) with the 4 32-bit words of \(\boldsymbol{in}\). Then, in each round \(i\), a temporary value \(\mathsf{tmp}\) is computed from \(\boldsymbol{z}[i+1]\), \(\boldsymbol{z}[i+2]\), \(\boldsymbol{z}[i+3]\), and the round key \(\bar{k}[i+4]\), followed by the nonlinear transformation SubWord and the linear transformation \(L(\cdot)\). Finally, the next state word is obtained as \(\boldsymbol{z}[i+4] = \boldsymbol{z}[i] \oplus \mathsf{tmp}\), and the ciphertext is formed by reversing the order of the last four state words.

**Algorithm** \(\mathsf{SM4.Encryption}(\boldsymbol{in}, \bar{\boldsymbol{k}}, \mathsf{param})\)

**Input:** \(\boldsymbol{in} \in (\{0,1\}^{32})^4, \bar{\boldsymbol{k}} \in (\{0,1\}^{32})^{4+R}\) \
**Output:** \(\boldsymbol{out} \in (\{0,1\}^{32})^4\) \
1: **new** \(\boldsymbol{out} \in (\{0,1\}^{32})^4\) \
2: **new** \(\boldsymbol{z} \in (\{0,1\}^{32})^{R+4}\) \
3: **new** \(\mathsf{tmp} \in \{0,1\}^{32}\) \
4: **for** \(i \in [0 .. 4)\) **do** \
5: &emsp; \(\boldsymbol{z}[i] \leftarrow \boldsymbol{in}[i]\) \
6: **end for** \
7: **for** \(i \in [0 .. R)\) **do** \
8: &emsp; \(\mathsf{tmp} \leftarrow \boldsymbol{z}[i+1] \oplus \boldsymbol{z}[i+2] \oplus \boldsymbol{z}[i+3] \oplus \bar{\boldsymbol{k}}[i+4]\) \
9: &emsp; \(\mathsf{tmp} \leftarrow \mathsf{SubWord}(\mathsf{tmp})\) \
10: &emsp; \(\mathsf{tmp} \leftarrow \mathsf{tmp} \oplus L(\mathsf{tmp})\) // \(L(\cdot)\) is defined in Equation (8) \
11: &emsp; \(\boldsymbol{z}[i+4] \leftarrow \boldsymbol{z}[i] \oplus \mathsf{tmp}\) \
12: **end for** \
13: **return** \((\boldsymbol{z}[35], \boldsymbol{z}[34], \boldsymbol{z}[33], \boldsymbol{z}[32])\)

### 4.2 The uBlock Block Cipher

The uBlock algorithm [4] is a family of block ciphers with block sizes and key sizes of 128 or 256 bits. It is designed by Wu, Zhang, Zheng, and Li, all Chinese researchers. This document only involves the uBlock variant with a 256-bit block size and a 256-bit key size, and we use the term uBlock to represent such a variant for ease of notation. uBlock runs in \(R = 24\) rounds for both the key expansion and encryption/decryption routines. In uBlockith, we use the key expansion and encryption routines of uBlock to construct the OWF, while we use the software-friendly Ballet [5] to construct the PRGs. Recall that uBlock involves the following building blocks.

**The uBlock S-box.** S-box is a function mapping 4 bits to 4 bits. Its substitution table version and inverse are presented in Table 6. In uBlockith, we also need their algebraic representations.

**Table 6:** The uBlock substitution table and its inverse

| \(x\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | A | B | C | D | E | F |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(S(x)\) | 7 | 4 | 9 | C | B | A | D | 8 | F | E | 1 | 6 | 0 | 3 | 2 | 5 |
| \(S^{-1}(x)\) | C | A | E | D | 1 | F | B | 0 | 7 | 2 | 5 | 4 | 3 | 6 | 9 | 8 |

<!-- PDF page 20 -->

Given the input \((x_0, x_1, x_2, x_3) \in \mathbb{F}_2^4\), the output \((y_0, y_1, y_2, y_3)\) of S-boxes is computed as

\[
\begin{aligned}
y_0 &= 1 \oplus x_0 \oplus x_2 x_3, \\
y_1 &= 1 \oplus x_0 \oplus x_1 \oplus x_0 x_1 \oplus x_0 x_2 \oplus x_0 x_1 x_2 \oplus x_0 x_3 \oplus x_2 x_3, \\
y_2 &= 1 \oplus x_1 \oplus x_0 x_1 \oplus x_2 \oplus x_1 x_2 x_3, \\
y_3 &= x_1 \oplus x_2 \oplus x_3 \oplus x_1 x_2.
\end{aligned} \tag{12}
\]

For the inverse S-box, given the input \((y_0, y_1, y_2, y_3)\), the output \((z_0, z_1, z_2, z_3)\) is computed as

\[
\begin{aligned}
z_0 &= y_0 y_1 \oplus y_2 \oplus y_3 \oplus y_0 y_3 \oplus y_2 y_3 \oplus y_0 y_1 y_3, \\
z_1 &= y_0 \oplus y_1 \oplus y_3 \oplus y_0 y_3, \\
z_2 &= 1 \oplus y_0 \oplus y_2 \oplus y_0 y_1, \\
z_3 &= 1 \oplus y_2 \oplus y_3 \oplus y_0 y_2 \oplus y_1 y_2 \oplus y_2 y_3 \oplus y_0 y_2 y_3.
\end{aligned} \tag{13}
\]

Clearly, both the S-box and inverse S-box can be represented as degree-3 binary circuits.

Like SM4, we define two functions \(\mathsf{SubDWord}(\cdot)\) and \(\mathsf{SubQWord}(\cdot)\). For the former, assume the input is \(\boldsymbol{a} = (\boldsymbol{a}_0, \boldsymbol{a}_1, \ldots, \boldsymbol{a}_{15}) \in (\mathbb{F}_2^4)^{16}\). Then we have

\[
\mathsf{SubDWord}(\boldsymbol{a}) = (S(\boldsymbol{a}_0), S(\boldsymbol{a}_1), \ldots, S(\boldsymbol{a}_{15})). \tag{14}
\]

For the latter, assume the input is \(\boldsymbol{b} = (\boldsymbol{b}_0, \boldsymbol{b}_1, \ldots, \boldsymbol{b}_{31}) \in (\mathbb{F}_2^4)^{32}\). Then we have

\[
\mathsf{SubQWord}(\boldsymbol{b}) = (S(\boldsymbol{b}_0), S(\boldsymbol{b}_1), \ldots, S(\boldsymbol{b}_{31})). \tag{15}
\]

**Vector permutations \(PL(\cdot)\) and \(PR(\cdot)\).** Both \(PL(\cdot)\) and \(PR(\cdot)\) are byte-wise permutations on 16 bytes, as listed in Table 7. For example, \(PL(\cdot)\) is defined as

\[
PL : (\{0,1\}^8)^{16} \to (\{0,1\}^8)^{16},
\]

which maps \(\boldsymbol{y} = (\boldsymbol{y}_0, \boldsymbol{y}_1, \ldots, \boldsymbol{y}_{15})\) to \(\boldsymbol{z} = (\boldsymbol{z}_0, \boldsymbol{z}_1, \ldots, \boldsymbol{z}_{15})\), where

\[
\begin{array}{llllllll}
\boldsymbol{z}_{0} = \boldsymbol{y}_{2}, & \boldsymbol{z}_{1} = \boldsymbol{y}_{7}, & \boldsymbol{z}_{2} = \boldsymbol{y}_{8}, & \boldsymbol{z}_{3} = \boldsymbol{y}_{13}, & \boldsymbol{z}_{4} = \boldsymbol{y}_{3}, & \boldsymbol{z}_{5} = \boldsymbol{y}_{6}, & \boldsymbol{z}_{6} = \boldsymbol{y}_{9}, & \boldsymbol{z}_{7} = \boldsymbol{y}_{12}, \\
\boldsymbol{z}_{8} = \boldsymbol{y}_{1}, & \boldsymbol{z}_{9} = \boldsymbol{y}_{4}, & \boldsymbol{z}_{10} = \boldsymbol{y}_{15}, & \boldsymbol{z}_{11} = \boldsymbol{y}_{10}, & \boldsymbol{z}_{12} = \boldsymbol{y}_{14}, & \boldsymbol{z}_{13} = \boldsymbol{y}_{11}, & \boldsymbol{z}_{14} = \boldsymbol{y}_{5}, & \boldsymbol{z}_{15} = \boldsymbol{y}_{0}.
\end{array}
\]

**Table 7:** The uBlock Permutation Table

| \(i\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(PL(i)\) | 2 | 7 | 8 | 13 | 3 | 6 | 9 | 12 | 1 | 4 | 15 | 10 | 14 | 11 | 5 | 0 |
| \(PR(i)\) | 6 | 11 | 1 | 12 | 9 | 4 | 2 | 15 | 7 | 0 | 13 | 10 | 14 | 3 | 8 | 5 |

**Vector permutation \(PK(\cdot)\).** \(PK(\cdot)\) is a nibble-wise permutation on 32 nibbles, as listed in Table 8. It is defined as

\[
PK : (\{0,1\}^4)^{32} \to (\{0,1\}^4)^{32}, \tag{16}
\]

which maps \(\boldsymbol{y} = (\boldsymbol{y}_0, \boldsymbol{y}_1, \ldots, \boldsymbol{y}_{31})\) to \(\boldsymbol{z} = (\boldsymbol{z}_0, \boldsymbol{z}_1, \ldots, \boldsymbol{z}_{31})\), where

\[
\begin{array}{llllllll}
\boldsymbol{z}_{0} = \boldsymbol{y}_{10}, & \boldsymbol{z}_{1} = \boldsymbol{y}_{5}, & \boldsymbol{z}_{2} = \boldsymbol{y}_{15}, & \boldsymbol{z}_{3} = \boldsymbol{y}_{0}, & \boldsymbol{z}_{4} = \boldsymbol{y}_{2}, & \boldsymbol{z}_{5} = \boldsymbol{y}_{7}, & \boldsymbol{z}_{6} = \boldsymbol{y}_{8}, & \boldsymbol{z}_{7} = \boldsymbol{y}_{13}, \\
\boldsymbol{z}_{8} = \boldsymbol{y}_{14}, & \boldsymbol{z}_{9} = \boldsymbol{y}_{6}, & \boldsymbol{z}_{10} = \boldsymbol{y}_{4}, & \boldsymbol{z}_{11} = \boldsymbol{y}_{12}, & \boldsymbol{z}_{12} = \boldsymbol{y}_{1}, & \boldsymbol{z}_{13} = \boldsymbol{y}_{3}, & \boldsymbol{z}_{14} = \boldsymbol{y}_{11}, & \boldsymbol{z}_{15} = \boldsymbol{y}_{9}, \\
\boldsymbol{z}_{16} = \boldsymbol{y}_{24}, & \boldsymbol{z}_{17} = \boldsymbol{y}_{25}, & \boldsymbol{z}_{18} = \boldsymbol{y}_{26}, & \boldsymbol{z}_{19} = \boldsymbol{y}_{27}, & \boldsymbol{z}_{20} = \boldsymbol{y}_{28}, & \boldsymbol{z}_{21} = \boldsymbol{y}_{29}, & \boldsymbol{z}_{22} = \boldsymbol{y}_{30}, & \boldsymbol{z}_{23} = \boldsymbol{y}_{31}, \\
\boldsymbol{z}_{24} = \boldsymbol{y}_{16}, & \boldsymbol{z}_{25} = \boldsymbol{y}_{17}, & \boldsymbol{z}_{26} = \boldsymbol{y}_{18}, & \boldsymbol{z}_{27} = \boldsymbol{y}_{19}, & \boldsymbol{z}_{28} = \boldsymbol{y}_{20}, & \boldsymbol{z}_{29} = \boldsymbol{y}_{21}, & \boldsymbol{z}_{30} = \boldsymbol{y}_{22}, & \boldsymbol{z}_{31} = \boldsymbol{y}_{23}.
\end{array}
\]

<!-- PDF page 21 -->

**Table 8:** The uBlock key schedule permutation \(PK(\cdot)\)

| \(i\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(PK(i)\) | 10 | 5 | 15 | 0 | 2 | 7 | 8 | 13 | 14 | 6 | 4 | 12 | 1 | 3 | 11 | 9 |
| \(i\) | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 |
| \(PK(i)\) | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 |

**The \(T(\cdot)\) function.** uBlock uses \(T(\cdot) : \mathbb{F}_2^{64} \to \mathbb{F}_2^{64}\) as a linear transformation that operates on each nibble of its input independently. It multiplies every nibble by 2 in the finite field \(\mathbb{F}_{2^4}\), where the field is defined by the irreducible polynomial

\[
m(t) = t^4 + t + 1 \in \mathbb{F}_2[t].
\]

For an input \(\boldsymbol{x} = (\boldsymbol{x}_0, \boldsymbol{x}_1, \ldots, \boldsymbol{x}_{15})\) with \(\boldsymbol{x}_i \in \{0,1\}^4\), we first transform \(\boldsymbol{x}_i\) into a field element \(x_i \in \mathbb{F}_{2^4}\), and then define

\[
T(\boldsymbol{x}) = (2 \cdot x_0,\ 2 \cdot x_1,\ \ldots,\ 2 \cdot x_{15}). \tag{17}
\]

The field multiplication for every 4-bit inputs \((y_0, \ldots, y_3)\) (corresponding to the field element \(\sum_{i \in [0,4)} y_i \cdot t^i\) for the primitive element \(t\)) and 4-bit outputs \((z_0, \ldots, z_3)\) can be alternatively represented as

\[
z_0 = y_1, \quad z_1 = y_2, \quad z_2 = y_3 \oplus y_0, \quad z_3 = y_0. \tag{18}
\]

#### 4.2.1 The Key Expansion Routine of uBlock

The key expansion algorithm uBlock.KeyExpansion takes the uBlock initial key \(\boldsymbol{k} \in \{0,1\}^{256}\) as inputs, and outputs an expanded key \(\bar{\boldsymbol{k}} \in (\{0,1\}^{256})^{R+1}\), which is used in the encryption routine. uBlock.KeyExpansion uses the round constants \(RC\) as described in Table 9.

**Table 9:** uBlock round constants \(\{RC_i\}_{i \in [24]}\)

| \(i\) | 1 | 2 | 3 | 4 |
| --- | --- | --- | --- | --- |
| \(RC_i\) | `0x988CC9DD` | `0xF0E4A1B5` | `0x21357064` | `0x8397D2C6` |
| \(RC_{i+4}\) | `0xC7D39682` | `0x4F5B1E0A` | `0x5E4A0F1B` | `0x7C682D39` |
| \(RC_{i+8}\) | `0x392D687C` | `0xB3A7E2F6` | `0xA7B3F6E2` | `0x8E9ADFCB` |
| \(RC_{i+12}\) | `0xDCC88D99` | `0x786C293D` | `0x30246175` | `0xA1B5F0E4` |
| \(RC_{i+16}\) | `0x8296D3C7` | `0xC5D19480` | `0x4A5E1B0F` | `0x55410410` |
| \(RC_{i+20}\) | `0x6B7F3A2E` | `0x17034652` | `0xEFFBBEAA` | `0x1F0B4E5A` |

Specifically, the key \(\boldsymbol{k}\) is first split into four 64-bit double words \((\boldsymbol{k}_0, \boldsymbol{k}_1, \boldsymbol{k}_2, \boldsymbol{k}_3)\), and the initial round key is set as \(\bar{\boldsymbol{k}}[0] \leftarrow \boldsymbol{k}\). At each round \(i \in [1 \,..\, R]\), the state is updated as follows:

\[
\begin{aligned}
(\boldsymbol{k}_0, \boldsymbol{k}_1) &\leftarrow PK_t(\boldsymbol{k}_0, \boldsymbol{k}_1),\\
\boldsymbol{k}_2 &\leftarrow \boldsymbol{k}_2 \oplus \mathsf{SubDWord}(\boldsymbol{k}_0 \oplus RC_i),\\
\boldsymbol{k}_3 &\leftarrow \boldsymbol{k}_3 \oplus T(\boldsymbol{k}_1),\\
\boldsymbol{k} &\leftarrow (\boldsymbol{k}_2, \boldsymbol{k}_3, \boldsymbol{k}_1, \boldsymbol{k}_0),
\end{aligned}
\]

after which the round key is extracted as \(\bar{\boldsymbol{k}}[i] \leftarrow \boldsymbol{k}\).

<!-- PDF page 22 -->

**\(\mathsf{uBlock.KeyExpansion}(\boldsymbol{k}, \{RC_i\}_{i \in [R]}, PK(\cdot), \mathsf{param})\)**

**Input:** \(\boldsymbol{k} = (\boldsymbol{k}_0^{(0)}, \boldsymbol{k}_1^{(0)}, \boldsymbol{k}_2^{(0)}, \boldsymbol{k}_3^{(0)}) \in (\{0,1\}^{64})^4\), round constants \(\{RC_i\}_{i \in [R]}\), permutation \(PK\) \
**Output:** \(\bar{\boldsymbol{k}} \in (\{0,1\}^{256})^{R+1}\) \
1: **new** \(\bar{\boldsymbol{k}} \in (\{0,1\}^{256})^{R+1}\) \
2: \(\bar{\boldsymbol{k}}[0] \leftarrow (\boldsymbol{k}_0^{(0)}, \boldsymbol{k}_1^{(0)}, \boldsymbol{k}_2^{(0)}, \boldsymbol{k}_3^{(0)})\) \
3: **for** \(i \in [1 \,..\, R]\) **do** \
4: &emsp;**new** \((\boldsymbol{k}_0^{(i)}, \boldsymbol{k}_1^{(i)}, \boldsymbol{k}_2^{(i)}, \boldsymbol{k}_3^{(i)})\) \
5: &emsp;\((\boldsymbol{k}_0^{(i)}, \boldsymbol{k}_1^{(i)}) \leftarrow PK(\boldsymbol{k}_0^{(i-1)}, \boldsymbol{k}_1^{(i-1)})\) // \(PK(\cdot)\) is defined in Equation (16) \
6: &emsp;\(\boldsymbol{k}_2^{(i)} \leftarrow \boldsymbol{k}_2^{(i-1)} \oplus \mathsf{SubDWord}(\boldsymbol{k}_0^{(i)} \oplus RC_i)\) // \(\mathsf{SubDWord}(\cdot)\) is defined in Equation (14) \
7: &emsp;\(\boldsymbol{k}_3^{(i)} \leftarrow \boldsymbol{k}_3^{(i-1)} \oplus T(\boldsymbol{k}_1^{(i)})\) // \(T(\cdot)\) is defined in Equation (17) \
8: &emsp;\(\bar{\boldsymbol{k}}[i] \leftarrow (\boldsymbol{k}_2^{(i)}, \boldsymbol{k}_3^{(i)}, \boldsymbol{k}_1^{(i)}, \boldsymbol{k}_0^{(i)})\) \
9: &emsp;\((\boldsymbol{k}_0^{(i)}, \boldsymbol{k}_1^{(i)}, \boldsymbol{k}_2^{(i)}, \boldsymbol{k}_3^{(i)}) \leftarrow (\boldsymbol{k}_2^{(i)}, \boldsymbol{k}_3^{(i)}, \boldsymbol{k}_1^{(i)}, \boldsymbol{k}_0^{(i)})\) \
10: **end for** \
11: **return** \(\bar{\boldsymbol{k}}\)

#### 4.2.2 The Encryption Routine of uBlock

The encryption algorithm uBlock.Encryption takes a 256-bit plaintext \(\boldsymbol{in}\) and the expanded key \(\bar{\boldsymbol{k}} \in (\{0,1\}^{256})^{R+1}\) as input, and outputs a 256-bit ciphertext \(\boldsymbol{out}\). It first splits \(\boldsymbol{in}\) into two 128-bit branches \((\boldsymbol{x}_0, \boldsymbol{x}_1)\). Then, in each round \(i \in [0 \,..\, R)\), the round key \(\bar{\boldsymbol{k}}[i]\) is divided into two 128-bit subkeys \((\boldsymbol{k}_0, \boldsymbol{k}_1)\), which are XORed with \(\boldsymbol{x}_0\) and \(\boldsymbol{x}_1\), respectively, before applying the nonlinear function SubQWord. After that, the two state branches are updated through a sequence of XOR operations and word-wise cyclic left shifts by 4, 8, 8, and 20 bits, followed by the vector permutations \(PL(\cdot)\) and \(PR(\cdot)\) applied to \(\boldsymbol{x}_0\) and \(\boldsymbol{x}_1\), respectively. Finally, after \(R\) rounds, the ciphertext is obtained as \(\boldsymbol{out} = \bar{\boldsymbol{k}}[R] \oplus (\boldsymbol{x}_0 \parallel \boldsymbol{x}_1)\).

**\(\mathsf{uBlock.Encryption}(\boldsymbol{in}, \bar{\boldsymbol{k}}, \mathsf{param})\)**

**Input:** \(\boldsymbol{in} \in \{0,1\}^{256}\), \(\bar{\boldsymbol{k}} \in (\{0,1\}^{256})^{R+1}\) \
**Output:** \(\boldsymbol{out} \in \{0,1\}^{256}\) \
1: **new** \(\boldsymbol{x}_0, \boldsymbol{x}_1 \in \{0,1\}^{128}\) \
2: **new** \(\boldsymbol{k}_0, \boldsymbol{k}_1 \in \{0,1\}^{128}\) \
3: \((\boldsymbol{x}_0, \boldsymbol{x}_1) \leftarrow \boldsymbol{in}\) \
4: **for** \(i \in [0 \,..\, R)\) **do** \
5: &emsp;\((\boldsymbol{k}_0, \boldsymbol{k}_1) \leftarrow \bar{\boldsymbol{k}}[i]\) \
6: &emsp;\(\boldsymbol{x}_0 \leftarrow \mathsf{SubQWord}(\boldsymbol{x}_0 \oplus \boldsymbol{k}_0)\) // defined in Equation (15) \
7: &emsp;\(\boldsymbol{x}_1 \leftarrow \mathsf{SubQWord}(\boldsymbol{x}_1 \oplus \boldsymbol{k}_1)\) \
8: &emsp;\(\boldsymbol{x}_1 \leftarrow \boldsymbol{x}_1 \oplus \boldsymbol{x}_0\) \
9: &emsp;\(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \oplus (\boldsymbol{x}_1 (\lll 4)_{32})\) // word-wise cyclic left shifts \
10: &emsp;\(\boldsymbol{x}_1 \leftarrow \boldsymbol{x}_1 \oplus (\boldsymbol{x}_0 (\lll 8)_{32})\) \
11: &emsp;\(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \oplus (\boldsymbol{x}_1 (\lll 8)_{32})\) \
12: &emsp;\(\boldsymbol{x}_1 \leftarrow \boldsymbol{x}_1 \oplus (\boldsymbol{x}_0 (\lll 20)_{32})\) \
13: &emsp;\(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \oplus \boldsymbol{x}_1\) \
14: &emsp;\(\boldsymbol{x}_0 \leftarrow PL(\boldsymbol{x}_0)\) // defined in Table 7 \
15: &emsp;\(\boldsymbol{x}_1 \leftarrow PR(\boldsymbol{x}_1)\) // defined in Table 7 \
16: **end for** \
17: \(\boldsymbol{out} \leftarrow \bar{\boldsymbol{k}}[R] \oplus (\boldsymbol{x}_0 \parallel \boldsymbol{x}_1)\) \
18: **return** \(\boldsymbol{out}\)

### 4.3 The Ballet Block Cipher

The Ballet algorithm [5] is a family of block ciphers with block sizes and key sizes of 128 or 256 bits. It is designed by Cui, Wang, Fan, Hu, Fu and Huang, all Chinese researchers. This document

<!-- PDF page 23 -->

only involves the Ballet variant with a 256-bit block size and a 256-bit key size, and we use the term Ballet to represent such a variant for ease of notation. Ballet is software-friendly and we use Ballet as PRGs in uBlockith and SM4th-ti. We omit to introduce the concrete algorithms of Ballet in this document, and kindly refer to the design [5] for details.

### 4.4 The Vistrutah Block Cipher

The Vistrutah algorithm [6] is a family of larger block ciphers with block sizes and key sizes of 256 or 512 bits. It is designed by Avanzi, Chakraborthi, Chakraborty and List. We use the variant with a block size and key size of 512 bits, and call it Vistrutah in this document for ease of notation. Vistrutah offers a long version with \(R = 9\) rounds and a short version with 6 rounds, and we use the former one aimed for standard usages. On a high level, Vistrutah iterates a step function that applies two AES rounds to each 128-bit block of the state, followed by a state-wide cell permutation. We next introduce the building blocks of AES and Vistrutah.

**The AES State**. The state of AES is represented as a \(4 \times 4\) array of bytes, denoted by \(\boldsymbol{s}\). Each byte of the state is written as \(s_{r,c}\), where \(0 \le r < 4\) and \(0 \le c < 4\) denote the row and column indices, respectively. Hence, the state is of the form

\[
\boldsymbol{s} = \begin{pmatrix}
\boldsymbol{s}_{0,0} & \boldsymbol{s}_{0,1} & \boldsymbol{s}_{0,2} & \boldsymbol{s}_{0,3} \\
\boldsymbol{s}_{1,0} & \boldsymbol{s}_{1,1} & \boldsymbol{s}_{1,2} & \boldsymbol{s}_{1,3} \\
\boldsymbol{s}_{2,0} & \boldsymbol{s}_{2,1} & \boldsymbol{s}_{2,2} & \boldsymbol{s}_{2,3} \\
\boldsymbol{s}_{3,0} & \boldsymbol{s}_{3,1} & \boldsymbol{s}_{3,2} & \boldsymbol{s}_{3,3}
\end{pmatrix}.
\]

The state is interpreted in column-major order. That is, when viewing \(\boldsymbol{s}\) as a 16-byte string, one reads the entries column by column:

\[
\boldsymbol{s} = \boldsymbol{s}_{0,0}, \boldsymbol{s}_{1,0}, \boldsymbol{s}_{2,0}, \boldsymbol{s}_{3,0}, \boldsymbol{s}_{0,1}, \boldsymbol{s}_{1,1}, \boldsymbol{s}_{2,1}, \boldsymbol{s}_{3,1}, \boldsymbol{s}_{0,2}, \boldsymbol{s}_{1,2}, \boldsymbol{s}_{2,2}, \boldsymbol{s}_{3,2}, \boldsymbol{s}_{0,3}, \boldsymbol{s}_{1,3}, \boldsymbol{s}_{2,3}, \boldsymbol{s}_{3,3}.
\]

**The AES S-box**. The AES S-box is a non-linear function mapping 8 bits to 8 bits. Given an input vector \(\boldsymbol{x} = (x_0, x_1, \ldots, x_7) \in \mathbb{F}_2^8\), the S-box function \(\mathsf{SubByte}(\cdot) : \mathbb{F}_2^8 \to \mathbb{F}_2^8\) is defined as

\[
S(\boldsymbol{x}) = \boldsymbol{A} \cdot I(\boldsymbol{x}) + \boldsymbol{c}, \tag{19}
\]

where \(I(\boldsymbol{x})\) is the patched inversion over \(\mathrm{GF}(2^8)\). It first transforms \(\boldsymbol{x}\) into a field element \(x \in \mathrm{GF}(2^8)\), and then outputs the inverse of \(x\) if \(x \ne 0\), otherwise outputs 0. The form of \(\boldsymbol{A}\) and \(\boldsymbol{c}\) is

\[
\boldsymbol{A} = \begin{pmatrix}
1 & 0 & 0 & 0 & 1 & 1 & 1 & 1 \\
1 & 1 & 0 & 0 & 0 & 1 & 1 & 1 \\
1 & 1 & 1 & 0 & 0 & 0 & 1 & 1 \\
1 & 1 & 1 & 1 & 0 & 0 & 0 & 1 \\
1 & 1 & 1 & 1 & 1 & 0 & 0 & 0 \\
0 & 1 & 1 & 1 & 1 & 1 & 0 & 0 \\
0 & 0 & 1 & 1 & 1 & 1 & 1 & 0 \\
0 & 0 & 0 & 1 & 1 & 1 & 1 & 1
\end{pmatrix}, \quad
\boldsymbol{c} = \begin{pmatrix} 1 \\ 1 \\ 0 \\ 0 \\ 0 \\ 1 \\ 1 \\ 0 \end{pmatrix}.
\]

The irreducible polynomial is

\[
m(t) = t^8 + t^4 + t^3 + t + 1 \in \mathbb{F}_2[t]. \tag{20}
\]

For an AES state \(\boldsymbol{s}\), define \(\mathsf{SubBytes}(\boldsymbol{s})\) such that each byte is applied via SubByte independently.

Accordingly, the inverse affine component of the AES S-box is given by

\[
\boldsymbol{u} = \boldsymbol{A}^{-1} \cdot \boldsymbol{y} + \boldsymbol{c}',
\]

<!-- PDF page 24 -->

where

\[
\boldsymbol{A}^{-1} = \begin{pmatrix}
0 & 0 & 1 & 0 & 0 & 1 & 0 & 1 \\
1 & 0 & 0 & 1 & 0 & 0 & 1 & 0 \\
0 & 1 & 0 & 0 & 1 & 0 & 0 & 1 \\
1 & 0 & 1 & 0 & 0 & 1 & 0 & 0 \\
0 & 1 & 0 & 1 & 0 & 0 & 1 & 0 \\
0 & 0 & 1 & 0 & 1 & 0 & 0 & 1 \\
1 & 0 & 0 & 1 & 0 & 1 & 0 & 0 \\
0 & 1 & 0 & 0 & 1 & 0 & 1 & 0
\end{pmatrix}, \quad
\boldsymbol{c}' = \begin{pmatrix} 1 \\ 0 \\ 1 \\ 0 \\ 0 \\ 0 \\ 0 \\ 0 \end{pmatrix}.
\]

Equalivently, for each bit position \(0 \le j < 8\), one has

\[
u_j = y_{(j-1) \bmod 8} \oplus y_{(j-3) \bmod 8} \oplus y_{(j-6) \bmod 8} \oplus c'_j, \tag{21}
\]

where \(c'_j = 1\) if \(j \in \{0, 2\}\), and \(c'_j = 0\) otherwise.

**ShiftRows**. The ShiftRows transformation cyclically shifts the bytes in each row of the AES state to the left by different offsets. For AES with a \(4 \times 4\) state, the first row is not shifted, while the second, third, and fourth rows are shifted to the left by 1, 2, and 3 byte positions, respectively.

More precisely, for a state

\[
\boldsymbol{s} = \begin{pmatrix}
\boldsymbol{s}_{0,0} & \boldsymbol{s}_{0,1} & \boldsymbol{s}_{0,2} & \boldsymbol{s}_{0,3} \\
\boldsymbol{s}_{1,0} & \boldsymbol{s}_{1,1} & \boldsymbol{s}_{1,2} & \boldsymbol{s}_{1,3} \\
\boldsymbol{s}_{2,0} & \boldsymbol{s}_{2,1} & \boldsymbol{s}_{2,2} & \boldsymbol{s}_{2,3} \\
\boldsymbol{s}_{3,0} & \boldsymbol{s}_{3,1} & \boldsymbol{s}_{3,2} & \boldsymbol{s}_{3,3}
\end{pmatrix},
\]

the output of ShiftRows is

\[
\mathsf{ShiftRows}(\boldsymbol{s}) = \begin{pmatrix}
\boldsymbol{s}_{0,0} & \boldsymbol{s}_{0,1} & \boldsymbol{s}_{0,2} & \boldsymbol{s}_{0,3} \\
\boldsymbol{s}_{1,1} & \boldsymbol{s}_{1,2} & \boldsymbol{s}_{1,3} & \boldsymbol{s}_{1,0} \\
\boldsymbol{s}_{2,2} & \boldsymbol{s}_{2,3} & \boldsymbol{s}_{2,0} & \boldsymbol{s}_{2,1} \\
\boldsymbol{s}_{3,3} & \boldsymbol{s}_{3,0} & \boldsymbol{s}_{3,1} & \boldsymbol{s}_{3,2}
\end{pmatrix}.
\]

**MixColumns**. The MixColumns transformation applies an \(\mathbb{F}_2^8\)-linear transformation to each column of the AES state independently. More precisely, each column of the state is viewed as a vector of four bytes over \(\mathrm{GF}(2^8)\), and is multiplied by a fixed \(4 \times 4\) matrix over \(\mathrm{GF}(2^8)\).

Let \(\boldsymbol{s}' = \mathsf{MixColumns}(\boldsymbol{s})\). Then, for each column index \(0 \le c < 4\), it holds that

\[
\begin{pmatrix} \boldsymbol{s}'_{0,c} \\ \boldsymbol{s}'_{1,c} \\ \boldsymbol{s}'_{2,c} \\ \boldsymbol{s}'_{3,c} \end{pmatrix}
=
\begin{pmatrix}
\mathtt{02} & \mathtt{03} & \mathtt{01} & \mathtt{01} \\
\mathtt{01} & \mathtt{02} & \mathtt{03} & \mathtt{01} \\
\mathtt{01} & \mathtt{01} & \mathtt{02} & \mathtt{03} \\
\mathtt{03} & \mathtt{01} & \mathtt{01} & \mathtt{02}
\end{pmatrix}
\begin{pmatrix} \boldsymbol{s}_{0,c} \\ \boldsymbol{s}_{1,c} \\ \boldsymbol{s}_{2,c} \\ \boldsymbol{s}_{3,c} \end{pmatrix}.
\]

Here, the bytes of the state are interpreted as elements of \(\mathrm{GF}(2^8)\). The constants \(\{\mathtt{01}\}\), \(\{\mathtt{02}\}\), and \(\mathtt{03}\) denote field elements in \(\mathrm{GF}(2^8)\), where \(\{\mathtt{01}\} = 1\), \(\{\mathtt{02}\} = \alpha\), and \(\mathtt{03} = \alpha + 1\), with \(\alpha\) being the generator of \(\mathrm{GF}(2^8)\) such that \(m(\alpha) = 0\) in Equation (20).

We also need the inverse operation InvMixColumns. Let \(\boldsymbol{s} = \mathsf{InvMixColumns}(\boldsymbol{s}')\). Then, for each column index \(0 \le c < 4\), it holds that

\[
\begin{pmatrix} \boldsymbol{s}_{0,c} \\ \boldsymbol{s}_{1,c} \\ \boldsymbol{s}_{2,c} \\ \boldsymbol{s}_{3,c} \end{pmatrix}
=
\begin{pmatrix}
\mathtt{0e} & \mathtt{0b} & \mathtt{0d} & \mathtt{09} \\
\mathtt{09} & \mathtt{0e} & \mathtt{0b} & \mathtt{0d} \\
\mathtt{0d} & \mathtt{09} & \mathtt{0e} & \mathtt{0b} \\
\mathtt{0b} & \mathtt{0d} & \mathtt{09} & \mathtt{0e}
\end{pmatrix}
\begin{pmatrix} \boldsymbol{s}'_{0,c} \\ \boldsymbol{s}'_{1,c} \\ \boldsymbol{s}'_{2,c} \\ \boldsymbol{s}'_{3,c} \end{pmatrix}.
\]

Here, the bytes of the state are interpreted as elements of \(\mathrm{GF}(2^8)\). The constants \(\mathtt{09}\), \(\mathtt{0b}\), \(\mathtt{0d}\), and \(\mathtt{0e}\) denote field elements in \(\mathrm{GF}(2^8)\), where

\[
\mathtt{09} = \alpha^3 + 1, \qquad \mathtt{0b} = \alpha^3 + \alpha + 1, \qquad \{0d\} = \alpha^3 + \alpha^2 + 1, \qquad \mathtt{0e} = \alpha^3 + \alpha^2 + \alpha.
\]

<!-- PDF page 25 -->

**AESRound and AESFinalRound.** Given \(\boldsymbol{x}, \boldsymbol{k} \in (\mathbb{F}_2^8)^{16}\), define \(\mathsf{AESRound}(\boldsymbol{x}, \boldsymbol{k})\) as

\[
\mathsf{AESRound}(\boldsymbol{x}, \boldsymbol{k}) = \mathsf{MixColumns}(\mathsf{ShiftRows}(\mathsf{SubBytes}(\boldsymbol{x}))) \oplus \boldsymbol{k}.
\]

Similarly, define the final AES round AESFinalRound omitting the MixColumns layer, *i.e.*,

\[
\mathsf{AESFinalRound}(\boldsymbol{x}, \boldsymbol{k}) = \mathsf{ShiftRows}(\mathsf{SubBytes}(\boldsymbol{x})) \oplus \boldsymbol{k}.
\]

We next introduce the building blocks of Vistrutah.

**RotByte.** \(\mathsf{Vistrutah.RotByte}_s(\cdot)\) denotes the cyclic rotation of a 128-bit branch by \(s\) bytes.

**\(\mathsf{Vistrutah.RotByte}_s(\boldsymbol{x})\)**

**Input:** A 128-bit string \(\boldsymbol{x} = (\boldsymbol{x}[0], \ldots, \boldsymbol{x}[15])\) represented as 16 bytes, and a shift value \(s \in \{0, \ldots, 15\}\) \
**Output:** A 128-bit string \(\boldsymbol{y} = (\boldsymbol{y}[0], \ldots, \boldsymbol{y}[15])\) \
1: **for** \(i = 0\) **to** \(15\) **do** \
2: &emsp;\(\boldsymbol{y}[i] \leftarrow \boldsymbol{x}[(i + s) \bmod 16]\) \
3: **end for** \
4: **return** \(\boldsymbol{y}\)

**Mix.** Vistrutah.Mix denotes the byte-wise inter-branch permutation over the 512-bit state.

**\(\mathsf{Vistrutah.Mix}(\boldsymbol{s}_0, \boldsymbol{s}_1, \boldsymbol{s}_2, \boldsymbol{s}_3)\)**

**Input:** Four 128-bit branches \(\boldsymbol{s}_0, \boldsymbol{s}_1, \boldsymbol{s}_2, \boldsymbol{s}_3\), each viewed as 16 bytes \
**Output:** Four 128-bit branches \((\boldsymbol{s}'_0, \boldsymbol{s}'_1, \boldsymbol{s}'_2, \boldsymbol{s}'_3)\) \
1: Parse \(\boldsymbol{s}_b = (s_b[0], \ldots, s_b[15]) \in (\mathbb{F}_2^8)^{16}\) for each \(b \in [0, 3]\) \
2: Let \(\pi_{\mathsf{mix}} = (0, 1, 2, 3, 8, 9, 10, 11, 4, 5, 6, 7, 12, 13, 14, 15)\). \
3: **new** \(\boldsymbol{t}[0 \,..\, 63] \in (\mathbb{F}_2^8)^{64}\) \
4: **for** \(j = 0\) **to** \(15\) **do** \
5: &emsp;\(u \leftarrow \pi_{\mathsf{mix}}[j]\) \
6: &emsp;\(\boldsymbol{t}[4j + 0] \leftarrow s_0[u]\) \
7: &emsp;\(\boldsymbol{t}[4j + 1] \leftarrow s_1[u]\) \
8: &emsp;\(\boldsymbol{t}[4j + 2] \leftarrow s_2[u]\) \
9: &emsp;\(\boldsymbol{t}[4j + 3] \leftarrow s_3[u]\) \
10: **end for** \
11: Parse \(\boldsymbol{s}'_0 \Vert \boldsymbol{s}'_1 \Vert \boldsymbol{s}'_2 \Vert \boldsymbol{s}'_3 \leftarrow \boldsymbol{t}[0] \Vert \boldsymbol{t}[1] \Vert \cdots \Vert \boldsymbol{t}[63]\). \
12: **return** \((\boldsymbol{s}'_0, \boldsymbol{s}'_1, \boldsymbol{s}'_2, \boldsymbol{s}'_3)\)

**Shuffle.** The Vistrutah.Shuffle transformation is a byte permutation on a 256-bit input. It takes a 256-bit string represented as 32 bytes and rearranges these bytes according to a fixed permutation.

#### 4.4.1 The Encryption Routine of Vistrutah

The key schedule routine of Vistrutah does not involve any S-boxes, so we describe the key schedule and encryption routines in one function named as Vistrutah.Encryption.

Vistrutah.Encryption operates on a 512-bit input \(\boldsymbol{in}\), which is parsed into 4 128-bit branches \(\boldsymbol{in}_0, \boldsymbol{in}_1, \boldsymbol{in}_2, \boldsymbol{in}_3\). The 512-bit initial key \(\boldsymbol{k}\) is parsed into 4 128-bit branches \(\boldsymbol{k}_0, \boldsymbol{k}_1, \boldsymbol{k}_2, \boldsymbol{k}_3\).

First, the fixed branch keys are defined by \(FK_0 = \boldsymbol{k}_0\) and \(FK_1 = \boldsymbol{k}_1\), while \(FK_2 \Vert FK_3 = \mathsf{Vistrutah.Shuffle}(\boldsymbol{k}_2 \Vert \boldsymbol{k}_3)\). The initial round-key state is then set as \(RK_0 = FK_1\), \(RK_1 = FK_0\), \(RK_2 = FK_3\), and \(RK_3 = FK_2\). Encryption starts with a whitening step, where each input branch is xored with the corresponding round-key branch. The resulting state branches are then independently processed by one application of AESRound using the fixed keys \(FK_0, FK_1, FK_2, FK_3\).

<!-- PDF page 26 -->

**\(\mathsf{Vistrutah.Shuffle}(\boldsymbol{x})\)**

**Input:** A 256-bit string \(\boldsymbol{x} = (\boldsymbol{x}[0], \ldots, \boldsymbol{x}[31])\), each is a byte \
**Output:** A 256-bit string \(\boldsymbol{y} = (\boldsymbol{y}[0], \ldots, \boldsymbol{y}[31])\), each is a byte \
1: Let \
\(\pi_{\mathsf{Shuffle}} = (30, 29, 8, 23, 10, 9, 20, 3, 22, 21, 0, 31, 2, 1, 28, 11, 14, 13, 24, 7, 26, 25, 4, 19, 6, 5, 16, 15, 18, 17, 12, 27)\). \
2: **for** \(i = 0\) **to** \(31\) **do** \
3: &emsp;\(\boldsymbol{y}[i] \leftarrow \boldsymbol{x}[\pi_{\mathsf{kexp}}[i]]\) \
4: **end for** \
5: **return** \(\boldsymbol{y}\)

In each intermediate step, the four state branches first undergo one zero-key AES-like round, then the inter-branch mixing layer Vistrutah.Mix, and then a round-key update. More precisely, \(RK_0\) and \(RK_2\) are rotated by 5 bytes, whereas \(RK_1\) and \(RK_3\) are rotated by 10 bytes. The updated round keys are xored into the four state branches, and in addition the round constant \(RC_{i-1}\) is injected into the first branch only. The round constants \(RC_0, RC_1, \ldots, RC_7 \in \{0,1\}^{128}\) are defined as

\[
\begin{aligned}
RC_0 &= \mathtt{243F6A8885A308D313198A2E03707344},\\
RC_1 &= \mathtt{A4093822299F31D0082EFA98EC4E6C89},\\
RC_2 &= \mathtt{452821E638D01377BE5466CF34E90C6C},\\
RC_3 &= \mathtt{C0AC29B7C97C50DD3F84D5B5B5470917},\\
RC_4 &= \mathtt{9216D5D98979FB1BD1310BA698DFB5AC},\\
RC_5 &= \mathtt{2FFD72DBD01ADFB7B8E1AFED6A267E96},\\
RC_6 &= \mathtt{BA7C9045F12C7F9924A19947B3916CF7},\\
RC_7 &= \mathtt{0801F2E2858EFC16636920D871574E69}.
\end{aligned}
\]

After that, the four branches are again processed independently by AESRound with the fixed keys \(FK_0, FK_1, FK_2, FK_3\).

After the last intermediate step, the round keys are rotated once more in the same manner, and the cipher terminates with a final AES-like layer AESFinalRound applied independently to the four 128-bit branches using \(RK_0, RK_1, RK_2, RK_3\), respectively. The ciphertext is finally obtained as \(\boldsymbol{out} = \boldsymbol{s}_0 \Vert \boldsymbol{s}_1 \Vert \boldsymbol{s}_2 \Vert \boldsymbol{s}_3\).

### 4.5 Pseudo-Random Generators

Our signature schemes instantiate the corresponding CTR-based block ciphers as pseudo-random generators with a 128-bit initialization vector \(\mathsf{iv}\) and a 32-bit tweak \(\mathsf{twk}\). These parameters provide domain separation across different uses of the PRG and thereby improve concrete security against multi-target attacks. The value \(\mathsf{iv}\) is sampled freshly for each signature, whereas \(\mathsf{twk}\) is varied for each distinct use within the signing and verification procedures. The PRG uses four auxiliary functions: BitDec, NumRec, AddToUpperWord, and AddToLowerWord.

- BitDec decomposes an integer \(i\) into a \(d\)-bit string in LSB-first order.
- NumRec is the inverse reconstruction procedure, which maps a bit string of length \(d\) uniquely to an integer in the interval \([0, 2^d)\). Clearly, \(\mathsf{NumRec}(d, \mathsf{BitDec}(i, d)) = i\) for all \(i \in [0, 2^d)\).
- AddToUpperWord takes a 128-bit input \(\mathsf{iv} = (\mathsf{iv}_0, \mathsf{iv}_1, \mathsf{iv}_2, \mathsf{iv}_3)\) and a 32-bit word \(\alpha\), and outputs an updated 128-bit value \(\mathsf{iv}'\). It interprets \(\mathsf{iv}_3\) as the upper 32-bit word of \(\mathsf{iv}\) in little-endian order, converts it to an integer via NumRec, adds \(\alpha\) modulo \(2^{32}\), converts the result back to a 32-bit string via BitDec, and replaces the last word accordingly. The other three words remain unchanged, leaving the lower 96 bits unchanged.

<!-- PDF page 27 -->

**\(\mathsf{Vistrutah.Encryption}(\boldsymbol{in}, \boldsymbol{k})\)**

**Input:** \(\boldsymbol{in} \in \{0,1\}^{512}\), \(K \in \{0,1\}^{512}\) \
**Output:** \(\boldsymbol{out} \in \{0,1\}^{512}\) \
1: **new** \(\boldsymbol{in}_0, \boldsymbol{in}_1, \boldsymbol{in}_2, \boldsymbol{in}_3 \in \{0,1\}^{128} \leftarrow \boldsymbol{in}\) \
2: **new** \(\boldsymbol{k}_0, \boldsymbol{k}_1, \boldsymbol{k}_2, \boldsymbol{k}_3 \in \{0,1\}^{128}\) \
3: **new** \(FK_0, FK_1, FK_2, FK_3 \in \{0,1\}^{128}\) \
4: **new** \(RK_0, RK_1, RK_2, RK_3 \in \{0,1\}^{128}\) \
5: **new** \(\boldsymbol{s}_0, \boldsymbol{s}_1, \boldsymbol{s}_2, \boldsymbol{s}_3 \in \{0,1\}^{128}\) \
6: \((\boldsymbol{k}_0, \boldsymbol{k}_1, \boldsymbol{k}_2, \boldsymbol{k}_3) \leftarrow K\) \
7: \(FK_0 \leftarrow \boldsymbol{k}_0,\ \ FK_1 \leftarrow \boldsymbol{k}_1\) \
8: \((FK_2 \Vert FK_3) \leftarrow \mathsf{Vistrutah.Shuffle}(\boldsymbol{k}_2 \Vert \boldsymbol{k}_3)\) \
9: \(RK_0 \leftarrow FK_1,\ \ RK_1 \leftarrow FK_0,\ \ RK_2 \leftarrow FK_3,\ \ RK_3 \leftarrow FK_2\) \
10: \(\boldsymbol{s}_0 \leftarrow \boldsymbol{in}_0 \oplus RK_0\) \
11: \(\boldsymbol{s}_1 \leftarrow \boldsymbol{in}_1 \oplus RK_1\) \
12: \(\boldsymbol{s}_2 \leftarrow \boldsymbol{in}_2 \oplus RK_2\) \
13: \(\boldsymbol{s}_3 \leftarrow \boldsymbol{in}_3 \oplus RK_3\) \
14: \(\boldsymbol{s}_0 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_0, FK_0)\) \
15: \(\boldsymbol{s}_1 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_1, FK_1)\) \
16: \(\boldsymbol{s}_2 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_2, FK_2)\) \
17: \(\boldsymbol{s}_3 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_3, FK_3)\) \
18: **for** \(i \in [1 \,..\, R/2)\) **do** \
19: &emsp;\(\boldsymbol{s}_0 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_0, \mathbf{0}^{128})\) \
20: &emsp;\(\boldsymbol{s}_1 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_1, \mathbf{0}^{128})\) \
21: &emsp;\(\boldsymbol{s}_2 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_2, \mathbf{0}^{128})\) \
22: &emsp;\(\boldsymbol{s}_3 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_3, \mathbf{0}^{128})\) \
23: &emsp;\((\boldsymbol{s}_0, \boldsymbol{s}_1, \boldsymbol{s}_2, \boldsymbol{s}_3) \leftarrow \mathsf{Vistrutah.Mix}(\boldsymbol{s}_0, \boldsymbol{s}_1, \boldsymbol{s}_2, \boldsymbol{s}_3)\) \
24: &emsp;\(RK_0 \leftarrow \mathsf{Vistrutah.RotByte}_{5}(RK_0)\) \
25: &emsp;\(RK_1 \leftarrow \mathsf{Vistrutah.RotByte}_{10}(RK_1)\) \
26: &emsp;\(RK_2 \leftarrow \mathsf{Vistrutah.RotByte}_{5}(RK_2)\) \
27: &emsp;\(RK_3 \leftarrow \mathsf{Vistrutah.RotByte}_{10}(RK_3)\) \
28: &emsp;\(\boldsymbol{s}_0 \leftarrow \boldsymbol{s}_0 \oplus RK_0 \oplus RC_{i-1}\) \
29: &emsp;\(\boldsymbol{s}_1 \leftarrow \boldsymbol{s}_1 \oplus RK_1\) \
30: &emsp;\(\boldsymbol{s}_2 \leftarrow \boldsymbol{s}_2 \oplus RK_2\) \
31: &emsp;\(\boldsymbol{s}_3 \leftarrow \boldsymbol{s}_3 \oplus RK_3\) \
32: &emsp;\(\boldsymbol{s}_0 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_0, FK_0)\) \
33: &emsp;\(\boldsymbol{s}_1 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_1, FK_1)\) \
34: &emsp;\(\boldsymbol{s}_2 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_2, FK_2)\) \
35: &emsp;\(\boldsymbol{s}_3 \leftarrow \mathsf{AESRound}(\boldsymbol{s}_3, FK_3)\) \
36: **end for** \
37: \(RK_0 \leftarrow \mathsf{Vistrutah.RotByte}_{5}(RK_0)\) \
38: \(RK_1 \leftarrow \mathsf{Vistrutah.RotByte}_{10}(RK_1)\) \
39: \(RK_2 \leftarrow \mathsf{Vistrutah.RotByte}_{5}(RK_2)\) \
40: \(RK_3 \leftarrow \mathsf{Vistrutah.RotByte}_{10}(RK_3)\) \
41: \(\boldsymbol{s}_0 \leftarrow \mathsf{AESFinalRound}(\boldsymbol{s}_0, RK_0)\) \
42: \(\boldsymbol{s}_1 \leftarrow \mathsf{AESFinalRound}(\boldsymbol{s}_1, RK_1)\) \
43: \(\boldsymbol{s}_2 \leftarrow \mathsf{AESFinalRound}(\boldsymbol{s}_2, RK_2)\) \
44: \(\boldsymbol{s}_3 \leftarrow \mathsf{AESFinalRound}(\boldsymbol{s}_3, RK_3)\) \
45: \(\boldsymbol{out} \leftarrow \boldsymbol{s}_0 \Vert \boldsymbol{s}_1 \Vert \boldsymbol{s}_2 \Vert \boldsymbol{s}_3\) \
46: **return** \(\boldsymbol{out}\)

<!-- PDF page 28 -->

- AddToLowerWord takes a 128-bit input \(\mathsf{iv} = (\mathsf{iv}_0, \mathsf{iv}_1, \mathsf{iv}_2, \mathsf{iv}_3)\) and a 32-bit word \(\alpha\), and outputs an updated 128-bit value \(\mathsf{iv}'\). It interprets \(\mathsf{iv}_0\) as the lower 32-bit word of \(\mathsf{iv}\) in little-endian order, converts it to an integer via NumRec, adds \(\alpha\) modulo \(2^{32}\), converts the result back to a 32-bit string via BitDec, and replaces the first word accordingly. The other three words remain unchanged, leaving the upper 96 bits unchanged.

PRG realizes a tweakable pseudorandom generator from block ciphers in CTR mode. Given a seed \(\mathsf{sd}\), an initial value \(\mathsf{iv}\), a tweak \(\mathsf{twk}\), and a desired output length \(m\), the algorithm first derives the round-key vector \(\bar{\boldsymbol{k}}\) using the key schedule routine. It then computes

\[
\mathsf{iv}' \leftarrow \mathsf{AddToUpperWord}(\mathsf{iv}, \mathsf{twk}),
\]

thereby injecting the tweak into the upper 32-bit word of the \(\mathsf{iv}\). Next, for successive counter values \(i = 0, 1, 2, \ldots\), it encrypts

\[
\mathsf{AddToLowerWord}(\mathsf{iv}', i),
\]

so that the lower 32-bit word acts as the CTR counter and is incremented modulo \(2^{32}\), while the upper 32-bit word remains reserved for domain separation through \(\mathsf{twk}\). The resulting ciphertext blocks are concatenated, and the output is truncated to its first \(m\) bits. Thus, the upper word of \(\mathsf{iv}\) is used for tweak incorporation, whereas the lower word carries the block counter, keeping the two roles cleanly separated.

**\(\mathsf{BitDec}(i, d)\)**

**Input:** \(i \in \mathbb{N},\ d \in \mathbb{N}\) \
**Output:** \((b_0, \ldots, b_{d-1}) \in \{0,1\}^d\) \
1: **for** \(j \in [0 \,..\, d-1]\) **do** \
2: &emsp;\(b_j \leftarrow i \bmod 2\) \
3: &emsp;\(i \leftarrow (i - b_j)/2\) \
4: **end for** \
5: **return** \((b_0, \ldots, b_{d-1})\)

**\(\mathsf{NumRec}(d, (b_0, \ldots, b_{d-1}))\)**

**Input:** \(d \in \mathbb{N},\ (b_0, \ldots, b_{d-1}) \in \{0,1\}^d\) \
**Output:** \(x \in \mathbb{N}\) \
1: **return** \(\sum_{j=0}^{d-1} b_j \cdot 2^j\)

**\(\mathsf{AddToUpperWord}(\mathsf{iv} = (\mathsf{iv}_0, \ldots, \mathsf{iv}_3), \alpha)\)**

**Input:** \(\mathsf{iv}_i \in \{0,1\}^{32}\), \(\alpha \in [0 \,..\, 2^{32})\) \
**Output:** \(\mathsf{iv}' \in \{0,1\}^{128}\) \
1: // \(\mathsf{iv}_3\) is “upper” 32 bits in little-endian order \
2: \(\mathsf{iv}'_3 \leftarrow \mathsf{NumRec}(32, \mathsf{iv}_3) + \alpha \bmod 2^{32}\) \
3: **return** \((\mathsf{iv}_0, \mathsf{iv}_1, \mathsf{iv}_2, \mathsf{BitDec}(\mathsf{iv}'_3))\)

<!-- PDF page 29 -->

**\(\mathsf{AddToLowerWord}(\mathsf{iv}, \alpha)\)**

**Input:** \(\mathsf{iv}_i \in \{0,1\}^{32}\), \(\alpha \in [0 \,..\, 2^{32})\) \
**Output:** \(\mathsf{iv}' \in \{0,1\}^{128}\) \
1: // \(\mathsf{iv}_0\) is “lower” 32 bits in little-endian order \
2: \(\mathsf{iv}'_0 \leftarrow \mathsf{NumRec}(32, \mathsf{iv}_0) + \alpha \bmod 2^{32}\) \
3: **return** \((\mathsf{BitDec}(\mathsf{iv}'_0), \mathsf{iv}_1, \mathsf{iv}_2, \mathsf{iv}_3)\)

**\(\mathsf{PRG}(\mathsf{sd}, \mathsf{iv}, \mathsf{twk}; m)\)**

**Input:** \(\mathsf{sd} \in \{0,1\}^{\lambda},\ \mathsf{iv} \in \{0,1\}^{128},\ \mathsf{twk} \in \{0,1\}^{32},\ m \in \mathbb{N}\) \
**Output:** \(\boldsymbol{s} \in \{0,1\}^m\) \
1: \(h \leftarrow \lfloor m/128 \rfloor\) \
2: \(rem \leftarrow m - 128 \cdot h\) \
3: \(\bar{\boldsymbol{k}} \leftarrow \mathsf{SM4.KeyExpansion}(\mathsf{sd})\) or \(\mathsf{uBlock.KeyExpansion}(\mathsf{sd})\) \
4: \(\mathsf{iv}' \leftarrow \mathsf{AddToUpperWord}(\mathsf{iv}, \mathsf{twk})\) \
5: **for** \(i \in [0 \,..\, h)\) **do** \
6: &emsp;\(\boldsymbol{s}_i \leftarrow \mathrm{SM4}.\mathsf{SM4.Encryption}\big(\bar{\boldsymbol{k}},\ \mathsf{AddToLowerWord}(\mathsf{iv}', i)\big)\) \
7: **end for** \
8: **return** \(\boldsymbol{s}_0 \Vert \cdots \Vert \boldsymbol{s}_{h-2} \Vert \boldsymbol{s}_{h-1}[0 \,..\, rem - 1]\)

### 4.6 Linear Universal Hash Functions

The VOLE consistency check and the constraint validity check are achieved via linear universal hash functions. We adapt the two functions from FAEST [21] with \(\epsilon\)-almost universal and \(\epsilon\)-uniform properties as defined below.

**Definition 1 (\(\epsilon\)-almost universal and uniform hash [21]).** A family of linear hash functions is a family of matrices \(\mathcal{H} \subseteq \mathbb{F}_q^{r \times n}\). The family is \(\varepsilon\)-almost universal if for any non-zero \(\boldsymbol{x} \in \mathbb{F}_q^n\),

\[
\Pr_{\boldsymbol{H} \leftarrow \mathcal{H}} \left[ \boldsymbol{H}\boldsymbol{x} = \mathbf{0} \right] \le \varepsilon.
\]

The family is \(\varepsilon\)-almost uniform, if for any non-zero \(\boldsymbol{x} \in \mathbb{F}_q^n\) and for any \(\boldsymbol{v} \in \mathbb{F}_q^r\),

\[
\Pr_{\boldsymbol{H} \leftarrow \mathcal{H}} \left[ \boldsymbol{H}\boldsymbol{x} = \boldsymbol{v} \right] \le \varepsilon.
\]

Our hashes must also satisfy the following hiding property, and Lemma 1 gives a method to transform a uniform hash family into a hiding one.

**Definition 2 (Hiding property of linear hash).** A matrix \(\boldsymbol{H} \in \mathbb{F}_q^{r \times (n+h)}\) is \(\mathbb{F}_q^n\)-hiding if the distribution of \(\boldsymbol{H}\boldsymbol{v}\) is independent from \(\boldsymbol{v}_{[0..n)}\) when \(\boldsymbol{v}_{[n..n+h)} \xleftarrow{\$} \mathbb{F}_q^h\). A hash family \(\mathcal{H} \subseteq \mathbb{F}_q^{r \times (n+h)}\) is \(\mathbb{F}_q^n\)-hiding if every \(\boldsymbol{H} \in \mathcal{H}\) is \(\mathbb{F}_q^n\)-hiding.

**Lemma 1 (Transforming a uniform linear hash to universal and hiding [21]).** Suppose a \(\epsilon\)-almost uniform hash family \(\mathcal{H} \subseteq \mathbb{F}_q^{r \times (n+h)}\). Let \(\mathcal{H}' \subseteq \mathbb{F}_q^{r \times (n+r)}\) be another family \(\{[\boldsymbol{H}, \boldsymbol{I}_r], \boldsymbol{H} \in \mathcal{H}\}\), where \(\boldsymbol{I}_r \in \mathbb{F}_q^{r \times r}\) is an identity matrix. Then, it holds that \(\mathcal{H}'\) is a \(\epsilon\)-almost universal and \(\mathbb{F}_q^n\)-hiding linear hash family.

We next give the concrete constructions of VOLEHash and ZKHash, used in the VOLE consistency check and the constraint validity check, respectively. Before presenting these constructions, we first introduce two auxiliary functions: ToField and ToBits. The ToField algorithm maps a bit string \(\boldsymbol{x} \in \{0,1\}^{nk}\), for an integer \(n \ge 1\), into a vector of field elements \(\boldsymbol{y} \in \mathbb{F}_{2^k}^n\) using little-endian

<!-- PDF page 30 -->

**\(\mathsf{ToField}(\boldsymbol{x}, k)\)**

**Input:** \(\boldsymbol{x} \in \{0,1\}^{nk}\) \
**Output:** \(\boldsymbol{y} \in \mathbb{F}_{2^k}^n\) \
1: let \(\alpha_k \in \mathbb{F}_{2^k}\) // The generator of \(\mathbb{F}_{2^k}\) \
2: **if** \(\boldsymbol{x} \in \{0,1\}^k\) **then** \
3: &emsp;**return** \(y \leftarrow \sum_{i=0}^{k-1} \boldsymbol{x}[i] \cdot \alpha_k^i\) \
4: **else if** \(\boldsymbol{x} \in \{0,1\}^{nk}\) **then** \
5: &emsp;**new** \(\boldsymbol{y} \in \mathbb{F}_{2^k}^n\) \
6: &emsp;**for** \(i \in [0..n)\) **do** \
7: &emsp;&emsp;\(\boldsymbol{y}[i] \leftarrow \sum_{j=0}^{k-1} \boldsymbol{x}[ik + j] \cdot \alpha_k^j\) \
8: &emsp;**end for** \
9: &emsp;**return** \(\boldsymbol{y}\) \
10: **else** \
11: &emsp;**return** \(\perp\) \
12: **end if**

**\(\mathsf{ToBits}(x; k, n)\)**

1: **new** \(\boldsymbol{x} \in \{0,1\}^{nk}\) \
2: **for** \(i \in [0..n)\) **do** \
3: &emsp;Parse \(x_0 + x_1 \alpha_k + \cdots + x_{k-1} \alpha_k^{k-1} = x[i]\) for \(x_j \in \mathbb{F}_2\) \
4: &emsp;\(\boldsymbol{x}_i \leftarrow x_0 \Vert \cdots \Vert x_{k-1} \in \{0,1\}^k\) \
5: &emsp;\(\boldsymbol{x} \leftarrow \boldsymbol{x} \Vert \boldsymbol{x}_i\) \
6: **end for** \
7: **return** \(\boldsymbol{x} \in \{0,1\}^{nk}\)

ordering. Conversely, the ToBits algorithm maps a vector of field elements \(\boldsymbol{x} \in \mathbb{F}_{2^k}^n\), for an integer \(n \ge 1\), into a bit string \(\boldsymbol{y} \in \{0,1\}^{nk}\).

**VOLEHash.** The VOLEHash algorithm verifies the consistency of VOLE correlations by operating on inputs in \(\mathbb{F}_2^{\hat{\ell}}\), where \(\hat{\ell} = \ell + d\lambda_{\mathbb{F}} + B\). Here, \(\ell\) denotes the witness length, and \(B = 16\) is a security parameter adapted from [9].

To construct the hash, we first map the seed \(\mathsf{sd}\) into \((r_0, r_1, r_2, r_3, s, t) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^5 \times \mathbb{F}_{2^{64}}\) via ToField. The input \(\boldsymbol{x} \in \mathbb{F}_2^{\hat{\ell}}\) is split into \((\boldsymbol{x}_0, \boldsymbol{x}_1)\), where \(\boldsymbol{x}_0 \in \{0,1\}^{\hat{\ell} - \lambda_{\mathbb{F}} - B}\) is padded to a length that is a multiple of \(\lambda_{\mathbb{F}}\), and \(\boldsymbol{x}_1 \in \{0,1\}^{\lambda_{\mathbb{F}} + B}\). We then parse \(\boldsymbol{x}_0\) via ToField in two ways: first as a vector \(\hat{\boldsymbol{y}}\) of \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) elements, and second as a vector \(\bar{\boldsymbol{y}}\) of \(\mathbb{F}_{2^{64}}\) elements. Next, we compute

\[
\begin{aligned}
h_0 &= \hat{y}_0 s^{\ell'/\lambda_{\mathbb{F}} - 1} + \hat{y}_1 s^{\ell'/\lambda_{\mathbb{F}} - 2} + \cdots + \hat{y}_{\ell'/\lambda_{\mathbb{F}} - 2} s + \hat{y}_{\ell'/\lambda_{\mathbb{F}} - 1} \quad \text{in } \mathbb{F}_{2^{\lambda_{\mathbb{F}}}},\\
h_1 &= \bar{y}_0 t^{\ell'/64 - 1} + \bar{y}_1 t^{\ell'/64 - 2} + \cdots + \bar{y}_{\ell'/64 - 2} t + \bar{y}_{\ell'/64 - 1} \quad \text{in } \mathbb{F}_{2^{64}},
\end{aligned}
\]

where

\[
\ell' = \lambda_{\mathbb{F}} \cdot \left\lceil \frac{\hat{\ell} - \lambda_{\mathbb{F}} - B}{\lambda_{\mathbb{F}}} \right\rceil
\]

is the padded length of \(\boldsymbol{x}_0\). To combine these two hash values, we view \(h_1\) as an element of \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) by zero-padding:

\[
h'_1 = \mathsf{ToField}(\mathsf{ToBits}(h_1) \Vert 0^{\lambda_{\mathbb{F}} - 64}, \lambda_{\mathbb{F}}).
\]

The hash values are then linearly combined in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) as

\[
\begin{bmatrix} h_2 \\ h_3 \end{bmatrix} = \begin{bmatrix} r_0 & r_1 \\ r_2 & r_3 \end{bmatrix} \begin{bmatrix} h_0 \\ h'_1 \end{bmatrix}.
\]

Finally, we extract the first \(\lambda_{\mathbb{F}} + B\) bits from the concatenation of \(h_2\) and \(h_3\), and XOR this with \(\boldsymbol{x}_1\) to obtain the output

\[
\boldsymbol{h} = (\mathsf{ToBits}(h_2) \Vert \mathsf{ToBits}(h_3)[0..B)) \oplus \boldsymbol{x}_1.
\]

We argue the security of VOLEHash below, which follows from [21] with the proof field size \(\lambda_{\mathbb{F}}\).

<!-- PDF page 31 -->

**Algorithm** \(\mathsf{VOLEHash}(\mathsf{sd}, (\boldsymbol{x}_0, \boldsymbol{x}_1) \in \{0,1\}^{\hat{\ell}-\lambda_{\mathbb{F}}-B} \times \{0,1\}^{\lambda_{\mathbb{F}}+B})\)

**Input:** \(\boldsymbol{x}_0 \in \{0,1\}^{\hat{\ell}-\lambda_{\mathbb{F}}-B}\), \(\boldsymbol{x}_1 \in \{0,1\}^{\lambda_{\mathbb{F}}+B}\), \(\mathsf{sd} \in \{0,1\}^{5\lambda_{\mathbb{F}}+64}\) \
**Output:** \(\boldsymbol{h} \in \{0,1\}^{\lambda_{\mathbb{F}}+B}\) \
1: Parse \(\mathsf{sd} = (\boldsymbol{r}_0 \Vert \boldsymbol{r}_1 \Vert \boldsymbol{r}_2 \Vert \boldsymbol{r}_3 \Vert \boldsymbol{s} \Vert \boldsymbol{t}) \in \{0,1\}^{5\lambda_{\mathbb{F}}+64}\) // \(\lambda_{\mathbb{F}}\)-bit \(r_i, s\); 64-bit \(t\) \
2: \(r_i \leftarrow \mathsf{ToField}(\boldsymbol{r}_i, \lambda_{\mathbb{F}})\), **for** \(i \in [0..3]\) \
3: \(s \leftarrow \mathsf{ToField}(\boldsymbol{s}, \lambda_{\mathbb{F}})\) \
4: \(t \leftarrow \mathsf{ToField}(\boldsymbol{t}, 64)\) \
5: \(\ell' \leftarrow \lambda_{\mathbb{F}} \cdot \left\lceil (\hat{\ell}-\lambda_{\mathbb{F}}-B)/\lambda_{\mathbb{F}} \right\rceil\) \
6: \(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \Vert 0^{\ell'-(\hat{\ell}-\lambda_{\mathbb{F}}-B)}\) // pad to multiple of \(\lambda_{\mathbb{F}}\) \
7: \(\hat{\boldsymbol{y}} \leftarrow \mathsf{ToField}(\boldsymbol{x}_0, \lambda_{\mathbb{F}})\) \
8: \(\bar{\boldsymbol{y}} \leftarrow \mathsf{ToField}(\boldsymbol{x}_0, 64)\) \
9: \(h_0 \leftarrow \sum_{i=0}^{\ell'/\lambda_{\mathbb{F}}-1} s^{\ell'/\lambda_{\mathbb{F}}-1-i} \cdot \hat{\boldsymbol{y}}[i]\) (in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\)) \
10: \(h_1 \leftarrow \sum_{i=0}^{\ell'/64-1} t^{\ell'/64-1-i} \cdot \bar{\boldsymbol{y}}[i]\) (in \(\mathbb{F}_{2^{64}}\)) \
11: \(h_1' \leftarrow \mathsf{ToField}(\mathsf{ToBits}(h_1) \Vert 0^{\lambda_{\mathbb{F}}-64}, \lambda_{\mathbb{F}})\) \
12: \((h_2, h_3) \leftarrow (r_0 h_0 + r_1 h_1', r_2 h_0 + r_3 h_1')\) \
13: \(\boldsymbol{h} \leftarrow (\mathsf{ToBits}(h_2) \Vert \mathsf{ToBits}(h_3)[0..B)) \oplus \boldsymbol{x}_1\) \
14: **return** \(\boldsymbol{h}\)

**Lemma 2 ([21]).** \(\mathsf{VOLEHash}\) is an \(\epsilon_V\)-almost universal hash family in \(\mathbb{F}_2^{(\lambda_{\mathbb{F}}+B)\times\hat{\ell}}\), for

\[
\epsilon_V = 2^{-\lambda_{\mathbb{F}}-B}(1 + 2^{B-50}),
\]

provided that

\[
\ell' = \lambda_{\mathbb{F}} \cdot \left\lceil \frac{\hat{\ell}-\lambda_{\mathbb{F}}-B}{\lambda_{\mathbb{F}}} \right\rceil \le 2^{13} \quad \text{and} \quad 2\log_2(\tau) \le \min\{B, 50\}.
\]

Furthermore, \(\mathsf{VOLEHash}\) is \(\mathbb{F}_2^{\hat{\ell}-\lambda_{\mathbb{F}}-B} = \mathbb{F}_2^{\ell+(d-1)\lambda_{\mathbb{F}}}\)-hiding.

**ZKHash.** The ZKHash algorithm compresses inputs in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^n \times \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) into a \(\lambda_{\mathbb{F}}\)-bit output. Given a seed \(\mathsf{sd} \in \{0,1\}^{3\lambda_{\mathbb{F}}+64}\), we first parse it as \((r_0, r_1, s, t) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^3 \times \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) via ToField, where \(r_0, r_1, s\) are obtained by interpreting \(\lambda_{\mathbb{F}}\)-bit substrings as elements of \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), and \(t\) is derived from a 64-bit substring by zero-padding it to \(\lambda_{\mathbb{F}}\) bits and then applying ToField.

The input is given as \((\boldsymbol{x}_0, x_1)\), where \(\boldsymbol{x}_0 = (x_{0,0}, \ldots, x_{0,n-1}) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^n\) and \(x_1 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). The vector \(\boldsymbol{x}_0\) is hashed twice using two independent algebraic accumulations over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\):

\[
\begin{aligned}
h_0 &= x_{0,0}s^{n-1} + x_{0,1}s^{n-2} + \cdots + x_{0,n-2}s + x_{0,n-1},\\
h_1 &= x_{0,0}t^{n-1} + x_{0,1}t^{n-2} + \cdots + x_{0,n-2}t + x_{0,n-1}.
\end{aligned}
\]

That is, \(h_0\) and \(h_1\) are two polynomial evaluations of the same input vector under the field points \(s\) and \(t\), respectively. Next, these two hash values are linearly combined using the coefficients \(r_0, r_1\), and the extra field element \(x_1\) is added as an offset to obtain \(h = r_0h_0 + r_1h_1 + x_1\). Finally, the output of ZKHash is the \(\lambda_{\mathbb{F}}\)-bit representation of \(h\), *i.e.*, \(\boldsymbol{h} = \mathsf{ToBits}(h)\).

**Lemma 3 ([21]).** \(\mathsf{ZKHash}\) is an \(\epsilon_{\mathsf{zk}}\)-almost universal hash family in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{1\times(n+1)}\) for

\[
\epsilon_{\mathsf{zk}} = 2^{-\lambda_{\mathbb{F}}}(1 + 2^{-38})
\]

if \(n + 1 \le 2^{13}\). Furthermore, \(\mathsf{ZKHash}\) is \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^n\) hiding.

## 5 Algorithm Description: General Building Blocks

In this section, we describe the algorithms required for all signature schemes, including VOLEitH functions in Section 5.1 and operations for ZKPs in Section 5.2.

<!-- PDF page 32 -->

**Algorithm** \(\mathsf{ZKHash}(\mathsf{sd}, (\boldsymbol{x}_0, x_1) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^n \times \mathbb{F}_{2^{\lambda_{\mathbb{F}}}})\)

1: // \(\lambda_{\mathbb{F}}\)-bit \(\boldsymbol{r}_i, \boldsymbol{s}\); 64-bit \(\boldsymbol{t}\) \
2: Parse \(\mathsf{sd} = (\boldsymbol{r}_0 \Vert \boldsymbol{r}_1 \Vert \boldsymbol{s} \Vert \boldsymbol{t}) \in \{0,1\}^{3\lambda_{\mathbb{F}}+64}\) \
3: \(r_i \leftarrow \mathsf{ToField}(\boldsymbol{r}_i, \lambda_{\mathbb{F}})\), **for** \(i \in \{0,1\}\) \
4: \(s \leftarrow \mathsf{ToField}(\boldsymbol{s}, \lambda_{\mathbb{F}})\) \
5: \(t \leftarrow \mathsf{ToField}(\boldsymbol{t} \Vert 0^{\lambda_{\mathbb{F}}-64}, \lambda_{\mathbb{F}})\) \
6: \(h_0 \leftarrow \sum_{i=0}^{n-1} s^{n-1-i} \cdot \boldsymbol{x}_0[i]\) \
7: \(h_1 \leftarrow \sum_{i=0}^{n-1} t^{n-1-i} \cdot \boldsymbol{x}_0[i]\) \
8: \(\boldsymbol{h} \leftarrow \mathsf{ToBits}(r_0h_0 + r_1 \cdot h_1 + x_1)\) \
9: **return** \(\boldsymbol{h}\)

### 5.1 VOLE-in-the-Head Functions

#### 5.1.1 Batch All-but-One Vector Commitments

This section describes the construction of BAVC, which is adapted from FAEST [21]. It includes three algorithms: BAVC.Commit, BAVC.Open and BAVC.Reconstruct.

We first give some auxiliary algorithms.

- BAVC.PosInTree\((i, j)\) computes the unique position \(\alpha \in [L-1\,..\,2L-1)\) of the \(j\)-th position in the \(i\)-th GGM tree. Recall that \(L\), as defined in Table 3, is the number of all leaves in GGM trees, and \(N_i\) is the number of leaves in the \(i\)-th GGM tree.
- BAVC.LeafCommit\((r, \mathsf{iv}, \mathsf{twk})\) is the leaf commitment scheme for GGM trees. It returns the original seed \(r\) as leaf seed and uses the \(2\lambda\)-bit PRG output as the commitment.

**Algorithm** \(\mathsf{BAVC.LeafCommit}(r, \mathsf{iv}, \mathsf{twk})\)

**Input:** \(r \in \{0,1\}^{N_{\mathsf{block}}}\), \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\), \(\mathsf{twk} \in \{0,1\}^{32}\) \
**Output:** \(\mathsf{sd} \in \{0,1\}^{N_{\mathsf{block}}}\), \(\mathsf{com} \in \{0,1\}^{2N_{\mathsf{block}}}\) \
1: \(\mathsf{com} \leftarrow \mathsf{PRG}(r, \mathsf{iv}, \mathsf{twk}; 2N_{\mathsf{block}})\) \
2: \(\mathsf{sd} \leftarrow r\) \
3: **return** \((\mathsf{sd}, \mathsf{com})\)

**Algorithm** \(\mathsf{BAVC.PosInTree}(i, j)\)

**Input:** \(i \in [0..\tau)\), \(j \in [0..N_i)\) \
**Output:** \(\alpha \in [L-1..2L-1)\) \
1: **if** \(j < 2^{k-1}\) **then** \
2: &emsp;**return** \(L - 1 + \tau j + i\) \
3: **else** \
4: &emsp;**return** \(L - 1 + \tau 2^{k-1} + \tau_1 (j \bmod 2^{k-1}) + i\) \
5: **end if**

We next describe the BAVC algorithms.

**BAVC.Commit.** The BAVC.Commit algorithm takes as input a root seed \(\mathsf{sd}_{\mathsf{tree}} \in \{0,1\}^{N_{\mathsf{block}}}\) and an initialization vector \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\), and outputs a commitment \(\mathsf{com}\), a decommitment string \(\mathsf{decom}\), and the collection of leaf seeds \(\{\mathsf{sd}_{i,j}\}_{i\in[0\,..\,\tau),\, j\in[0\,..\,N_i)}\). Here \(L = \sum_{i=0}^{\tau-1} N_i\) denotes the total number of leaves across all GGM trees.

It first sets the root node key as \(k_0 \leftarrow \mathsf{sd}_{\mathsf{tree}}\). Then, for every internal node \(\alpha \in [0\,..\,L-2]\), it expands \(k_\alpha\) using a \(2N_{\mathsf{block}}\)-bit output of PRG to derive the two child keys \((k_{2\alpha+1}, k_{2\alpha+2}) \in\)

<!-- PDF page 33 -->

\(\{0,1\}^{N_{\mathsf{block}}} \times \{0,1\}^{N_{\mathsf{block}}}\). In this way, the full binary tree with \(2L-1\) nodes is deterministically generated from the root seed.

Next, for each layer \(i \in [0\,..\,\tau)\) and each leaf index \(j \in [0\,..\,N_i)\), the algorithm computes the corresponding tree position \(\alpha \leftarrow \mathsf{BAVC.PosInTree}(i, j)\) and invokes \(\mathsf{BAVC.LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1)\) to obtain a leaf seed \(\mathsf{sd}_{i,j}\) together with a leaf commitment \(\mathsf{com}_{i,j}\). For every fixed \(i\), all leaf commitments in that layer are concatenated and hashed to obtain

\[
h_i \leftarrow \mathsf{H}_1(\mathsf{com}_{i,0} \parallel \ldots \parallel \mathsf{com}_{i,N_i-1}).
\]

Finally, the global commitment is computed by hashing all layer hashes:

\[
\mathsf{com} \leftarrow \mathsf{H}_1(h_0 \parallel \ldots \parallel h_{\tau-1}).
\]

The decommitment information consists of all tree node keys together with all leaf commitments, namely

\[
\mathsf{decom} \leftarrow \left((k_\alpha)_{\alpha\in[0\,..\,2L-1)}, (\mathsf{com}_{i,j})_{i\in[0\,..\,\tau),\, j\in[0\,..\,N_i)}\right).
\]

The algorithm outputs \((\mathsf{com}, \mathsf{decom}, (\mathsf{sd}_{i,j})_{i,j})\).

**Algorithm** \(\mathsf{BAVC.Commit}(\mathsf{sd}_{\mathsf{tree}}, \mathsf{iv}, \mathsf{param})\)

**Input:** \(\mathsf{sd}_{\mathsf{tree}} \in \{0,1\}^{N_{\mathsf{block}}}\), \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2N_{\mathsf{block}}}\), \(\mathsf{decom}\), \(\{\mathsf{sd}_{i,j} \in \{0,1\}^{N_{\mathsf{block}}}\}_{i\in[0\,..\,\tau),j\in[0\,..\,N_i)}\) \
1: \(k_0 \leftarrow \mathsf{sd}_{\mathsf{tree}}\) \
2: **for** \(\alpha \in [0\,..\,L-2]\) **do** \
3: &emsp;\((k_{2\alpha+1}, k_{2\alpha+2}) \leftarrow \mathsf{PRG}(k_\alpha, \mathsf{iv}, \alpha; 2N_{\mathsf{block}})\) \
4: **end for** \
5: **for** \(i \in [0\,..\,\tau)\) **do** \
6: &emsp;**for** \(j \in [0\,..\,N_i)\) **do** \
7: &emsp;&emsp;\(\alpha \leftarrow \mathsf{BAVC.PosInTree}(i, j)\) \
8: &emsp;&emsp;\((\mathsf{sd}_{i,j}, \mathsf{com}_{i,j}) \leftarrow \mathsf{BAVC.LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1)\) \
9: &emsp;**end for** \
10: &emsp;\(h_i \leftarrow \mathsf{H}_1(\mathsf{com}_{i,0} \parallel \ldots \parallel \mathsf{com}_{i,N_i-1})\) \
11: **end for** \
12: \(\mathsf{com} \leftarrow \mathsf{H}_1(h_0 \parallel \ldots \parallel h_{\tau-1})\) \
13: \(\mathsf{decom} \leftarrow \left((k_\alpha)_{\alpha\in[0\,..\,2L-1)}, (\mathsf{com}_{i,j})_{i\in[0\,..\,\tau),j\in[0\,..\,N_i)}\right)\) \
14: **return** \((\mathsf{com}, \mathsf{decom}, (\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1})_{i\in[0\,..\,\tau)})\)

**BAVC.Open.** The algorithm \(\mathsf{BAVC.Open}(\mathsf{decom}, I, \mathsf{param})\) takes as input the decommitment string \(\mathsf{decom}\) and an index tuple \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\), where each \(\Delta_i \in [0\,..\,N_i)\) specifies the opened position in the \(i\)-th GGM tree. It outputs an opening string \(\mathsf{decom}_I\) or \(\bot\) if the requested opening exceeds the allowed size bound.

It first parses \(\mathsf{decom}\) as \(\mathsf{decom} = \left((k_\alpha)_{\alpha\in[0\,..\,2L-1)}, (\mathsf{com}_{i,j})_{i\in[0\,..\,\tau),\, j\in[0\,..\,N_i)}\right)\). The opening string is initialized with the \(\tau\) selected leaf commitments, namely \(\mathsf{decom}_I \leftarrow (\mathsf{com}_{0,\Delta_0}, \ldots, \mathsf{com}_{\tau-1,\Delta_{\tau-1}})\).

Next, the algorithm determines which tree nodes must remain hidden. To this end, it initializes a bit vector \(S \in \{0,1\}^{2L-1}\) to zero and a counter \(n_h \leftarrow 0\). Then, for each layer \(i \in [0\,..\,\tau)\), it computes the corresponding leaf position \(\alpha \leftarrow \mathsf{BAVC.PosInTree}(i, \Delta_i)\), marks this node in \(S\), and increments \(n_h\). After that, it repeatedly moves upward along the path to the root, marking every previously unmarked ancestor. In this way, \(S\) records exactly those nodes that lie on the union of the root-to-opened-leaf paths, and \(n_h\) counts the number of such marked nodes.

The algorithm then checks whether the resulting opening is admissible. If \(n_h - 2\tau + 1 > T_{\mathsf{open}}\), it returns \(\bot\). Otherwise, it scans the internal nodes in reverse order, from \(L-2\) down to 0. For each internal node \(i\), it tests whether exactly one of its two children is marked, i.e., whether \(S[2i+1] \oplus S[2i+2] = 1\). If so, the sibling key that is not on the marked path is appended to \(\mathsf{decom}_I\). Concretely, it sets \(\alpha \leftarrow 2i+1+S[2i+1]\) and appends \(k_\alpha\) to the opening.

<!-- PDF page 34 -->

Finally, the algorithm zero-pads \(\mathsf{decom}_I\) to the fixed length \(2N_{\mathsf{block}}\tau + T_{\mathsf{open}}N_{\mathsf{block}}\) bits and returns the resulting string. Thus, the output contains the selected leaf commitments together with the minimal set of auxiliary tree keys needed to reconstruct the unopened parts of the GGM tree.

**Algorithm** \(\mathsf{BAVC.Open}(\mathsf{decom}, I = (\Delta_0, \ldots, \Delta_{\tau-1}), \mathsf{param})\)

**Input:** \(\mathsf{decom} \in \{0,1\}^{(2L-1)N_{\mathsf{block}}+2N_{\mathsf{block}}L}\), \(I \in [0\,..\,N_0) \times \cdots \times [0\,..\,N_{\tau-1})\) \
**Output:** \(\mathsf{decom}_I \in \{0,1\}^{2N_{\mathsf{block}}\tau+T_{\mathsf{open}}N_{\mathsf{block}}} \cup \{\bot\}\) \
1: Parse \(\mathsf{decom} \leftarrow \left((k_\alpha)_{\alpha\in[0\,..\,2L-1)}, (\mathsf{com}_{i,j})_{i\in[0\,..\,\tau),j\in[0\,..\,N_i)}\right)\) // Initialize opening with \(\tau\) leaf commitments \
2: \(\mathsf{decom}_I \leftarrow (\mathsf{com}_{0,\Delta_0}, \ldots, \mathsf{com}_{\tau-1,\Delta_{\tau-1}})\) // Mark tree nodes that will not be revealed \
3: \(S \leftarrow 0^{2L-1} \in \{0,1\}^{2L-1}\) \
4: \(n_h \leftarrow 0\) // number of marked hidden nodes \
5: // Mark each unopened leaf by \(n_h\) and its ancestors by \(S[\cdot]\) \
6: **for** \(i \in [0\,..\,\tau)\) **do** \
7: &emsp;\(\alpha \leftarrow \mathsf{BAVC.PosInTree}(i, \Delta_i)\) \
8: &emsp;\(S[\alpha] \leftarrow 1\) \
9: &emsp;\(n_h \leftarrow n_h + 1\) \
10: &emsp;**while** \(\alpha > 0\) and \(S[\lfloor(\alpha-1)/2\rfloor] = 0\) **do** \
11: &emsp;&emsp;\(\alpha \leftarrow \lfloor(\alpha-1)/2\rfloor\) \
12: &emsp;&emsp;\(S[\alpha] \leftarrow 1\) \
13: &emsp;&emsp;\(n_h \leftarrow n_h + 1\) \
14: &emsp;**end while** \
15: **end for** \
16: **if** \(n_h - 2\tau + 1 > T_{\mathsf{open}}\) **then** \
17: &emsp;**return** \(\bot\) \
18: **end if** \
19: // Add tree nodes to opening information \
20: **for** \(i = L-2\) to 0 **do** \
21: &emsp;// If exactly one child needs to be opened, open it \
22: &emsp;**if** \(S[2i+1] \oplus S[2i+2] = 1\) **then** \
23: &emsp;&emsp;\(\alpha \leftarrow 2i+1+S[2i+1]\) \
24: &emsp;&emsp;Append \(k_\alpha\) to \(\mathsf{decom}_I\) \
25: &emsp;**end if** \
26: **end for** \
27: Zero-append \(\mathsf{decom}_I\) to length \(2N_{\mathsf{block}}\tau + T_{\mathsf{open}}N_{\mathsf{block}}\) bits \
28: **return** \(\mathsf{decom}_I\)

**BAVC.Reconstruct.** The BAVC.Reconstruct algorithm describes the reconstruction procedure for the BAVC commitment from an opening \(\mathsf{decom}_I\) corresponding to the queried index set \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\). The algorithm first parses the opening \(\mathsf{decom}_I\) into the revealed leaf commitments \((\mathsf{com}_{0,\Delta_0}, \ldots, \mathsf{com}_{\tau-1,\Delta_{\tau-1}})\) and the auxiliary node set \(\mathsf{nodes}\), which contains exactly those seeds \(k_\alpha\) that are needed to reconstruct the unrevealed sibling sub-trees along the paths from the opened leaves to the root. It then initializes a binary marker array \(S \in \{0,1\}^{2L-1}\) to indicate which nodes of the tree are already determined by the opening. For each queried leaf, the corresponding tree position is marked, and the algorithm traverses the tree upwards to identify all internal nodes lying on paths to the revealed leaves. Whenever exactly one child of an internal node is marked, the missing sibling seed must be provided in \(\mathsf{nodes}\); otherwise, the reconstruction fails and outputs \(\bot\).

After this consistency check, the algorithm expands all unrevealed parts of the tree using the \(2N_{\mathsf{block}}\)-bit output PRG. More precisely, for every internal node whose value is not fixed by the opening, its two children are derived deterministically from the parent seed. Then, for each level \(i \in [0\,..\,\tau)\) and each position \(j \in [0\,..\,N_i)\), the corresponding leaf commitment is obtained either directly from the opened value (when \(j = \Delta_i\)) or by recomputing it from the reconstructed seed via BAVC.LeafCommit. The resulting leaf hashes are aggregated level by level as \(h_i \leftarrow H_1(h_{i,0} \parallel \cdots \parallel h_{i,N_i-1})\), and finally combined into the global commitment \(\mathsf{com} \leftarrow H_1(h_0 \parallel \cdots \parallel h_{\tau-1})\).

<!-- PDF page 35 -->

The algorithm outputs this reconstructed commitment together with all unopened leaf seeds. Hence, BAVC.Reconstruct deterministically recovers the full commitment view implied by the partial opening, while rejecting malformed openings that do not match a valid tree structure.

**Algorithm** \(\mathsf{BAVC.Reconstruct}(\mathsf{decom}_I, I = (\Delta_0, \ldots, \Delta_{\tau-1}), \mathsf{iv}; \mathsf{param})\)

**Input:** \(\mathsf{decom}_I \in \{0,1\}^{2N_{\mathsf{block}}\tau+T_{\mathsf{open}}N_{\mathsf{block}}}\), \(I \in [0\,..\,N_0) \times \cdots \times [0\,..\,N_{\tau-1})\), \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2N_{\mathsf{block}}}\) and \(L-\tau\) seeds in \(\{0,1\}^{N_{\mathsf{block}}}\) \
1: Parse \(\mathsf{decom}_I = (\mathsf{com}_{0,\Delta_0}, \ldots, \mathsf{com}_{\tau-1,\Delta_{\tau-1}}, \mathsf{nodes})\) \
2: // Mark tree nodes that are not revealed \
3: \(S \leftarrow 0^{2L-1} \in \{0,1\}^{2L-1}\) \
4: **for** \(i \in [0\,..\,\tau)\) **do** \
5: &emsp;\(\alpha \leftarrow \mathsf{BAVC.PosInTree}(i, \Delta_i)\) \
6: &emsp;\(S[\alpha] \leftarrow 1\) \
7: **end for** \
8: // Walk up the tree, copying nodes from \(\mathsf{decom}_I\) \
9: **for** \(i = L-2\) to 0 **do** \
10: &emsp;\(S[i] \leftarrow S[2i+1] \vee S[2i+2]\) \
&emsp;&emsp;// If exactly one child has been opened, take seed from the opening \
11: &emsp;**if** \(S[2i+1] \oplus S[2i+2] = 1\) **then** \
12: &emsp;&emsp;**if** \(\mathsf{nodes}\) is empty **then** \
13: &emsp;&emsp;&emsp;**return** \(\bot\) \
14: &emsp;&emsp;**end if** \
15: &emsp;&emsp;\(\alpha \leftarrow 2i+1+S[2i+1]\) \
16: &emsp;&emsp;Parse \(\mathsf{nodes} = (k_\alpha, \mathsf{nodes}')\) \
17: &emsp;&emsp;\(\mathsf{nodes} \leftarrow \mathsf{nodes}'\) \
18: &emsp;**end if** \
19: **end for** \
20: **if** \(\mathsf{nodes}\) is not empty, or not all zeroes **then** \
21: &emsp;**return** \(\bot\) \
22: **end if** \
23: // Expand the tree \
24: **for** \(i \in [0\,..\,L-1)\) **do** \
25: &emsp;**if** \(S[i] = 0\) **then** \
26: &emsp;&emsp;\((k_{2i+1}, k_{2i+2}) \leftarrow \mathsf{PRG}(k_i, \mathsf{iv}, i; 2N_{\mathsf{block}})\) \
27: &emsp;**end if** \
28: **end for** \
29: **for** \(i \in [0\,..\,\tau)\) **do** \
30: &emsp;**for** \(j \in [0\,..\,N_i)\) **do** \
31: &emsp;&emsp;\(\alpha \leftarrow \mathsf{BAVC.PosInTree}(i, j)\) \
32: &emsp;&emsp;**if** \(S[\alpha] = 1\) **then** \
33: &emsp;&emsp;&emsp;\(h_{i,j} \leftarrow \mathsf{com}_{i,j}\) \
34: &emsp;&emsp;**else** \
35: &emsp;&emsp;&emsp;\((\mathsf{sd}_{i,j}, h_{i,j}) \leftarrow \mathsf{BAVC.LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1)\) \
36: &emsp;&emsp;**end if** \
37: &emsp;**end for** \
38: &emsp;\(h_i \leftarrow H_1(h_{i,0} \parallel \ldots \parallel h_{i,N_i-1})\) \
39: **end for** \
40: \(\mathsf{com} \leftarrow H_1(h_0 \parallel \ldots \parallel h_{\tau-1})\) \
41: **return** \((\mathsf{com}, (\mathsf{sd}_{i,j})_{j\in[0\,..\,N_i)\setminus\{\Delta_i\}})_{i\in[0\,..\,\tau)}\)

#### 5.1.2 Seed Expansions and Conversion to VOLE

After running the BAVC, the \(j\)-th leaf in the \(i\)-th GGM tree is associated with a seed \(\mathsf{sd}_{i,j} \in \{0,1\}_{\mathsf{block}}^{N}\) and a commitment \(\mathsf{com}_{i,j}\). All these seeds are then expanded into a VOLE correlation

<!-- PDF page 36 -->

via ConvertToVOLE. Without loss of generality, we focus on a single tree with \(N = 2^D\) leaves, where \(D \in \{k, k-1\}\), and we neglect the description about the tree index.

Let \(\mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \in \{0,1\}^{\hat{\ell}}\) denote the \(\hat{\ell}\)-bit PRG expansion of seed \(\mathsf{sd}_i \in \{0,1\}_{\mathsf{block}}^{N}\). A VOLE correlation over \(\mathbb{F}_{2^D}\) (viewing \(\mathbb{F}_2 \subseteq \mathbb{F}_{2^D}\) in the natural way) targets

\[
\boldsymbol{u} \;=\; \bigoplus_{i=0}^{N-1} \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \in \mathbb{F}_2^{\hat{\ell}}, \qquad \boldsymbol{v} \;=\; \sum_{i=0}^{N-1} i \cdot \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \in \mathbb{F}_{2^D}^{\hat{\ell}}, \tag{22}
\]

where the multiplication and the sum defining \(\boldsymbol{v}\) are in \(\mathbb{F}_{2^D}\), and each \(\hat{\ell}\)-bit block \(\mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \in \mathbb{F}_2^{\hat{\ell}}\) is embedded coordinate-wise into \(\mathbb{F}_{2^D}^{\hat{\ell}}\).

The algorithm ConvertToVOLE outputs \(\boldsymbol{u} \in \{0,1\}^{\hat{\ell}}\) together with \(D\) vectors \(\boldsymbol{v}_0, \ldots, \boldsymbol{v}_{D-1} \in \{0,1\}^{\hat{\ell}}\) such that

\[
\boldsymbol{v} \;=\; \sum_{j=0}^{D-1} 2^j \cdot \boldsymbol{v}_j,
\]

where \(2^j \in \mathbb{F}_{2^D}\). Intuitively, \(\boldsymbol{v}_j\) is the XOR of exactly those PRG outputs whose leaf index has \(j\)-th binary bit equal to 1.

**Prover and verifier views.** The procedure ConvertToVOLE is executed by both prover and verifier. The prover knows all seeds, hence \(\mathsf{sd}_0 \neq \bot\). On the verifier side, given an index \(\Delta \in [0\,..\,N)\) and all seeds \(\mathsf{sd}_i\) for \(i \neq \Delta\), the verifier aims to compute

\[
\boldsymbol{q} \;=\; \sum_{\substack{i=0\\ i\neq\Delta}}^{N-1} (\Delta - i) \cdot \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \in \mathbb{F}_{2^D}^{\hat{\ell}}. \tag{23}
\]

To align the verifier input with the all-but-one setting of ConvertToVOLE, the verifier first applies the permutation

\[
\pi_\Delta(i) \;\leftarrow\; \mathsf{BitCom}\big(\mathsf{BitDec}(i, D) \oplus \mathsf{BitDec}(\Delta, D)\big),
\]

where \(\mathsf{BitCom}\) is a bit composition function defined as \(\mathsf{BitCom}(b_0, \ldots, b_{D-1}) = \sum_{j\in[0,D-1]} 2^j \cdot b_j\). Hence, the permutation \(\pi_\Delta\) is exactly the XOR map \(i \mapsto i \oplus \Delta\) on \(D\)-bit indices. This mapping sends \(\Delta\) to 0, so the missing seed is moved to position 0 in the permuted order.

The following lemma formalizes the consistency between the prover and verifier executions of ConvertToVOLE.

**Lemma 4 (Correctness of ConvertToVOLE [21]).** Let \((\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1})\) and \((\mathsf{sd}'_0, \ldots, \mathsf{sd}'_{N-1})\) be seeds with \(\mathsf{sd}_i \in \{0,1\}_{\mathsf{block}}^{N}\) and \(\mathsf{sd}'_i \in \{0,1\}_{\mathsf{block}}^{N} \cup \{\bot\}\) such that, for some \(\Delta \in [0\,..\,N)\),

\[
\mathsf{sd}'_0 = \bot, \qquad \mathsf{sd}'_i = \mathsf{sd}_{\pi_\Delta(i)} \text{ for all } i \in [1\,..\,N), \quad \text{where } \pi_\Delta(i) = \mathsf{BitCom}\big(\mathsf{BitDec}(i, D) \oplus \mathsf{BitDec}(\Delta, D)\big).
\]

Let \((\delta_0, \ldots, \delta_{D-1}) \leftarrow \mathsf{BitDec}(\Delta, D)\), and define

\[
\begin{aligned}
(\boldsymbol{u}, \boldsymbol{v}_0, \ldots, \boldsymbol{v}_{D-1}) &\leftarrow \mathsf{ConvertToVOLE}(\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1}; \hat{\ell}),\\
(\boldsymbol{u}', \boldsymbol{q}_0, \ldots, \boldsymbol{q}_{D-1}) &\leftarrow \mathsf{ConvertToVOLE}(\mathsf{sd}'_0, \ldots, \mathsf{sd}'_{N-1}; \hat{\ell}).
\end{aligned}
\]

Then, for all \(j \in [0\,..\,D)\),

\[
\boldsymbol{q}_j \;=\; \boldsymbol{v}_j \oplus \delta_j \cdot \boldsymbol{u}.
\]

We follow the idea in [21] to give a proof for Lemma 4.

*Proof.* For readability, define \(\hat{\ell}\)-bit blocks

\[
\boldsymbol{x}_i \leftarrow \begin{cases} \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) & \text{if } \mathsf{sd}_i \neq \bot,\\ 0^{\hat{\ell}} & \text{if } \mathsf{sd}_i = \bot, \end{cases} \qquad \boldsymbol{x}'_i \leftarrow \begin{cases} \mathsf{PRG}(\mathsf{sd}'_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) & \text{if } \mathsf{sd}'_i \neq \bot,\\ 0^{\hat{\ell}} & \text{if } \mathsf{sd}'_i = \bot\,. \end{cases}
\]

ConvertToVOLE initializes \(\boldsymbol{r}_{0,i} = \boldsymbol{x}_i\) (and analogously \(\boldsymbol{r}'_{0,i} = \boldsymbol{x}'_i\)).

<!-- PDF page 37 -->

*(1) Correctness of* \(\boldsymbol{u}\)*.* We first establish an invariant for the intermediate values \(\boldsymbol{r}_{j,i}\). For every \(j \in [0\,..\,D]\) and every \(i \in [0\,..\,N/2^j)\),

\[
\boldsymbol{r}_{j,i} \;=\; \bigoplus_{t=0}^{2^j-1} \boldsymbol{x}_{i\cdot 2^j+t}. \tag{24}
\]

For \(j = 0\), this holds by initialization. Assuming it holds for level \(j\), Line 10 sets

\[
\boldsymbol{r}_{j+1,i} = \boldsymbol{r}_{j,2i} \oplus \boldsymbol{r}_{j,2i+1} = \left(\bigoplus_{t=0}^{2^j-1} \boldsymbol{x}_{(2i)\cdot 2^j+t}\right) \oplus \left(\bigoplus_{t=0}^{2^j-1} \boldsymbol{x}_{(2i+1)\cdot 2^j+t}\right) = \bigoplus_{t=0}^{2^{j+1}-1} \boldsymbol{x}_{i\cdot 2^{j+1}+t},
\]

which is exactly Equation (24) at level \(j+1\). Therefore, Equation (24) holds for all levels. In particular, at the end (Line 13),

\[
\boldsymbol{u} = \boldsymbol{r}_{D,0} = \bigoplus_{i=0}^{N-1} \boldsymbol{x}_i = \bigoplus_{i=0}^{N-1} \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}).
\]

*(2) Correctness of* \(\boldsymbol{v}_j\)*.* Fix \(j \in [0\,..\,D)\). By Equation (24), each term \(\boldsymbol{r}_{j,2i+1}\) equals the XOR of \(\boldsymbol{x}_k\) over the interval

\[
k \in \big[(2i+1)\cdot 2^j \,..\, (2i+2)\cdot 2^j - 1\big].
\]

These intervals (over all \(i \in [0\,..\,N/2^{j+1})\)) form a disjoint partition of exactly the indices \(k \in [0\,..\,N)\) whose \(j\)-th bit is 1. Hence, Line 9 computes

\[
\boldsymbol{v}_j \;=\; \bigoplus_{i=0}^{N/2^{j+1}-1} \boldsymbol{r}_{j,2i+1} \;=\; \bigoplus_{\substack{k\in[0\,..\,N)\\ \mathsf{BitDec}(k,D)_j=1}} \boldsymbol{x}_k. \tag{25}
\]

*(3) Relating prover and verifier outputs.* By the lemma assumptions, \(\boldsymbol{x}'_0 = 0^{\hat{\ell}}\) and \(\boldsymbol{x}'_i = \boldsymbol{x}_{\pi_\Delta(i)}\) for all \(i \in [1\,..\,N)\). Applying Equation (25) to the verifier run gives

\[
\boldsymbol{q}_j = \bigoplus_{\substack{i\in[0\,..\,N)\\ \mathsf{BitDec}(i,D)_j=1}} \boldsymbol{x}'_i = \bigoplus_{\substack{i\in[1\,..\,N)\\ \mathsf{BitDec}(i,D)_j=1}} \boldsymbol{x}_{\pi_\Delta(i)}.
\]

Since \(\pi_\Delta(i) = i \oplus \Delta\) is a bijection on \([0\,..\,N)\), we rename \(k = i \oplus \Delta\) and note that

\[
\mathsf{BitDec}(i,D)_j = 1 \iff \mathsf{BitDec}(k\oplus\Delta,D)_j = 1 \iff \mathsf{BitDec}(k,D)_j = 1\oplus\delta_j, \quad \text{where } (\delta_0, \ldots, \delta_{D-1}) = \mathsf{BitDec}(\Delta, D).
\]

Therefore,

\[
\boldsymbol{q}_j = \bigoplus_{\substack{k\in[0\,..\,N)\\ \mathsf{BitDec}(k,D)_j=1\oplus\delta_j}} \boldsymbol{x}_k.
\]

If \(\delta_j = 0\), then \(\boldsymbol{q}_j = \boldsymbol{v}_j\) by Equation (25). If \(\delta_j = 1\), then \(\boldsymbol{q}_j\) is the XOR of the complementary set \(\mathsf{BitDec}(k,D)_j = 0\), hence

\[
\boldsymbol{q}_j = \left(\bigoplus_{k=0}^{N-1} \boldsymbol{x}_k\right) \oplus \left(\bigoplus_{\substack{k\in[0\,..\,N)\\ \mathsf{BitDec}(k,D)_j=1}} \boldsymbol{x}_k\right) = \boldsymbol{u} \oplus \boldsymbol{v}_j.
\]

In both cases we obtain \(\boldsymbol{q}_j = \boldsymbol{v}_j \oplus \delta_j \cdot \boldsymbol{u}\), as claimed.

<!-- PDF page 38 -->

**Algorithm** \(\mathsf{ConvertToVOLE}(\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1}, \mathsf{iv}, \mathsf{twk}, \hat{\ell})\)

**Input:** \(\mathsf{sd}_i \in \{0,1\}_{\mathsf{block}}^{N} \cup \{\bot\}\) for all \(i \in [0, N)\), \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\), \(\mathsf{twk} \in \{0,1\}^{32}\), \(\hat{\ell} \in \mathbb{N}\) \
**Output:** \(\boldsymbol{u}, \boldsymbol{v}_0, \ldots, \boldsymbol{v}_{\log N-1} \in \{0,1\}^{\hat{\ell}}\) \
1: \(D \leftarrow \log N\) \
2: \(\boldsymbol{r}_{0,0} \leftarrow 0^{\hat{\ell}}\) **if** \(\mathsf{sd}_0 = \bot\) **else** \(\mathsf{PRG}(\mathsf{sd}_0, \mathsf{iv}, \mathsf{twk}; \hat{\ell})\) \
3: **for** \(i \in [1\,..\,N)\) **do** \
4: &emsp;\(\boldsymbol{r}_{0,i} \leftarrow \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell})\) \
5: **end for** \
6: \(\boldsymbol{v}_0 = \cdots = \boldsymbol{v}_{D-1} \leftarrow 0^{\hat{\ell}}\) \
7: **for** \(j \in [0\,..\,D)\) **do** \
8: &emsp;**for** \(i \in [0\,..\,N/2^{j+1})\) **do** \
9: &emsp;&emsp;\(\boldsymbol{v}_j \leftarrow \boldsymbol{v}_j \oplus \boldsymbol{r}_{j,2i+1}\) \
10: &emsp;&emsp;\(\boldsymbol{r}_{j+1,i} \leftarrow \boldsymbol{r}_{j,2i} \oplus \boldsymbol{r}_{j,2i+1}\) \
11: &emsp;**end for** \
12: **end for** \
13: \(\boldsymbol{u} \leftarrow \boldsymbol{r}_{D,0}\) \
14: **return** \(\boldsymbol{u}, \boldsymbol{v}_0, \ldots, \boldsymbol{v}_{D-1}\)

#### 5.1.3 Construction of VOLE Commitments

Given the algorithms related to the BAVC, this section describes the construction of VOLE commitments, including VOLECommit and VOLEReconstruct. Before this, we first introduce the DecodeChall algorithm for challenge decomposition, which is used in VOLEReconstruct.

**DecodeChall.** The DecodeChall algorithm specifies the challenge decomposition procedure. Given a challenge \(\mathsf{chall} \in \{0,1\}^{\lambda_{\mathbb{F}}}\), the algorithm decomposes it into \(\tau\) sub-challenges \((\Delta_0, \ldots, \Delta_{\tau-1})\), which are later used in the reconstruction procedure VOLEReconstruct. The parameters \(\tau\), \(\tau_0\), \(\tau_1\), \(k\), and \(w_{\mathsf{grind}}\) determine how the challenge is partitioned. More precisely, the algorithm first checks that the last \(w_{\mathsf{grind}}\) bits of \(\mathsf{chall}\) are zero, and then parses the first \(\lambda_{\mathbb{F}} - w_{\mathsf{grind}}\) bits as the challenge-index string. For each index \(i \in [0, \tau)\), it determines the substring boundaries \((\mathsf{lo}, \mathsf{hi})\) according to whether \(i\) belongs to the first \(\tau_1\) positions or to the remaining ones. If \(i < \tau_1\), then the \(i\)-th sub-challenge is extracted from a block of length \(k\), with

\[
\mathsf{lo} \leftarrow i \cdot k \qquad \text{and} \qquad \mathsf{hi} \leftarrow (i+1) \cdot k - 1.
\]

Otherwise, letting \(t \leftarrow i - \tau_1\), the algorithm extracts a block of length \(k - 1\), with

\[
\mathsf{lo} \leftarrow \tau_1 k + t(k-1) \qquad \text{and} \qquad \mathsf{hi} \leftarrow \tau_1 k + (t+1)(k-1) - 1.
\]

Hence, the first \(\tau_1\) sub-challenges are represented using \(k\) bits each, while the remaining \(\tau_0\) sub-challenges are represented using \(k - 1\) bits each. For each \(i \in [0, \tau)\), the algorithm sets

\[
\Delta_i \leftarrow \mathsf{chall}[\mathsf{lo} \ldots \mathsf{hi}],
\]

interpreted as an integer in \([0\,..\,N_i)\), and after all indices have been processed, it returns the full tuple \((\Delta_0, \ldots, \Delta_{\tau-1})\).

<!-- PDF page 39 -->

**Algorithm** \(\mathsf{DecodeChall}(\mathsf{chall}; \mathsf{param})\)

**Input:** \(\mathsf{chall} \in \{0,1\}^{\lambda_{\mathbb{F}}}\) \
**Output:** \((\Delta_0, \ldots, \Delta_{\tau-1}) \in [0\,..\,N_0) \times \cdots \times [0\,..\,N_{\tau-1}) \cup \{\bot\}\) \
1: **if** \(\mathsf{chall}[\lambda_{\mathbb{F}} - w_{\mathsf{grind}} \ldots \lambda_{\mathbb{F}} - 1] \neq 0^{w_{\mathsf{grind}}}\) **then** \
2: &emsp;**return** \(\bot\) \
3: **end if** \
4: **for** \(i \in [0, \tau)\) **do** \
5: &emsp;**if** \(i < \tau_1\) **then** \
6: &emsp;&emsp;\(\mathsf{lo} \leftarrow i \cdot k\) \
7: &emsp;&emsp;\(\mathsf{hi} \leftarrow (i+1) \cdot k - 1\) \
8: &emsp;**else** \
9: &emsp;&emsp;\(t \leftarrow i - \tau_1\) \
10: &emsp;&emsp;\(\mathsf{lo} \leftarrow \tau_1 k + t(k-1)\) \
11: &emsp;&emsp;\(\mathsf{hi} \leftarrow \tau_1 k + (t+1)(k-1) - 1\) \
12: &emsp;**end if** \
13: &emsp;\(\Delta_i \leftarrow \mathsf{chall}[\mathsf{lo} \ldots \mathsf{hi}]\) \
14: **end for** \
15: **return** \((\Delta_0, \ldots, \Delta_{\tau-1})\)

**VOLECommit.** The VOLECommit algorithms describes the VOLE commitment procedure. Given a root seed \(\mathsf{sd}_{\mathsf{tree}}\), an initialization vector \(\mathsf{iv}\), and the target output length \(\hat{\ell}\), the algorithm first invokes BAVC.Commit to generate the BAVC commitment \(\mathsf{com}\), the corresponding decommitment information \(\mathsf{decom}\), and, for each index \(i \in [0, \tau)\), a set of GGM seeds \((\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1})\). Then, for each VOLE instance \(i\), the algorithm applies ConvertToVOLE to derive a vector \(\boldsymbol{u}_i \in \{0,1\}^{\hat{\ell}}\) together with column vectors \(\boldsymbol{v}_{i,0}, \ldots, \boldsymbol{v}_{i,k_i-1}\), which are assembled into a matrix \(\boldsymbol{V}_i \in \mathbb{F}_2^{\hat{\ell}\times k_i}\). After concatenating all \(\boldsymbol{V}_i\) and appending zero-padding of width \(w_{\mathsf{grind}}\), the algorithm obtains the global matrix \(\boldsymbol{V} \in \mathbb{F}_2^{\hat{\ell}\times\lambda_{\mathbb{F}}}\). Finally, it sets \(\boldsymbol{u} = \boldsymbol{u}_0\) and defines the correction vectors \(\boldsymbol{c}_i = \boldsymbol{u} \oplus \boldsymbol{u}_i\) for all \(i \in [1, \tau)\), so that all VOLE instances are linked to the same reference vector \(\boldsymbol{u}\). The algorithm outputs the commitment \(\mathsf{com}\), the decommitment string \(\mathsf{decom}\), the correction vectors \(\boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}\), and the resulting VOLE commitment values \((\boldsymbol{u}, \boldsymbol{V})\).

**Algorithm** \(\mathsf{VOLECommit}(\mathsf{sd}_{\mathsf{tree}}, \mathsf{iv}, \hat{\ell}, \mathsf{param})\)

**Input:** \(\mathsf{sd}_{\mathsf{tree}} \in \{0,1\}_{\mathsf{block}}^{N}\), \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2N_{\mathsf{block}}}\), \(\mathsf{decom} \in \{0,1\}^{(2L-1)N_{\mathsf{block}}+2N_{\mathsf{block}}L}\), \(\boldsymbol{c}_i, \boldsymbol{u} \in \{0,1\}^{\hat{\ell}}\), \(\boldsymbol{V} \in \{0,1\}^{\hat{\ell}\times\lambda_{\mathbb{F}}}\) \
1: \((\mathsf{com}, \mathsf{decom}, (\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1})_{i\in[0,\tau)}) \leftarrow \mathsf{BAVC.Commit}(\mathsf{sd}_{\mathsf{tree}}, \mathsf{iv}, \mathsf{param})\) \
2: **for** \(i \in [0\,..\,\tau)\) **do** \
3: &emsp;\(k_i \leftarrow k\) if \(i < \tau_1\), and \(k_i \leftarrow k - 1\) otherwise \
4: &emsp;\((\boldsymbol{u}_i, \boldsymbol{v}_{i,0}, \ldots, \boldsymbol{v}_{i,k_i-1}) \leftarrow \mathsf{ConvertToVOLE}(\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1}, \mathsf{iv}, i + 2^{31}, \hat{\ell})\) // Recall that \(k_i\) is the bit-length of the current VOLE instance, and \(N_i\) is the number of leaves of the current GGM tree \
5: &emsp;\(\boldsymbol{V}_i \leftarrow [\boldsymbol{v}_{i,0}, \ldots, \boldsymbol{v}_{i,k_i-1}] \in \mathbb{F}_2^{\hat{\ell}\times k_i}\) \
6: **end for** \
7: \(\boldsymbol{V} \leftarrow [\boldsymbol{V}_0, \ldots, \boldsymbol{V}_{\tau-1}, \mathbf{0}_{\hat{\ell},w_{\mathsf{grind}}}] \in \mathbb{F}_2^{\hat{\ell}\times\lambda_{\mathbb{F}}}\) // \(\mathbf{0}_{\hat{\ell},w_{\mathsf{grind}}}\) is \((\hat{\ell} \times w_{\mathsf{grind}})\) bits of zero-padding \
8: \(\boldsymbol{u} \leftarrow \boldsymbol{u}_0\) \
9: **for** \(i \in [1\,..\,\tau)\) **do** \
10: &emsp;\(\boldsymbol{c}_i \leftarrow \boldsymbol{u} \oplus \boldsymbol{u}_i\) \
11: **end for** \
12: **return** \((\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V})\)

**VOLEReconstruct.** The VOLEReconstruct algorithm describes the VOLE reconstruction procedure from the BAVC opening information. Given the challenge \(\mathsf{chall}_3\), the partial decommitment \(\mathsf{decom}_I\), the correction vectors \(\boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}\), and the initialization vector \(\mathsf{iv}\), the algorithm first

<!-- PDF page 40 -->

decodes \(\mathsf{chall}_3\) into the tuple \(I = (\Delta_0, \ldots, \Delta_{\tau-1})\) using DecodeChall. If decoding fails, it returns \(\bot\). Otherwise, it calls BAVC.Reconstruct to recover the commitment \(\mathsf{com}\) and the corresponding seed sets for all GGM trees. For each instance \(i \in [0, \tau)\), the recovered seeds are reordered according to the offset \(\Delta_i\), and the reordered seeds are then passed to ConvertToVOLE to derive \(\boldsymbol{u}'_i\) and the vectors \(\boldsymbol{q}_{i,0}, \ldots, \boldsymbol{q}_{i,k_i-1}\). Next, the algorithm computes the bit decomposition \((\delta_{i,0}, \ldots, \delta_{i,k_i-1})\) of \(\Delta_i\). If \(i = 0\), it directly forms \(\boldsymbol{Q}_i\) from the vectors \(\boldsymbol{q}_{i,0}, \ldots, \boldsymbol{q}_{i,k_i-1}\). Otherwise, it adds the correction terms determined by the bits \(\delta_{i,j}\) and the vector \(\boldsymbol{c}_i\), thereby obtaining the corrected matrix \(\boldsymbol{Q}_i\). Finally, it concatenates all matrices \(\boldsymbol{Q}_i\) and appends zero-padding to obtain \(\boldsymbol{Q} \in \mathbb{F}_2^{\hat{\ell}\times\lambda_{\mathbb{F}}}\). The algorithm outputs \((\mathsf{com}, \boldsymbol{Q})\).

**Algorithm** \(\mathsf{VOLEReconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}, \hat{\ell}; \mathsf{param})\)

**Input:** \(\mathsf{chall}_3 \in \{0,1\}^{\lambda_{\mathbb{F}}}\), \(\mathsf{decom}_I \in \{0,1\}^{2N_{\mathsf{block}}\tau+T_{\mathsf{open}}N_{\mathsf{block}}}\), \(\boldsymbol{c}_i \in \{0,1\}^{\hat{\ell}}\), \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2N_{\mathsf{block}}}\), \(\boldsymbol{Q} \in \{0,1\}^{\hat{\ell}\times\lambda_{\mathbb{F}}}\) \
1: \(I = (\Delta_0, \ldots, \Delta_{\tau-1}) \leftarrow \mathsf{DecodeChall}(\mathsf{chall}_3; \mathsf{param})\) \
2: **if** \(I = \bot\) **return** \(\bot\) \
3: \(\mathsf{rec} \leftarrow (\mathsf{com}, (\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1})_{i\in[0..\tau)}) \leftarrow \mathsf{BAVC.Reconstruct}(\mathsf{decom}_I, I, \mathsf{iv}; \mathsf{param})\) \
4: **if** \(\mathsf{rec} = \bot\) **return** \(\bot\) \
5: **for** \(i \in [0 \ldots \tau)\) **do** \
6: &emsp;\(k_i \leftarrow k\) if \(i < \tau_1\), and \(k_i \leftarrow k - 1\) otherwise \
7: &emsp;**for** \(j \in [1 \ldots N_i)\) **do** \
8: &emsp;&emsp;\(\mathsf{sd}'_{i,j} \leftarrow \mathsf{sd}_{i,j\oplus\Delta_i}\) // XOR \(j\) and \(\Delta_i\) as bit-strings \
9: &emsp;**end for** \
10: &emsp;\((\boldsymbol{u}'_i, \boldsymbol{q}_{i,0}, \ldots, \boldsymbol{q}_{i,k_i-1}) \leftarrow \mathsf{ConvertToVOLE}(\bot, \mathsf{sd}'_{i,1}, \ldots, \mathsf{sd}'_{i,N_i-1}, \mathsf{iv}, i + 2^{31}; \hat{\ell})\) \
11: &emsp;\((\delta_{i,0}, \ldots, \delta_{i,k_i-1}) \leftarrow \mathsf{BitDec}(\Delta_i, k_i)\) \
12: &emsp;**if** \(i = 0\) **then** \
13: &emsp;&emsp;\(\boldsymbol{Q}_i \leftarrow [\boldsymbol{q}_{i,0} \cdots \boldsymbol{q}_{i,k_i-1}] \in \mathbb{F}_2^{\hat{\ell}\times k_i}\) // stored in column major representation \
14: &emsp;**else** \
15: &emsp;&emsp;\(\boldsymbol{Q}_i \leftarrow [\boldsymbol{q}_{i,0} \cdots \boldsymbol{q}_{i,k_i-1}] + [\delta_{i,0} \cdot \boldsymbol{c}_i \cdots \delta_{i,k_i-1} \cdot \boldsymbol{c}_i] \in \mathbb{F}_2^{\hat{\ell}\times k_i}\) \
16: &emsp;**end if** \
17: **end for** \
18: \(\boldsymbol{Q} \leftarrow [\boldsymbol{Q}_0 \cdots \boldsymbol{Q}_{\tau-1}\ \mathbf{0}_{\hat{\ell},w_{\mathsf{grind}}}] \in \mathbb{F}_2^{\hat{\ell}\times\lambda_{\mathbb{F}}}\) // \(\mathbf{0}\) is \((\hat{\ell} \times w_{\mathsf{grind}})\) bits of zero-padding \
19: **return** \((\mathsf{com}, \boldsymbol{Q})\)

### 5.2 Zero-Knowledge Operations over VOLE Commitments

We use the notation \(\langle x \rangle_e^d\) to denote a degree-\(d\) VOLE commitment to a field element \(x \in \mathbb{F}_{2^e}\), where \(e = 1\) or \(e = \lambda_{\mathbb{F}}\). Elements in \(\mathbb{F}_2\) are naturally embedded into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). This means that the prover knows the coefficients of a secret polynomial \(\rho_x(X) = \rho_0 + \rho_1 X + \cdots + \rho_d X^d\), where \(\rho_d = x\) and \(\rho_0, \ldots, \rho_{d-1} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), and the verifier holds the evaluation \(\gamma_x = \rho_x(\Delta)\) for a challenge \(\Delta \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). VOLE commitments support addition and multiplication operations from both the prover and verifier sides, which is shown in Fig. 1. For ease of notations, we omit to use \(e\) and \(d\) when they equal 1. We use \(\langle \boldsymbol{x} \rangle_e^d\), where \(\boldsymbol{x} = (x_0, \ldots, x_{n-1}) \in \mathbb{F}_{2^e}^n\), to mean the vector of VOLE commitments \(\langle x_0 \rangle_e^d, \ldots, \langle x_{n-1} \rangle_e^d\).

**ConstantToVOLE.** The Prover.ConstantToVOLE produces a vector of degree-1 commitments for public \(\boldsymbol{x} = (x_0, \ldots, x_{n-1}) \in \mathbb{F}_2^n\), storing the 0-string in the first component and the bit-string \(\boldsymbol{x}\) in the second component. Conversely, Verifier.ConstantToVOLE multiplies \(\boldsymbol{x}\) by the global challenge \(\Delta \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) and obtains the commitment \(\langle x_0 \rangle, \ldots, \langle x_{n-1} \rangle\) from the verifier's side.

## 6 Algorithm Description: the SM4th Signature Scheme

This section presents the construction of SM4th, which uses two proving methods for OWFs in the non-EM and EM variants, respectively. The EM version commits all outputs of S-boxes with degree-

<!-- PDF page 41 -->

**Prover: VOLE Com. operations**

\(\triangleright\) *Represent* \(\langle x\rangle_e^d\) *as* \((x_0, \ldots, x_{d-1}, x)\) \
\(\triangleright\) *Holds* \(\rho_x(X) = \sum_{i=0}^{d-1} x_i \cdot X^i + xX^d\) \
ADD: \(\langle x\rangle_{e_1}^{d_1} + \langle y\rangle_{e_2}^{d_2} \to \langle z\rangle_e^d\) \
&emsp;(where \(d = \max(d_1, d_2), e = \max(e_1, e_2)\)) \
&emsp;\(\rho_z(X) \leftarrow X^{d-d_1}\rho_x(X) + X^{d-d_2}\rho_y(X)\) \
&emsp;**return** \((z_0, \ldots, z_d)\) (coefficients of \(\rho_z\))

ADD CONSTANT: \(\langle x\rangle_e^d + c \to \langle z\rangle_e^d\) \
&emsp;**return** \(\rho_z(X) \leftarrow \rho_x(X) + X^d \cdot c\)

MULTIPLY CONSTANT: \(c \cdot \langle x\rangle_e^d \to \langle z\rangle_e^d\) \
&emsp;\(\rho_z(X) \leftarrow c \cdot \rho_x(X)\) \
&emsp;**return** \((z_0, \ldots, z_{d-1}, z)\) (coefficients of \(\rho_z\))

MULTIPLY: \(\langle x\rangle_{e_1}^{d_1} \cdot \langle y\rangle_{e_2}^{d_2} \to \langle z\rangle_e^d\) \
&emsp;\(\rho_z(X) \leftarrow \rho_x(X)\rho_y(X)\) \
&emsp;**return** \((z_0, \ldots, z_{d_1+d_2-1}, xy)\) (coeffs of \(\rho_z\))

**Verifier: VOLE Com. operations**

\(\triangleright\) *Represent* \(\langle x\rangle_e^d\) *as* \(\gamma_x\) \
\(\triangleright\) *Holds the challenge* \(\Delta\) \
ADD: \(\langle x\rangle^{d_1} + \langle y\rangle^{d_2} \to \langle z\rangle^d\) \
&emsp;**return** \(\Delta^{d-d_1} \cdot \gamma_x + \Delta^{d-d_2} \cdot \gamma_y\)

ADD CONSTANT: \(\langle x\rangle_e^d + c \to \langle z\rangle_e^d\) \
&emsp;**return** \(\gamma_z = \gamma_x + \Delta^d \cdot c\)

MULTIPLY CONSTANT: \(c \cdot \langle x\rangle^d \to \langle z\rangle^d\) \
&emsp;**return** \(\gamma_z = c \cdot \gamma_x\)

MULTIPLY: \(\langle x\rangle^{d_1} \cdot \langle y\rangle^{d_2} \to \langle z\rangle^d\) \
&emsp;**return** \(\gamma_x \cdot \gamma_y\)

**Fig. 1:** Operations upon VOLE commitments for the prover and verifier

**Prover.**\(\mathsf{ConstantToVOLE}(\boldsymbol{x} \in \mathbb{F}_2^n)\)

1: &emsp;**return** \((\langle x_0\rangle, \ldots, \langle x_{n-1}\rangle) \leftarrow ((0, x_0), \ldots, (0, x_{n-1})) \in (\mathbb{F}_{2^\lambda}, \mathbb{F}_2)^n\)

**Verifier.**\(\mathsf{ConstantToVOLE}(\boldsymbol{x} \in \mathbb{F}_2^n)\)

1: &emsp;\(\triangleright\) *Holds* \(\Delta \in \mathbb{F}_2^\lambda\) \
2: &emsp;**return** \((\langle x_0\rangle, \ldots, \langle x_{n-1}\rangle) \leftarrow \boldsymbol{x} \cdot \Delta \in \mathbb{F}_2^n\)

**Fig. 2:** ConstantToVOLE for the signer and verifier

<!-- PDF page 42 -->

2 polynomial constraints, while the non-EM one uses norm-based technique to avoid committing all S-box outputs but with degree-3 polynomial constraints.

### 6.1 Zero-Knowledge Building Blocks for SM4th

This section presents several VOLEitH-based ZKP building blocks for SM4 operations.

**ByteCombine.** The ByteCombine function combines a vector of committed 8 bits into one committed field element belonging to \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), which is SM4-compatible as defined in Definition 3.

**\(\mathsf{ByteCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle; \lambda_{\mathbb{F}})\)**

**Input:** Commitment \(\langle x_i\rangle\) where \(x_i \in \mathbb{F}_2\), for \(i \in [0 \,..\, 7]\); the proof-field parameter \(\lambda_{\mathbb{F}}\) \
**Output:** Commitment \(\langle x\rangle_{\lambda_{\mathbb{F}}}\) to \(x \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), containing an embedded \(\mathbb{F}_{2^8}\) element \
1: let \(\alpha_8 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) // SM4-compatible basis element of \(\mathbb{F}_{2^8}\) within \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
2: **return** \(\langle x\rangle_{\lambda_{\mathbb{F}}} = \sum_{i=0}^{7} \langle x_i\rangle \cdot \alpha_8^i\)

**Definition 3 (SM4-Compatible Embedding Element).** Assume that \(8 \mid \lambda_{\mathbb{F}}\). A field element \(\alpha_8 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) is SM4-compatible if its minimal polynomial over \(\mathbb{F}_2\) equals the SM4 irreducible polynomial as in Equation (6). That is to say, \(\alpha_8\) satisfies \(m(\alpha_8) = 0\) in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\).

By Definition 3, we instantly have \(\mathbb{F}_2[\alpha_8] = \left\{ \sum_{i=0}^{7} c_i \alpha_8^i \mid c_i \in \mathbb{F}_2 \right\}\) is a subfield of \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) isomorphic to \(\mathrm{GF}(2^8)\) under the map \(\phi : \mathrm{GF}(2^8) \to \mathbb{F}_2[\alpha_8]\) defined by \(\phi\left(\sum_{i=0}^{7} b_i x^i\right) = \sum_{i=0}^{7} b_i \alpha_8^i\). This is because \(\mathbb{F}_2[t]/(m(t)) \cong \mathrm{GF}(2^8)\) and the evaluation homomorphism \(t \mapsto \alpha_8\) induces an isomorphism onto \(\mathbb{F}_2[\alpha_8] \subseteq \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) by the first isomorphism theorem.

SM4-compatible elements have the operation compatibility among \(\mathbb{F}_2[\alpha_8]\), \(\mathrm{GF}(2^8)\) and \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) as described in Lemma 5. That is to say, for any \(a, b, c \in \mathbb{F}_2[\alpha_8]\) and \(A = \phi^{-1}(a), B = \phi^{-1}(b), C = \phi^{-1}(c) \in \mathrm{GF}(2^8)\), we have

\[
a \cdot_{\lambda_{\mathbb{F}}} b = c \quad \Longleftrightarrow \quad A \cdot_8 B = C,
\]

where \(\cdot_8\) and \(\cdot_{\lambda_{\mathbb{F}}}\) denote multiplications in \(\mathrm{GF}(2^8)\) modulo \(m(t)\) and \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Hence, to prove \(A \cdot_8 B = C\) (similar to the form of patched inversion), it suffices to prove \(a \cdot_{\lambda_{\mathbb{F}}} b = c\) using the QuickSilver proof given the VOLE commitments \(\langle a\rangle_{\lambda_{\mathbb{F}}}\), \(\langle b\rangle_{\lambda_{\mathbb{F}}}\) and \(\langle c\rangle_{\lambda_{\mathbb{F}}}\).

**Lemma 5 (Operation Compatibility of ByteCombine).** Let \(a, b \in \mathbb{F}_2[\alpha_8] \subset \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) with representations \(a = \sum_{i=0}^{7} a_i \alpha_8^i\) and \(b = \sum_{j=0}^{7} b_j \alpha_8^j\). Then:

(1) Closure. The product \(a \cdot b\) computed in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) satisfies \(a \cdot b \in \mathbb{F}_2[\alpha_8]\). \
(2) Consistency. \(\phi^{-1}(a \cdot b) = \phi^{-1}(a) \cdot_8 \phi^{-1}(b)\).

*Proof.* For (1): Since \(\mathbb{F}_2[\alpha_8]\) is a subfield, it is closed under \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\)-multiplication.

For (2): Multiplication in \(\mathbb{F}_2[\alpha_8]\) is governed by the relation \(m(\alpha_8) = 0\), identical to the reduction rule in \(\mathrm{GF}(2^8) = \mathbb{F}_2[x]/(m(x))\). The isomorphism \(\phi\) preserves ring operations, hence the induced multiplications coincide. \(\square\)

Table 10 specifies the SM4-compatible generator \(\alpha_8\) for the proof field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) used in SM4th. The value is presented in: (i) hexadecimal little-endian byte representation, and (ii) expanded polynomial form in the standard basis \(\{1, z, \ldots, z^{\lambda_{\mathbb{F}}-1}\}\). Since \(8 \mid \lambda_{\mathbb{F}}\), there exist 8 such generators, and we pick one with the lowest Hamming weight among them.

**SquareAndCombine.** The SquareAndCombine function takes a vector of committed bits as inputs, computes the vector of committed squared bits under the SM4 irreducible polynomial, and runs ByteCombine to transform these bits into a field element over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Specifically, given the generator \(\beta \in \mathrm{GF}(2^8)\) such that \(m(\beta) = 0\) as in Equation (6) and the input commitment \(\langle x_0\rangle, \ldots, \langle x_7\rangle\) of bits \(x_0, \ldots, x_7\), SquareAndCombine computes the commitments \(\langle y_0\rangle, \ldots, \langle y_7\rangle\) of bits \(y_0, \ldots, y_7\) such

<!-- PDF page 43 -->

**Table 10:** SM4-compatible generators \(\alpha_8\) for ByteCombine

| \(\lambda_{\mathbb{F}}\) | Hexadecimal (LSB) | Polynomial Form in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) |
| --- | --- | --- |
| 160 | `0b d7 82 9e 1c c5 6e 4a a4 52 ca 47 5a 3a 72 e0 70 13 a2 00` | \(z^{151} + z^{149} + z^{145} + z^{140} + z^{137} + z^{136} + z^{134} + z^{133} + z^{132} + z^{127} + z^{126} + z^{125} + z^{118} + z^{117} + z^{116} + z^{113} + z^{109} + z^{108} + z^{107} + z^{105} + z^{102} + z^{100} + z^{99} + z^{97} + z^{94} + z^{90} + z^{89} + z^{88} + z^{87} + z^{86} + z^{83} + z^{81} + z^{78} + z^{76} + z^{73} + z^{71} + z^{69} + z^{66} + z^{62} + z^{59} + z^{57} + z^{54} + z^{53} + z^{51} + z^{50} + z^{49} + z^{47} + z^{46} + z^{42} + z^{40} + z^{36} + z^{35} + z^{34} + z^{31} + z^{28} + z^{27} + z^{26} + z^{25} + z^{23} + z^{17} + z^{15} + z^{14} + z^{12} + z^{10} + z^{9} + z^{8} + z^{3} + z + 1\) |

**\(\mathsf{SquareAndCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)**

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) \
**Output:** Committed squared field element \(\langle y\rangle_{\lambda_{\mathbb{F}}} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
1: \(\langle y_0\rangle \leftarrow \langle x_0\rangle + \langle x_4\rangle\) \
2: \(\langle y_1\rangle \leftarrow \langle x_5\rangle + \langle x_7\rangle\) \
3: \(\langle y_2\rangle \leftarrow \langle x_1\rangle + \langle x_4\rangle + \langle x_5\rangle\) \
4: \(\langle y_3\rangle \leftarrow \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
5: \(\langle y_4\rangle \leftarrow \langle x_2\rangle + \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
6: \(\langle y_5\rangle \leftarrow \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
7: \(\langle y_6\rangle \leftarrow \langle x_3\rangle + \langle x_4\rangle + \langle x_6\rangle\) \
8: \(\langle y_7\rangle \leftarrow \langle x_4\rangle + \langle x_6\rangle\) \
9: **return** \(\mathsf{ByteCombine}(\langle y_0\rangle, \ldots, \langle y_7\rangle)\)

that \(\sum_{i=0}^{7} y_i \beta^i = \sum_{i=0}^{7} x_i \beta^{2i}\). SquareAndCombine then runs ByteCombine with \(\langle y_0\rangle, \ldots, \langle y_7\rangle\) as inputs. Using the SM4 irreducible polynomial as in Equation (6), \(\langle y_0\rangle, \ldots, \langle y_7\rangle\) can be computed. For example, since \(\beta^{10} = \beta^5 + \beta^4 + \beta^3 + \beta^2 + \beta\), \(\langle x_5\rangle\) would contribute to \(\{\langle y_i\rangle\}_{i \in [1,5]}\).

**Affine and InvAffine for T or T' functions.** The \(\mathsf{T}'\).Affine function takes a quintuple of commitments \(\{\langle \bar{k}_{i,j,k}\rangle, \langle \bar{k}_{i+1,j,k}\rangle, \langle \bar{k}_{i+2,j,k}\rangle, \langle \bar{k}_{i+3,j,k}\rangle, \langle \bar{k}_{i+4,j,k}\rangle\}_{j \in [0,4), k \in [0,32)}\) and the fixed parameter \(CK_i \in \{0,1\}^{32}\) as inputs. It outputs the commitments to the bits \(\{x_{j,0}, \ldots, x_{j,7}\}_{j \in [0,4)}\). For each \(j\), \((x_{j,0}, \ldots, x_{j,7})\) works as the inputs of the patched inversion function in S-boxes during the key expansion routine. Although \(\{\langle \bar{k}_{i,j,k}\rangle, \langle \bar{k}_{i+4,j,k}\rangle\}\) are not used in \(\mathsf{T}'\).Affine, we see it as inputs for the convenience when applying this algorithm in the upper algorithm. For ease of notations, denote

\[
\langle \bar{k}_{i,0,0}\rangle, \ldots, \langle \bar{k}_{i,0,31}\rangle, \langle \bar{k}_{i,1,0}\rangle, \ldots, \langle \bar{k}_{i,1,31}\rangle, \ldots, \langle \bar{k}_{i,3,31}\rangle, \langle \bar{k}_{i+1,0,0}\rangle, \ldots, \langle \bar{k}_{i+4,3,31}\rangle.
\]

as \(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle\). Use \(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[m \,..\, n]\rangle\) to represent the entries from the \(m\)-th position to the \(n\)-th one. Denote

\[
\langle x_{0,0}\rangle, \ldots, \langle x_{0,7}\rangle, \langle x_{1,0}\rangle, \ldots, \langle x_{3,7}\rangle
\]

as \(\langle \boldsymbol{x}\rangle\).

Similar to \(\mathsf{T}'\).Affine, \(\mathsf{T}'\).InvAffine takes \(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle\) as inputs. It outputs the commitments to the bits \(\{y_{j,0}, \ldots, y_{j,7}\}_{j \in [0,4)}\). For each \(j\), \((y_{j,0}, \ldots, y_{j,7})\) works as the outputs of the patched inversion function in S-boxes during the key expansion routine.

The T.Affine function takes a quintuple of commitments \(\{\langle \bar{z}_{i,j,k}\rangle, \langle \bar{z}_{i+1,j,k}\rangle, \langle \bar{z}_{i+2,j,k}\rangle, \langle \bar{z}_{i+3,j,k}\rangle, \langle \bar{z}_{i+4,j,k}\rangle\}_{j \in [0,4), k \in [0,32)}\) and \(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle\) as inputs. It outputs the commitments to bits \(\{x_{j,0}, \ldots, x_{j,7}\}_{j \in [0,4)}\). For each \(j\), \((x_{j,0}, \ldots, x_{j,7})\) works as the inputs of the patched inversion function in S-boxes during the encryption routine. Similar to \(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle\), denote

\[
\langle z_{i,0,0}\rangle, \ldots, \langle z_{i,0,31}\rangle, \langle z_{i,1,0}\rangle, \ldots, \langle z_{i,1,31}\rangle, \ldots, \langle z_{i,3,31}\rangle, \langle z_{i+1,0,0}\rangle, \ldots, \langle z_{i+4,3,31}\rangle.
\]

as \(\langle \boldsymbol{z}_{\mathsf{quin}}\rangle\).

The T.InvAffine algorithm takes \(\langle \boldsymbol{z}_{\mathsf{quin}}\rangle\) as inputs. It outputs the commitments to the bits \(\{y_{j,0}, \ldots, y_{j,7}\}_{j \in [0,4)}\). For each \(j\), \((y_{j,0}, \ldots, y_{j,7})\) works as the outputs of the patched inversion function in S-boxes during the encryption routine.

<!-- PDF page 44 -->

**\(\mathsf{T}'.\mathsf{Affine}(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle, CK_i)\)**

**Input:** For some \(i \in [0, 32)\), a commitment vector to bits \((\bar{k}_{i,j,k}, \bar{k}_{i+1,j,k}, \bar{k}_{i+2,j,k}, \bar{k}_{i+3,j,k}, \bar{k}_{i+4,j,k})\) for \(j \in [0, 4)\) and \(k \in [0, 8)\); the \(i\)-th fixed parameter \(CK_i\) \
**Output:** \(\langle \boldsymbol{x}\rangle\), commitments to \(x_{j,k} \in \mathbb{F}_2\) for \(j \in [0, 4)\) and \(k \in [0, 8)\), working as inputs of \(I(\cdot)\) during the key expansion routine \
1: **new** \(\langle \boldsymbol{x}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) \
2: **new** \(\langle \boldsymbol{t}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) // temperory values \
3: **new** \(\langle \boldsymbol{ck}\rangle = (\langle ck_{0,0}\rangle, \ldots, \langle ck_{0,7}\rangle, \ldots \langle ck_{3,0}\rangle, \ldots, \langle ck_{3,7}\rangle) \leftarrow \mathsf{ConstantToVOLE}(CK_i)\), where \(ck_{j,k} \in \mathbb{F}_2\) \
4: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[N_{\mathsf{word}} \,..\, 2N_{\mathsf{word}} - 1]\rangle + \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[2N_{\mathsf{word}} \,..\, 3N_{\mathsf{word}} - 1]\rangle + \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[3N_{\mathsf{word}} \,..\, 4N_{\mathsf{word}} - 1]\rangle + \langle \boldsymbol{ck}[0 \,..\, N_{\mathsf{word}} - 1]\rangle\) \
5: **for** \(j \in [0 \,..\, 4)\) **do** \
6: &emsp;\(\langle \boldsymbol{x}[8j \,..\, 8j+7]\rangle \leftarrow \langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle \cdot \boldsymbol{A} + \mathsf{ConstantToVOLE}(\boldsymbol{c})\), with \(\boldsymbol{A}\) and \(\boldsymbol{c}\) as defined in Equation (5), and \(\cdot\) means multiplications in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) after elements in \(\boldsymbol{A}\) are embedded into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
7: **end for** \
8: **return** \(\{\langle x_{j,0}\rangle, \ldots, \langle x_{j,7}\rangle\}_{j \in [0,4)}\)

**\(\mathsf{T}'.\mathsf{InvAffine}(\langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle)\)**

**Input:** For some \(i \in [0, 32)\), a commitment vector to bits \((\bar{k}_{i,j,k}, \bar{k}_{i+1,j,k}, \bar{k}_{i+2,j,k}, \bar{k}_{i+3,j,k}, \bar{k}_{i+4,j,k})\) for \(j \in [0, 4)\) and \(k \in [0, 8)\) \
**Output:** \(\langle \boldsymbol{y}\rangle\), commitments to \(y_{j,k} \in \mathbb{F}_2\) for \(j \in [0, 4)\) and \(k \in [0, 8)\), working as outputs of \(I(\cdot)\) during the key expansion routine \
1: **new** \(\langle \boldsymbol{y}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) \
2: **new** \(\langle \boldsymbol{t}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) // temperory values \
3: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[0 \,..\, N_{\mathsf{word}} - 1]\rangle + \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[4N_{\mathsf{word}} \,..\, 5N_{\mathsf{word}} - 1]\rangle\) \
4: \(\langle \boldsymbol{t}\rangle \leftarrow L'^{-1}(\boldsymbol{t})\), which has the same operations over commitments as how \(L'^{-1}\) operates over vectors in \(\mathbb{F}_2\) defined in Equation (11), *i.e.*, \(L'^{-1}(\langle \boldsymbol{t}\rangle) = \langle \boldsymbol{t}\rangle \oplus (\langle \boldsymbol{t}\rangle \lll 2) \oplus (\langle \boldsymbol{t}\rangle \lll 4) \oplus (\langle \boldsymbol{t}\rangle \lll 8) \oplus (\langle \boldsymbol{t}\rangle \lll 11) \oplus (\langle \boldsymbol{t}\rangle \lll 12) \oplus (\langle \boldsymbol{t}\rangle \lll 14) \oplus (\langle \boldsymbol{t}\rangle \lll 17) \oplus (\langle \boldsymbol{t}\rangle \lll 22) \oplus (\langle \boldsymbol{t}\rangle \lll 23) \oplus (\langle \boldsymbol{t}\rangle \lll 24) \oplus (\langle \boldsymbol{t}\rangle \lll 30) \oplus (\langle \boldsymbol{t}\rangle \lll 31)\) \
5: **for** \(j \in [0 \,..\, 4)\) **do** \
6: &emsp;\(\langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle \leftarrow \langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle + \mathsf{ConstantToVOLE}(\boldsymbol{c})\) \
7: &emsp;\(\langle \boldsymbol{y}[8j \,..\, 8j+7]\rangle \leftarrow \langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle \cdot \boldsymbol{A}^{-1}\), where \(\boldsymbol{A}^{-1}\) is defined in Equation (7). \
8: **end for** \
9: **return** \(\langle \boldsymbol{y}\rangle\)

**\(\mathsf{T}.\mathsf{Affine}(\langle \boldsymbol{z}_{\mathsf{quin}}\rangle, \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}\rangle)\)**

**Input:** For some \(i \in [0, 32)\), a commitment vector to bits \((z_{i,j,k}, z_{i+1,j,k}, z_{i+2,j,k}, z_{i+3,j,k}, z_{i+4,j,k})\) and \((\bar{k}_{i,j,k}, \bar{k}_{i+1,j,k}, \bar{k}_{i+2,j,k}, \bar{k}_{i+3,j,k}, \bar{k}_{i+4,j,k})\), for \(j \in [0, 4)\) and \(k \in [0, 8)\) \
**Output:** \(\langle \boldsymbol{x}\rangle\), commitments to \(x_{j,k} \in \mathbb{F}_2\) for \(j \in [0, 4)\) and \(k \in [0, 8)\), working as inputs of \(I(\cdot)\) during the encryption routine \
1: **new** \(\langle \boldsymbol{x}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) \
2: **new** \(\langle \boldsymbol{t}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) // temperory values \
3: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \boldsymbol{z}_{\mathsf{quin}}[N_{\mathsf{word}} \,..\, 2N_{\mathsf{word}} - 1]\rangle + \langle \boldsymbol{z}_{\mathsf{quin}}[2N_{\mathsf{word}} \,..\, 3N_{\mathsf{word}} - 1]\rangle + \langle \boldsymbol{z}_{\mathsf{quin}}[3N_{\mathsf{word}} \,..\, 4N_{\mathsf{word}} - 1]\rangle + \langle \bar{\boldsymbol{k}}_{\mathsf{quin}}[4N_{\mathsf{word}} \,..\, 5N_{\mathsf{word}} - 1]\rangle\) \
4: **for** \(j \in [0 \,..\, 4)\) **do** \
5: &emsp;\(\langle \boldsymbol{x}[8j \,..\, 8j+7]\rangle \leftarrow \langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle \cdot \boldsymbol{A} + \mathsf{ConstantToVOLE}(\boldsymbol{c})\), with \(\boldsymbol{A}\) and \(\boldsymbol{c}\) as defined in Equation (5), and \(\cdot\) means multiplications in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) after elements in \(\boldsymbol{A}\) are embedded into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
6: **end for** \
7: **return** \(\langle \boldsymbol{x}\rangle\)

<!-- PDF page 45 -->

**\(\mathsf{T}.\mathsf{InvAffine}(\langle \boldsymbol{z}_{\mathsf{quin}}\rangle)\)**

**Input:** For some \(i \in [0, 32)\), a commitment vector to bits \((z_{i,j,k}, z_{i+1,j,k}, z_{i+2,j,k}, z_{i+3,j,k}, z_{i+4,j,k})\) \
**Output:** \(\langle \boldsymbol{y}\rangle\), commitments to \(y_{j,k} \in \mathbb{F}_2\) for \(j \in [0, 4)\) and \(k \in [0, 8)\), working as outputs of \(I(\cdot)\) during the encryption routine \
1: **new** \(\langle \boldsymbol{y}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) \
2: **new** \(\langle \boldsymbol{t}\rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{32}\) // temperory values \
3: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \boldsymbol{z}_{\mathsf{quin}}[0 \,..\, N_{\mathsf{word}} - 1]\rangle + \langle \boldsymbol{z}_{\mathsf{quin}}[4N_{\mathsf{word}} \,..\, 5N_{\mathsf{word}} - 1]\rangle\) \
4: \(\langle \boldsymbol{t}\rangle \leftarrow L^{-1}(\boldsymbol{t})\), which has the same operations over commitments as how \(L'^{-1}\) operates over vectors in \(\mathbb{F}_2\) defined in Equation (11), *i.e.*, \(L^{-1}(\langle \boldsymbol{t}\rangle) = \langle \boldsymbol{t}\rangle \oplus (\langle \boldsymbol{t}\rangle \lll 2) \oplus (\langle \boldsymbol{t}\rangle \lll 4) \oplus (\langle \boldsymbol{t}\rangle \lll 8) \oplus (\langle \boldsymbol{t}\rangle \lll 12) \oplus (\langle \boldsymbol{t}\rangle \lll 14) \oplus (\langle \boldsymbol{t}\rangle \lll 16) \oplus (\langle \boldsymbol{t}\rangle \lll 18) \oplus (\langle \boldsymbol{t}\rangle \lll 22) \oplus (\langle \boldsymbol{t}\rangle \lll 24) \oplus (\langle \boldsymbol{t}\rangle \lll 30)\) \
5: **for** \(j \in [0 \,..\, 4)\) **do** \
6: &emsp;\(\langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle \leftarrow \langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle + \mathsf{ConstantToVOLE}(\boldsymbol{c})\) \
7: &emsp;\(\langle \boldsymbol{y}[8j \,..\, 8j+7]\rangle \leftarrow \langle \boldsymbol{t}[8j \,..\, 8j+7]\rangle \cdot \boldsymbol{A}^{-1}\), where \(\boldsymbol{A}^{-1}\) is defined in Equation (7). \
8: **end for** \
9: **return** \(\langle \boldsymbol{y}\rangle\)

#### 6.1.1 Building Blocks for Non-EM Variants

This section gives more building blocks specified for the non-EM variant of SM4th.

**InvNorm.** For a finite field extension \(\mathbb{F}_{q^m}/\mathbb{F}_q\), the field norm is the map

\[
N_{\mathbb{F}_{q^m}/\mathbb{F}_q}(u) = u^{1+q+q^2+\cdots+q^{m-1}}.
\]

Its output always lies in the base field \(\mathbb{F}_q\).

The function SM4th.InvNorm extracts a 4-bit representation of the norm of the inverse of an 8-bit SM4 field element. This operation is performed entirely inside the SM4 byte field and is independent of the proof field size \(\lambda_{\mathbb{F}}\). More precisely, the input \(\boldsymbol{x} \in \{0,1\}^8\) is first interpreted as an element \(x\) of \(\mathbb{F}_{2^8}\) via \(\mathsf{ToField}(\boldsymbol{x}, 8)\), where \(\mathbb{F}_{2^8}\) is viewed as a degree-2 extension of the subfield \(\mathbb{F}_{2^4}\). If \(x = 0\), then SM4th.InvNorm returns \((0,0,0,0)\). Otherwise, it computes the norm of \(x^{-1}\), *i.e.*, \(x^{-17}\), from \(\mathbb{F}_{2^8}\) down to \(\mathbb{F}_{2^4}\). Recall that for an element \(u \in \mathbb{F}_{2^8}\), the field norm from \(\mathbb{F}_{2^8}\) to \(\mathbb{F}_{2^4}\) is defined by

\[
N_{\mathbb{F}_{2^8}/\mathbb{F}_{2^4}}(u) = u^{1+2^4} = u^{17}.
\]

Hence, for any nonzero \(x \in \mathbb{F}_{2^8}\),

\[
N_{\mathbb{F}_{2^8}/\mathbb{F}_{2^4}}(x^{-1}) = (x^{-1})^{17} = x^{-17} = x^{238},
\]

where the last equality follows from \(x^{255} = 1\) in \(\mathbb{F}_{2^8}^{\times}\). Since the norm always lies in the subfield \(\mathbb{F}_{2^4}\), \(x^{-17}\) can be represented using only four bits.

To obtain these four bits, we fix a basis \(b = (1, \beta, \beta^2, \beta^3)\) of \(\mathbb{F}_{2^4}\), where \(\beta = \alpha_{\mathsf{SM4}}^3 + \alpha_{\mathsf{SM4}}^2\) and \(\alpha_{\mathsf{SM4}}\) is the polynomial basis element of the SM4 field

\[
\mathbb{F}_{2^8} = \mathbb{F}_2[\alpha_{\mathsf{SM4}}]/(\alpha_{\mathsf{SM4}}^8 + \alpha_{\mathsf{SM4}}^7 + \alpha_{\mathsf{SM4}}^6 + \alpha_{\mathsf{SM4}}^5 + \alpha_{\mathsf{SM4}}^4 + \alpha_{\mathsf{SM4}}^2 + 1).
\]

Concretely, this basis is

\[
(1, \beta, \beta^2, \beta^3) = (\mathtt{0x01}, \mathtt{0x0c}, \mathtt{0x50}, \mathtt{0x2a}).
\]

For an SM4 S-box input \(u\), let \(x = A_{\mathrm{SM4}}(u)\) be the affine input to the inversion layer. The norm witness is

\[
N_{\mathbb{F}_{2^8}/\mathbb{F}_{2^4}}(x^{-1}) = x^{-17} = x^{238}.
\]

Since this value lies in \(\mathbb{F}_{2^4}\), it has a unique coordinate representation

\[
x^{-17} = y_0 + y_1\beta + y_2\beta^2 + y_3\beta^3, \qquad y_i \in \mathbb{F}_2.
\]

Thus SM4th.InvNorm outputs the four-bit vector

\[
\boldsymbol{y} = (y_0, y_1, y_2, y_3).
\]

<!-- PDF page 46 -->

Equivalently, if \(\boldsymbol{y}' = \mathsf{ToBits}(x^{-17})\) in the SM4 polynomial basis, then

\[
\boldsymbol{y} = (y'[0], y'[2], y'[4], y'[1]).
\]

These four bits are Boolean witness values; when they are used in the VOLEitH proof, they are committed as bit commitments and then embedded into the proof field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) only through the surrounding VOLE/QuickSilver operations.

**\(\mathsf{SM4th.InvNorm}(\boldsymbol{x})\)**

**Input:** \(\boldsymbol{x} \in \{0,1\}^8\) \
**Output:** \(\boldsymbol{y} \in \{0,1\}^4\) \
1: \(x \leftarrow \mathsf{ToField}(\boldsymbol{x}, 8)\) \
2: **if** \(x = 0\) **then** \
3: &emsp;**return** \((0,0,0,0)\) \
4: **end if** \
5: \(\boldsymbol{y}' \leftarrow \mathsf{ToBits}(x^{238})\) \
6: \(\boldsymbol{y} \leftarrow (y'[0], y'[2], y'[4], y'[1])\) \
7: **return** \(\boldsymbol{y}\)

**AffineToConjugates.** The SM4th.AffineToConjugates algorithm converts a committed SM4 S-box input byte vector into the conjugate representation used by the norm constraints. Given a commitment \(\langle \boldsymbol{u}\rangle\) to an 8-bit vector, it first applies the SM4 affine map and obtains the committed byte vector \(\langle \boldsymbol{x}^{(0)}\rangle = \boldsymbol{A} \cdot \langle \boldsymbol{u}\rangle + \boldsymbol{c}\). It then repeatedly applies the SM4 byte-field squaring map at the bit-vector level, producing committed byte vectors \(\langle \boldsymbol{x}^{(r)}\rangle\) representing \(\langle (\boldsymbol{A}\boldsymbol{u} + \boldsymbol{c})^{2^r}\rangle\) for \(r \in [0 \,..\, 8)\). For each \(r\), the algorithm embeds \(\langle \boldsymbol{x}^{(r)}\rangle\) into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using ByteCombine and outputs \(\langle \hat{x}^{2^r}\rangle\). This embedding uses the fixed SM4-compatible copy of \(\mathbb{F}_{2^8}\) inside \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), so the bit-level squaring map is still the SM4 byte-field squaring map and is independent of the value of \(\lambda_{\mathbb{F}}\). The resulting tuple \((\langle \hat{x}\rangle, \langle \hat{x}^2\rangle, \ldots, \langle \hat{x}^{128}\rangle)\) allows the protocol to access the Frobenius conjugates required by the norm check, in particular \(\langle \hat{x}\rangle\), \(\langle \hat{x}^2\rangle\), and \(\langle \hat{x}^{16}\rangle\). The full tuple is also used when reconstructing the full output bytes of S-boxes from the norm witness through subsequent affine SM4 transformations (Recall that one S-box includes 2 affine transformations and 1 inverse operation).

**\(\mathsf{SM4th.AffineToConjugates}(\langle \boldsymbol{u}\rangle)\)**

**Input:** Commitment to one byte \(\boldsymbol{u} \in \{0,1\}^8\) \
**Output:** \((\langle x\rangle, \langle x^2\rangle, \ldots, \langle x^{128}\rangle)\), where \(\mathsf{ToBits}(x) = \boldsymbol{A}\boldsymbol{u} + \boldsymbol{c}\) and \(x\) is embedded in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
1: \(\langle \boldsymbol{a}^{(0)}\rangle \leftarrow \boldsymbol{A} \cdot \langle \boldsymbol{u}\rangle + \boldsymbol{c}\) // \(\boldsymbol{A}\) and \(\boldsymbol{c}\) are defined as in Equation (4) \
2: **for** \(r \in [0 \,..\, 8)\) **do** \
3: &emsp;\(\langle x^{2^r}\rangle \leftarrow \mathsf{ByteCombine}(\langle a_0^{(r)}\rangle, \ldots, \langle a_7^{(r)}\rangle)\) \
4: &emsp;**if** \(r < 7\) **then** \
5: &emsp;&emsp;// Square in the SM4 byte field \
6: &emsp;&emsp;\(\langle a_{0}^{(r+1)}\rangle \leftarrow \langle a_{0}^{(r)}\rangle \oplus \langle a_{4}^{(r)}\rangle\) \
7: &emsp;&emsp;\(\langle a_{1}^{(r+1)}\rangle \leftarrow \langle a_{5}^{(r)}\rangle \oplus \langle a_{7}^{(r)}\rangle\) \
8: &emsp;&emsp;\(\langle a_{2}^{(r+1)}\rangle \leftarrow \langle a_{1}^{(r)}\rangle \oplus \langle a_{4}^{(r)}\rangle \oplus \langle a_{5}^{(r)}\rangle\) \
9: &emsp;&emsp;\(\langle a_{3}^{(r+1)}\rangle \leftarrow \langle a_{5}^{(r)}\rangle \oplus \langle a_{6}^{(r)}\rangle \oplus \langle a_{7}^{(r)}\rangle\) \
10: &emsp;&emsp;\(\langle a_{4}^{(r+1)}\rangle \leftarrow \langle a_{2}^{(r)}\rangle \oplus \langle a_{4}^{(r)}\rangle \oplus \langle a_{5}^{(r)}\rangle \oplus \langle a_{6}^{(r)}\rangle\) \
11: &emsp;&emsp;\(\langle a_{5}^{(r+1)}\rangle \leftarrow \langle a_{4}^{(r)}\rangle \oplus \langle a_{5}^{(r)}\rangle \oplus \langle a_{6}^{(r)}\rangle\) \
12: &emsp;&emsp;\(\langle a_{6}^{(r+1)}\rangle \leftarrow \langle a_{3}^{(r)}\rangle \oplus \langle a_{4}^{(r)}\rangle \oplus \langle a_{6}^{(r)}\rangle\) \
13: &emsp;&emsp;\(\langle a_{7}^{(r+1)}\rangle \leftarrow \langle a_{4}^{(r)}\rangle \oplus \langle a_{6}^{(r)}\rangle\) \
14: &emsp;**end if** \
15: **end for** \
16: **return** \((\langle x\rangle, \langle x^2\rangle, \ldots, \langle x^{128}\rangle)\)

<!-- PDF page 47 -->

**InvNormToConjugates.** The SM4th.InvNormToConjugates algorithm expands a committed 4-bit norm coordinate vector into the conjugates of the corresponding subfield value. Given \(\langle \boldsymbol{n}\rangle = (\langle n_0\rangle, \langle n_1\rangle, \langle n_2\rangle, \langle n_3\rangle)\), it interprets the 4 bits as coordinates with respect to the basis \((1, \beta, \beta^2, \beta^3)\) of the SM4 subfield \(\mathbb{F}_{2^4} \subseteq \mathbb{F}_{2^8}\). Thus the represented SM4 subfield value is \(h = n_0 + n_1\beta + n_2\beta^2 + n_3\beta^3\). In the proof, these basis constants are embedded into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using the fixed SM4-compatible embedding from Definition 3. Equivalently, if \(\hat{\beta} = \alpha_8^3 + \alpha_8^2 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), then the embedded value is \(\hat{h} = n_0 + n_1\hat{\beta} + n_2\hat{\beta}^2 + n_3\hat{\beta}^3\). The algorithm then computes the Frobenius conjugates \(\hat{h}^{2^r}\) for \(r \in [0 \,..\, 4)\) by squaring the embedded basis constants and keeping the committed coordinates unchanged. The output \((\langle \hat{h}\rangle, \langle \hat{h}^2\rangle, \langle \hat{h}^4\rangle, \langle \hat{h}^8\rangle)\) is used in the norm check and in the reconstruction of the inverse byte from the norm witness.

**\(\mathsf{SM4th.InvNormToConjugates}(\langle \boldsymbol{n}\rangle)\)**

**Input:** Commitment to norm coordinate \(\boldsymbol{n} = (n_0, n_1, n_2, n_3) \in \{0,1\}^4\) \
**Output:** \((\langle \hat{h}\rangle, \langle \hat{h}^2\rangle, \langle \hat{h}^4\rangle, \langle \hat{h}^8\rangle)\) \
1: \((\hat{b}_0, \hat{b}_1, \hat{b}_2, \hat{b}_3) \leftarrow (1, \hat{\beta}, \hat{\beta}^2, \hat{\beta}^3)\), where \(\hat{\beta} = \alpha_8^3 + \alpha_8^2 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
2: **for** \(r \in [0 \,..\, 4)\) **do** \
3: &emsp;\(\langle \hat{h}^{2^r}\rangle \leftarrow \sum_{t=0}^{3} \langle n_t\rangle \cdot \hat{b}_t^{2^r}\) \
4: **end for** \
5: **return** \((\langle \hat{h}\rangle, \langle \hat{h}^2\rangle, \langle \hat{h}^4\rangle, \langle \hat{h}^8\rangle)\)

**AffineOut.** The SM4th.AffineOut algorithm applies the output affine layer of the SM4 S-box to a value already represented by its Frobenius conjugates. It receives \((\langle q\rangle, \langle q^2\rangle, \ldots, \langle q^{128}\rangle)\), where \(q\) is the patched inverse output in the SM4 byte field, embedded into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) through the fixed SM4-compatible embedding. Using the affine map \(\boldsymbol{s} = \boldsymbol{A} \cdot \boldsymbol{q} + \boldsymbol{c}\) from Equation (5), the algorithm evaluates the same affine transformation in its linearized-polynomial form over the embedded copy of \(\mathbb{F}_{2^8}\). This avoids converting the committed field representation back into committed bits. More precisely, let

\[
\mathcal{A}_{\mathrm{out}}(X) = \hat{c} + \sum_{j=0}^{7} \hat{a}_j X^{2^j}
\]

be the unique linearized-polynomial representation of the SM4 output affine map after embedding its constants into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Then \(s = \mathcal{A}_{\mathrm{out}}(q)\), and its Frobenius conjugates are computed as

\[
s^{2^r} = \hat{c}^{2^r} + \sum_{j=0}^{7} \hat{a}_j^{2^r} q^{2^{j+r}},
\]

where the exponent index is reduced modulo 8 because \(q\) belongs to the embedded copy of \(\mathbb{F}_{2^8}\). For each \(r \in [0 \,..\, 8)\), the algorithm computes the conjugate \(\langle s^{2^r}\rangle\) directly from the conjugates of \(q\). The output \((\langle s\rangle, \langle s^2\rangle, \ldots, \langle s^{128}\rangle)\) gives the committed conjugate representation of the SM4 S-box output byte, which can then be used in the key expansion or encryption routines.

**\(\mathsf{SM4th.AffineOut}((\langle q^{2^r}\rangle)_{r=0}^{7})\)**

**Input:** Committed conjugates \((\langle q\rangle, \langle q^2\rangle, \ldots, \langle q^{128}\rangle)\) of the patched inverse output \
**Output:** Committed conjugates \((\langle s\rangle, \langle s^2\rangle, \ldots, \langle s^{128}\rangle)\), where \(\boldsymbol{s} = \boldsymbol{A} \cdot \boldsymbol{q} + \boldsymbol{c}\) \
1: Let \(\mathcal{A}_{\mathrm{out}}(X) = \hat{c} + \sum_{j=0}^{7} \hat{a}_j X^{2^j}\) be the linearized-polynomial form of the SM4 output affine map over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
2: **for** \(r \in [0 \,..\, 8)\) **do** \
3: &emsp;\(\langle s^{2^r}\rangle \leftarrow \hat{c}^{2^r} + \sum_{j=0}^{7} \hat{a}_j^{2^r} \cdot \langle q^{2^{(j+r) \bmod 8}}\rangle\) \
4: **end for** \
5: **return** \((\langle s\rangle, \langle s^2\rangle, \ldots, \langle s^{128}\rangle)\)

<!-- PDF page 48 -->

**Lprime.** The SM4th.L′ algorithm applies the linear diffusion layer used in the SM4 key expansion. Given a committed 32-bit word \(\langle \boldsymbol{s}\rangle\), it computes the committed word \(\langle \boldsymbol{t}\rangle = \langle \boldsymbol{s}\rangle \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 13) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 23)\). This corresponds to the SM4 key-schedule linear map \(L'(\boldsymbol{s}) = \boldsymbol{s} \oplus (\boldsymbol{s} \lll 13) \oplus (\boldsymbol{s} \lll 23)\). The output is used to reconstruct a key-schedule word as \(\langle \bar{\boldsymbol{k}}[i]\rangle = \langle \bar{\boldsymbol{k}}[i-4]\rangle \oplus \mathsf{SM4th.L}'(\langle \boldsymbol{s}\rangle)\) after the S-box output has been obtained.

**\(\mathsf{SM4th.L}'(\langle \boldsymbol{s}\rangle)\)**

**Input:** Commitment to a 32-bit word \(\boldsymbol{s}\) \
**Output:** Commitment to \(L'(\boldsymbol{s})\) \
1: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \boldsymbol{s}\rangle \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 13) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 23)\) \
2: **return** \(\langle \boldsymbol{t}\rangle\)

**LprimeInv.** The SM4th.L′Inv algorithm applies the inverse of the SM4 key expansion linear map \(L'\). Given a committed 32-bit word \(\langle \boldsymbol{v}\rangle\), it computes \(\langle L'^{-1}(\boldsymbol{v})\rangle\) using the fixed XOR-of-rotations expression for the inverse map. This routine is used for full non-anchor key words. In that case, the witness contains the full word \(\bar{\boldsymbol{k}}[i]\), so the protocol first computes \(\langle \boldsymbol{v}\rangle = \langle \bar{\boldsymbol{k}}[i-4]\rangle \oplus \langle \bar{\boldsymbol{k}}[i]\rangle\) and then applies SM4th.L′Inv to recover the committed S-box output candidate. The recovered value is then checked against the forward S-box input using the ordinary inverse-S-box input and output constraints.

**\(\mathsf{SM4th.L}'\mathsf{Inv}(\langle \boldsymbol{v}\rangle)\)**

**Input:** Commitment to a 32-bit word \(\boldsymbol{v}\) \
**Output:** Commitment to \(L'^{-1}(\boldsymbol{v})\) \
1: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \boldsymbol{v}\rangle \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 2) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 4) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 8) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 11) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 12) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 14) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 17) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 22) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 23) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 24) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 30) \oplus \mathsf{RotlWord}(\langle \boldsymbol{v}\rangle, 31)\) \
2: **return** \(\langle \boldsymbol{t}\rangle\)

**T'AffineByte.** The SM4th.T′AffineByte algorithm computes the affine input representation used by one SM4 S-box constraint. Given a committed byte vector \(\langle \boldsymbol{u}\rangle\), it first applies the SM4 affine map and obtains \(\langle \boldsymbol{x}\rangle = \boldsymbol{A} \cdot \langle \boldsymbol{u}\rangle + \boldsymbol{c}\). It then embeds this committed byte vector into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using ByteCombine to obtain \(\langle x\rangle\). The algorithm also computes \(\langle x^2\rangle\) by applying SquareAndCombine to the same committed byte vector. The pair \((\langle x\rangle, \langle x^2\rangle)\) is used in the ordinary inverse-S-box input and output constraints for full non-anchor key words.

**\(\mathsf{SM4th.T}'\mathsf{AffineByte}(\langle \boldsymbol{u}\rangle)\)**

**Input:** Commitment to one S-box input byte vector \(\boldsymbol{u}\) \
**Output:** \((\langle x\rangle, \langle x^2\rangle)\) where \(\boldsymbol{x} = \boldsymbol{A} \cdot \boldsymbol{u} + \boldsymbol{c}\) \
1: \(\langle \boldsymbol{x}\rangle \leftarrow \boldsymbol{A} \cdot \langle \boldsymbol{u}\rangle + \boldsymbol{c}\) \
2: \(\langle x\rangle \leftarrow \mathsf{ByteCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\) \
3: \(\langle x^2\rangle \leftarrow \mathsf{SquareAndCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\) \
4: **return** \((\langle x\rangle, \langle x^2\rangle)\)

**T'InvAffineByte.** The SM4th.T′InvAffineByte algorithm computes the inverse affine representation used by the ordinary inverse-S-box input and output constraints. Given a committed byte vector \(\langle \boldsymbol{v}\rangle\) corresponding to an SM4 S-box output, it applies the inverse of the output affine layer and obtains \(\langle \boldsymbol{y}\rangle = \boldsymbol{A}^{-1} \cdot (\langle \boldsymbol{v}\rangle + \boldsymbol{c})\). It then embeds this committed byte vector into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using ByteCombine to obtain \(\langle y\rangle\). The algorithm also computes \(\langle y^2\rangle\) by applying SquareAndCombine to

<!-- PDF page 49 -->

the same committed byte vector. The resulting pair \((\langle y\rangle, \langle y^2\rangle)\) is used together with \((\langle x\rangle, \langle x^2\rangle)\) from SM4th.T′AffineByte to enforce the inverse relation \(y = x^{-1}\).

**\(\mathsf{SM4th.T}'\mathsf{InvAffineByte}(\langle \boldsymbol{v}\rangle)\)**

**Input:** Commitment to one byte vector \(\boldsymbol{v}\), where \(\boldsymbol{v} = S(\boldsymbol{u})\) \
**Output:** \((\langle y\rangle, \langle y^2\rangle)\) where \(\boldsymbol{y} = \boldsymbol{A}^{-1} \cdot (\boldsymbol{v} + \boldsymbol{c})\) \
1: \(\langle \boldsymbol{y}\rangle \leftarrow \boldsymbol{A}^{-1} \cdot (\langle \boldsymbol{v}\rangle + \boldsymbol{c})\) \
2: \(\langle y\rangle \leftarrow \mathsf{ByteCombine}(\langle y_0\rangle, \ldots, \langle y_7\rangle)\) \
3: \(\langle y^2\rangle \leftarrow \mathsf{SquareAndCombine}(\langle y_0\rangle, \ldots, \langle y_7\rangle)\) \
4: **return** \((\langle y\rangle, \langle y^2\rangle)\)

**L.** The SM4th.L algorithm applies the SM4 encryption linear layer to a committed 32-bit word. Given \(\langle \boldsymbol{s}\rangle\), it computes \(\langle \boldsymbol{t}\rangle = \langle \boldsymbol{s}\rangle \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 2) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 10) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 18) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 24)\). This is the diffusion layer used after the four bytewise SM4 S-box outputs in each encryption round. The output is used to reconstruct the next state word as \(\langle \boldsymbol{z}[i+4]\rangle = \langle \boldsymbol{z}[i]\rangle \oplus \mathsf{SM4th.L}(\langle \boldsymbol{s}\rangle)\).

**\(\mathsf{SM4th.L}(\langle \boldsymbol{s}\rangle)\)**

**Input:** Commitment to a 32-bit word \(\boldsymbol{s}\) \
**Output:** Commitment to \(L(\boldsymbol{s})\) \
1: \(\langle \boldsymbol{t}\rangle \leftarrow \langle \boldsymbol{s}\rangle \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 2) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 10) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 18) \oplus \mathsf{RotlWord}(\langle \boldsymbol{s}\rangle, 24)\) \
2: **return** \(\langle \boldsymbol{t}\rangle\)

**LInv.** The SM4th.LInv algorithm applies the inverse of the SM4 encryption linear layer. Given a committed 32-bit word \(\langle \boldsymbol{t}\rangle\), it computes the committed preimage \(\langle \boldsymbol{s}\rangle = L^{-1}(\langle \boldsymbol{t}\rangle)\) using the fixed XOR-of-rotations expression for \(L^{-1}\). This routine is used for full non-anchor encryption state words. In that case, the witness contains the full word \(\boldsymbol{z}[i+4]\), so the protocol first computes \(\langle \boldsymbol{t}\rangle = \langle \boldsymbol{z}[i]\rangle \oplus \langle \boldsymbol{z}[i+4]\rangle\) and then applies SM4th.LInv to recover the claimed S-box output vector. The recovered vector is then checked against the forward S-box input using the ordinary inverse-S-box input and output constraints.

**\(\mathsf{SM4th.LInv}(\langle \boldsymbol{t}\rangle)\)**

**Input:** Commitment to a 32-bit word \(\boldsymbol{t}\) \
**Output:** Commitment to \(L^{-1}(\boldsymbol{t})\) \
1: \(\langle \boldsymbol{s}\rangle \leftarrow \langle \boldsymbol{t}\rangle \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 2) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 4) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 8) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 12) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 14) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 16) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 18) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 22) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 24) \oplus \mathsf{RotlWord}(\langle \boldsymbol{t}\rangle, 30)\) \
2: **return** \(\langle \boldsymbol{s}\rangle\)

**TAffineByte.** The SM4th.TAffineByte algorithm computes the affine input representation used by one SM4 encryption S-box constraint. Given a committed byte vector \(\langle \boldsymbol{u}\rangle\), it applies the SM4 affine map and obtains \(\langle \boldsymbol{x}\rangle = \boldsymbol{A} \cdot \langle \boldsymbol{u}\rangle + \boldsymbol{c}\). It then embeds this committed byte vector into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using ByteCombine to obtain \(\langle x\rangle_{\lambda_{\mathbb{F}}}\). The algorithm also computes \(\langle x^2\rangle_{\lambda_{\mathbb{F}}}\) by applying SquareAndCombine to the same committed byte vector. The pair \((\langle x\rangle_{\lambda_{\mathbb{F}}}, \langle x^2\rangle_{\lambda_{\mathbb{F}}})\) is used in the ordinary inverse-S-box input and output constraints for full non-anchor encryption rounds.

**TInvAffineByte.** The SM4th.TInvAffineByte algorithm computes the inverse affine output representation used by one SM4 encryption S-box constraint. Given a committed byte vector \(\langle \boldsymbol{v}\rangle\) corresponding to an SM4 S-box output, it applies the inverse of the output affine layer and obtains

<!-- PDF page 50 -->

**\(\mathsf{SM4th.TAffineByte}(\langle \boldsymbol{u}\rangle)\)**

**Input:** Commitment to one encryption S-box input byte vector \(\boldsymbol{u}\) \
**Output:** \((\langle x\rangle_{\lambda_{\mathbb{F}}}, \langle x^2\rangle_{\lambda_{\mathbb{F}}})\) where \(\boldsymbol{x} = \boldsymbol{A} \cdot \boldsymbol{u} + \boldsymbol{c}\) \
1: \(\langle \boldsymbol{x}\rangle \leftarrow \boldsymbol{A} \cdot \langle \boldsymbol{u}\rangle + \boldsymbol{c}\) \
2: \(\langle x\rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{ByteCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\) \
3: \(\langle x^2\rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SquareAndCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\) \
4: **return** \((\langle x\rangle_{\lambda_{\mathbb{F}}}, \langle x^2\rangle_{\lambda_{\mathbb{F}}})\)

\(\langle \boldsymbol{y}\rangle = \boldsymbol{A}^{-1} \cdot (\langle \boldsymbol{v}\rangle + \boldsymbol{c})\). It then embeds this committed byte vector into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using ByteCombine to obtain \(\langle y\rangle_{\lambda_{\mathbb{F}}}\). The algorithm also computes \(\langle y^2\rangle_{\lambda_{\mathbb{F}}}\) by applying SquareAndCombine to the same committed byte vector. The resulting pair \((\langle y\rangle_{\lambda_{\mathbb{F}}}, \langle y^2\rangle_{\lambda_{\mathbb{F}}})\) is used together with \((\langle x\rangle_{\lambda_{\mathbb{F}}}, \langle x^2\rangle_{\lambda_{\mathbb{F}}})\) from SM4th.TAffineByte to enforce the patched inverse relation between the S-box input and output.

**\(\mathsf{SM4th.TInvAffineByte}(\langle \boldsymbol{v}\rangle)\)**

**Input:** Commitment to one encryption S-box output byte vector \(\boldsymbol{v}\) \
**Output:** \((\langle y\rangle_{\lambda_{\mathbb{F}}}, \langle y^2\rangle_{\lambda_{\mathbb{F}}})\) where \(\boldsymbol{y} = \boldsymbol{A}^{-1} \cdot (\boldsymbol{v} + \boldsymbol{c})\) \
1: \(\langle \boldsymbol{y}\rangle \leftarrow \boldsymbol{A}^{-1} \cdot (\langle \boldsymbol{v}\rangle + \boldsymbol{c})\) \
2: \(\langle y\rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{ByteCombine}(\langle y_0\rangle, \ldots, \langle y_7\rangle)\) \
3: \(\langle y^2\rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SquareAndCombine}(\langle y_0\rangle, \ldots, \langle y_7\rangle)\) \
4: **return** \((\langle y\rangle_{\lambda_{\mathbb{F}}}, \langle y^2\rangle_{\lambda_{\mathbb{F}}})\)

### 6.2 Witness Extension

This section gives two witness extension algorithms for SM4th and SM4th-EM, which are named as SM4th.ExtendWitness and SM4th.EM.ExtendWitness, respectively. For SM4th, the algorithm takes the SM4 key \(\boldsymbol{k}\), the SM4 plaintext \(\boldsymbol{in}\), and the instance parameters \(\mathsf{param}\), returning an extended witness \(\boldsymbol{w} \in \{0,1\}^{\ell}\) for later use. For SM4th-EM, whose OWF is \(\mathrm{SM4}_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\), the algorithm takes the secret input block \(\boldsymbol{k}\) and the public SM4 key \(\boldsymbol{x}\). The witness length \(\ell\) is a bit length determined by the SM4 trace and is independent of the proof field size \(\lambda_{\mathbb{F}}\).

**Choice of witness representation.** The non-EM variant of SM4th proves knowledge of an SM4 secret key for the relation \(\mathrm{SM4}_{\boldsymbol{k}}(\boldsymbol{in}) = \boldsymbol{out}\). Therefore, the zero-knowledge circuit must cover both the SM4 key expansion and the SM4 encryption routine. If all intermediate key words and encryption state words were stored as full bit witnesses, the resulting signature would be larger. For this reason, the non-EM construction replaces selected key-expansion and encryption state words by compact norm witnesses. Each anchor word stores only four 4-bit norm values, one for each S-box input byte, and the omitted 32-bit word is reconstructed virtually from the norm witness and the neighboring state words inside the constraint system. This reduces the witness length and the amount of data opened in the VOLEitH proof, at the cost of using degree-3 norm constraints and a more involved conjugate representation.

The role of the norm witness is similar in spirit to the norm-based compression used in FAEST for AES, but the construction is SM4-specific. Further, the saving obtained from this norm representation is smaller than in FAEST. This is mainly due to the word-oriented structure of SM4. Both the SM4 key expansion and the SM4 encryption routine update one 32-bit word at a time using a four-word feedback relation. An omitted anchor word must still be reconstructed from neighboring words, the corresponding S-box input, and the output of the SM4 linear layer. Consequently, anchor words cannot be placed too densely: enough adjacent full words must remain available to define later S-box inputs and to support the ordinary patched-inversion checks on non-anchor rounds. In addition, each SM4 round contains only four byte S-boxes before the word-level linear layer \(L\) or \(L'\), so replacing one anchor word saves only one 32-bit word while still requiring four 4-bit norm witnesses and several conjugate-based reconstruction constraints. In FAEST, the AES state and

<!-- PDF page 51 -->

round structure allow the norm technique to be aligned more directly with the byte-oriented S-box layer and the AES linear layer, giving a larger relative reduction in the stored witness. Therefore, the SM4 norm technique is still beneficial, but its witness-size reduction is more modest than the corresponding FAEST optimization.

For the EM variants, they prove the relation \(\mathrm{SM4}_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k} = \boldsymbol{y}\), where the SM4 key \(\boldsymbol{x}\) is public and the secret witness is the input block \(\boldsymbol{k}\). The round keys are derived from public data and do not need to be stored as private witness bits. Thus the private trace consists only of the SM4 input block and the intermediate encryption states. For this smaller witness, the ordinary patched-inversion constraints are preferable: they use direct bit commitments to the relevant intermediate states and give degree-2 checks over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Applying the norm technique to the EM variant would lead to a larger signature size than not applying it.

**Algorithms.** The extended witness of SM4th.ExtendWitness consists of three components, corresponding to the initial phase, the key expansion phase and the encryption phase. It uses norm witnesses to replace some full state words. We call such compressed words anchor words.

- **Initial key bits**: the first 4 words obtained from the SM4 key expansion, namely \(\bar{\boldsymbol{k}}[0 \,..\, 4)\), are stored as full 32-bit words. This contributes \(32 \cdot 4\) bits.
- **Norm key bits**: instead of storing all expanded key words as full 32-bit words, we replace the words \(\bar{\boldsymbol{k}}[4], \bar{\boldsymbol{k}}[8], \ldots, \bar{\boldsymbol{k}}[32]\) by norm witnesses, which we call anchor words. For each such anchor word, the algorithm stores one 4-bit value for each of the four S-box input bytes. Since there are 8 anchor words, this contributes \(4 \cdot 4 \cdot 8\) bits, *i.e.*, \(\boldsymbol{w}_{\mathsf{ke},N}\) in SM4th.ExtendWitness.
- **Full expanded key bits**: the remaining expanded key words are stored as ordinary full 32-bit words. These are the \(R\) expanded key words excluding the 8 norm anchor words. Hence this contributes \(32 \cdot (R - 8)\) bits, *i.e.*, \(\boldsymbol{w}_{\mathsf{ke},F}\) in SM4th.ExtendWitness.
- **Norm encryption bits**: for the encryption trace, we similarly replace the anchor words \(\boldsymbol{z}[5], \boldsymbol{z}[9], \ldots, \boldsymbol{z}[29]\) by norm witnesses. For each such anchor state, the algorithm stores one 4-bit value for each of the four S-box input bytes. Since there are 7 encryption anchor states, this contributes \(4 \cdot 4 \cdot 7\) bits, *i.e.*, \(\boldsymbol{w}_{\mathsf{enc},N}\) in SM4th.ExtendWitness.
- **Full encryption bits**: the remaining private intermediate encryption states are stored as full 32-bit words. In the Non-EM SM4th setting, the private encryption witness consists of \(\boldsymbol{z}[4 \,..\, 32)\), excluding the 7 norm anchor states. Therefore, this contributes \(32 \cdot ((R-4)-7)\) bits, *i.e.*, \(\boldsymbol{w}_{\mathsf{enc},F}\) in SM4th.ExtendWitness.

The extended witness of SM4th.EM.ExtendWitness consists of two components, corresponding to the initial input block and the encryption phase.

- **Initial input bits**: the secret EM input block \(\boldsymbol{k}\), viewed as four 32-bit words.
- **Encryption bits**: the intermediate encryption states \(\boldsymbol{z}[4 \,..\, 32)\), each of size 32 bits, corresponding to the outputs of the round function. This contributes \(32 \cdot (R-4)\) bits.

Therefore, the total size of the extended witness for EM variants is \(32 \cdot 32 = 1024\) bits.

### 6.3 Deriving Constraints for the Key Expansion

This section gives the SM4th.KeyExpCstrnts algorithm, which derives the constraint values required for the QuickSilver proof for the SM4 circuit corresponding to the key expansion routine. Note that this only applies to the non-EM variant.

The SM4th.KeyExpCstrnts algorithm checks the key expansion routine of the norm-based SM4th witness. The key-expansion witness is parsed according to the layout \(K_0, \ldots, K_3\), followed by the norm coordinates for the anchor words, followed by the full bits of the non-anchor words. The set \(\mathcal{A}_{\mathsf{ke}} = \{4, 8, 12, 16, 20, 24, 28, 32\}\) specifies the key-expansion words that are represented by norm witnesses instead of full 32-bit words. The algorithm first loads the initial four key words from the witness, and then reconstructs the remaining key words sequentially. For each word index \(i\), it forms the SM4 key-expansion S-box input \(\boldsymbol{u} = \bar{\boldsymbol{k}}[i-3] \oplus \bar{\boldsymbol{k}}[i-2] \oplus \bar{\boldsymbol{k}}[i-1] \oplus CK_{i-4}\). If \(i\) is an anchor index, the algorithm reads only the 4-bit norm coordinate for each byte of \(\boldsymbol{u}\). For each

<!-- PDF page 52 -->

\(\mathsf{SM4th.ExtendWitness}(\boldsymbol{k}, \boldsymbol{in}; \mathsf{param})\)

**Input:** \(\boldsymbol{k} \in \{0,1\}^{128}\), \(\boldsymbol{in} = \boldsymbol{in}[0, \,..\, 3] \in (\{0,1\}^{32})^4\) \
**Output:** \(\boldsymbol{w} \in \{0,1\}^{\ell}\): extended witness \
1: // Initialize empty extended witness arrays, where \(\boldsymbol{w}_N\) stores norm bits and \(\boldsymbol{w}_F\) stores full bits \
2: **new** \(\boldsymbol{w} \in \{0,1\}^{\le \ell}\) \
3: **new** \(\boldsymbol{w}_{\mathsf{ke},N} \in \{0,1\}^{\le 128}\); **new** \(\boldsymbol{w}_{\mathsf{ke},F} \in \{0,1\}^{\le 768}\) \
4: **new** \(\boldsymbol{w}_{\mathsf{enc},N} \in \{0,1\}^{\le 112}\); **new** \(\boldsymbol{w}_{\mathsf{enc},F} \in \{0,1\}^{\le 672}\) \
5: // Flags for using norms in the key expansion and encryption routines, respectively \
6: \(\mathcal{A}_{\mathsf{ke}} \leftarrow \{4, 8, 12, 16, 20, 24, 28, 32\}\) \
7: \(\mathcal{A}_{\mathsf{enc}} \leftarrow \{5, 9, 13, 17, 21, 25, 29\}\) \
8: // Store round keys as array of 32-bit words \
9: **new** \(\bar{\boldsymbol{k}} \in [\{0,1\}^{32}; 4+R]\) \
10: \(\bar{\boldsymbol{k}} \leftarrow \mathsf{SM4.KeyExpansion}(\boldsymbol{k}, \mathsf{param})\) \
11: // Key expansion routine \
12: **for** \(i \in [0 \,..\, 4)\) **do** \
13:&emsp; \(\boldsymbol{w} \leftarrow \boldsymbol{w} \Vert \bar{\boldsymbol{k}}[i]\) \
14: **end for** \
15: **for** \(i \in [4 \,..\, R+4)\) **do** \
16:&emsp; **if** \(i \in \mathcal{A}_{\mathsf{ke}}\) **then** \
17:&emsp;&emsp; **for** \(j \in [0 \,..\, 4)\) **do** \
18:&emsp;&emsp;&emsp; \(u \leftarrow \bar{\boldsymbol{k}}[i-3][j] \oplus \bar{\boldsymbol{k}}[i-2][j] \oplus \bar{\boldsymbol{k}}[i-1][j] \oplus CK_{i-4}[j]\) \
19:&emsp;&emsp;&emsp; \(\boldsymbol{w}_{\mathsf{ke},N} \leftarrow \boldsymbol{w}_{\mathsf{ke},N} \Vert \mathsf{SM4th.InvNorm}(u)\) \
20:&emsp;&emsp; **end for** \
21:&emsp; **else** \
22:&emsp;&emsp; \(\boldsymbol{w}_{\mathsf{ke},F} \leftarrow \boldsymbol{w}_{\mathsf{ke},F} \Vert \bar{\boldsymbol{k}}[i]\) \
23:&emsp; **end if** \
24: **end for** \
25: \(\boldsymbol{w} \leftarrow \boldsymbol{w} \Vert \boldsymbol{w}_{\mathsf{ke},N} \Vert \boldsymbol{w}_{\mathsf{ke},F}\) \
26: // Encryption routine \
27: **new** \(\mathsf{tmp} \in \{0,1\}^{32}\) \
28: **new** \(\boldsymbol{z} \in [\{0,1\}^{32}; 4+R]\) \
29: **for** \(i \in [0 \,..\, 4)\) **do** \
30:&emsp; \(\boldsymbol{z}[i] \leftarrow \boldsymbol{in}[i]\) \
31: **end for** \
32: **for** \(i \in [0 \,..\, R)\) **do** \
33:&emsp; \(\mathsf{tmp} \leftarrow \boldsymbol{z}[i+1] \oplus \boldsymbol{z}[i+2] \oplus \boldsymbol{z}[i+3] \oplus \bar{\boldsymbol{k}}[i+4]\) \
34:&emsp; \(\mathsf{tmp} \leftarrow \mathsf{SubWord}(\mathsf{tmp})\) \
35:&emsp; \(\mathsf{tmp} \leftarrow \mathsf{tmp} \oplus \mathsf{RotlWord}(\mathsf{tmp}, 2) \oplus \mathsf{RotlWord}(\mathsf{tmp}, 10) \oplus \mathsf{RotlWord}(\mathsf{tmp}, 18) \oplus \mathsf{RotlWord}(\mathsf{tmp}, 24)\) \
36:&emsp; \(\boldsymbol{z}[i+4] \leftarrow \boldsymbol{z}[i] \oplus \mathsf{tmp}\) \
37: **end for** \
38: **for** \(i \in [4 \,..\, R)\) **do** \
39:&emsp; **if** \(i \in \mathcal{A}_{\mathsf{enc}}\) **then** \
40:&emsp;&emsp; **for** \(j \in [0 \,..\, 4)\) **do** \
41:&emsp;&emsp;&emsp; \(u \leftarrow \boldsymbol{z}[i-3][j] \oplus \boldsymbol{z}[i-2][j] \oplus \boldsymbol{z}[i-1][j] \oplus \bar{\boldsymbol{k}}[i][j]\) \
42:&emsp;&emsp;&emsp; \(\boldsymbol{w}_{\mathsf{enc},N} \leftarrow \boldsymbol{w}_{\mathsf{enc},N} \Vert \mathsf{SM4th.InvNorm}(u)\) \
43:&emsp;&emsp; **end for** \
44:&emsp; **else** \
45:&emsp;&emsp; \(\boldsymbol{w}_{\mathsf{enc},F} \leftarrow \boldsymbol{w}_{\mathsf{enc},F} \Vert \boldsymbol{z}[i]\) \
46:&emsp; **end if** \
47: **end for** \
48: \(\boldsymbol{w} \leftarrow \boldsymbol{w} \Vert \boldsymbol{w}_{\mathsf{enc},N} \Vert \boldsymbol{w}_{\mathsf{enc},F}\) \
49: **return** \(\boldsymbol{w} \in \{0,1\}^{\ell}\)

<!-- PDF page 53 -->

\(\mathsf{SM4th.EM.ExtendWitness}(\boldsymbol{k}, \boldsymbol{x}; \mathsf{param})\)

**Input:** \(\boldsymbol{k} = \boldsymbol{k}[0, \,..\, 3] \in (\{0,1\}^{32})^4\), \(\boldsymbol{x} \in \{0,1\}^{128}\) \
**Output:** \(\boldsymbol{w} \in \{0,1\}^{\ell}\): extended witness \
1: // Initialize empty extended witness array, eventually of length \(\ell\) \
2: **new** \(\boldsymbol{w} \in \{0,1\}^{\le \ell}\) \
3: // In EM mode, \(\boldsymbol{x}\) is the public SM4 key and \(\boldsymbol{k}\) is the secret input block \
4: **new** \(\bar{\boldsymbol{x}} \in [\{0,1\}^{32}; 4+R]\) \
5: \(\bar{\boldsymbol{x}} \leftarrow \mathsf{SM4.KeyExpansion}(\boldsymbol{x}, \mathsf{param})\) \
6: \(\boldsymbol{w} \leftarrow \boldsymbol{w} \Vert \boldsymbol{k}\) \
7: // Encryption routine and saving witness bits \
8: **new** \(\mathsf{tmp} \in \{0,1\}^{32}\) \
9: **new** \(\boldsymbol{z} \in [\{0,1\}^{32}; 4+R]\) \
10: **for** \(i \in [0 \,..\, 4)\) **do** \
11:&emsp; \(\boldsymbol{z}[i] \leftarrow \boldsymbol{k}[i]\) \
12: **end for** \
13: **for** \(i \in [0 \,..\, R)\) **do** \
14:&emsp; \(\mathsf{tmp} \leftarrow \boldsymbol{z}[i+1] \oplus \boldsymbol{z}[i+2] \oplus \boldsymbol{z}[i+3] \oplus \bar{\boldsymbol{x}}[i+4]\) \
15:&emsp; \(\mathsf{tmp} \leftarrow \mathsf{SubWord}(\mathsf{tmp})\) \
16:&emsp; \(\mathsf{tmp} \leftarrow \mathsf{tmp} \oplus \mathsf{RotlWord}(\mathsf{tmp}, 2) \oplus \mathsf{RotlWord}(\mathsf{tmp}, 10) \oplus \mathsf{RotlWord}(\mathsf{tmp}, 18) \oplus \mathsf{RotlWord}(\mathsf{tmp}, 24)\) \
17:&emsp; \(\boldsymbol{z}[i+4] \leftarrow \boldsymbol{z}[i] \oplus \mathsf{tmp}\) \
18: **end for** \
19: **for** \(i \in [4 \,..\, R)\) **do** \
20:&emsp; \(\boldsymbol{w} \leftarrow \boldsymbol{w} \Vert \boldsymbol{z}[i]\) \
21: **end for** \
22: **return** \(\boldsymbol{w} \in \{0,1\}^{\ell}\)

byte, SM4th.AffineToConjugates computes the conjugates of the embedded value \(x\) corresponding to \(\boldsymbol{A}\boldsymbol{u}+\boldsymbol{c}\), and SM4th.InvNormToConjugates computes the conjugates of the committed norm value \(h\). These embedded values live in the proof field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), while the byte arithmetic itself is still the SM4 byte-field arithmetic. The norm correctness constraint \(\langle o_N \rangle^3_{\lambda_{\mathbb{F}}} = \langle h \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^{16} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^2 \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) is appended to the output constraint vector. When this constraint is zero, the norm witness is consistent with \(h = x^{-17}\). The algorithm then reconstructs the conjugates of the inverse value by setting \(\langle q^{2^r} \rangle_{\lambda_{\mathbb{F}}} = \langle x^{2^{(r+4) \bmod 8}} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle h^{2^{r \bmod 4}} \rangle_{\lambda_{\mathbb{F}}}\) for \(r \in [0 \,..\, 8)\). Applying SM4th.AffineOut to these conjugates gives the committed conjugates of the S-box output byte. The key-schedule linear layer \(L'\) is then applied in its linearized-polynomial form to the four embedded S-box output bytes. Thus the anchor word \(\bar{\boldsymbol{k}}[i]\) is reconstructed virtually as \(\bar{\boldsymbol{k}}[i-4] \oplus L'(\boldsymbol{s})\), without storing its full 32 bits in the witness. If \(i\) is not an anchor index, the algorithm reads the full word \(\bar{\boldsymbol{k}}[i]\) from the witness. It then applies SM4th.L'Inv to \(\bar{\boldsymbol{k}}[i-4] \oplus \bar{\boldsymbol{k}}[i]\) to recover the claimed S-box output \(\boldsymbol{v}\). For each byte, SM4th.T'AffineByte computes the affine input representation \((\langle x \rangle_{\lambda_{\mathbb{F}}}, \langle x^2 \rangle_{\lambda_{\mathbb{F}}})\), while SM4th.T'InvAffineByte computes the inverse affine output representation \((\langle y \rangle_{\lambda_{\mathbb{F}}}, \langle y^2 \rangle_{\lambda_{\mathbb{F}}})\). The two ordinary inverse-S-box input and output constraints \(\langle o_0 \rangle^3_{\lambda_{\mathbb{F}}} = \langle x^2 \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) and \(\langle o_1 \rangle^3_{\lambda_{\mathbb{F}}} = \langle x \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y^2 \rangle_{\lambda_{\mathbb{F}}} + \langle y \rangle_{\lambda_{\mathbb{F}}}\) are appended to the constraint vector. All entries of the returned vector \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\) must evaluate to zero for the committed key-expansion witness to be valid.

### 6.4 Deriving Constraints for the Encryption

This section gives two algorithms for deriving the OWF constraints in the encryption routine, *i.e.*, SM4th.EncCstrnts for SM4th and SM4th.EM.EncCstrnts for SM4th-EM.

The SM4th.EncCstrnts algorithm checks the encryption routine of the norm-based non-EM SM4th witness. The encryption witness is parsed according to the layout consisting of norm coordinates for the anchor state words, followed by the full bits of the non-anchor state words. The set \(\mathcal{A}_{\mathsf{enc}} = \{5, 9, 13, 17, 21, 25, 29\}\) specifies the encryption state words that are represented by norm witnesses instead of full 32-bit words. The algorithm first loads the public input words as \(\boldsymbol{z}[0], \ldots, \boldsymbol{z}[3]\) and the public output words as \(\boldsymbol{z}[R], \ldots, \boldsymbol{z}[R+3]\) in the SM4 final-output order. For each round \(i\), it forms the SM4 encryption S-box input \(\boldsymbol{u} = \boldsymbol{z}[i+1] \oplus \boldsymbol{z}[i+2] \oplus \boldsymbol{z}[i+3] \oplus \bar{\boldsymbol{k}}[i+4]\).

<!-- PDF page 54 -->

\(\mathsf{SM4th.KeyExpCstrnts}(\langle \boldsymbol{w} \rangle; \mathsf{param})\)

**Input:** Commitment to the key-expansion part of the extended witness \(\boldsymbol{w} \in \{0,1\}^{\ell_{\mathsf{ke}}}\) \
**Output:** \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\): constraint vector for degree-3 checks \
1: // Extended witness layout: \(K_0, \ldots, K_3\) full bits, then norm bits, then full non-anchor bits \
2: \(\mathcal{A}_{\mathsf{ke}} \leftarrow \{4, 8, 12, 16, 20, 24, 28, 32\}\) \
3: \(\langle \boldsymbol{w}_{\mathsf{ke},N} \rangle \leftarrow \langle \boldsymbol{w}[128 \,..\, 256) \rangle\) \
4: \(\langle \boldsymbol{w}_{\mathsf{ke},F} \rangle \leftarrow \langle \boldsymbol{w}[256 \,..\, \ell_{\mathsf{ke}}) \rangle\) \
5: **new** \(\langle \bar{\boldsymbol{k}}[0] \rangle, \ldots, \langle \bar{\boldsymbol{k}}[R+3] \rangle\) \
6: **new** \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\) \
7: \(p_N \leftarrow 0\) \
8: \(p_F \leftarrow 0\) \
9: **for** \(i \in [0 \,..\, 4)\) **do** \
10:&emsp; \(\langle \bar{\boldsymbol{k}}[i] \rangle \leftarrow \langle \boldsymbol{w}[32i \,..\, 32(i+1)) \rangle\) \
11: **end for** \
12: **for** \(i \in [4 \,..\, R+4)\) **do** \
13:&emsp; \(\langle \boldsymbol{u} \rangle \leftarrow \langle \bar{\boldsymbol{k}}[i-3] \rangle \oplus \langle \bar{\boldsymbol{k}}[i-2] \rangle \oplus \langle \bar{\boldsymbol{k}}[i-1] \rangle \oplus CK_{i-4}\) \
14:&emsp; **if** \(i \in \mathcal{A}_{\mathsf{ke}}\) **then** \
15:&emsp;&emsp; **new** \((\langle s_j \rangle_{\lambda_{\mathbb{F}}}, \langle s_j^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle s_j^{128} \rangle_{\lambda_{\mathbb{F}}})\) for \(j \in [0 \,..\, 4)\) \
16:&emsp;&emsp; **for** \(j \in [0 \,..\, 4)\) **do** \
17:&emsp;&emsp;&emsp; \(\langle \boldsymbol{n} \rangle \leftarrow \langle \boldsymbol{w}_{\mathsf{ke},N}[4p_N \,..\, 4p_N+4) \rangle\) \
18:&emsp;&emsp;&emsp; \(p_N \leftarrow p_N + 1\) \
19:&emsp;&emsp;&emsp; \((\langle x \rangle_{\lambda_{\mathbb{F}}}, \langle x^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle x^{128} \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.AffineToConjugates}(\langle \boldsymbol{u}[j] \rangle)\) \
20:&emsp;&emsp;&emsp; \((\langle h \rangle_{\lambda_{\mathbb{F}}}, \langle h^2 \rangle_{\lambda_{\mathbb{F}}}, \langle h^4 \rangle_{\lambda_{\mathbb{F}}}, \langle h^8 \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.InvNormToConjugates}(\langle \boldsymbol{n} \rangle)\) \
21:&emsp;&emsp;&emsp; \(\langle o_N \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle h \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^{16} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^2 \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) \
22:&emsp;&emsp;&emsp; \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \Vert \langle o_N \rangle^3_{\lambda_{\mathbb{F}}}\) \
23:&emsp;&emsp;&emsp; **for** \(r \in [0 \,..\, 8)\) **do** \
24:&emsp;&emsp;&emsp;&emsp; \(\langle q^{2^r} \rangle_{\lambda_{\mathbb{F}}} \leftarrow \langle x^{2^{(r+4) \bmod 8}} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle h^{2^{r \bmod 4}} \rangle_{\lambda_{\mathbb{F}}}\) \
25:&emsp;&emsp;&emsp; **end for** \
26:&emsp;&emsp;&emsp; \((\langle s_j \rangle_{\lambda_{\mathbb{F}}}, \langle s_j^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle s_j^{128} \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.AffineOut}(\langle q \rangle_{\lambda_{\mathbb{F}}}, \langle q^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle q^{128} \rangle_{\lambda_{\mathbb{F}}})\) \
27:&emsp;&emsp; **end for** \
28:&emsp;&emsp; \(\langle \boldsymbol{t} \rangle \leftarrow \mathsf{SM4th.L'}((\langle s_j \rangle_{\lambda_{\mathbb{F}}}, \langle s_j^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle s_j^{128} \rangle_{\lambda_{\mathbb{F}}})^3_{j=0})\) \
29:&emsp;&emsp; \(\langle \bar{\boldsymbol{k}}[i] \rangle \leftarrow \langle \bar{\boldsymbol{k}}[i-4] \rangle \oplus \langle \boldsymbol{t} \rangle\) \
30:&emsp; **else** \
31:&emsp;&emsp; \(\langle \bar{\boldsymbol{k}}[i] \rangle \leftarrow \langle \boldsymbol{w}_{\mathsf{ke},F}[32p_F \,..\, 32(p_F+1)) \rangle\) \
32:&emsp;&emsp; \(p_F \leftarrow p_F + 1\) \
33:&emsp;&emsp; \(\langle \boldsymbol{v} \rangle \leftarrow \mathsf{SM4th.L'Inv}(\langle \bar{\boldsymbol{k}}[i-4] \rangle \oplus \langle \bar{\boldsymbol{k}}[i] \rangle)\) \
34:&emsp;&emsp; **for** \(j \in [0 \,..\, 4)\) **do** \
35:&emsp;&emsp;&emsp; \((\langle x \rangle_{\lambda_{\mathbb{F}}}, \langle x^2 \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.T'AffineByte}(\langle \boldsymbol{u}[j] \rangle)\) \
36:&emsp;&emsp;&emsp; \((\langle y \rangle_{\lambda_{\mathbb{F}}}, \langle y^2 \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.T'InvAffineByte}(\langle \boldsymbol{v}[j] \rangle)\) \
37:&emsp;&emsp;&emsp; \(\langle o_0 \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle x^2 \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) \
38:&emsp;&emsp;&emsp; \(\langle o_1 \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle x \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y^2 \rangle_{\lambda_{\mathbb{F}}} + \langle y \rangle_{\lambda_{\mathbb{F}}}\) \
39:&emsp;&emsp;&emsp; \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \Vert \langle o_0 \rangle^3_{\lambda_{\mathbb{F}}}\) \
40:&emsp;&emsp;&emsp; \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \Vert \langle o_1 \rangle^3_{\lambda_{\mathbb{F}}}\) \
41:&emsp;&emsp; **end for** \
42:&emsp; **end if** \
43: **end for** \
44: **return** \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\)

<!-- PDF page 55 -->

If the target state index \(a = i+4\) is an anchor index, the algorithm reads only the 4-bit norm coordinate for each byte of \(\boldsymbol{u}\). For each byte, SM4th.AffineToConjugates computes the conjugates of the embedded value \(x\) corresponding to \(\boldsymbol{A}\boldsymbol{u} + \boldsymbol{c}\), and SM4th.InvNormToConjugates computes the conjugates of the committed norm value \(h\). These embedded values live in the proof field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), while the byte arithmetic itself is still the SM4 byte-field arithmetic. The norm correctness constraint \(\langle o_N \rangle^3_{\lambda_{\mathbb{F}}} = \langle h \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^{16} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^2 \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) is appended to the output constraint vector. When this constraint is zero, the norm witness is consistent with \(h = x^{-17}\). The algorithm then reconstructs the conjugates of the inverse value by setting \(\langle q^{2^r} \rangle_{\lambda_{\mathbb{F}}} = \langle x^{2^{(r+4) \bmod 8}} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle h^{2^{r \bmod 4}} \rangle_{\lambda_{\mathbb{F}}}\) for \(r \in [0 \,..\, 8)\). Applying SM4th.AffineOut to these conjugates gives the committed conjugates of the S-box output byte. The SM4 encryption linear layer \(L\) is then applied in its linearized-polynomial form to the four embedded S-box output bytes. Thus the anchor state word \(\boldsymbol{z}[a]\) is reconstructed virtually as \(\boldsymbol{z}[i] \oplus L(\boldsymbol{s})\), without storing its full 32 bits in the witness. If \(a\) is not an anchor index, the algorithm uses the full state word \(\boldsymbol{z}[a]\). For internal state words \(a < R\), this word is read from the full encryption witness, while for the final boundary words it has already been loaded from the public output. The algorithm then applies SM4th.LInv to \(\boldsymbol{z}[i] \oplus \boldsymbol{z}[a]\) to recover the claimed S-box output vector \(\boldsymbol{v}\). For each byte, SM4th.TAffineByte computes the affine input representation \((\langle x \rangle_{\lambda_{\mathbb{F}}}, \langle x^2 \rangle_{\lambda_{\mathbb{F}}})\), while SM4th.TInvAffineByte computes the inverse affine output representation \((\langle y \rangle_{\lambda_{\mathbb{F}}}, \langle y^2 \rangle_{\lambda_{\mathbb{F}}})\). The two ordinary inverse-S-box input and output constraints \(\langle o_0 \rangle^3_{\lambda_{\mathbb{F}}} = \langle x^2 \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) and \(\langle o_1 \rangle^3_{\lambda_{\mathbb{F}}} = \langle x \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y^2 \rangle_{\lambda_{\mathbb{F}}} + \langle y \rangle_{\lambda_{\mathbb{F}}}\) are appended to the constraint vector. All entries of the returned vector \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\) must evaluate to zero for the committed encryption witness to be valid.

The SM4th.EM.EncCstrnts algorithm checks the encryption routine of the SM4th-EM witness. It derives the commitments to the inputs and outputs of the patched inversion function in S-boxes via the T.Affine and T.InvAffine algorithms. The witness words are first expanded by concatenating the committed SM4 input boundary words, the committed intermediate state words, and the committed SM4 output boundary words before invoking T.Affine and T.InvAffine. It then extracts the commitments to each 8 bits of \(\langle \boldsymbol{x} \rangle\) and \(\langle \boldsymbol{y} \rangle\) and applies ByteCombine and SquareAndCombine functions to them, obtaining the combined SM4-compatible commitment in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) and the combined commitment to its square in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). The square can be obtained by the \(\mathbb{F}_2\)-linearity of the squaring map. For example, let the commitments to the combined input be \(\langle \hat{x} \rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) and its combined square be \(\langle \hat{x}_{\mathsf{sq}} \rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Let the commitments to the output be \(\langle \hat{y} \rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) and its square be \(\langle \hat{y}_{\mathsf{sq}} \rangle \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Finally, the algorithm generates two degree-2 VOLE commitments, of the form

\[
\langle \hat{o}_1 \rangle^2 = \langle \hat{x} \rangle \cdot \langle \hat{y}_{\mathsf{sq}} \rangle + \langle \hat{y} \rangle, \quad \langle \hat{o}_2 \rangle^2 = \langle \hat{y} \rangle \cdot \langle \hat{x}_{\mathsf{sq}} \rangle + \langle \hat{x} \rangle .
\]

By the correctness, \(\langle \hat{o}_1 \rangle^2\) and \(\langle \hat{o}_2 \rangle^2\) should be commitments to zero. This helps to check

\[
\hat{x} \cdot \hat{y}^2 + \hat{y} = 0, \quad \hat{y} \cdot \hat{x}^2 + \hat{x} = 0 .
\]

### 6.5 Constraints for the OWF

This section describes the remaining steps needed to prove with the QuickSilver zero-knowledge proof system that \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\) is consistent with the witness \(\boldsymbol{w}\) under the SM4-based one-way function. There are three algorithms:

1. the SM4th.OWFConstraints algorithm that combines both the key expansion and encryption constraints;
2. the signer-side procedure SM4th.OWFProve; and
3. the verifier-side procedure SM4th.OWFVerify.

SM4th.OWFConstraints\((\langle \boldsymbol{w} \rangle, \mathsf{pk}; \mathsf{param})\). This is the main algorithm that combines all sub-constraints from the key schedule and encryption routines. Concretely:

1. It parses \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\) and allocates a new \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\) for the accumulated constraints.

<!-- PDF page 56 -->

\(\mathsf{SM4th.EncCstrnts}(\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \langle \bar{\boldsymbol{k}} \rangle, \langle \boldsymbol{w} \rangle; \mathsf{param})\)

**Input:** Commitment to the encryption part of the extended witness \(\boldsymbol{w} \in \{0,1\}^{\ell_{\mathsf{enc}}}\), committed round-key expressions \(\langle \bar{\boldsymbol{k}}[4] \rangle, \ldots, \langle \bar{\boldsymbol{k}}[R+3] \rangle\), and public SM4 input/output words \(\boldsymbol{in}, \boldsymbol{out} \in (\{0,1\}^{32})^4\) \
**Output:** \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\): constraint vector for degree-3 checks \
1: // Encryption witness layout: norm bits first, then full non-anchor state bits \
2: \(\mathcal{A}_{\mathsf{enc}} \leftarrow \{5, 9, 13, 17, 21, 25, 29\}\) \
3: \(\langle \boldsymbol{w}_{\mathsf{enc},N} \rangle \leftarrow \langle \boldsymbol{w}[0 \,..\, 112) \rangle\) \
4: \(\langle \boldsymbol{w}_{\mathsf{enc},F} \rangle \leftarrow \langle \boldsymbol{w}[112 \,..\, \ell_{\mathsf{enc}}) \rangle\) \
5: **new** \(\langle \boldsymbol{z}[0] \rangle, \ldots, \langle \boldsymbol{z}[R+3] \rangle\) \
6: **new** \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\) \
7: \(p_N \leftarrow 0\) \
8: \(p_F \leftarrow 0\) \
9: // Load public input and output boundary words \
10: **for** \(i \in [0 \,..\, 4)\) **do** \
11:&emsp; \(\langle \boldsymbol{z}[i] \rangle \leftarrow \langle \boldsymbol{in}[i] \rangle\) \
12:&emsp; \(\langle \boldsymbol{z}[R+i] \rangle \leftarrow \langle \boldsymbol{out}[3-i] \rangle\) \
13: **end for** \
14: **for** \(i \in [0 \,..\, R)\) **do** \
15:&emsp; \(a \leftarrow i + 4\) \
16:&emsp; \(\langle \boldsymbol{u} \rangle \leftarrow \langle \boldsymbol{z}[i+1] \rangle \oplus \langle \boldsymbol{z}[i+2] \rangle \oplus \langle \boldsymbol{z}[i+3] \rangle \oplus \langle \bar{\boldsymbol{k}}[i+4] \rangle\) \
17:&emsp; **if** \(a \in \mathcal{A}_{\mathsf{enc}}\) **then** \
18:&emsp;&emsp; **new** \((\langle s_j \rangle_{\lambda_{\mathbb{F}}}, \langle s_j^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle s_j^{128} \rangle_{\lambda_{\mathbb{F}}})\) for \(j \in [0 \,..\, 4)\) \
19:&emsp;&emsp; **for** \(j \in [0 \,..\, 4)\) **do** \
20:&emsp;&emsp;&emsp; \(\langle \boldsymbol{n} \rangle \leftarrow \langle \boldsymbol{w}_{\mathsf{enc},N}[4p_N \,..\, 4p_N+4) \rangle\) \
21:&emsp;&emsp;&emsp; \(p_N \leftarrow p_N + 1\) \
22:&emsp;&emsp;&emsp; \((\langle x \rangle_{\lambda_{\mathbb{F}}}, \langle x^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle x^{128} \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.AffineToConjugates}(\langle \boldsymbol{u}[j] \rangle)\) \
23:&emsp;&emsp;&emsp; \((\langle h \rangle_{\lambda_{\mathbb{F}}}, \langle h^2 \rangle_{\lambda_{\mathbb{F}}}, \langle h^4 \rangle_{\lambda_{\mathbb{F}}}, \langle h^8 \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.InvNormToConjugates}(\langle \boldsymbol{n} \rangle)\) \
24:&emsp;&emsp;&emsp; \(\langle o_N \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle h \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^{16} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^2 \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) \
25:&emsp;&emsp;&emsp; \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \Vert \langle o_N \rangle^3_{\lambda_{\mathbb{F}}}\) \
26:&emsp;&emsp;&emsp; **for** \(r \in [0 \,..\, 8)\) **do** \
27:&emsp;&emsp;&emsp;&emsp; \(\langle q^{2^r} \rangle_{\lambda_{\mathbb{F}}} \leftarrow \langle x^{2^{(r+4) \bmod 8}} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle h^{2^{r \bmod 4}} \rangle_{\lambda_{\mathbb{F}}}\) \
28:&emsp;&emsp;&emsp; **end for** \
29:&emsp;&emsp;&emsp; \((\langle s_j \rangle_{\lambda_{\mathbb{F}}}, \langle s_j^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle s_j^{128} \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.AffineOut}(\langle q \rangle_{\lambda_{\mathbb{F}}}, \langle q^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle q^{128} \rangle_{\lambda_{\mathbb{F}}})\) \
30:&emsp;&emsp; **end for** \
31:&emsp;&emsp; \(\langle \boldsymbol{t} \rangle \leftarrow \mathsf{SM4th.L}((\langle s_j \rangle_{\lambda_{\mathbb{F}}}, \langle s_j^2 \rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle s_j^{128} \rangle_{\lambda_{\mathbb{F}}})^3_{j=0})\) \
32:&emsp;&emsp; \(\langle \boldsymbol{z}[a] \rangle \leftarrow \langle \boldsymbol{z}[i] \rangle \oplus \langle \boldsymbol{t} \rangle\) \
33:&emsp; **else** \
34:&emsp;&emsp; **if** \(a < R\) **then** \
35:&emsp;&emsp;&emsp; \(\langle \boldsymbol{z}[a] \rangle \leftarrow \langle \boldsymbol{w}_{\mathsf{enc},F}[32p_F \,..\, 32(p_F+1)) \rangle\) \
36:&emsp;&emsp;&emsp; \(p_F \leftarrow p_F + 1\) \
37:&emsp;&emsp; **end if** \
38:&emsp;&emsp; \(\langle \boldsymbol{v} \rangle \leftarrow \mathsf{SM4th.LInv}(\langle \boldsymbol{z}[i] \rangle \oplus \langle \boldsymbol{z}[a] \rangle)\) \
39:&emsp;&emsp; **for** \(j \in [0 \,..\, 4)\) **do** \
40:&emsp;&emsp;&emsp; \((\langle x \rangle_{\lambda_{\mathbb{F}}}, \langle x^2 \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.TAffineByte}(\langle \boldsymbol{u}[j] \rangle)\) \
41:&emsp;&emsp;&emsp; \((\langle y \rangle_{\lambda_{\mathbb{F}}}, \langle y^2 \rangle_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.TInvAffineByte}(\langle \boldsymbol{v}[j] \rangle)\) \
42:&emsp;&emsp;&emsp; \(\langle o_0 \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle x^2 \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y \rangle_{\lambda_{\mathbb{F}}} + \langle x \rangle_{\lambda_{\mathbb{F}}}\) \
43:&emsp;&emsp;&emsp; \(\langle o_1 \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle x \rangle_{\lambda_{\mathbb{F}}} \cdot \langle y^2 \rangle_{\lambda_{\mathbb{F}}} + \langle y \rangle_{\lambda_{\mathbb{F}}}\) \
44:&emsp;&emsp;&emsp; \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \Vert \langle o_0 \rangle^3_{\lambda_{\mathbb{F}}}\) \
45:&emsp;&emsp;&emsp; \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}} \Vert \langle o_1 \rangle^3_{\lambda_{\mathbb{F}}}\) \
46:&emsp;&emsp; **end for** \
47:&emsp; **end if** \
48: **end for** \
49: **return** \(\langle \boldsymbol{o} \rangle^3_{\lambda_{\mathbb{F}}}\)

<!-- PDF page 57 -->

\(\mathsf{SM4th\text{-}EM.EncCstrnts}(\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \langle \bar{\boldsymbol{k}} \rangle, \langle \boldsymbol{w} \rangle; \mathsf{param})\)

**Input:** Commitments to SM4 input/output blocks \(\boldsymbol{in}, \boldsymbol{out} \in \{0,1\}^{128}\), middle encryption witness words \(\boldsymbol{w} \in \mathbb{F}_2^{32(R-4)}\), and expanded keys \(\bar{\boldsymbol{k}} \in (\mathbb{F}_2^{32})^{4+R}\) \
**Output:** \(\langle \boldsymbol{o} \rangle^2_{\lambda_{\mathbb{F}}}\): constraint vector \(\boldsymbol{o} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{2S_{\mathsf{enc}}}\) \
1: **new** \(\langle \boldsymbol{x} \rangle \in \mathbb{F}_2^{8S_{\mathsf{enc}}}\) // Patched inverse input bits \
2: **new** \(\langle \boldsymbol{y} \rangle \in \mathbb{F}_2^{8S_{\mathsf{enc}}}\) // Patched inverse output bits \
3: let \(\langle \boldsymbol{w} \rangle \leftarrow \langle \boldsymbol{in} \rangle \Vert \langle \boldsymbol{w} \rangle \Vert \langle \boldsymbol{out} \rangle\) \
4: **for** \(i \in [0, R)\) **do** \
5:&emsp; \(\langle \boldsymbol{x}[iN_{\mathsf{word}} \,..\, (i+1)N_{\mathsf{word}}-1] \rangle \leftarrow \mathsf{T.Affine}(\langle \boldsymbol{w}[iN_{\mathsf{word}} \,..\, (i+5)N_{\mathsf{word}}-1] \rangle, \langle \bar{\boldsymbol{k}}[iN_{\mathsf{word}} \,..\, (i+5)N_{\mathsf{word}}-1] \rangle)\) \
6:&emsp; \(\langle \boldsymbol{y}[iN_{\mathsf{word}} \,..\, (i+1)N_{\mathsf{word}}-1] \rangle \leftarrow \mathsf{T.InvAffine}(\langle \boldsymbol{w}[iN_{\mathsf{word}} \,..\, (i+5)N_{\mathsf{word}}-1] \rangle)\) \
7: **end for** \
8: **for** \(j \in [0 \,..\, S_{\mathsf{enc}})\) **do** \
9:&emsp; **new** \(\langle \hat{x} \rangle_{\lambda_{\mathbb{F}}}, \langle \hat{x}_{\mathsf{sq}} \rangle_{\lambda_{\mathbb{F}}}, \langle \hat{y} \rangle_{\lambda_{\mathbb{F}}}, \langle \hat{y}_{\mathsf{sq}} \rangle_{\lambda_{\mathbb{F}}}\), each a commitment to an element in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
10:&emsp; \(\langle \hat{x} \rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{ByteCombine}(\langle x[8j \,..\, 8j+7] \rangle)\) \
11:&emsp; \(\langle \hat{x}_{\mathsf{sq}} \rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SquareAndCombine}(\langle x[8j \,..\, 8j+7] \rangle)\) \
12:&emsp; \(\langle \hat{y} \rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{ByteCombine}(\langle y[8j \,..\, 8j+7] \rangle)\) \
13:&emsp; \(\langle \hat{y}_{\mathsf{sq}} \rangle_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SquareAndCombine}(\langle y[8j \,..\, 8j+7] \rangle)\) \
14:&emsp; \(\langle o_{2j} \rangle^2_{\lambda_{\mathbb{F}}} \leftarrow \langle \hat{x}_{\mathsf{sq}} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle \hat{y} \rangle_{\lambda_{\mathbb{F}}} + \langle \hat{x} \rangle_{\lambda_{\mathbb{F}}}\) \
15:&emsp; \(\langle o_{2j+1} \rangle^2_{\lambda_{\mathbb{F}}} \leftarrow \langle \hat{x} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle \hat{y}_{\mathsf{sq}} \rangle_{\lambda_{\mathbb{F}}} + \langle \hat{y} \rangle_{\lambda_{\mathbb{F}}}\) \
16: **end for** \
17: **return** \((\langle o_0 \rangle^2_{\lambda_{\mathbb{F}}}, \ldots, \langle o_{2S_{\mathsf{enc}}-1} \rangle^2_{\lambda_{\mathbb{F}}})\)

2. It first appends a small keyspace-reduction constraint \(\langle \boldsymbol{w}[0] \rangle \times \langle \boldsymbol{w}[1] \rangle\) for the secret witness. In the EM variant, these two bits are the first two bits of the secret input block \(\boldsymbol{k}\); in the non-EM variant, they are the first two bits of the secret SM4 key.
3. If EM = `true`, it interprets \(\mathsf{pk}_1\) as the public SM4 key, runs SM4.KeyExpansion, and then sets \(\langle \bar{\boldsymbol{k}} \rangle\) using ConstantToVOLE. It also sets \(\langle \boldsymbol{w} \rangle[0 \,..\, 128)\) as the commitment to the secret SM4 input block, and sets \(\langle \boldsymbol{w} \rangle[0 \,..\, 128)\) + ConstantToVOLE\((\mathsf{pk}_2)\) as the commitment to the corresponding SM4 encryption output block.

   If EM = `false`, the algorithm calls ConstantToVOLE\((\mathsf{pk}_1)\) to get a bitwise-committed input block \(\langle \boldsymbol{in} \rangle\) and calls ConstantToVOLE\((\mathsf{pk}_2)\) to get the committed output block \(\langle \boldsymbol{out} \rangle\) accordingly. For the key schedule, it calls SM4th.KeyExpCstrnts\((\langle \boldsymbol{w} \rangle; \mathsf{param})\), obtaining both round-key commitments \(\langle \bar{\boldsymbol{k}} \rangle\) and a degree-\(d\) constraint vector \(\langle \tilde{\boldsymbol{z}} \rangle^d_{\lambda_{\mathbb{F}}}\). This is later appended to the main buffer.
4. In the encryption routine, it extracts the portion of \(\langle \boldsymbol{w} \rangle\) dedicated to the encryption bits, and calls SM4th.EncCstrnts\((\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \ldots)\) or SM4th.EM.EncCstrnts\((\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \ldots)\) to produce the encryption constraints. These are all collected and appended into the same \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\).
5. Finally, the algorithm returns \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\).

**SM4th.OWFProve and SM4th.OWFVerify.** The SM4th.OWFProve describes the signer’s algorithm:

1. It converts each bit \(\boldsymbol{w}[i]\) into a VOLE commitment, using a row in \(\boldsymbol{V}\) as tags. It also parses \(\boldsymbol{u}\) into \((d-1)\) proof-response mask elements and parses the last \(2\lambda_{\mathbb{F}}\) rows of \(\boldsymbol{V}\) into the two ZK-mask elements \(v_0^*\) and \(v_1^*\).
2. Then, it invokes SM4th.OWFConstraints\((\langle \boldsymbol{w} \rangle, \mathsf{pk})\), which returns a polynomial vector \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\) of degree \(d\). This vector is then parsed as a vector \((\boldsymbol{a}_0, \boldsymbol{a}_1, \ldots, \boldsymbol{a}_{d-1}) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C)^d\).
3. Finally, it generates the QuickSilver response \((\tilde{a}_0, \tilde{a}_1, \ldots, \tilde{a}_{d-1})\) by hashing \(\boldsymbol{a}_j \Vert\)(masks) with \(\mathsf{chall}_2\) via ZKHash. The response \((\tilde{a}_0, \tilde{a}_1, \ldots, \tilde{a}_{d-1})\) is appended as the final proof message.

The SM4th.OWFVerify algorithm describes the corresponding verifier procedure. It reconstructs the commitment values \(\langle \boldsymbol{w}[i] \rangle\) from \(\boldsymbol{d}[i]\) and \(\boldsymbol{Q}\). It then, from the verifier’s side, recomputes the constraints \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\) using SM4th.OWFConstraints\((\langle \boldsymbol{w} \rangle, \mathsf{pk})\), and checks consistency of the hashes with the prover’s \(\{\tilde{a}_i\}_{i \in [1 \,..\, d)}\). In particular, it computes \(\tilde{q} = \) ZKHash\((\mathsf{chall}_2, \boldsymbol{b} \Vert q^*)\), then returns \(\tilde{q} + \sum_{i \in [1 \,..\, d)} \tilde{a}_i \cdot \Delta^i\). If the proof is correct, this final expression should be the same as \(\tilde{a}_0\).

<!-- PDF page 58 -->

\(\mathsf{SM4th.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk}; \mathsf{param})\)

**Input:** Committed witness \(\boldsymbol{w} \in \mathbb{F}_2^{\ell}\) \
**Output:** Committed constraints \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\), for \(\boldsymbol{z} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{C}\) (will check that \(\boldsymbol{z} = \boldsymbol{0}\)) \
1: Parse \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2) \in \{0,1\}^{128} \times \{0,1\}^{128}\) \
2: **new** \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}, \boldsymbol{z} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^{\le C}\) \
3: \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \Vert \langle \boldsymbol{w}[0] \rangle \cdot \langle \boldsymbol{w}[1] \rangle\) // secret-witness keyspace reduction \
4: **if** EM = true **then** \
5:&emsp; \(\bar{\boldsymbol{k}} \leftarrow \mathsf{SM4.KeyExpansion}(\mathsf{pk}_1, \mathsf{param})\) // \((R+4) \cdot\) 32-bit round key \(\bar{\boldsymbol{k}} \in (\{0,1\}^{32})^{R+4}\) \
6:&emsp; \(\langle \bar{\boldsymbol{k}} \rangle \leftarrow \mathsf{ConstantToVOLE}(\bar{\boldsymbol{k}})\) \
7:&emsp; \(\langle \boldsymbol{in} \rangle \leftarrow \langle \boldsymbol{w}[0 \,..\, 128) \rangle\) // secret SM4 input block \
8:&emsp; \(\langle \boldsymbol{out} \rangle \leftarrow \langle \boldsymbol{w}[0 \,..\, 128) \rangle + \mathsf{ConstantToVOLE}(\mathsf{pk}_2)\) // SM4 output block, since \(\mathsf{pk}_2 = \mathrm{SM4}_{\mathsf{pk}_1}(\boldsymbol{in}) \oplus \boldsymbol{in}\) \
9: **else** \
10:&emsp; \(\langle \boldsymbol{in} \rangle \leftarrow \mathsf{ConstantToVOLE}(\mathsf{pk}_1)\) // convert each bit separately \
11:&emsp; \(\langle \boldsymbol{out} \rangle \leftarrow \mathsf{ConstantToVOLE}(\mathsf{pk}_2)\) \
12:&emsp; \((\langle \bar{\boldsymbol{k}} \rangle, \langle \tilde{\boldsymbol{z}} \rangle^d_{\lambda_{\mathbb{F}}}) \leftarrow \mathsf{SM4th.KeyExpCstrnts}(\langle \boldsymbol{w}[0 \,..\, \ell_{\mathsf{ke}}) \rangle; \mathsf{param})\) \
13:&emsp; \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \Vert \langle \tilde{\boldsymbol{z}} \rangle^d_{\lambda_{\mathbb{F}}}\) // Saving constraints \
14: **end if** \
15: \(\langle \tilde{\boldsymbol{w}} \rangle \leftarrow \langle \boldsymbol{w}[\ell_{\mathsf{ke}} \,..\, \ell_{\mathsf{ke}} + \ell_{\mathsf{enc}}) \rangle\) // Selecting encryption bits \
16: **if** EM = true **then** \
17:&emsp; \(\langle \tilde{\boldsymbol{z}} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SM4th.EM.EncCstrnts}(\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \langle \bar{\boldsymbol{k}} \rangle, \langle \tilde{\boldsymbol{w}} \rangle; \mathsf{param})\) // \(d = 2\) \
18: **else** \
19:&emsp; \(\langle \tilde{\boldsymbol{z}} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SM4th.EncCstrnts}(\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \langle \bar{\boldsymbol{k}} \rangle, \langle \tilde{\boldsymbol{w}} \rangle; \mathsf{param})\) // \(d = 3\) \
20: **end if** \
21: \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \Vert \langle \tilde{\boldsymbol{z}} \rangle^d_{\lambda_{\mathbb{F}}}\) // Appending values \
22: **return** \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\)

\(\mathsf{SM4th.OWFProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param})\)

**Input:** \(\boldsymbol{w} \in \{0,1\}^{\ell}\), \(\boldsymbol{u} \in \{0,1\}^{(d-1)\lambda_{\mathbb{F}}}\), \(\boldsymbol{V} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}}) \times \lambda_{\mathbb{F}}}\) \(\ldots\) \
**Output:** \(\tilde{a}_0, \tilde{a}_1, \ldots, \tilde{a}_{d-1} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^d\) \
1: **for** \(i \in [0 \,..\, \ell)\) **do** \
2:&emsp; Let \(\langle \boldsymbol{w}[i] \rangle \leftarrow (\boldsymbol{w}[i], \mathsf{ToField}(\boldsymbol{V}\vert_i; \lambda_{\mathbb{F}}))\) \
3: **end for** \
4: // embed VOLE masks \
5: **for** \(i \in [0 \,..\, 2\lambda_{\mathbb{F}})\) **do** \
6:&emsp; \(\boldsymbol{v}[i] \leftarrow \mathsf{ToField}(\boldsymbol{V}\vert_{\ell+i}; \lambda_{\mathbb{F}})\) \
7: **end for** \
8: **for** \(j \in [0 \,..\, d-1)\) **do** \
9:&emsp; \(u_j^* \leftarrow \mathsf{ToField}(\boldsymbol{u}[j\lambda_{\mathbb{F}} \,..\, (j+1)\lambda_{\mathbb{F}}); \lambda_{\mathbb{F}})\) \
10: **end for** \
11: **for** \(j \in [0 \,..\, 2)\) **do** \
12:&emsp; // \(\alpha_{\lambda_{\mathbb{F}}} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), basis element over \(\mathbb{F}_2\) \
13:&emsp; \(v_j^* \leftarrow \sum_{i \in [0 \,..\, \lambda_{\mathbb{F}})} \boldsymbol{v}[i + \lambda_{\mathbb{F}} j] \alpha_{\lambda_{\mathbb{F}}}^i\) \
14: **end for** \
15: // Compute the constraints \
16: // (polynomial \(\sum_{i \in [0 \,..\, d-1]} a_i x^i + z x^d\); \(z = 0\)) \
17: \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SM4th.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk})\) \
18: Parse \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\) as \((\boldsymbol{a}_0, \boldsymbol{a}_1, \ldots, \boldsymbol{a}_{d-1}) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C)^d\) \
19: **if** \(d = 2\) **then** \
20:&emsp; \(\tilde{a}_0 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_0 \Vert v_0^*))\) \
21:&emsp; \(\tilde{a}_1 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_1 \Vert v_1^* + u_0^*))\) \
22: **else if** \(d = 3\) \
23:&emsp; \(\tilde{a}_0 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_0 \Vert v_0^*))\) \
24:&emsp; \(\tilde{a}_1 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_1 \Vert v_1^* + u_0^*))\) \
25:&emsp; \(\tilde{a}_2 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_2 \Vert u_1^*))\) \
26: **end if** \
27: **return** \((\tilde{a}_0, \tilde{a}_1, \ldots, \tilde{a}_{d-1})\)

<!-- PDF page 59 -->

\(\mathsf{SM4th.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}, \mathsf{pk}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \ldots, \tilde{a}_{d-1}; \mathsf{param}, \mathsf{param}_{\mathsf{OWF}})\)

**Input:** \(\boldsymbol{d} \in \{0,1\}^{\ell}\), \(\boldsymbol{Q} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}}) \times \lambda_{\mathbb{F}}}\) \(\ldots\) \
**Output:** \(\tilde{a}_0 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
1: \(\Delta \leftarrow \mathsf{ToField}(\mathsf{chall}_3; \lambda_{\mathbb{F}})\) \
2: **for** \(i \in [0 \,..\, \ell)\) **do** \
3:&emsp; Let \(\langle \boldsymbol{w}[i] \rangle \leftarrow \mathsf{ToField}(\boldsymbol{Q}\vert_i; \lambda_{\mathbb{F}}) + \boldsymbol{d}[i] \cdot \Delta\) \
4: **end for** \
5: // embed VOLE masks \
6: **for** \(i \in [0 \,..\, 2\lambda_{\mathbb{F}})\) **do** \
7:&emsp; \(\boldsymbol{q}[i] \leftarrow \mathsf{ToField}(\boldsymbol{Q}\vert_{\ell+i}; \lambda_{\mathbb{F}})\) \
8: **end for** \
9: **for** \(j \in [0 \,..\, 2)\) **do** \
10:&emsp; // \(\alpha_{\lambda_{\mathbb{F}}} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), basis element over \(\mathbb{F}_2\) \
11:&emsp; \(q_j^* \leftarrow \sum_{i \in [0 \,..\, \lambda_{\mathbb{F}})} \boldsymbol{q}[i + \lambda_{\mathbb{F}} j] \alpha_{\lambda_{\mathbb{F}}}^i\) \
12: **end for** \
13: \(q^* \leftarrow q_0^* + q_1^* \cdot \Delta\) \
14: \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}} \leftarrow \mathsf{SM4th.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk})\) \
15: Parse \(\langle \boldsymbol{z} \rangle^d_{\lambda_{\mathbb{F}}}\) as \(\boldsymbol{b} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C\) \
16: \(\tilde{q} \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{b} \Vert q^*))\) \
17: // Reproduce prover’s \(\tilde{a}_0\) \
18: **return** \(\tilde{q} + \sum_{i \in [1 \,..\, d)} \tilde{a}_i \cdot \Delta^i\)

### 6.6 Construction of SM4th

Based on the building blocks and functions described above, this section gives the formal construction of the SM4th and SM4th-EM signature schemes.

#### 6.6.1 Key Generation

The SM4th.KeyGen algorithm describes the key generation procedure for the SM4-based schemes. All SM4 keys, inputs, and outputs in this algorithm have length 128 bits.

The output depends on whether the encryption mode flag EM is set to `true`. If EM = `true`, the algorithm samples a public SM4 key \(\boldsymbol{x} \in \{0,1\}^{128}\) uniformly at random and samples a secret input block \(\boldsymbol{k} \in \{0,1\}^{128}\) subject to the condition that the first two bits do not simultaneously satisfy \(k[0] \wedge k[1] = 1\). It computes \(\boldsymbol{y} \leftarrow \mathsf{SM4}_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\), sets the secret key to \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\), and defines the public key as \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\). In this case, \(\boldsymbol{x}\) serves as the public SM4 key and \(\boldsymbol{k}\) serves as the secret input block. Otherwise, when EM = false, the algorithm samples a secret SM4 key \(\boldsymbol{k} \in \{0,1\}^{128}\) uniformly at random, subject to the condition that the first two bits do not simultaneously satisfy \(k[0] \wedge k[1] = 1\). It then samples a public input block \(\boldsymbol{x} \in \{0,1\}^{128}\) uniformly at random, computes \(\boldsymbol{y} \leftarrow \mathsf{SM4}_{\boldsymbol{k}}(\boldsymbol{x})\), sets \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\), and outputs \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\). In this case, \(\boldsymbol{k}\) is the secret SM4 key and \(\boldsymbol{x}\) is the public input block. Finally, the algorithm returns the pair \((\mathsf{sk}, \mathsf{pk})\).

#### 6.6.2 Signing

The SM4th.Sign algorithm proceeds in four conceptually separate phases.

*Phase I: message binding and IV derivation.* On input a message \(\mathsf{msg}\), a secret key \(\mathsf{sk} = (\mathsf{sk}_1, \mathsf{sk}_2)\), a public key \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\), and the public parameters `param`, the signer first initializes a 32-bit counter \(\mathsf{ctr} \leftarrow 0\) and samples fresh signing randomness \(\rho \leftarrow \{0,1\}^{\xi}\) uniformly at random. It then computes \(\mu \leftarrow \mathsf{H}(\mathsf{pk} \,\Vert\, \mathsf{msg}; 2\lambda)\), which binds the signing transcript to both the message and the public key. Next, it derives \((r, \mathsf{iv}^{\mathsf{pre}}) \leftarrow \mathsf{H}_3(\mathsf{sk}_2 \,\Vert\, \mu \,\Vert\, \rho)\) and \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\). Here, \(r \in \{0,1\}^{N_{\mathsf{block}}}\) is the root seed used to seed the subsequent BAVC/VOLE commitment generation, while \(\mathsf{iv} \in \{0,1\}^{\lambda_{\mathsf{iv}}}\) serves as the initialization value for the derived pseudorandom process.

<!-- PDF page 60 -->

\(\mathsf{SM4th.KeyGen}(\mathsf{param})\)

**Input:** Public parameters \(\mathsf{param}\) \
**Output:** Secret key \(\mathsf{sk} \in (\{0,1\}^{128}, \{0,1\}^{128})\) and public key \(\mathsf{pk} \in (\{0,1\}^{128}, \{0,1\}^{128})\) \
1: **if** EM = true **then** \
2:&emsp; \(\boldsymbol{x} \leftarrow \{0,1\}^{128}\) // public SM4 key \
3:&emsp; **repeat** \
4:&emsp;&emsp; \(\boldsymbol{k} \leftarrow \{0,1\}^{128}\) // secret input block \
5:&emsp; **until** \(\boldsymbol{k}[0] \wedge \boldsymbol{k}[1] = 0\) \
6:&emsp; \(\boldsymbol{y} \leftarrow \mathsf{SM4}_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\) \
7:&emsp; \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\) // public SM4 key, secret input block \
8:&emsp; \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\) // public SM4 key, public output \
9: **else** \
10:&emsp; **repeat** \
11:&emsp;&emsp; \(\boldsymbol{k} \leftarrow \{0,1\}^{128}\) // secret SM4 key \
12:&emsp; **until** \(\boldsymbol{k}[0] \wedge \boldsymbol{k}[1] = 0\) \
13:&emsp; \(\boldsymbol{x} \leftarrow \{0,1\}^{128}\) // public input block \
14:&emsp; \(\boldsymbol{y} \leftarrow \mathsf{SM4}_{\boldsymbol{k}}(\boldsymbol{x})\) \
15:&emsp; \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\) // public input block, secret SM4 key \
16:&emsp; \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\) // public input, public output \
17: **end if** \
18: **return** \((\mathsf{sk}, \mathsf{pk})\)

\(\mathsf{SM4th.Sign}(\mathsf{msg}, \mathsf{sk}, \mathsf{pk}; \mathsf{param})\)

**Input:** Message \(\mathsf{msg}\), secret key \(\mathsf{sk} = (\mathsf{sk}_1, \mathsf{sk}_2)\), public key \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\), public parameters \(\mathsf{param}\) \
**Output:** Signature \(\sigma\) \
1: \(\mathsf{ctr} \leftarrow 0\) // 32-bit int \
2: \(\rho \leftarrow \{0,1\}^{\xi}\) // Signature randomness \
3: \(\mu \leftarrow \mathsf{H}(\mathsf{pk} \,\Vert\, \mathsf{msg}; 2\lambda)\) \
4: \((r, \mathsf{iv}^{\mathsf{pre}}) \leftarrow \mathsf{H}_3(\mathsf{sk}_2 \,\Vert\, \mu \,\Vert\, \rho) \in \{0,1\}^{N_{\mathsf{block}}} \times \{0,1\}^{\lambda_{\mathsf{iv}}}\) \
5: \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\) \
6: \(\hat{\ell} \leftarrow \ell + d\lambda_{\mathbb{F}} + B\) \
7: \((\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow \mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathsf{param})\) \
8: \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \,\Vert\, \mathsf{com} \,\Vert\, \boldsymbol{c}_1 \,\Vert\, \cdots \,\Vert\, \boldsymbol{c}_{\tau-1} \,\Vert\, \mathsf{iv}; 5\lambda_{\mathbb{F}} + 64)\) \
9: // VOLE consistency check \
10: \(\tilde{\boldsymbol{u}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}) \in \{0,1\}^{\lambda_{\mathbb{F}}+B}\) \
11: \(\tilde{\boldsymbol{V}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V}) \in \{0,1\}^{(\lambda_{\mathbb{F}}+B) \times \lambda_{\mathbb{F}}}\) \
12: **if** EM = true **then** \
13:&emsp; \(\boldsymbol{w} \leftarrow \mathsf{SM4th.EM.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param}) \in \{0,1\}^{\ell}\) \
14: **else** \
15:&emsp; \(\boldsymbol{w} \leftarrow \mathsf{SM4th.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param}) \in \{0,1\}^{\ell}\) \
16: **end if** \
17: \(\boldsymbol{d} \leftarrow \boldsymbol{w} \oplus \boldsymbol{u}_{[0,\ell)}\) // Mask extended witness \
18: \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \,\Vert\, \tilde{\boldsymbol{u}} \,\Vert\, \tilde{\boldsymbol{V}} \,\Vert\, \boldsymbol{d}; 3\lambda_{\mathbb{F}} + 64)\) \
19: // QuickSilver proof \
20: \(\boldsymbol{u}_{\mathsf{zk}} \leftarrow \boldsymbol{u}_{[\ell \,..\, \ell+(d-1)\lambda_{\mathbb{F}})}\) \
21: \(\boldsymbol{V}_{\mathsf{zk}} \leftarrow \boldsymbol{V}_{[0 \,..\, \ell+2\lambda_{\mathbb{F}})} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}}) \times \lambda_{\mathbb{F}}}\) \
22: \((\tilde{a}_0, \ldots, \tilde{a}_{d-1}) \leftarrow \mathsf{SM4th.OWFProve}(\boldsymbol{w}, \boldsymbol{u}_{\mathsf{zk}}, \boldsymbol{V}_{\mathsf{zk}}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param})\) \
23: **repeat** \
24:&emsp; \(\mathsf{chall}_3 \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \,\Vert\, \tilde{a}_0 \,\Vert\, \tilde{a}_1 \,\Vert\, \cdots \,\Vert\, \tilde{a}_{d-1} \,\Vert\, \mathsf{ctr}; \lambda_{\mathbb{F}})\) \
25:&emsp; **if** \(\mathsf{chall}_3[\lambda_{\mathbb{F}} - w_{\mathsf{grind}}, \lambda_{\mathbb{F}}) \ne 0^{w_{\mathsf{grind}}}\) **then** \
26:&emsp;&emsp; \(\mathsf{ctr} \leftarrow \mathsf{ctr} + 1\) \
27:&emsp;&emsp; **continue** \
28:&emsp; **end if** \
29:&emsp; \(I \leftarrow \mathsf{DecodeChall}(\mathsf{chall}_3[0, \lambda_{\mathbb{F}} - w_{\mathsf{grind}}); \mathsf{param})\) \
30:&emsp; \(\mathsf{decom}_I \leftarrow \mathsf{BAVC.Open}(\mathsf{decom}, I; \mathsf{param})\) \
31: **until** \(\mathsf{decom}_I \ne \bot\) \
32: **return** \(\sigma \leftarrow (\{\boldsymbol{c}_i\}_{i \in [1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \ldots, \tilde{a}_{d-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr})\)

<!-- PDF page 61 -->

*Phase II: VOLE commitment and first challenge.* Using \((r, \mathsf{iv})\), the signer invokes

\[
(\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow \mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathsf{param}),
\]

where \(\hat{\ell} = \ell + d\lambda_{\mathbb{F}} + B\). This gives a VOLE commitment, the corresponding decommitment information, and the correlated vectors required later in the proof. We have \(d = 3\) for the non-EM variant SM4th and \(d = 2\) for the EM variant SM4th-EM.

After that, the signer derives the first Fiat–Shamir challenge

\[
\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda_{\mathbb{F}} + 64).
\]

This challenge binds the entire VOLE commitment transcript to the message-dependent digest \(\mu\) and will be used to compress the VOLE correlations.

*Phase III: VOLE consistency check and second challenge.* Given \(\mathsf{chall}_1\), the signer performs the VOLE consistency check by hashing the correlated values:

\[
\tilde{\boldsymbol{u}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}) \in \{0,1\}^{\lambda_{\mathbb{F}}+B}, \qquad \tilde{\boldsymbol{V}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V}) \in \{0,1\}^{(\lambda_{\mathbb{F}}+B)\times\lambda_{\mathbb{F}}}.
\]

These hashed values serve as compressed consistency certificates for VOLE correlations.

Next, the signer derives the extended witness \(\boldsymbol{w} \in \{0,1\}^{\ell}\) from the secret key. If EM = true, it sets \(\boldsymbol{w} \leftarrow \mathsf{SM4th.EM.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param})\), where \(\mathsf{sk}_1\) is the public SM4 key stored in the secret key and \(\mathsf{sk}_2\) is the secret SM4 input block. If EM = false, it sets \(\boldsymbol{w} \leftarrow \mathsf{SM4th.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param})\), where \(\mathsf{sk}_1\) is the public input block and \(\mathsf{sk}_2\) is the secret SM4 key. It then masks the witness using the first \(\ell\) bits of \(\boldsymbol{u}\): \(\boldsymbol{d} \leftarrow \boldsymbol{w} \oplus \boldsymbol{u}_{[0..\ell)}\).

Finally, the signer derives the second challenge

\[
\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}} \parallel \boldsymbol{d}; 3\lambda_{\mathbb{F}} + 64).
\]

This challenge binds together the VOLE consistency check and the masked witness, and will be used as the challenge for the subsequent ZKP.

*Phase IV: ZKP and opening challenge.* To prepare the QuickSilver proof, the signer truncates the VOLE correlations to the portion actually needed by the proof system. For the SM4th proof implementation, \(\boldsymbol{u}\) keeps \((d-1)\lambda_{\mathbb{F}}\) bits, while \(\boldsymbol{V}\) keeps two ZK-mask blocks for both EM-d2 and non-EM-d3 variants: \(\boldsymbol{u} \leftarrow \boldsymbol{u}_{[\ell\,..\,\ell+(d-1)\lambda_{\mathbb{F}})}\) and \(\boldsymbol{V} \leftarrow \boldsymbol{V}_{[0\,..\,\ell+2\lambda_{\mathbb{F}})} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}})\times\lambda_{\mathbb{F}}}\). It then computes the proof components

\[
(\tilde{a}_0, \tilde{a}_1, \ldots, \tilde{a}_{d-1}) \leftarrow \mathsf{SM4th.OWFProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param}).
\]

After the proof is generated, the signer derives the third challenge

\[
\mathsf{chall}_3 \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \cdots \parallel \tilde{a}_{d-1} \parallel \mathsf{ctr}; \lambda_{\mathbb{F}})
\]

inside a grinding loop, and checks whether its last \(w_{\mathsf{grind}}\) bits are all zero. If this condition fails, the signer increments \(\mathsf{ctr}\) and retries. Otherwise, it decodes \(I \leftarrow \mathsf{DecodeChall}(\mathsf{chall}_3[0, \lambda_{\mathbb{F}} - w_{\mathsf{grind}}); \mathsf{param})\), and computes the corresponding BAVC opening \(\mathsf{decom}_I \leftarrow \mathsf{BAVC.Open}(\mathsf{decom}, I; \mathsf{param})\). If \(\mathsf{decom}_I = \bot\), the signer continues grinding until a valid opening is obtained.

Once successful, the signer outputs the signature

\[
\sigma \leftarrow \left(\{\boldsymbol{c}_i\}_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \ldots, \tilde{a}_{d-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr}\right),
\]

which consists of the partial VOLE commitment openings \(\{\boldsymbol{c}_i\}_{i\in[1,\tau)}\), the hashed VOLE consistency value \(\tilde{\boldsymbol{u}}\), the masked witness \(\boldsymbol{d}\), the ZKP components from \(\tilde{a}_1\) to \(\tilde{a}_{d-1}\), the BAVC opening \(\mathsf{decom}_I\), the opening challenge \(\mathsf{chall}_3\), the preimage \(\mathsf{iv}^{\mathsf{pre}}\) used to derive \(\mathsf{iv}\), and the grinding counter \(\mathsf{ctr}\).

Note that a conceptually simpler variant would include the full prover transcript, so that the verifier could recompute all Fiat–Shamir challenges directly. Instead, our construction transmits

<!-- PDF page 62 -->

only a compressed form of the commitment transcript. The omitted parts are not lost: they can be reconstructed from the selective-opening challenge \(\mathsf{chall}_3\) together with the decommitment information \(\mathsf{decom}_I\). Indeed, \(\mathsf{chall}_3\) determines which positions must be opened, while \(\mathsf{decom}_I\) reveals exactly the seeds and auxiliary commitment data needed to reconstruct those openings. Consequently, the verifier can recover the missing commitment information, rebuild the same transcript, and recompute the corresponding challenges exactly as in the full-transcript variant. This yields a more compact signature without affecting soundness.

#### 6.6.3 Verifying

The verification algorithm SM4th.Verify also proceeds in four conceptually separate phases.

*Phase I: parsing and preliminary checks.* On input a message \(\mathsf{msg}\), a public key \(\mathsf{pk}\), a signature

\[
\sigma = \left(\{\boldsymbol{c}_i\}_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \ldots, \tilde{a}_{d-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr}\right),
\]

and the public parameters \(\mathsf{param}\), the verifier first recomputes \(\mu \leftarrow \mathsf{H}(\mathsf{pk} \parallel \mathsf{msg}; 2\lambda)\) and derives \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\). It then checks whether the grinding condition is satisfied, namely whether the last \(w_{\mathsf{grind}}\) bits of \(\mathsf{chall}_3\) are all zero. If this condition fails, the verifier immediately rejects.

*Phase II: VOLE reconstruction and first challenge.* Next, the verifier reconstructs the committed VOLE transcript from the transmitted partial commitment information and the selective opening. Concretely, it invokes

\[
(\mathsf{com}, \boldsymbol{Q}) \leftarrow \mathsf{VOLEReconstruct}(\mathsf{decom}_I, \mathsf{chall}_3[0, \lambda_{\mathbb{F}} - w_{\mathsf{grind}}), \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}; \mathsf{param}).
\]

If this reconstruction procedure returns \(\bot\), the verifier rejects. Otherwise, it recomputes the first Fiat–Shamir challenge as

\[
\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda_{\mathbb{F}} + 64).
\]

Thus, the verifier recovers exactly the same first challenge as in signing, provided that the reconstructed commitment transcript is consistent with the transmitted signature.

*Phase III: VOLE consistency check and second challenge.* Using \(\mathsf{chall}_1\), the verifier computes the hashed VOLE value

\[
\tilde{\boldsymbol{Q}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{Q}) \in \{0,1\}^{(\lambda_{\mathbb{F}}+B)\times\lambda_{\mathbb{F}}}.
\]

It then parses \(\mathsf{chall}_3\) as a bit string \((\delta_0, \ldots, \delta_{\lambda_{\mathbb{F}}-1}) \in \{0,1\}^{\lambda_{\mathbb{F}}}\) and reconstructs the consistency matrix

\[
\tilde{\boldsymbol{V}}' \leftarrow \tilde{\boldsymbol{Q}} \oplus [\delta_0 \cdot \tilde{\boldsymbol{u}} \;\; \cdots \;\; \delta_{\lambda_{\mathbb{F}}-1} \cdot \tilde{\boldsymbol{u}}].
\]

Intuitively, this step re-applies the VOLE correction values determined by \(\mathsf{chall}_3\) and the transmitted compressed consistency term \(\tilde{\boldsymbol{u}}\). The verifier then derives the second challenge

\[
\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}}' \parallel \boldsymbol{d}; 3\lambda_{\mathbb{F}} + 64).
\]

If the transmitted values are valid, the verifier reconstructs the same second challenge as the signer.

*Phase IV: ZKP verification and transcript consistency.* In the final phase, the verifier recomputes the missing proof component by running

\[
\tilde{a}_0 \leftarrow \mathsf{SM4th.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}_{[0,\ell+2\lambda_{\mathbb{F}})}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \ldots, \tilde{a}_{d-1}, \mathsf{pk}; \mathsf{param}).
\]

It then recomputes the final Fiat–Shamir challenge

\[
\mathsf{chall}_3' \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \cdots \parallel \tilde{a}_{d-1} \parallel \mathsf{ctr}; \lambda_{\mathbb{F}}).
\]

The verifier accepts if and only if \(\mathsf{chall}_3' = \mathsf{chall}_3\); otherwise, it rejects.

<!-- PDF page 63 -->

**Algorithm** \(\mathsf{SM4th.Verify}(\mathsf{msg}, \mathsf{pk}, \sigma; \mathsf{param})\)

**Input:** Message \(\mathsf{msg}\), public key \(\mathsf{pk}\), signature \(\sigma\), public parameters \(\mathsf{param}\) \
**Output:** \(\mathsf{true}\) or \(\mathsf{false}\) \
1: Parse \(\sigma = \left(\{\boldsymbol{c}_i\}_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \ldots, \tilde{a}_{d-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr}\right)\) \
2: \(\mu \leftarrow \mathsf{H}(\mathsf{pk} \parallel \mathsf{msg}; 2\lambda)\) \
3: \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\) \
4: **if** \(\mathsf{chall}_3[\lambda_{\mathbb{F}} - w_{\mathsf{grind}}, \lambda_{\mathbb{F}}) \neq 0^{w_{\mathsf{grind}}}\) **then** \
5: &emsp;**return** \(\mathsf{false}\) \
6: **end if** \
7: // Reconstruct VOLEs and check commitment \
8: \((\mathsf{com}, \boldsymbol{Q}) \leftarrow \mathsf{VOLEReconstruct}(\mathsf{decom}_I, \mathsf{chall}_3[0, \lambda_{\mathbb{F}} - w_{\mathsf{grind}}), \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}; \mathsf{param})\) \
9: **if** \(\mathsf{VOLEReconstruct}\) returned \(\bot\) **then** \
10: &emsp;**return** \(\mathsf{false}\) \
11: **end if** \
12: \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda_{\mathbb{F}} + 64)\) \
13: // Apply the VOLE correction values and check consistency \
14: \(\tilde{\boldsymbol{Q}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{Q}) \in \{0,1\}^{(\lambda_{\mathbb{F}}+B)\times\lambda_{\mathbb{F}}}\) \
15: Parse \(\mathsf{chall}_3 = (\delta_0, \ldots, \delta_{\lambda_{\mathbb{F}}-1}) \in \{0,1\}^{\lambda_{\mathbb{F}}}\) \
16: \(\tilde{\boldsymbol{V}}' \leftarrow \tilde{\boldsymbol{Q}} \oplus [\delta_0 \cdot \tilde{\boldsymbol{u}} \;\; \cdots \;\; \delta_{\lambda_{\mathbb{F}}-1} \cdot \tilde{\boldsymbol{u}}]\) \
17: \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}}' \parallel \boldsymbol{d}; 3\lambda_{\mathbb{F}} + 64)\) \
18: // Compute \(\tilde{a}_0\) \
19: \(\tilde{a}_0 \leftarrow \mathsf{SM4th.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}_{[0,\ell+2\lambda_{\mathbb{F}})}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \ldots, \tilde{a}_{d-1}, \mathsf{pk}; \mathsf{param})\) \
20: Compute \(\mathsf{chall}_3' \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \cdots \parallel \tilde{a}_{d-1} \parallel \mathsf{ctr}; \lambda_{\mathbb{F}})\) \
21: **return** \(\mathsf{true}\) if \(\mathsf{chall}_3 = \mathsf{chall}_3'\) else \(\mathsf{false}\)

## 7 Algorithm Description: the uBlockith Signature Scheme

This section presents the whole construction of uBlockith. For uBlockith, the proof field size is \(\lambda_{\mathbb{F}} = 256\), which coincides with the classical security parameter \(\lambda\). Nevertheless, we write the VOLE and QuickSilver operations over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) to keep the notation consistent with the parameter separation used throughout the paper.

### 7.1 Zero-Knowledge Building Blocks for uBlockith

We give several zero-knowledge building blocks in this section.

**VOLESubWord and VOLEInvSubWord.** Given a vector of degree-1 VOLE commitments for witness \(\boldsymbol{x} \in \{0,1\}^{4n}\), the uBlockith.VOLESubWord algorithm computes the degree-3 VOLE commitments of \(\mathsf{SubDWord}(\boldsymbol{x})\) or \(\mathsf{SubQWord}(\boldsymbol{x})\), depending on \(n = 16\) or \(n = 32\). Given a vector of degree-1 VOLE commitments for witness \(\boldsymbol{y} \in \{0,1\}^{4n}\), the uBlockith.VOLEInvSubWord algorithm computes the degree-3 VOLE commitments of \(\mathsf{SubDWord}^{-1}(\boldsymbol{y})\) or \(\mathsf{SubQWord}^{-1}(\boldsymbol{y})\), depending on \(n = 16\) or \(n = 32\). The degree increases to 3 because the Boolean ANF of the uBlock S-box and inverse S-box contains cubic monomials.

**The VOLE.T function.** Given a vector of degree-1 VOLE commitments for witness \(\boldsymbol{x} \in \{0,1\}^{64}\), the uBlockith.VOLE.T algorithm computes degree-1 VOLE commitments for \(T(\boldsymbol{x})\), where the function \(T(\cdot)\) multiplies each element in \(\boldsymbol{x}\) by 2 in \(\mathrm{GF}(2^4)\). The concrete definition of \(T(\cdot)\) is described in Equation (17) and Equation (18). Since \(T\) is \(\mathbb{F}_2\)-linear, it does not increase the VOLE commitment degree.

### 7.2 Witness Extension

The algorithm uBlockith.ExtendWitness takes as input the uBlock key \(\boldsymbol{k}\), the uBlock plaintext \(\boldsymbol{in} \in \{0,1\}^{N_{\mathsf{block}}}\), and the instance parameters \(\mathsf{param}\), and outputs an extended witness \(\boldsymbol{w} \in \{0,1\}^{\ell}\) for later use in the proof. For uBlockith, the uBlock block or key length is \(N_{\mathsf{block}} = 256\), which

<!-- PDF page 64 -->

**Algorithm** \(\mathsf{uBlockith.VOLESubWord}(\langle\boldsymbol{x}\rangle, n)\)

**Input:** \(\langle\boldsymbol{x}\rangle\): degree-1 commitments to \(\boldsymbol{x} \in \{0,1\}^{4n}\) \
**Output:** \(\langle\boldsymbol{y}\rangle^3\): degree-3 commitments to \(\boldsymbol{y} \in \{0,1\}^{4n}\) \
1: Parse \(\langle\boldsymbol{x}\rangle = (\langle\boldsymbol{x}[0]\rangle, \ldots, \langle\boldsymbol{x}[n-1]\rangle)\) \
2: **new** \((\langle\boldsymbol{y}[0]\rangle^3, \ldots, \langle\boldsymbol{y}[n-1]\rangle^3) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^4)^n\) \
3: **for** \(i \in [0, n)\) **do** \
4: &emsp;**new** \((\langle y_0\rangle^3, \langle y_1\rangle^3, \langle y_2\rangle^3, \langle y_3\rangle^3) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^4\) \
5: &emsp;Parse \(\langle\boldsymbol{x}[i]\rangle = (\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle)\) \
6: &emsp;\(\langle y_0\rangle^3 \leftarrow \mathsf{ConstantToVOLE}(1) + \langle x_0\rangle + \langle x_2\rangle \cdot \langle x_3\rangle\) \
7: &emsp;\(\langle y_1\rangle^3 \leftarrow \mathsf{ConstantToVOLE}(1) + \langle x_0\rangle + \langle x_1\rangle + \langle x_0\rangle \cdot \langle x_1\rangle + \langle x_0\rangle \cdot \langle x_2\rangle + \langle x_0\rangle \cdot \langle x_1\rangle \cdot \langle x_2\rangle + \langle x_0\rangle \cdot \langle x_3\rangle + \langle x_2\rangle \cdot \langle x_3\rangle\) \
8: &emsp;\(\langle y_2\rangle^3 \leftarrow \mathsf{ConstantToVOLE}(1) + \langle x_1\rangle + \langle x_0\rangle \cdot \langle x_1\rangle + \langle x_2\rangle + \langle x_1\rangle \cdot \langle x_2\rangle \cdot \langle x_3\rangle\) \
9: &emsp;\(\langle y_3\rangle^3 \leftarrow \langle x_1\rangle + \langle x_2\rangle + \langle x_3\rangle + \langle x_1\rangle \cdot \langle x_2\rangle\) \
10: &emsp;\(\langle\boldsymbol{y}[i]\rangle^3 \leftarrow (\langle y_0\rangle^3, \langle y_1\rangle^3, \langle y_2\rangle^3, \langle y_3\rangle^3)\) \
11: **end for** \
12: **return** \((\langle\boldsymbol{y}[0]\rangle^3, \ldots, \langle\boldsymbol{y}[n-1]\rangle^3)\)

**Algorithm** \(\mathsf{uBlockith.VOLEInvSubWord}(\langle\boldsymbol{y}\rangle, n)\)

**Input:** \(\langle\boldsymbol{y}\rangle\): degree-1 commitments to \(\boldsymbol{y} \in \{0,1\}^{4n}\) \
**Output:** \(\langle\boldsymbol{z}\rangle^3\): degree-3 commitments to \(\boldsymbol{z} \in \{0,1\}^{4n}\) such that \(\boldsymbol{z} = \mathsf{SubWord}^{-1}(\boldsymbol{y})\) \
1: Parse \(\langle\boldsymbol{y}\rangle = (\langle\boldsymbol{y}[0]\rangle, \ldots, \langle\boldsymbol{y}[n-1]\rangle)\) \
2: **new** \((\langle\boldsymbol{z}[0]\rangle^3, \ldots, \langle\boldsymbol{z}[n-1]\rangle^3) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^4)^n\) \
3: **for** \(i \in [0, n)\) **do** \
4: &emsp;**new** \((\langle z_0\rangle^3, \langle z_1\rangle^3, \langle z_2\rangle^3, \langle z_3\rangle^3) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^4\) \
5: &emsp;Parse \(\langle\boldsymbol{y}[i]\rangle = (\langle y_0\rangle, \langle y_1\rangle, \langle y_2\rangle, \langle y_3\rangle)\) \
6: &emsp;\(\langle z_0\rangle^3 \leftarrow \langle y_0\rangle \cdot \langle y_1\rangle + \langle y_2\rangle + \langle y_3\rangle + \langle y_0\rangle \cdot \langle y_3\rangle + \langle y_2\rangle \cdot \langle y_3\rangle + \langle y_0\rangle \cdot \langle y_1\rangle \cdot \langle y_3\rangle\) \
7: &emsp;\(\langle z_1\rangle^3 \leftarrow \langle y_0\rangle + \langle y_1\rangle + \langle y_3\rangle + \langle y_0\rangle \cdot \langle y_3\rangle\) \
8: &emsp;\(\langle z_2\rangle^3 \leftarrow \mathsf{ConstantToVOLE}(1) + \langle y_0\rangle + \langle y_2\rangle + \langle y_0\rangle \cdot \langle y_1\rangle\) \
9: &emsp;\(\langle z_3\rangle^3 \leftarrow \mathsf{ConstantToVOLE}(1) + \langle y_2\rangle + \langle y_3\rangle + \langle y_0\rangle \cdot \langle y_2\rangle + \langle y_1\rangle \cdot \langle y_2\rangle + \langle y_2\rangle \cdot \langle y_3\rangle + \langle y_0\rangle \cdot \langle y_2\rangle \cdot \langle y_3\rangle\) \
10: &emsp;\(\langle\boldsymbol{z}[i]\rangle^3 \leftarrow (\langle z_0\rangle^3, \langle z_1\rangle^3, \langle z_2\rangle^3, \langle z_3\rangle^3)\) \
11: **end for** \
12: **return** \((\langle\boldsymbol{z}[0]\rangle^3, \ldots, \langle\boldsymbol{z}[n-1]\rangle^3)\)

**Algorithm** \(\mathsf{uBlockith.VOLE.T}(\langle\boldsymbol{x}\rangle)\)

**Input:** \(\langle\boldsymbol{x}\rangle\): degree-1 commitments to \(\boldsymbol{x} \in \{0,1\}^{64}\) \
**Output:** \(\langle\boldsymbol{y}\rangle\): degree-1 commitments to \(\boldsymbol{y} \in \{0,1\}^{64}\) \
1: Parse \(\langle\boldsymbol{x}\rangle = (\langle\boldsymbol{x}[0]\rangle, \ldots, \langle\boldsymbol{x}[15]\rangle)\) \
2: **new** \((\langle\boldsymbol{y}[0]\rangle, \ldots, \langle\boldsymbol{y}[15]\rangle) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^4)^{16}\) \
3: **for** \(i \in [0, 16)\) **do** \
4: &emsp;**new** \((\langle y_0\rangle, \langle y_1\rangle, \langle y_2\rangle, \langle y_3\rangle) \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^4\) \
5: &emsp;Parse \(\langle\boldsymbol{x}[i]\rangle = (\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle)\) \
6: &emsp;\(\langle y_0\rangle \leftarrow \langle x_1\rangle\) \
7: &emsp;\(\langle y_1\rangle \leftarrow \langle x_2\rangle\) \
8: &emsp;\(\langle y_2\rangle \leftarrow \langle x_0\rangle + \langle x_3\rangle\) \
9: &emsp;\(\langle y_3\rangle \leftarrow \langle x_0\rangle\) \
10: &emsp;\(\langle\boldsymbol{y}[i]\rangle \leftarrow (\langle y_0\rangle, \langle y_1\rangle, \langle y_2\rangle, \langle y_3\rangle)\) \
11: **end for** \
12: **return** \((\langle\boldsymbol{y}[0]\rangle, \ldots, \langle\boldsymbol{y}[15]\rangle)\)

<!-- PDF page 65 -->

equals to the block or key length used in the Ballet PRGs. Hence, we use \(N_{\mathsf{block}}\) for the sizes of both primitives for ease of notation.

The construction of \(\boldsymbol{w}\) consists of three main parts: the initial phase, the key expansion phase, and the encryption phase.

- **Initial bits** (`ini_bits`): the first \(N_{\mathsf{block}}\) bits obtained from the initial key for the Non-EM variant or from the plaintext for the EM variant.
- **Expanded key bits** (`exp_key_bits`): for each round of the Non-EM variant, the algorithm appends the first \(N_{\mathsf{block}}/4\) bits of the expanded key to the extended witness, resulting in \(N_{\mathsf{block}}/4 \cdot R\) bits. For the EM variant, this part is the empty string and contributes 0 bits, since the round keys are derived from the public key.
- **Encryption bits** (`enc_bits`): the intermediate encryption state pairs \((\boldsymbol{x}_0, \boldsymbol{x}_1)\) are stored after every two rounds, except for the final boundary state. Here \(\boldsymbol{x}_0, \boldsymbol{x}_1 \in \{0,1\}^{N_{\mathsf{block}}/2}\), so each stored pair has total length \(N_{\mathsf{block}}\) bits. This contributes \(N_{\mathsf{block}} \cdot (R/2 - 1)\) bits for both the Non-EM and EM variants.

Therefore, the extended witness can be written as:

\[
\boldsymbol{w} = \underbrace{\mathtt{ini\_bits}}_{N_{\mathsf{block}}} \parallel \underbrace{\mathtt{exp\_key\_bits}}_{N_{\mathsf{block}}/4 \cdot R} \parallel \underbrace{\mathtt{enc\_bits}}_{N_{\mathsf{block}} \cdot (R/2-1)} .
\]

For the EM variant, the middle component `exp_key_bits` has length 0.

### 7.3 Deriving Constraints for the Key Expansion

The algorithm uBlockith.KeyExpCstrnts derives the constraint values required for the QuickSilver proof for the uBlock circuit corresponding to the key expansion routine. In addition, it simultaneously computes the degree-1 VOLE commitments to all round keys.

The algorithm starts by parsing the initial round key \(\langle\bar{\boldsymbol{k}}[0]\rangle = (\langle\boldsymbol{k}_0^{(0)}\rangle, \langle\boldsymbol{k}_1^{(0)}\rangle, \langle\boldsymbol{k}_2^{(0)}\rangle, \langle\boldsymbol{k}_3^{(0)}\rangle)\) from the first 256 bits of the committed witness \(\langle\boldsymbol{w}\rangle\). Then, for each round \(i\), it computes two temporary committed words \((\langle\boldsymbol{t}_0\rangle, \langle\boldsymbol{t}_1\rangle)\) by applying the linear map \(PK(\cdot)\) to \((\langle\boldsymbol{k}_0^{(i)}\rangle, \langle\boldsymbol{k}_1^{(i)}\rangle)\). Using these values, the algorithm derives the non-linear intermediate value \(\langle\boldsymbol{t}_2\rangle^3 \leftarrow \langle\boldsymbol{k}_2^{(i)}\rangle + \mathsf{uBlockith.VOLESubWord}\bigl(\langle\boldsymbol{t}_0\rangle + \mathsf{ConstantToVOLE}(RC_i), 16\bigr)\), as well as the linear update \(\langle\boldsymbol{t}_3\rangle \leftarrow \langle\boldsymbol{k}_3^{(i)}\rangle + \mathsf{uBlockith.VOLE.T}(\langle\boldsymbol{t}_1\rangle)\). The next-round word \(\langle\boldsymbol{k}_0^{(i+1)}\rangle\) is explicitly parsed from the committed witness \(\langle\boldsymbol{w}\rangle\), rather than being carried forward as \(\langle\boldsymbol{t}_2\rangle^3\). This keeps the round-key commitments themselves degree-1. The consistency between the witness-provided value and the key expansion logic is enforced by the degree-3 constraint

\[
\langle\boldsymbol{o}[64i\,..\,64i+63]\rangle^3 \leftarrow \langle\boldsymbol{k}_0^{(i+1)}\rangle + \langle\boldsymbol{t}_2\rangle^3,
\]

where the degree-1 commitment \(\langle\boldsymbol{k}_0^{(i+1)}\rangle\) is naturally lifted to degree 3 before addition. Finally, the next round key commitment is assembled as

\[
\langle\bar{\boldsymbol{k}}[i+1]\rangle = \bigl(\langle\boldsymbol{k}_0^{(i+1)}\rangle, \langle\boldsymbol{t}_3\rangle, \langle\boldsymbol{t}_1\rangle, \langle\boldsymbol{t}_0\rangle\bigr).
\]

As a result, all round-key commitments remain degree-1, while all non-linear relations are isolated into the degree-3 constraint vector \(\langle\boldsymbol{o}\rangle^3\), which is later verified within the QuickSilver proof system.

### 7.4 Deriving Constraints for the Encryption

The algorithm uBlockith.EncCstrnts derives the degree-3 constraint values required by the QuickSilver proof for the uBlock encryption circuit. Given VOLE commitments to the plaintext, ciphertext, witness, and expanded round keys, it first augments the encryption witness with VOLE commitments to the public input and output. It then processes the encryption two rounds at a time. For each even round index \(i\), let \(j = i/2\). The algorithm parses the committed state pair \((\langle\boldsymbol{x}_0\rangle, \langle\boldsymbol{x}_1\rangle)\) from the \(j\)-th stored state and loads the corresponding round key from \(\langle\bar{\boldsymbol{k}}[i]\rangle\).

<!-- PDF page 66 -->

**Algorithm** \(\mathsf{uBlockith.ExtendWitness}(\boldsymbol{k}, \boldsymbol{in}; \mathsf{param})\)

**Input:** \(\boldsymbol{k} \in \{0,1\}^{N_{\mathsf{block}}}\), \(\boldsymbol{in} \in \{0,1\}^{N_{\mathsf{block}}}\) \
**Output:** \(\boldsymbol{w} \in \{0,1\}^{\ell}\): extended witness \
1: // Initialize empty extended witness array, eventually of length \(\ell\) \
2: **new** \(\boldsymbol{w} \in \{0,1\}^{\le\ell}\) \
3: // Store round keys as array of \(N_{\mathsf{block}}\)-bit words \
4: **new** \(\bar{\boldsymbol{k}} \in [\{0,1\}^{N_{\mathsf{block}}}; R+1]\) \
5: \(\bar{\boldsymbol{k}} \leftarrow \mathsf{uBlock.KeyExpansion}(\boldsymbol{k}, \{RC_i\}_{i\in[R]}, PK(\cdot), \mathsf{param})\) \
6: **if** \(\mathsf{EM} = \mathsf{false}\) **then** // extract key schedule witness components \
7: &emsp;\(\boldsymbol{w} \leftarrow \boldsymbol{w} \| \bar{\boldsymbol{k}}[0]\) // Saving the initial \(N_{\mathsf{block}}\)-bit key word \
8: &emsp;**for** \(i \in [1\,..\,R]\) **do** \
9: &emsp;&emsp;\(\boldsymbol{w} \leftarrow \boldsymbol{w} \| \bar{\boldsymbol{k}}[i][0\,..\,N_{\mathsf{block}}/4 - 1]\) // Saving the first \(N_{\mathsf{block}}/4\) bits of each expanded key word \
10: &emsp;**end for** \
11: **else** \
12: &emsp;\(\boldsymbol{w} \leftarrow \boldsymbol{w} \| \boldsymbol{in}\) // For EM, \(\boldsymbol{in}\) is secret \
13: **end if** \
14: // Encryption routine and saving witness bits \
15: **new** \(\boldsymbol{x}_0 \in \{0,1\}^{N_{\mathsf{block}}/2}\), **new** \(\boldsymbol{x}_1 \in \{0,1\}^{N_{\mathsf{block}}/2}\) \
16: \(\boldsymbol{x}_0 \leftarrow \boldsymbol{in}[0\,..\,N_{\mathsf{block}}/2 - 1]\), \(\boldsymbol{x}_1 \leftarrow \boldsymbol{in}[N_{\mathsf{block}}/2\,..\,N_{\mathsf{block}} - 1]\) \
17: **for** \(i \in [0\,..\,R-1]\) **do** \
18: &emsp;Parse \(\bar{\boldsymbol{k}}[i] = (\boldsymbol{k}_0, \boldsymbol{k}_1)\) with \(\boldsymbol{k}_0, \boldsymbol{k}_1 \in \{0,1\}^{N_{\mathsf{block}}/2}\) \
19: &emsp;\(\boldsymbol{x}_0 \leftarrow \mathsf{SubQWord}(\boldsymbol{x}_0 \oplus \boldsymbol{k}_0)\) // defined in Equation (15) \
20: &emsp;\(\boldsymbol{x}_1 \leftarrow \mathsf{SubQWord}(\boldsymbol{x}_1 \oplus \boldsymbol{k}_1)\) \
21: &emsp;\(\boldsymbol{x}_1 \leftarrow \boldsymbol{x}_1 \oplus \boldsymbol{x}_0\) \
22: &emsp;\(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \oplus (\boldsymbol{x}_1 (\lll 4)_{32})\) // 32-bit word-wise cyclic left shifts \
23: &emsp;\(\boldsymbol{x}_1 \leftarrow \boldsymbol{x}_1 \oplus (\boldsymbol{x}_0 (\lll 8)_{32})\) \
24: &emsp;\(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \oplus (\boldsymbol{x}_1 (\lll 8)_{32})\) \
25: &emsp;\(\boldsymbol{x}_1 \leftarrow \boldsymbol{x}_1 \oplus (\boldsymbol{x}_0 (\lll 20)_{32})\) \
26: &emsp;\(\boldsymbol{x}_0 \leftarrow \boldsymbol{x}_0 \oplus \boldsymbol{x}_1\) \
27: &emsp;\(\boldsymbol{x}_0 \leftarrow PL(\boldsymbol{x}_0)\) // defined in Table 7 \
28: &emsp;\(\boldsymbol{x}_1 \leftarrow PR(\boldsymbol{x}_1)\) // defined in Table 7 \
29: &emsp;**if** \(i \mod 2 = 1 \wedge i < R - 1\) **then** \
30: &emsp;&emsp;\(\boldsymbol{w} \leftarrow \boldsymbol{w} \| \boldsymbol{x}_0 \| \boldsymbol{x}_1\) // Saving one \(N_{\mathsf{block}}\)-bit state pair every two rounds \
31: &emsp;**end if** \
32: **end for** \
33: **return** \(\boldsymbol{w} \in \{0,1\}^{\ell}\)

**Algorithm** \(\mathsf{uBlockith.KeyExpCstrnts}(\langle\boldsymbol{w}\rangle; \mathsf{param})\)

**Input:** Commitments to the witness \(\langle\boldsymbol{w}\rangle\) where \(\boldsymbol{w} \in \{0,1\}^{\ell_{\mathsf{ke}}}\) \
**Output:** \(\langle\bar{\boldsymbol{k}}\rangle\), where \(\bar{\boldsymbol{k}} \in (\{0,1\}^{64}, \{0,1\}^{64}, \{0,1\}^{64}, \{0,1\}^{64})^{R+1}\); \(\langle\boldsymbol{o}\rangle^3_{\lambda_{\mathbb{F}}}\) for the constraint vector \(\boldsymbol{o} \in \mathbb{F}^{4S_{\mathsf{ke}}}\) \
1: **new** \(\langle\boldsymbol{t}_0\rangle, \langle\boldsymbol{t}_1\rangle, \langle\boldsymbol{t}_2\rangle^3, \langle\boldsymbol{t}_3\rangle\) // temporary commitments to keys \
2: parse \(\langle\bar{\boldsymbol{k}}[0]\rangle = (\langle\boldsymbol{k}_0^{(0)}\rangle, \langle\boldsymbol{k}_1^{(0)}\rangle, \langle\boldsymbol{k}_2^{(0)}\rangle, \langle\boldsymbol{k}_3^{(0)}\rangle)\) from \(\langle\boldsymbol{w}[0\,..\,255]\rangle\) \
3: **for** \(i \in [0\,..\,R-1]\) **do** \
4: &emsp;\((\langle\boldsymbol{t}_0\rangle, \langle\boldsymbol{t}_1\rangle) \leftarrow PK(\langle\boldsymbol{k}_0^{(i)}\rangle, \langle\boldsymbol{k}_1^{(i)}\rangle)\) // \(PK(\cdot)\) is defined in Equation (16) and can be naturally extended to VOLE commitments \
5: &emsp;\(\langle\boldsymbol{t}_2\rangle^3 \leftarrow \langle\boldsymbol{k}_2^{(i)}\rangle + \mathsf{uBlockith.VOLESubWord}\bigl(\langle\boldsymbol{t}_0\rangle + \mathsf{ConstantToVOLE}(RC_i), 16\bigr)\) \
6: &emsp;\(\langle\boldsymbol{t}_3\rangle \leftarrow \langle\boldsymbol{k}_3^{(i)}\rangle + \mathsf{uBlockith.VOLE.T}(\langle\boldsymbol{t}_1\rangle)\) \
7: &emsp;parse \(\langle\boldsymbol{k}_0^{(i+1)}\rangle \leftarrow \langle\boldsymbol{w}[64 \cdot i + 256\,..\,64 \cdot i + 319]\rangle\) \
8: &emsp;\(\langle\boldsymbol{o}[64 \cdot i\,..\,64 \cdot i + 63]\rangle^3 \leftarrow \langle\boldsymbol{k}_0^{(i+1)}\rangle + \langle\boldsymbol{t}_2\rangle^3\) // lift \(\langle\boldsymbol{k}_0^{(i+1)}\rangle\) to degree 3 \
9: &emsp;\(\langle\bar{\boldsymbol{k}}[i+1]\rangle \leftarrow (\langle\boldsymbol{k}_0^{(i+1)}\rangle, \langle\boldsymbol{t}_3\rangle, \langle\boldsymbol{t}_1\rangle, \langle\boldsymbol{t}_0\rangle)\) \
10: **end for** \
11: **return** \((\langle\bar{\boldsymbol{k}}\rangle, \langle\boldsymbol{o}\rangle^3)\)

<!-- PDF page 67 -->

From this state, the algorithm evaluates the forward round computation on VOLE commitments: it applies uBlockith.VOLESubWord to the key-added state, followed by the prescribed linear operations, rotations, and permutations, and then adds \(\langle\bar{\boldsymbol{k}}[i+1]\rangle\) to obtain \(\langle\boldsymbol{y}_0\rangle^3, \langle\boldsymbol{y}_1\rangle^3\), which represent the forward-derived inputs to the S-boxes of round \(i+1\). To enforce consistency, the algorithm also derives a backward representation \(\langle\boldsymbol{z}_0\rangle^3, \langle\boldsymbol{z}_1\rangle^3\) from the next committed state by inverting the linear layer and applying uBlockith.VOLEInvSubWord. In the final iteration, this next state is reconstructed from the ciphertext after removing the last round key.

Finally, the algorithm appends \(\langle\boldsymbol{y}_0\rangle^3 + \langle\boldsymbol{z}_0\rangle^3\) and \(\langle\boldsymbol{y}_1\rangle^3 + \langle\boldsymbol{z}_1\rangle^3\) to the constraint vector \(\langle\boldsymbol{o}\rangle^3\). Hence, \(\langle\boldsymbol{o}\rangle^3\) collects all bit-level constraints ensuring that the committed intermediate states, expanded keys, and public input/output together describe a valid execution of the uBlock encryption routine. The VOLE tags associated with these commitments are elements of the proof field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\).

### 7.5 Constraints for the OWF

This section describes the remaining steps needed to prove that \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\) is consistent with the witness \(\boldsymbol{w}\) under the uBlock-based one-way function. We have three algorithms:

1. uBlockith.OWFConstraints that combines both the key expansion and encryption constraints;
2. the signer-side procedure uBlockith.OWFProve; and
3. the verifier-side procedure uBlockith.OWFVerify.

uBlockith.OWFConstraints. This is the main algorithm that combines all sub-constraints from the key-schedule and encryption routines. Concretely:

1. It parses the public key \(\mathsf{pk}\) as \((\mathsf{pk}_1, \mathsf{pk}_2)\), where both components are \(N_{\mathsf{block}}\)-bit strings, and allocates a new \(\langle\boldsymbol{z}\rangle^3\) for the accumulated VOLE commitments of bit-level constraints.
2. It appends the secret-witness keyspace-reduction constraint \(\langle w[0]\rangle \cdot \langle w[1]\rangle = 0\), viewed as a degree-3 constraint. In the EM variant, these are the first two bits of the secret input block. In the non-EM variant, they are the first two bits of the secret uBlock key.
3. If \(\mathsf{EM} = \mathtt{true}\), then \(\mathsf{pk}_1\) is interpreted as the public uBlock key. It runs the key expansion algorithm uBlock.KeyExpansion on \(\mathsf{pk}_1\) and obtains public round keys, which are converted to VOLE commitments by ConstantToVOLE. In this case, the first \(N_{\mathsf{block}}\) bits of the witness are the secret uBlock input block, and the OWF relation is \(\mathsf{pk}_2 = E_{\mathsf{pk}_1}(\boldsymbol{in}) \oplus \boldsymbol{in}\). Therefore, the committed encryption input is \(\langle\boldsymbol{in}\rangle = \langle\boldsymbol{w}[0\,..\,N_{\mathsf{block}} - 1]\rangle\), while the committed block-cipher output is \(\langle\boldsymbol{out}\rangle = \langle\boldsymbol{w}[0\,..\,N_{\mathsf{block}} - 1]\rangle + \mathsf{ConstantToVOLE}(\mathsf{pk}_2)\).
4. If \(\mathsf{EM} = \mathtt{false}\), then \(\mathsf{pk}_1\) and \(\mathsf{pk}_2\) are respectively the public uBlock input and output blocks. The algorithm obtains \(\langle\boldsymbol{in}\rangle\) and \(\langle\boldsymbol{out}\rangle\) by applying ConstantToVOLE to \(\mathsf{pk}_1\) and \(\mathsf{pk}_2\). It also calls \(\mathsf{uBlockith.KeyExpCstrnts}(\langle\boldsymbol{w}[0\,..\,\ell_{\mathsf{ke}} - 1]\rangle; \mathsf{param})\) to obtain the round-key commitments \(\langle\bar{\boldsymbol{k}}\rangle\) and the key-schedule constraint vector \(\langle\tilde{\boldsymbol{z}}\rangle^3\). These constraints are appended to the main constraint vector \(\langle\boldsymbol{z}\rangle^3\).
5. Next, it extracts the encryption part of the witness and calls uBlockith.EncCstrnts to produce the encryption constraints. In the non-EM variant, this slice starts after the key-expansion witness. In the EM variant, since \(\ell_{\mathsf{ke}} = 0\), this slice contains the secret initial block as part of the encryption witness layout. The resulting constraints are appended to \(\langle\boldsymbol{z}\rangle^3\).
6. Finally, the algorithm returns \(\langle\boldsymbol{z}\rangle^3\).

uBlockith.OWFProve. The uBlockith.OWFProve algorithm describes the signer's procedure. It first converts each witness bit \(w_i\) into a VOLE commitment using the corresponding row of \(\boldsymbol{V}\) as the tag. It also parses \(\boldsymbol{u}\) and the last \(2\lambda_{\mathbb{F}}\) rows of \(\boldsymbol{V}\) to obtain mask elements \(u_0^*, u_1^*\) and \(v_0^*, v_1^*\) in the proof field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Then it invokes \(\mathsf{uBlockith.OWFConstraints}(\langle\boldsymbol{w}\rangle, \mathsf{pk})\), which returns a degree-3 polynomial vector \(\langle\boldsymbol{z}\rangle^3\). The prover parses the coefficient vectors as \((\boldsymbol{a}_0, \boldsymbol{a}_1, \boldsymbol{a}_2) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C)^3\) and computes the QuickSilver responses by hashing them with the corresponding mask terms via ZKHash.

uBlockith.OWFVerify. The uBlockith.OWFVerify algorithm describes the corresponding verifier procedure. It reconstructs the verifier-side VOLE values from \(\boldsymbol{d}\), \(\boldsymbol{Q}\), and the challenge \(\Delta \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). It then recomputes the constraints using \(\mathsf{uBlockith.OWFConstraints}(\langle\boldsymbol{w}\rangle, \mathsf{pk})\) and obtains the evaluated constraint vector \(\boldsymbol{b} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C\). Finally, it computes \(\tilde{q} = \mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{b} \| q^*)\) and returns \(\tilde{q} + \tilde{a}_1\Delta + \tilde{a}_2\Delta^2\), which should equal the prover's \(\tilde{a}_0\) for a valid proof.

<!-- PDF page 68 -->

**Algorithm** \(\mathsf{uBlockith.EncCstrnts}(\langle\boldsymbol{in}\rangle, \langle\boldsymbol{out}\rangle, \langle\bar{\boldsymbol{k}}\rangle, \langle\boldsymbol{w}\rangle; \mathsf{param})\)

**Input:** Commitments to uBlock plaintext \(\boldsymbol{in} \in \{0,1\}^{N_{\mathsf{block}}}\), uBlock ciphertext \(\boldsymbol{out} \in \{0,1\}^{N_{\mathsf{block}}}\), witness \(\boldsymbol{w} \in \{0,1\}^{\ell_{\mathsf{enc}}}\), and expanded keys \(\bar{\boldsymbol{k}} \in (\{0,1\}^{N_{\mathsf{block}}})^{R+1}\) \
**Output:** \(\langle\boldsymbol{o}\rangle^3\): constraint vector \(\boldsymbol{o} \in \mathbb{F}_2^{C_{\mathsf{enc}}}\) \
1: **new** \(\langle\boldsymbol{o}\rangle^3\) \
2: **new** \(\langle\boldsymbol{x}_0\rangle, \langle\boldsymbol{x}_1\rangle \in (\langle\mathbb{F}_2\rangle)^{N_{\mathsf{block}}/2}\) // State of the encryption routine \
3: **new** \(\langle\boldsymbol{y}_0\rangle^3, \langle\boldsymbol{y}_1\rangle^3 \in (\langle\mathbb{F}_2\rangle)^{N_{\mathsf{block}}/2}\) // Forward-derived input side of S-boxes \
4: **new** \(\langle\boldsymbol{z}_0\rangle^3, \langle\boldsymbol{z}_1\rangle^3 \in (\langle\mathbb{F}_2\rangle)^{N_{\mathsf{block}}/2}\) // Backward-derived input side of S-boxes \
5: **new** \(\langle\boldsymbol{k}_0\rangle, \langle\boldsymbol{k}_1\rangle \in (\langle\mathbb{F}_2\rangle)^{N_{\mathsf{block}}/2}\) // Expanded key halves \
6: \(\langle\boldsymbol{w}\rangle^\star \leftarrow \langle\boldsymbol{in}\rangle \| \langle\boldsymbol{w}\rangle \| \langle\boldsymbol{out}\rangle\) \
7: **for** \(i \in [0\,..\,R-2]\) with \(i \mod 2 = 0\) **do** \
8: &emsp;\(j \leftarrow i/2\) \
9: &emsp;\((\langle\boldsymbol{x}_0\rangle, \langle\boldsymbol{x}_1\rangle) \leftarrow (\langle\boldsymbol{w}^\star[jN_{\mathsf{block}}\,..\,jN_{\mathsf{block}} + N_{\mathsf{block}}/2 - 1]\rangle, \langle\boldsymbol{w}^\star[jN_{\mathsf{block}} + N_{\mathsf{block}}/2\,..\,(j+1)N_{\mathsf{block}} - 1]\rangle)\) \
10: &emsp;\((\langle\boldsymbol{k}_0\rangle, \langle\boldsymbol{k}_1\rangle) \leftarrow \langle\bar{\boldsymbol{k}}[i]\rangle\) \
11: &emsp;\(\langle\boldsymbol{x}_0\rangle^3 \leftarrow \mathsf{uBlockith.VOLESubWord}(\langle\boldsymbol{x}_0\rangle + \langle\boldsymbol{k}_0\rangle, 32)\) \
12: &emsp;\(\langle\boldsymbol{x}_1\rangle^3 \leftarrow \mathsf{uBlockith.VOLESubWord}(\langle\boldsymbol{x}_1\rangle + \langle\boldsymbol{k}_1\rangle, 32)\) \
13: &emsp;\(\langle\boldsymbol{x}_1\rangle^3 \leftarrow \langle\boldsymbol{x}_1\rangle^3 + \langle\boldsymbol{x}_0\rangle^3\) \
14: &emsp;\(\langle\boldsymbol{x}_0\rangle^3 \leftarrow \langle\boldsymbol{x}_0\rangle^3 + (\langle\boldsymbol{x}_1\rangle^3 \lll 4)_{32}\) \
15: &emsp;\(\langle\boldsymbol{x}_1\rangle^3 \leftarrow \langle\boldsymbol{x}_1\rangle^3 + (\langle\boldsymbol{x}_0\rangle^3 \lll 8)_{32}\) \
16: &emsp;\(\langle\boldsymbol{x}_0\rangle^3 \leftarrow \langle\boldsymbol{x}_0\rangle^3 + (\langle\boldsymbol{x}_1\rangle^3 \lll 8)_{32}\) \
17: &emsp;\(\langle\boldsymbol{x}_1\rangle^3 \leftarrow \langle\boldsymbol{x}_1\rangle^3 + (\langle\boldsymbol{x}_0\rangle^3 \lll 20)_{32}\) \
18: &emsp;\(\langle\boldsymbol{x}_0\rangle^3 \leftarrow \langle\boldsymbol{x}_0\rangle^3 + \langle\boldsymbol{x}_1\rangle^3\) \
19: &emsp;\(\langle\boldsymbol{x}_0\rangle^3 \leftarrow PL(\langle\boldsymbol{x}_0\rangle^3)\) // \(PL(\cdot)\) is defined in Table 7, which can be naturally extended to VOLE commitments for bits \
20: &emsp;\(\langle\boldsymbol{x}_1\rangle^3 \leftarrow PR(\langle\boldsymbol{x}_1\rangle^3)\) // \(PR(\cdot)\) is defined in Table 7, which can be naturally extended to VOLE commitments for bits \
21: &emsp;\((\langle\boldsymbol{k}_0\rangle, \langle\boldsymbol{k}_1\rangle) \leftarrow \langle\bar{\boldsymbol{k}}[i+1]\rangle\) \
22: &emsp;\(\langle\boldsymbol{y}_0\rangle^3 \leftarrow \langle\boldsymbol{x}_0\rangle^3 + \langle\boldsymbol{k}_0\rangle\) // compute the \(i+1\)-th round first inputs of S-boxes \
23: &emsp;\(\langle\boldsymbol{y}_1\rangle^3 \leftarrow \langle\boldsymbol{x}_1\rangle^3 + \langle\boldsymbol{k}_1\rangle\) // compute the \(i+1\)-th round second inputs of S-boxes \
24: &emsp;**if** \(i = R-2\) **then** \
25: &emsp;&emsp;\((\langle\boldsymbol{k}_0\rangle, \langle\boldsymbol{k}_1\rangle) \leftarrow \langle\bar{\boldsymbol{k}}[i+2]\rangle\) \
26: &emsp;&emsp;\(\langle\boldsymbol{x}_0\rangle \leftarrow \langle\boldsymbol{w}^\star[(j+1)N_{\mathsf{block}}\,..\,(j+1)N_{\mathsf{block}} + N_{\mathsf{block}}/2 - 1]\rangle + \langle\boldsymbol{k}_0\rangle\) // \(\boldsymbol{out} = \bar{\boldsymbol{k}}[R] \oplus (\boldsymbol{x}_0, \boldsymbol{x}_1)\) \
27: &emsp;&emsp;\(\langle\boldsymbol{x}_1\rangle \leftarrow \langle\boldsymbol{w}^\star[(j+1)N_{\mathsf{block}} + N_{\mathsf{block}}/2\,..\,(j+2)N_{\mathsf{block}} - 1]\rangle + \langle\boldsymbol{k}_1\rangle\) // \(\boldsymbol{out} = \bar{\boldsymbol{k}}[R] \oplus (\boldsymbol{x}_0, \boldsymbol{x}_1)\) \
28: &emsp;**else** \
29: &emsp;&emsp;\((\langle\boldsymbol{x}_0\rangle, \langle\boldsymbol{x}_1\rangle) \leftarrow (\langle\boldsymbol{w}^\star[(j+1)N_{\mathsf{block}}\,..\,(j+1)N_{\mathsf{block}} + N_{\mathsf{block}}/2 - 1]\rangle, \langle\boldsymbol{w}^\star[(j+1)N_{\mathsf{block}} + N_{\mathsf{block}}/2\,..\,(j+2)N_{\mathsf{block}} - 1]\rangle)\) \
30: &emsp;**end if** \
31: &emsp;\(\langle\boldsymbol{x}_1\rangle \leftarrow PR^{-1}(\langle\boldsymbol{x}_1\rangle)\) \
32: &emsp;\(\langle\boldsymbol{x}_0\rangle \leftarrow PL^{-1}(\langle\boldsymbol{x}_0\rangle)\) \
33: &emsp;\(\langle\boldsymbol{x}_0\rangle \leftarrow \langle\boldsymbol{x}_0\rangle + \langle\boldsymbol{x}_1\rangle\) \
34: &emsp;\(\langle\boldsymbol{x}_1\rangle \leftarrow \langle\boldsymbol{x}_1\rangle + (\langle\boldsymbol{x}_0\rangle \lll 20)_{32}\) \
35: &emsp;\(\langle\boldsymbol{x}_0\rangle \leftarrow \langle\boldsymbol{x}_0\rangle + (\langle\boldsymbol{x}_1\rangle \lll 8)_{32}\) \
36: &emsp;\(\langle\boldsymbol{x}_1\rangle \leftarrow \langle\boldsymbol{x}_1\rangle + (\langle\boldsymbol{x}_0\rangle \lll 8)_{32}\) \
37: &emsp;\(\langle\boldsymbol{x}_0\rangle \leftarrow \langle\boldsymbol{x}_0\rangle + (\langle\boldsymbol{x}_1\rangle \lll 4)_{32}\) \
38: &emsp;\(\langle\boldsymbol{x}_1\rangle \leftarrow \langle\boldsymbol{x}_1\rangle + \langle\boldsymbol{x}_0\rangle\) \
39: &emsp;\(\langle\boldsymbol{z}_0\rangle^3 \leftarrow \mathsf{uBlockith.VOLEInvSubWord}(\langle\boldsymbol{x}_0\rangle, 32)\) \
40: &emsp;\(\langle\boldsymbol{z}_1\rangle^3 \leftarrow \mathsf{uBlockith.VOLEInvSubWord}(\langle\boldsymbol{x}_1\rangle, 32)\) \
41: &emsp;\(\langle\boldsymbol{o}\rangle^3 \leftarrow \langle\boldsymbol{o}\rangle^3 \| \langle\boldsymbol{y}_0\rangle^3 + \langle\boldsymbol{z}_0\rangle^3 \| \langle\boldsymbol{y}_1\rangle^3 + \langle\boldsymbol{z}_1\rangle^3\) \
42: **end for** \
43: **return** \(\langle\boldsymbol{o}\rangle^3\)

<!-- PDF page 69 -->

**Algorithm** \(\mathsf{uBlockith.OWFConstraints}(\langle\boldsymbol{w}\rangle, \mathsf{pk}; \mathsf{param})\)

**Input:** Committed witness \(\langle\boldsymbol{w}\rangle\) for \(\boldsymbol{w} \in \mathbb{F}_2^{\ell}\) \
**Output:** Committed constraints \(\langle\boldsymbol{z}\rangle^3\), for \(\boldsymbol{z} \in \mathbb{F}_2^{C}\) \
1: Parse \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2) \in \{0,1\}^{N_{\mathsf{block}}} \times \{0,1\}^{N_{\mathsf{block}}}\) \
2: // Allocate space for constraint commitments \
3: **new** \(\langle\boldsymbol{z}\rangle^3, \boldsymbol{z} \in \mathbb{F}_2^{\le C}\) \
4: \(\langle\boldsymbol{z}\rangle^3 \leftarrow \langle\boldsymbol{z}\rangle^3 \parallel \langle w[0]\rangle \cdot \langle w[1]\rangle\) // secret-witness keyspace reduction \
5: // Define committed input and output blocks for the OWF relation \
6: **if** \(\mathsf{EM} = \mathsf{true}\) **then** \
7: &emsp;\(\bar{\boldsymbol{k}} \leftarrow \mathsf{uBlock.KeyExpansion}(\mathsf{pk}_1, \{RC_i\}_{i\in[R]}, PK(\cdot), \mathsf{param})\) \
8: &emsp;\(\langle\bar{\boldsymbol{k}}\rangle \leftarrow \mathsf{ConstantToVOLE}(\bar{\boldsymbol{k}})\) \
9: &emsp;\(\langle\boldsymbol{in}\rangle \leftarrow \langle\boldsymbol{w}[0\,..\,N_{\mathsf{block}} - 1]\rangle\) \
10: &emsp;\(\langle\boldsymbol{out}\rangle \leftarrow \langle\boldsymbol{w}[0\,..\,N_{\mathsf{block}} - 1]\rangle + \mathsf{ConstantToVOLE}(\mathsf{pk}_2)\) \
11: **else** \
12: &emsp;\(\langle\boldsymbol{in}\rangle \leftarrow \mathsf{ConstantToVOLE}(\mathsf{pk}_1)\) \
13: &emsp;\(\langle\boldsymbol{out}\rangle \leftarrow \mathsf{ConstantToVOLE}(\mathsf{pk}_2)\) \
14: &emsp;\((\langle\bar{\boldsymbol{k}}\rangle, \langle\tilde{\boldsymbol{z}}\rangle^3) \leftarrow \mathsf{uBlockith.KeyExpCstrnts}(\langle\boldsymbol{w}[0\,..\,\ell_{\mathsf{ke}} - 1]\rangle; \mathsf{param})\) \
15: &emsp;\(\langle\boldsymbol{z}\rangle^3 \leftarrow \langle\boldsymbol{z}\rangle^3 \parallel \langle\tilde{\boldsymbol{z}}\rangle^3\) \
16: **end if** \
17: \(\langle\tilde{\boldsymbol{w}}\rangle \leftarrow \langle\boldsymbol{w}[\ell_{\mathsf{ke}}\,..\,\ell_{\mathsf{ke}} + \ell_{\mathsf{enc}} - 1]\rangle\) \
18: \(\langle\tilde{\boldsymbol{z}}\rangle^3 \leftarrow \mathsf{uBlockith.EncCstrnts}(\langle\boldsymbol{in}\rangle, \langle\boldsymbol{out}\rangle, \langle\bar{\boldsymbol{k}}\rangle, \langle\tilde{\boldsymbol{w}}\rangle; \mathsf{param})\) \
19: \(\langle\boldsymbol{z}\rangle^3 \leftarrow \langle\boldsymbol{z}\rangle^3 \parallel \langle\tilde{\boldsymbol{z}}\rangle^3\) \
20: **return** \(\langle\boldsymbol{z}\rangle^3\)

**Algorithm** \(\mathsf{uBlockith.OWFProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param})\)

**Input:** \(\boldsymbol{w} \in \{0,1\}^{\ell}\), \(\boldsymbol{u} \in \{0,1\}^{2\lambda_{\mathbb{F}}}\), \(\boldsymbol{V} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}})\times\lambda_{\mathbb{F}}}\) \
**Output:** \(\tilde{a}_0, \tilde{a}_1, \tilde{a}_2 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
1: **for** \(i \in [0\,..\,\ell - 1]\) **do** \
2: &emsp;Let \(\langle w_i\rangle \leftarrow (w_i, \mathsf{ToField}(\boldsymbol{V}\vert_i; \lambda_{\mathbb{F}}))\) \
3: **end for** \
4: // Embed VOLE masks \
5: **for** \(i \in [0\,..\,2\lambda_{\mathbb{F}} - 1]\) **do** \
6: &emsp;\(\boldsymbol{v}[i] \leftarrow \mathsf{ToField}(\boldsymbol{V}\vert_{\ell+i}; \lambda_{\mathbb{F}})\) \
7: **end for** \
8: **for** \(j \in [0\,..\,1]\) **do** \
9: &emsp;\(u_j^* \leftarrow \mathsf{ToField}(\boldsymbol{u}[j\lambda_{\mathbb{F}}\,..\,(j+1)\lambda_{\mathbb{F}} - 1]; \lambda_{\mathbb{F}})\) \
10: &emsp;// \(\alpha_{\lambda_{\mathbb{F}}} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), basis element over \(\mathbb{F}_2\) \
11: &emsp;\(v_j^* \leftarrow \sum_{i\in[0\,..\,\lambda_{\mathbb{F}}-1]} \boldsymbol{v}[i + \lambda_{\mathbb{F}} j] \cdot \alpha_{\lambda_{\mathbb{F}}}^i\) \
12: **end for** \
13: // Compute the constraints \
14: // (poly \(a_0 + a_1 X + a_2 X^2 + zX^3;\ z = 0\)) \
15: \(\langle\boldsymbol{z}\rangle^3 \leftarrow \mathsf{uBlockith.OWFConstraints}(\langle\boldsymbol{w}\rangle, \mathsf{pk})\) \
16: Parse \(\langle\boldsymbol{z}\rangle^3\) as \((\boldsymbol{a}_0, \boldsymbol{a}_1, \boldsymbol{a}_2) \in (\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C)^3\) \
17: \(\tilde{a}_0 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_0 \| u_0^*))\) \
18: \(\tilde{a}_1 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_1 \| u_1^* + v_0^*))\) \
19: \(\tilde{a}_2 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_2 \| v_1^*))\) \
20: **return** \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2)\)

<!-- PDF page 70 -->

**Algorithm** \(\mathsf{uBlockith.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}, \mathsf{pk}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \tilde{a}_2; \mathsf{param}, \mathsf{param}_{\mathsf{OWF}})\)

**Input:** \(\boldsymbol{d} \in \{0,1\}^{\ell}\), \(\boldsymbol{Q} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}})\times\lambda_{\mathbb{F}}}\) \
**Output:** \(\tilde{a}_0 \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) \
1: \(\Delta \leftarrow \mathsf{ToField}(\mathsf{chall}_3; \lambda_{\mathbb{F}})\) \
2: **for** \(i \in [0\,..\,\ell - 1]\) **do** \
3: &emsp;Let \(\langle w_i\rangle \leftarrow \mathsf{ToField}(\boldsymbol{Q}\vert_i; \lambda_{\mathbb{F}}) + d_i \cdot \Delta\) \
4: **end for** \
5: // Embed VOLE masks \
6: **for** \(i \in [0\,..\,2\lambda_{\mathbb{F}} - 1]\) **do** \
7: &emsp;\(\boldsymbol{q}[i] \leftarrow \mathsf{ToField}(\boldsymbol{Q}\vert_{\ell+i}; \lambda_{\mathbb{F}})\) \
8: **end for** \
9: **for** \(j \in [0\,..\,1]\) **do** \
10: &emsp;// \(\alpha_{\lambda_{\mathbb{F}}} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), basis element over \(\mathbb{F}_2\) \
11: &emsp;\(q_j^* \leftarrow \sum_{i\in[0\,..\,\lambda_{\mathbb{F}}-1]} \boldsymbol{q}[i + \lambda_{\mathbb{F}} j] \cdot \alpha_{\lambda_{\mathbb{F}}}^i\) \
12: **end for** \
13: \(q^* \leftarrow q_0^* + \Delta \cdot q_1^*\) \
14: // Compute the evaluated constraints \
15: \(\langle\boldsymbol{z}\rangle^3 \leftarrow \mathsf{uBlockith.OWFConstraints}(\langle\boldsymbol{w}\rangle, \mathsf{pk})\) \
16: Parse \(\langle\boldsymbol{z}\rangle^3\) as \(\boldsymbol{b} \in \mathbb{F}_{2^{\lambda_{\mathbb{F}}}}^C\) \
17: \(\tilde{q} \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{b} \| q^*))\) \
18: // Reproduce prover's \(\tilde{a}_0\) \
19: **return** \(\tilde{q} + \tilde{a}_1 \cdot \Delta + \tilde{a}_2 \cdot \Delta^2\)

### 7.6 Construction of uBlockith

Based on the building blocks and functions described above, this section gives the formal construction of the uBlockith and uBlockith-EM signature schemes.

#### 7.6.1 Key Generation

The uBlockith.KeyGen algorithm describes the key generation procedure for the uBlock-based schemes. On input the public parameters \(\mathsf{param}\), the algorithm first samples a secret vector \(\boldsymbol{k} \in \{0,1\}^{N_{\mathsf{block}}}\) uniformly at random, subject to the condition that the first two bits do not simultaneously satisfy \(k[0] \wedge k[1] = 1\). It then samples an independent vector \(\boldsymbol{x} \in \{0,1\}^{N_{\mathsf{block}}}\) uniformly at random. The roles of these two strings depend on whether the encryption mode flag EM is `true`.

If \(\mathsf{EM} = \mathtt{true}\), the algorithm computes \(\boldsymbol{y} \leftarrow \mathsf{uBlock}_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\), sets the secret key to \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\), and defines the public key as \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\). In this case, \(\boldsymbol{k}\) is the secret input block, while \(\boldsymbol{x}\) is the public uBlock key. Otherwise, when \(\mathsf{EM} = \mathsf{false}\), the algorithm computes \(\boldsymbol{y} \leftarrow \mathsf{uBlock}_{\boldsymbol{k}}(\boldsymbol{x})\), sets \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\), and outputs \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\). In this case, \(\boldsymbol{k}\) is the secret uBlock key, while \(\boldsymbol{x}\) is the public input block. Finally, the algorithm returns the pair \((\mathsf{sk}, \mathsf{pk})\).

#### 7.6.2 Signing

Compared with SM4th, the signing procedures of uBlockith follow exactly the same high-level structure, including message binding and IV derivation, VOLE commitment and consistency checking, OWF proof generation, and the final grinding-based opening step. Therefore, we only highlight the differences below.

The first difference lies in the extension degree and the resulting VOLE length. In uBlockith, the extension degree is \(d = 3\) rather than \(d = 2\), and accordingly the signer invokes

\[
(\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow \mathsf{VOLECommit}(r, \mathsf{iv}, \ell + 3\lambda_{\mathbb{F}} + B; \mathsf{param}),
\]

instead of using length \(\ell + 2\lambda_{\mathbb{F}} + B\). Equivalently, the corresponding parameter \(\hat{\ell}\) is instantiated as \(\hat{\ell} = \ell + 3\lambda_{\mathbb{F}} + B\) for uBlockith.

The second difference is in the witness extension procedure. In place of SM4th.ExtendWitness, the signer uses the uBlock-specific extension algorithm uBlockith.ExtendWitness.

<!-- PDF page 71 -->

**Algorithm** \(\mathsf{uBlockith.KeyGen}(\mathsf{param})\)

**Input:** Public parameters \(\mathsf{param}\) \
**Output:** Secret key \(\mathsf{sk} \in (\{0,1\}^{N_{\mathsf{block}}}, \{0,1\}^{N_{\mathsf{block}}})\) and public key \(\mathsf{pk} \in (\{0,1\}^{N_{\mathsf{block}}}, \{0,1\}^{N_{\mathsf{block}}})\)

1: **repeat** \
2: &emsp; \(\boldsymbol{k} \leftarrow \{0,1\}^{N_{\mathsf{block}}}\) \
3: **until** \(\boldsymbol{k}[0] \wedge \boldsymbol{k}[1] = 0\) \
4: \(\boldsymbol{x} \leftarrow \{0,1\}^{N_{\mathsf{block}}}\) \
5: **if** \(\mathsf{EM} = \mathsf{true}\) **then** \
6: &emsp; \(\boldsymbol{y} \leftarrow \mathsf{uBlock}_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\) \
7: &emsp; \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\) // public uBlock key, secret input block \
8: &emsp; \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\) // public key block, OWF output \
9: **else** \
10: &emsp; \(\boldsymbol{y} \leftarrow \mathsf{uBlock}_{\boldsymbol{k}}(\boldsymbol{x})\) \
11: &emsp; \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\) // public input block, secret uBlock key \
12: &emsp; \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\) // public input block, OWF output \
13: **end if** \
14: **return** \((\mathsf{sk}, \mathsf{pk})\)

**Algorithm** \(\mathsf{uBlockith.Sign}(\mathsf{msg}, \mathsf{sk}, \mathsf{pk}; \mathsf{param})\)

**Input:** Message \(\mathsf{msg}\), secret key \(\mathsf{sk} = (\mathsf{sk}_1, \mathsf{sk}_2)\), public key \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\), public parameters \(\mathsf{param}\) \
**Output:** Signature \(\sigma\)

1: \(\mathsf{ctr} \leftarrow 0\) // 32-bit int \
2: \(\rho \leftarrow \{0,1\}^{\xi}\) // Signature randomness \
3: \(\mu \leftarrow \mathsf{H}_2^0(\mathsf{pk} \parallel \mathsf{msg}; 2\lambda)\) \
4: \((r, \mathsf{iv}^{\mathsf{pre}}) \leftarrow \mathsf{H}_3(\mathsf{sk}_2 \parallel \mu \parallel \rho; N_{\mathsf{block}} + \lambda_{\mathsf{iv}})\) \
5: \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\) \
6: \((\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow \mathsf{VOLECommit}(r, \mathsf{iv}, \ell + 3\lambda_{\mathbb{F}} + B; \mathsf{param})\) // \(d = 3\) for uBlockith \
7: \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda_{\mathbb{F}} + 64)\) \
8: // VOLE consistency check \
9: \(\tilde{\boldsymbol{u}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}) \in \{0,1\}^{\lambda_{\mathbb{F}}+B}\) \
10: \(\tilde{\boldsymbol{V}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V}) \in \{0,1\}^{(\lambda_{\mathbb{F}}+B)\times\lambda_{\mathbb{F}}}\) \
11: **if** \(\mathsf{EM} = \mathsf{true}\) **then** \
12: &emsp; \(\boldsymbol{w} \leftarrow \mathsf{uBlockith.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param}) \in \{0,1\}^{\ell}\) \
13: **else** \
14: &emsp; \(\boldsymbol{w} \leftarrow \mathsf{uBlockith.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param}) \in \{0,1\}^{\ell}\) \
15: **end if** \
16: \(\boldsymbol{d} \leftarrow \boldsymbol{w} \oplus \boldsymbol{u}_{[0,\ell)}\) // Mask extended witness \
17: \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}} \parallel \boldsymbol{d}; 3\lambda_{\mathbb{F}} + 64)\) \
18: // QuickSilver proof \
19: \(\boldsymbol{u} \leftarrow \boldsymbol{u}_{[\ell,\ell+2\lambda_{\mathbb{F}})}\) // keep the two mask blocks \
20: \(\boldsymbol{V} \leftarrow \boldsymbol{V}_{[0,\ell+2\lambda_{\mathbb{F}})} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}})\times\lambda_{\mathbb{F}}}\) // drop the last \(\lambda_{\mathbb{F}} + B\) rows \
21: \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2) \leftarrow \mathsf{uBlockith.OWFProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param})\) \
22: **repeat** \
23: &emsp; \(\mathsf{chall}_3 \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \tilde{a}_2 \parallel \mathsf{ctr}; \lambda_{\mathbb{F}})\) \
24: &emsp; **if** \(\mathsf{chall}_3[\lambda_{\mathbb{F}} - w_{\mathsf{grind}}, \lambda_{\mathbb{F}}) \neq 0^{w_{\mathsf{grind}}}\) **then** \
25: &emsp;&emsp; \(\mathsf{ctr} \leftarrow \mathsf{ctr} + 1\) \
26: &emsp;&emsp; **continue** \
27: &emsp; **end if** \
28: &emsp; \(I \leftarrow \mathsf{DecodeChall}(\mathsf{chall}_3[0, \lambda_{\mathbb{F}} - w_{\mathsf{grind}}); \mathsf{param})\) \
29: &emsp; \(\mathsf{decom}_I \leftarrow \mathsf{BAVC.Open}(\mathsf{decom}, I; \mathsf{param})\) \
30: **until** \(\mathsf{decom}_I \neq \bot\) \
31: **return** \(\sigma \leftarrow (\{\boldsymbol{c}_i\}_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \tilde{a}_2, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr})\)

<!-- PDF page 72 -->

The third difference appears in the OWF proof phase. Since the uBlock-based OWF requires two transmitted proof components rather than one, the signer truncates the VOLE correlations to \(\boldsymbol{u} \leftarrow \boldsymbol{u}_{[\ell,\ell+2\lambda_{\mathbb{F}})}\) and \(\boldsymbol{V} \leftarrow \boldsymbol{V}_{[0,\ell+2\lambda_{\mathbb{F}})} \in \{0,1\}^{(\ell+2\lambda_{\mathbb{F}})\times\lambda_{\mathbb{F}}}\), and computes \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2) \leftarrow \mathsf{uBlockith.OWFProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param})\). Accordingly, the third Fiat–Shamir challenge is derived as \(\mathsf{chall}_3 \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \tilde{a}_2 \parallel \mathsf{ctr}; \lambda_{\mathbb{F}})\), and the resulting signature becomes \(\sigma \leftarrow \big(\{\boldsymbol{c}_i\}_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \tilde{a}_2, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr}\big)\).

#### 7.6.3 Verifying

The verification algorithm of uBlockith differs from that of SM4th in a fully analogous way. First, the verifier reconstructs the VOLE transcript under the parameter choice \(\hat{\ell} = \ell + 3\lambda_{\mathbb{F}} + B\). Second, after reconstructing \(\boldsymbol{Q}\), the verifier invokes the uBlock-specific OWF verification algorithm

\[
\tilde{a}_0 \leftarrow \mathsf{uBlockith.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}_{[0,\ell+2\lambda_{\mathbb{F}})}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \tilde{a}_2, \mathsf{pk}; \mathsf{param}),
\]

which now takes both transmitted proof components \(\tilde{a}_1\) and \(\tilde{a}_2\) as input. Finally, it recomputes

\[
\mathsf{chall}_3' \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \tilde{a}_2 \parallel \mathsf{ctr}; \lambda_{\mathbb{F}}),
\]

and accepts if and only if \(\mathsf{chall}_3' = \mathsf{chall}_3\).

**Algorithm** \(\mathsf{uBlockith.Verify}(\mathsf{msg}, \mathsf{pk}, \sigma; \mathsf{param})\)

**Input:** Message \(\mathsf{msg}\), public key \(\mathsf{pk}\), signature \(\sigma\), public parameters \(\mathsf{param}\) \
**Output:** true or false

1: Parse \(\sigma = \big(\{\boldsymbol{c}_i\}_{i\in[1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \tilde{a}_2, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr}\big)\) \
2: \(\mu \leftarrow \mathsf{H}_2^0(\mathsf{pk} \parallel \mathsf{msg}; 2\lambda)\) \
3: \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\) \
4: **if** \(\mathsf{chall}_3[\lambda_{\mathbb{F}} - w_{\mathsf{grind}}, \lambda_{\mathbb{F}}) \neq 0^{w_{\mathsf{grind}}}\) **then** \
5: &emsp; **return** false \
6: **end if** \
7: // Reconstruct VOLEs and check commitment \
8: \((\mathsf{com}, \boldsymbol{Q}) \leftarrow \mathsf{VOLEReconstruct}(\mathsf{decom}_I, \mathsf{chall}_3[0, \lambda_{\mathbb{F}} - w_{\mathsf{grind}}), \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}; \mathsf{param})\) \
9: **if** \(\mathsf{VOLEReconstruct}\) returned \(\bot\) **then** \
10: &emsp; **return** false \
11: **end if** \
12: \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda_{\mathbb{F}} + 64)\) \
13: // Apply the VOLE correction values and check consistency \
14: \(\tilde{\boldsymbol{Q}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{Q}) \in \{0,1\}^{(\lambda_{\mathbb{F}}+B)\times\lambda_{\mathbb{F}}}\) \
15: Parse \(\mathsf{chall}_3 = (\delta_0, \ldots, \delta_{\lambda_{\mathbb{F}}-1}) \in \{0,1\}^{\lambda_{\mathbb{F}}}\) \
16: \(\tilde{\boldsymbol{V}}' \leftarrow \tilde{\boldsymbol{Q}} \oplus [\delta_0 \cdot \tilde{\boldsymbol{u}} \ \cdots \ \delta_{\lambda_{\mathbb{F}}-1} \cdot \tilde{\boldsymbol{u}}]\) \
17: \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}}' \parallel \boldsymbol{d}; 3\lambda_{\mathbb{F}} + 64)\) \
18: // Compute \(\tilde{a}_0\) \
19: \(\tilde{a}_0 \leftarrow \mathsf{uBlockith.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}_{[0,\ell+2\lambda_{\mathbb{F}})}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \tilde{a}_2, \mathsf{pk}; \mathsf{param})\) \
20: Compute \(\mathsf{chall}_3' \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \tilde{a}_2 \parallel \mathsf{ctr}; \lambda_{\mathbb{F}})\) \
21: **return** true if \(\mathsf{chall}_3 = \mathsf{chall}_3'\) else false

In summary, relative to SM4th, the uBlockith variant differs only in the concrete OWF instantiation and the resulting parameter adjustments: the extension degree becomes \(d = 3\), the VOLE length is increased from \(\ell + 2\lambda_{\mathbb{F}} + B\) to \(\ell + 3\lambda_{\mathbb{F}} + B\), the proof stage uses \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2)\) instead of \((\tilde{a}_0, \tilde{a}_1)\), and the signature correspondingly contains an additional transmitted component \(\tilde{a}_2\). All remaining steps are identical.

## 8 Algorithm Description: the Vistrutith Signature Scheme

We present the construction of Vistrutith in this section.

<!-- PDF page 73 -->

### 8.1 Zero-Knowledge Building Blocks for Vistrutith

This section presents several VOLEitH-based ZKP building blocks for Vistrutah operations. For Vistrutith, we have \(\lambda = \lambda_{\mathbb{F}} = N_{\mathsf{block}} = 512\), so we use \(\lambda\) to represent all of them for ease of notation.

**ByteCombine.** The Vistrutith.ByteCombine function combines a vector of committed 8 bits into one committed field element belonging to \(\mathbb{F}_{2^{\lambda}}\), which is Vistrutah-compatible similar to SM4-compatible as in Definition 3.

**Algorithm** \(\mathsf{Vistrutith.ByteCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle; \lambda)\)

**Input:** Commitment \(\langle x_i\rangle\) where \(x_i \in \mathbb{F}_2\), for \(i \in [0 \,..\, 7]\); the security parameter \(\lambda\) \
**Output:** Commitment \(\langle x\rangle_{\lambda}\) to \(x \in \mathbb{F}_{2^{\lambda}}\), containing an embedded \(\mathbb{F}_{2^8}\) element

1: let \(\beta_8 \in \mathbb{F}_{2^{\lambda}}\) // Vistrutah-compatible basis element of \(\mathbb{F}_{2^8}\) within \(\mathbb{F}_{2^{\lambda}}\) \
2: **return** \(\langle x\rangle_{\lambda} = \sum_{i=0}^{7} \langle x_i\rangle_2 \cdot \beta_8^i\)

Let the map \(\phi : \mathrm{GF}(2^8) \to \mathbb{F}_2[\beta_8]\) defined by \(\phi\left(\sum_{i=0}^{7} b_i x^i\right) = \sum_{i=0}^{7} b_i \beta_8^i\). Similar to Lemma 5, for any \(a, b, c \in \mathbb{F}_2[\beta_8]\) and \(A = \phi^{-1}(a), B = \phi^{-1}(b), C = \phi^{-1}(c) \in \mathrm{GF}(2^8)\), we have

\[
a \cdot_{\lambda} b = c \quad \Longleftrightarrow \quad A \cdot_8 B = C,
\]

where \(\cdot_8\) and \(\cdot_{\lambda}\) denote multiplications in \(\mathrm{GF}(2^8)\) modulo \(m(t)\) as in Equation (20) and \(\mathbb{F}_{2^{\lambda}}\). Hence, to prove \(A \cdot_8 B = C\) (similar to the form of patched inversion), it suffices to prove \(a \cdot_{\lambda} b = c\) using the QuickSilver proof given the VOLE commitments \(\langle a\rangle_{\lambda}\), \(\langle b\rangle_{\lambda}\) and \(\langle c\rangle_{\lambda}\). Table 11 gives the Vistrutah-compatible generator \(\beta_8\) in the similar form with Table 10.

**SquareBits.** The function Vistrutith.SquareBits takes a vector of committed bits as inputs, and computes the vector of committed squared bits under the Vistrutah irreducible polynomial. It uses the 2-linearity property of \(\mathbb{F}_{2^8}\).

**Algorithm** \(\mathsf{Vistrutah.SquareBits}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) \
**Output:** Committed squared bits \(\langle y_i\rangle\) for \(i \in [0 \,..\, 7]\)

1: \(\langle y_0\rangle \leftarrow \langle x_0\rangle + \langle x_4\rangle + \langle x_6\rangle\) \
2: \(\langle y_1\rangle \leftarrow \langle x_4\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
3: \(\langle y_2\rangle \leftarrow \langle x_1\rangle + \langle x_5\rangle\) \
4: \(\langle y_3\rangle \leftarrow \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
5: \(\langle y_4\rangle \leftarrow \langle x_2\rangle + \langle x_4\rangle + \langle x_7\rangle\) \
6: \(\langle y_5\rangle \leftarrow \langle x_5\rangle + \langle x_6\rangle\) \
7: \(\langle y_6\rangle \leftarrow \langle x_3\rangle + \langle x_5\rangle\) \
8: \(\langle y_7\rangle \leftarrow \langle x_6\rangle + \langle x_7\rangle\) \
9: **return** \(\langle y_0\rangle, \ldots, \langle y_7\rangle\)

**SquareAndCombine.** The Vistrutith.SquareAndCombine function takes a vector of committed bits as inputs, runs Vistrutith.SquareBits, and runs Vistrutith.ByteCombine to transform these bits into a field element over \(\mathbb{F}_{2^{\lambda}}\). This is similar to SquareAndCombine but with different irreducible polynomials defined in Equation (20) and finite fields \(\mathbb{F}_{2^{\lambda}}\).

**StateToBytes.** The function Vistrutith.StateToBytes converts a committed state represented as an array of 128 committed bits into an array of 16 committed bytes. More precisely, the input \(\langle \boldsymbol{s}\rangle\) is partitioned into 16 consecutive blocks of 8 committed bits. For each \(i \in [0 \,..\, 16)\), the chunk \(\langle \boldsymbol{s}[8i]\rangle, \ldots, \langle \boldsymbol{s}[8i+7]\rangle\) is combined into one committed byte by applying ByteCombine. The resulting committed bytes are appended in order to form the output array \(\langle \boldsymbol{out}\rangle\). Hence, Vistrutith.StateToBytes maps a committed 128-bit state to a committed 16-byte array.

<!-- PDF page 74 -->

**Table 11:** Vistrutah-Compatible Generator \(\beta_8\) for Vistrutith.ByteCombine when \(\lambda = 512\)

| Hexadecimal (LSB) | Polynomial Form in \(\mathbb{F}_{2^{\lambda}}\) |
| --- | --- |
| `48 ab f0 fb db 90 0a d1 86 e2 84 b7 31`<br>`8a 91 c6 02 e6 ad 2a 69 70 be fe 70 d1`<br>`92 ee 0a d8 66 50 6f a1 f0 f5 80 10 f5`<br>`98 1f d7 06 e4 0a 54 b1 40 cb 76 c7 0f`<br>`21 42 e0 3b d9 bb 1c ec f4 98 37 e3` | \(z^{511} + z^{510} + z^{509} + z^{505} + z^{504} + z^{501} + z^{500} + z^{498}\)<br>\(z^{497} + z^{496} + z^{495} + z^{492} + z^{491} + z^{487} + z^{486} + z^{485}\)<br>\(z^{484} + z^{482} + z^{479} + z^{478} + z^{477} + z^{475} + z^{474} + z^{468}\)<br>\(z^{467} + z^{466} + z^{463} + z^{461} + z^{460} + z^{459} + z^{457} + z^{456}\)<br>\(z^{455} + z^{454} + z^{452} + z^{451} + z^{448} + z^{445} + z^{444} + z^{443}\)<br>\(z^{441} + z^{440} + z^{439} + z^{438} + z^{437} + z^{430} + z^{425} + z^{421}\)<br>\(z^{416} + z^{411} + z^{410} + z^{409} + z^{408} + z^{407} + z^{406} + z^{402}\)<br>\(z^{401} + z^{400} + z^{398} + z^{397} + z^{396} + z^{394} + z^{393} + z^{391}\)<br>\(z^{390} + z^{387} + z^{385} + z^{384} + z^{382} + z^{375} + z^{373} + z^{372}\)<br>\(z^{368} + z^{366} + z^{364} + z^{362} + z^{355} + z^{353} + z^{351} + z^{350}\)<br>\(z^{349} + z^{346} + z^{338} + z^{337} + z^{335} + z^{334} + z^{332} + z^{330}\)<br>\(z^{329} + z^{328} + z^{324} + z^{323} + z^{322} + z^{321} + z^{320} + z^{319}\)<br>\(z^{316} + z^{315} + z^{311} + z^{310} + z^{309} + z^{308} + z^{306} + z^{304}\)<br>\(z^{300} + z^{295} + z^{287} + z^{286} + z^{285} + z^{284} + z^{282} + z^{280}\)<br>\(z^{279} + z^{278} + z^{277} + z^{276} + z^{271} + z^{269} + z^{264} + z^{262}\)<br>\(z^{261} + z^{259} + z^{258} + z^{257} + z^{256} + z^{254} + z^{252} + z^{246}\)<br>\(z^{245} + z^{242} + z^{241} + z^{239} + z^{238} + z^{236} + z^{235} + z^{227}\)<br>\(z^{225} + z^{223} + z^{222} + z^{221} + z^{219} + z^{218} + z^{217} + z^{215}\)<br>\(z^{212} + z^{209} + z^{207} + z^{206} + z^{204} + z^{200} + z^{198} + z^{197}\)<br>\(z^{196} + z^{191} + z^{190} + z^{189} + z^{188} + z^{187} + z^{186} + z^{185}\)<br>\(z^{183} + z^{181} + z^{180} + z^{179} + z^{178} + z^{177} + z^{174} + z^{173}\)<br>\(z^{172} + z^{166} + z^{165} + z^{163} + z^{160} + z^{157} + z^{155} + z^{153}\)<br>\(z^{151} + z^{149} + z^{147} + z^{146} + z^{144} + z^{143} + z^{142} + z^{141}\)<br>\(z^{138} + z^{137} + z^{129} + z^{127} + z^{126} + z^{122} + z^{121} + z^{119}\)<br>\(z^{116} + z^{112} + z^{111} + z^{107} + z^{105} + z^{101} + z^{100} + z^{96}\)<br>\(z^{95} + z^{93} + z^{92} + z^{90} + z^{89} + z^{88} + z^{87} + z^{82}\)<br>\(z^{79} + z^{78} + z^{77} + z^{73} + z^{71} + z^{66} + z^{65} + z^{63}\)<br>\(z^{62} + z^{60} + z^{56} + z^{51} + z^{49} + z^{47} + z^{44} + z^{39}\)<br>\(z^{38} + z^{36} + z^{35} + z^{33} + z^{32} + z^{31} + z^{30} + z^{29}\)<br>\(z^{28} + z^{27} + z^{25} + z^{24} + z^{23} + z^{22} + z^{21} + z^{20}\)<br>\(z^{15} + z^{13} + z^{11} + z^{9} + z^{8} + z^{6} + z^{3}\) |

**Algorithm** \(\mathsf{Vistrutah.SquareAndCombine}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) \
**Output:** Committed squared field element \(\langle y\rangle_{\lambda} \in \mathbb{F}_{2^{\lambda}}\)

1: \(\langle y_0\rangle, \ldots, \langle y_7\rangle \leftarrow \mathsf{Vistrutith.SquareBits}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\) \
2: **return** \(\mathsf{Vistrutith.ByteCombine}(\langle y_0\rangle, \ldots, \langle y_7\rangle)\)

**Algorithm** \(\mathsf{Vistrutith.StateToBytes}(\langle \boldsymbol{s}\rangle)\)

**Input:** \(\langle \boldsymbol{s}\rangle\), a state array of 128 committed bits \
**Output:** \(\langle \boldsymbol{out}\rangle_{\lambda}\), an array of 16 committed bytes

1: **new** \(\langle \boldsymbol{out}\rangle_{\lambda} \in \mathbb{F}_{2^{\lambda}}^{16}\) \
2: **for** \(i \in [0 \,..\, 16)\) **do** \
3: &emsp; \(\langle bt\rangle \leftarrow \mathsf{Vistrutith.ByteCombine}(\langle \boldsymbol{s}[8i]\rangle, \ldots, \langle \boldsymbol{s}[8i+7]\rangle)\) \
4: &emsp; \(\langle \boldsymbol{out}\rangle \leftarrow \langle \boldsymbol{out} \parallel bt\rangle\) \
5: **end for** \
6: **return** \(\langle \boldsymbol{out}\rangle\)

<!-- PDF page 75 -->

**InvNorm.** For a finite field extension \(\mathbb{F}_{q^m}/\mathbb{F}_q\), the field norm is the map

\[
N_{\mathbb{F}_{q^m}/\mathbb{F}_q}(u) = u^{1+q+q^2+\cdots+q^{m-1}}.
\]

Its output always lies in the base field \(\mathbb{F}_q\).

The function Vistrutith.InvNorm extracts a 4-bit representation of the norm of the inverse of an 8-bit field element. More precisely, the input \(\boldsymbol{x} \in \{0,1\}^8\) is first interpreted as an element \(x\) of \(\mathbb{F}_{2^8}\) via \(\mathsf{ToField}(\boldsymbol{x}, 8)\), where \(\mathbb{F}_{2^8}\) is viewed as a degree-2 extension of the subfield \(\mathbb{F}_{2^4}\). If \(x = 0\), then Vistrutith.InvNorm returns \((0,0,0,0)\). Otherwise, it computes the norm of \(x^{-1}\), *i.e.*, \(x^{-17}\), from \(\mathbb{F}_{2^8}\) down to \(\mathbb{F}_{2^4}\). Recall that for an element \(u \in \mathbb{F}_{2^8}\), the field norm from \(\mathbb{F}_{2^8}\) to \(\mathbb{F}_{2^4}\) is defined by

\[
N_{\mathbb{F}_{2^8}/\mathbb{F}_{2^4}}(u) = u^{1+2^4} = u^{17}.
\]

Hence, for any nonzero \(x \in \mathbb{F}_{2^8}\),

\[
N_{\mathbb{F}_{2^8}/\mathbb{F}_{2^4}}(x^{-1}) = (x^{-1})^{17} = x^{-17}.
\]

Since the norm always lies in the subfield \(\mathbb{F}_{2^4}\), \(x^{-17}\) can be represented using only four bits.

To obtain these four bits, we fix a basis \(b = (1, \beta, \beta^2, \beta^3)\) of \(\mathbb{F}_{2^4}\), where \(\beta = \alpha^6 + \alpha^4\) and \(\alpha\) is the basis element of \(\mathbb{F}_{2^8}\). The role of this basis is to provide a coordinate system for elements of the subfield \(\mathbb{F}_{2^4}\). That is, every element of \(\mathbb{F}_{2^4}\) can be written uniquely as

\[
y_0 \cdot 1 + y_1 \cdot \beta + y_2 \cdot \beta^2 + y_3 \cdot \beta^3, \qquad y_i \in \mathbb{F}_2.
\]

Thus, if \(\boldsymbol{y} = (y_0, y_1, y_2, y_3) = \mathsf{Vistrutith.InvNorm}(\boldsymbol{x})\), then \(\boldsymbol{y}\) should be understood as the coordinate vector of \(N_{\mathbb{F}_{2^8}/\mathbb{F}_{2^4}}(x^{-1})\) with respect to the basis \(b\).

Concretely, after computing the bit decomposition \(\boldsymbol{y}' = \mathsf{ToBits}(1/x^{17})\), the algorithm outputs

\[
\boldsymbol{y} = (\boldsymbol{y}'[0], \boldsymbol{y}'[6], \boldsymbol{y}'[7], \boldsymbol{y}'[2]).
\]

These four selected bits are exactly the coordinates of the norm value with respect to the chosen basis \(b\). In this way, one can compute \(x^{-17} \in \mathbb{F}_{2^4} \subseteq \mathbb{F}_{2^8}\).

**Algorithm** \(\mathsf{Vistrutith.InvNorm}(\boldsymbol{x})\)

**Input:** \(\boldsymbol{x} \in \{0,1\}^8\) \
**Output:** \(\boldsymbol{y} \in \{0,1\}^4\)

1: \(x \leftarrow \mathsf{ToField}(\boldsymbol{x}, 8)\) \
2: **if** \(x = 0\) **then** \
3: &emsp; **return** \((0,0,0,0)\) \
4: **end if** \
5: \(\boldsymbol{y}' \leftarrow \mathsf{ToBits}(1/x^{17})\) \
6: \(\boldsymbol{y} \leftarrow (\boldsymbol{y}'[0], \boldsymbol{y}'[6], \boldsymbol{y}'[7], \boldsymbol{y}'[2])\) \
7: **return** \(\boldsymbol{y}\)

**InvNormCombine.** The function Vistrutith.InvNormCombine lifts a 4-bit VOLE commitment representing an element of the subfield \(\mathbb{F}_{2^4}\) to a commitment in \(\mathbb{F}_{2^{\lambda}}\). Let \(\beta_8 \in \mathbb{F}_{2^{\lambda}}\) be the generator used in Vistrutith.ByteCombine, and define \(\beta_4 = \beta_8^6 + \beta_8^4\). Then \((1, \beta_4, \beta_4^2, \beta_4^3)\) forms a basis of the embedded copy of \(\mathbb{F}_{2^4}\) inside \(\mathbb{F}_{2^{\lambda}}\). Recall that this commitment is Vistrutah-compatible. When the input is the output of Vistrutith.InvNorm, the resulting commitment corresponds to the element \(x^{-17}\) embedded in \(\mathbb{F}_{2^{\lambda}}\).

**InvNormToConjugates.** Let \(x \in \mathbb{F}_{2^m}\). The Frobenius map over \(\mathbb{F}_2\) is the field automorphism \(x \mapsto x^2\). The *Frobenius conjugates* of \(x\) are the elements obtained by repeated applications of this map, namely \(x, x^2, x^{2^2}, \ldots, x^{2^{m-1}}\). In particular, for \(x \in \mathbb{F}_{2^4}\), its conjugates are \(x, x^2, x^4, x^8\), and for \(x \in \mathbb{F}_{2^8}\), its conjugates are \(x, x^2, x^4, x^8, x^{16}, x^{32}, x^{64}, x^{128}\).

<!-- PDF page 76 -->

**Algorithm** \(\mathsf{Vistrutith.InvNormCombine}(\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle)\)

**Input:** \(\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle\), where \(x_i \in \mathbb{F}_2\) \
**Output:** \(\langle y\rangle_{\lambda}\), where \(y \in \mathbb{F}_{2^{\lambda}}\)

1: Let \(\beta_8 \in \mathbb{F}_{2^{\lambda}}\) be the generator used in Vistrutith.ByteCombine \
2: Let \(\beta_4 \leftarrow \beta_8^6 + \beta_8^4\) \
3: **return** \(\langle y\rangle_{\lambda} \leftarrow \sum_{i=0}^{3} \langle x_i\rangle_2 \cdot \beta_4^i\)

The function Vistrutith.InvNormToConjugates lifts a 4-bit VOLE commitment, representing an element of the subfield \(\mathbb{F}_{2^4}\), to \(\mathbb{F}_{2^{\lambda}}\) and computes all of its Frobenius conjugates. The input \(\langle \boldsymbol{x}\rangle = (\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle)\) is interpreted as the coordinate vector of an element \(y = x_0 + x_1\beta_4 + x_2\beta_4^2 + x_3\beta_4^3 \in \mathbb{F}_{2^4}\), where \(\beta_4 = \beta_8^6 + \beta_8^4\) and \(\beta_8 \in \mathbb{F}_{2^{\lambda}}\) is the generator used in Vistrutith.ByteCombine. Note that \(y\) is exactly \(\mathsf{Vistrutith.InvNormCombine}(\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle)\).

Beyond \(y\), the function returns the whole four conjugates \(y_0 = y, y_1 = y^2, y_2 = y^4, y_3 = y^8\), all embedded in \(\mathbb{F}_{2^{\lambda}}\). This follows from the fact that in characteristic 2, the Frobenius map \(u \mapsto u^2\) acts coefficient-wise on the basis expansion, so repeated squaring transforms the basis elements as

\[
1, \ \beta_4, \ \beta_4^2, \ \beta_4^3 \quad \mapsto \quad 1, \ \beta_4^{2^j}, \ \beta_4^{2^{j+1}}, \ \beta_4^{3\cdot 2^j}.
\]

**Algorithm** \(\mathsf{Vistrutith.InvNormToConjugates}(\langle \boldsymbol{x}\rangle)\)

**Input:** \(\langle \boldsymbol{x}\rangle = (\langle x_0\rangle, \langle x_1\rangle, \langle x_2\rangle, \langle x_3\rangle)\), where \(x_i \in \mathbb{F}_2\) \
**Output:** \((\langle y_0\rangle_{\lambda}, \langle y_1\rangle_{\lambda}, \langle y_2\rangle_{\lambda}, \langle y_3\rangle_{\lambda})\), where \(y_j \in \mathbb{F}_{2^{\lambda}}\)

1: Let \(\beta_8 \in \mathbb{F}_{2^{\lambda}}\) be the generator used in Vistrutith.ByteCombine \
2: Let \(\beta_4 \leftarrow \beta_8^6 + \beta_8^4\) \
3: **for** \(j \in [0 \,..\, 4)\) **do** \
4: &emsp; \(\langle y_j\rangle_{\lambda} \leftarrow \sum_{i=0}^{3} \langle x_i\rangle \cdot \beta_4^{i\cdot 2^j}\) \
5: **end for** \
6: **return** \((\langle y_0\rangle_{\lambda}, \langle y_1\rangle_{\lambda}, \langle y_2\rangle_{\lambda}, \langle y_3\rangle_{\lambda})\)

**StateToConjugates.** The function Vistrutith.StateToConjugates computes the Frobenius conjugates of every byte in a committed 128-bit state. The input \(\langle \boldsymbol{s}\rangle\) is viewed as 16 consecutive committed bytes, each represented by 8 committed bits. For the \(i\)-th byte, the algorithm first extracts \(\langle \boldsymbol{x}_0\rangle = (\langle \boldsymbol{s}[8i]\rangle, \ldots, \langle \boldsymbol{s}[8i+7]\rangle)\), which is interpreted as an element \(x_i \in \mathbb{F}_{2^8}\).

It then computes the sequence

\[
x_i, \ x_i^2, \ x_i^4, \ x_i^8, \ x_i^{16}, \ x_i^{32}, \ x_i^{64}, \ x_i^{128}
\]

by repeated squaring in \(\mathbb{F}_{2^8}\). At each stage, the current 8-bit representation is lifted to a VOLE commitment in \(\mathbb{F}_{2^{\lambda}}\) using Vistrutith.ByteCombine. Thus, for each byte index \(i\), the output consists of the 8 commitments \(\langle y_{i,0}\rangle_{\lambda}, \langle y_{i,1}\rangle_{\lambda}, \ldots, \langle y_{i,7}\rangle_{\lambda}\), where \(y_{i,j} = x_i^{2^j}\).

**SBoxAffine.** The function Vistrutith.SBoxAffine applies the affine component of the AES S-box to a collection of committed byte values. Its input is not given as raw bytes, but as a collection of Frobenius conjugates. More precisely, for each position \(i \in [0..n)\), the input contains a tuple

\[
\langle \boldsymbol{x}_i\rangle_{\lambda}^2 = (\langle x_{i,0}\rangle_{\lambda}^2, \ldots, \langle x_{i,7}\rangle_{\lambda}^2),
\]

where \(x_{i,j} = x_{i,0}^{2^j}\). Thus, each input byte is represented by the full conjugate family

\[
x_{i,0}, \ x_{i,0}^2, \ x_{i,0}^{2^2}, \ \ldots, \ x_{i,0}^{2^7}.
\]

Note that each \(x_{i,j} \in \mathbb{F}_{2^{\lambda}}\), which embeddes a field element belonging to \(\mathbb{F}_{2^8}\).

<!-- PDF page 77 -->

**Algorithm** \(\mathsf{Vistrutith.StateToConjugates}(\langle \boldsymbol{s}\rangle)\)

**Input:** \(\langle \boldsymbol{s}\rangle\), an array of 128 VOLE commitments to the bits of a state \
**Output:** \(\langle y_{i,j}\rangle_{\lambda}\) for \(i \in [0 \,..\, 16)\) and \(j \in [0 \,..\, 8)\)

1: **for** \(i \in [0 \,..\, 16)\) **do** \
2: &emsp; \(\langle \boldsymbol{x}_0\rangle \leftarrow (\langle \boldsymbol{s}[8i]\rangle, \ldots, \langle \boldsymbol{s}[8i+7]\rangle)\) \
3: &emsp; **for** \(j \in [0 \,..\, 7)\) **do** \
4: &emsp;&emsp; \(\langle y_{i,j}\rangle_{\lambda} \leftarrow \mathsf{Vistrutith.ByteCombine}(\langle \boldsymbol{x}_j\rangle)\) \
5: &emsp;&emsp; **if** \(j < 7\) **then** \
6: &emsp;&emsp;&emsp; \(\langle \boldsymbol{x}_{j+1}\rangle \leftarrow \mathsf{Vistrutith.SquareBits}(\langle \boldsymbol{x}_j\rangle)\) \
7: &emsp;&emsp; **end if** \
8: &emsp; **end for** \
9: **end for** \
10: **return** \((\langle y_{0,0}\rangle_{\lambda}, \ldots, \langle y_{15,7}\rangle_{\lambda})\)

The reason for using such a conjugate representation is that the affine part of the AES S-box is a byte-wise affine transformation over \(\mathbb{F}_2\). Equivalently, when the byte is viewed as an element \(z\) of \(\mathbb{F}_{2^8}\), every \(\mathbb{F}_2\)-linear map on \(\mathbb{F}_{2^8}\) can be written as a *linearized polynomial* of the form

\[
L(z) = \sum_{k=0}^{7} \chi_k \cdot z^{2^k},
\]

where \(\chi_k \in \mathbb{F}_{2^k}\). Hence, every the S-box affine map can be written as

\[
A_{\mathsf{aff}}(z) = \chi_8 + \sum_{k=0}^{7} \chi_k \cdot z^{2^k}. \tag{26}
\]

According to Equation (19), one can compute \((\chi_0, \ldots, \chi_8)\) via solving a Moore-matrix linear system such that

\[
(\chi_0, \ldots, \chi_7) = (\mathtt{05}, \mathtt{09}, \mathtt{f9}, \mathtt{25}, \mathtt{f4}, \mathtt{01}, \mathtt{b5}, \mathtt{8f}).
\]

When the input element is \(z^2\), due to the 2-linearity, we have

\[
A_{\mathsf{aff}}(z^2) = \left(A_{\mathsf{aff}}(z)\right)^2 = \chi_8^2 + \sum_{k=0}^{7} \chi_k^2 \cdot z^{2^{k+1}}.
\]

Here, \((\chi_0^2, \ldots, \chi_8^2)\) can be computed as

\[
(\chi_0^2, \ldots, \chi_7^2) = (\mathtt{11}, \mathtt{41}, \mathtt{07}, \mathtt{7d}, \mathtt{56}, \mathtt{01}, \mathtt{fc}, \mathtt{c2}).
\]

When \(z\) is embedded into an element of \(\mathbb{F}_{2^{\lambda}}\) via the Vistrutah-compatible transformation, Equation (26) stills holds but \((\chi_0, \ldots, \chi_7)\) will be embedded into

\[
(\zeta_0, \ldots, \zeta_7) = (\mathsf{Vistrutith.ByteCombine}(\mathsf{ToBits}(\chi_0)), \ldots, \mathsf{Vistrutith.ByteCombine}(\mathsf{ToBits}(\chi_7))). \tag{27}
\]

Vistrutith.SBoxAffine computes the affine layer by taking a linear combination of the committed conjugates with fixed coefficients \(\zeta_0, \ldots, \zeta_7\), together with a constant term \(\zeta_8\). If the flag \(sq\) is set to false, the ordinary affine map is evaluated. If \(sq\) is set to true, the algorithm instead evaluates the Frobenius square of the affine map. This is achieved by squaring the coefficients and shifting the conjugate index by one, which matches the identity

The purpose of Vistrutith.SBoxAffine is to compute the next S-box-layer values in \(\mathbb{F}_{2^{\lambda}}\) with the Vistrutah-compatability. The ordinary version produces the affine output for each current S-box input (*i.e.*, the output of the patched inversion), while the square version simultaneously provides its square. These outputs are then used as the input and squared input, respectively, for the next stage of the S-box-related constraints.

<!-- PDF page 78 -->

**Algorithm** \(\mathsf{Vistrutith.SBoxAffine}(\langle \boldsymbol{x}\rangle_{\lambda}^2; n, sq)\)

**Input:** \(\langle \boldsymbol{x}\rangle_{\lambda}^2 = (\langle \boldsymbol{x}_0\rangle_{\lambda}^2, \ldots, \langle \boldsymbol{x}_{n-1}\rangle_{\lambda}^2)\), where each \(\langle \boldsymbol{x}_i\rangle_{\lambda}^2 = (\langle x_{i,0}\rangle_{\lambda}^2, \ldots, \langle x_{i,7}\rangle_{\lambda}^2)\) is a tuple of degree-2 commitments to the conjugates of some \(x_{i,0} \in \mathbb{F}_{2^8} \subset \mathbb{F}_{2^{\lambda}}\), namely \(x_{i,j} = x_{i,0}^{2^j}\) for \(j \in [0..8)\); a flag \(sq \in \{\mathsf{false}, \mathsf{true}\}\) \
**Output:** \(\langle \boldsymbol{y}\rangle_{\lambda}^2 = (\langle y_0\rangle_{\lambda}^2, \ldots, \langle y_{n-1}\rangle_{\lambda}^2)\), where each \(y_i \in \mathbb{F}_{2^{\lambda}}\)

1: **if** \(sq = \mathsf{true}\) **then** \
2: &emsp; \(s \leftarrow 2, \quad t \leftarrow 1\) \
3: **else** \
4: &emsp; \(s \leftarrow 1, \quad t \leftarrow 0\) \
5: **end if** \
6: Let \(\zeta_0, \ldots, \zeta_8 \in \mathbb{F}_{2^{\lambda}}\) be the constants defining the affine map in Equation (27) \
7: **for** \(i \in [0..n)\) **do** \
8: &emsp; \(\langle y_i\rangle_{\lambda}^2 \leftarrow \zeta_8^s\) \
9: &emsp; **for** \(k \in [0..8)\) **do** \
10: &emsp;&emsp; \(\langle y_i\rangle_{\lambda}^2 \leftarrow \langle y_i\rangle_{\lambda}^2 + \zeta_k^s \cdot \langle x_{i,(k+t) \bmod 8}\rangle_{\lambda}^2\) // shifting 1 means the square by definition \
11: &emsp; **end for** \
12: **end for** \
13: **return** \(\langle \boldsymbol{y}\rangle_{\lambda}^2\)

**SBoxInvAffine.** The function Vistrutith.SBoxInvAffine applies the inverse affine component of the AES S-box to each committed byte of the state. For each byte index \(i\), the input consists of eight degree-1 commitments \(\langle x_{i,0}\rangle, \ldots, \langle x_{i,7}\rangle\) to the bits of that byte. The output is another tuple of eight committed bits \(\langle y_{i,0}\rangle, \ldots, \langle y_{i,7}\rangle\), corresponding to the inverse affine transformation.

By Equation (21), the inverse affine map is given bitwise by

\[
y_{i,j} = x_{i,(j-1) \bmod 8} \oplus x_{i,(j-3) \bmod 8} \oplus x_{i,(j-6) \bmod 8} \oplus c_j', \qquad 0 \le j < 8,
\]

where \(c_j' = 1\) for \(j \in \{0, 2\}\) and \(c_j' = 0\) otherwise. In the committed setting, the constant bit \(c_j'\) is converted into a VOLE commitment using ConstantToVOLE, and the whole transformation is evaluated bytewise over the state.

**Algorithm** \(\mathsf{Vistrutith.SBoxInvAffine}(\langle \boldsymbol{s}\rangle)\)

**Input:** For each byte \(i \in [0 \,..16)\), commitments \(\langle x_{i,0}\rangle, \ldots, \langle x_{i,7}\rangle\) to bits in \(\mathbb{F}_2\) \
**Output:** For each byte \(i\), commitments \(\langle y_{i,0}\rangle, \ldots, \langle y_{i,7}\rangle\) to bits in \(\mathbb{F}_2\)

1: **for** \(i \in [0 \,..\, 16)\) **do** \
2: &emsp; **for** \(j \in [0 \,..\, 8)\) **do** \
3: &emsp;&emsp; \(c_j \leftarrow 1\) if \(j \in \{0, 2\}\), else 0 \
4: &emsp;&emsp; \(\langle y_{i,j}\rangle \leftarrow \langle x_{i,(j-1) \bmod 8}\rangle + \langle x_{i,(j-3) \bmod 8}\rangle + \langle x_{i,(j-6) \bmod 8}\rangle + \mathsf{ConstantToVOLE}(c_j)\) // defined in Equation (21) \
5: &emsp; **end for** \
6: **end for** \
7: **return** \((\langle y_{0,0}\rangle, \ldots, \langle y_{15,7}\rangle)\)

**MixColumns.** The function Vistrutith.MixColumns applies the MixColumns transformation to a sequence of committed state bytes. Its input is a vector \(\langle \boldsymbol{x}\rangle_{\lambda}^2 = (\langle x_0\rangle_{\lambda}^2, \ldots, \langle x_{15}\rangle_{\lambda}^2)\), where each entry is a degree-2 commitment to an element of \(\mathbb{F}_{2^8}\), embedded in \(\mathbb{F}_{2^{\lambda}}\). The output is another vector of degree-2 commitments \(\langle \boldsymbol{y}\rangle_{\lambda}^2\), obtained by applying the column-wise linear transformation. In the function, the constants `01`, `02`, and `03` are first lifted to \(\mathbb{F}_{2^{\lambda}}\) via Vistrutith.ByteCombine, yielding the field elements \(\nu_1\), \(\nu_2\), and \(\nu_3\).

The flag \(sq\) determines whether the ordinary or squared version of the transformation is applied. If \(sq = \mathsf{false}\), the constants \(\nu_1, \nu_2\),and \(\nu_3\) are used as they are. If \(sq = \mathsf{true}\), they are replaced by their Frobenius squares \(\nu_1^2\), \(\nu_2^2\), and \(\nu_3^2\). This corresponds to applying the squared form of the same linear transformation in characteristic 2.

<!-- PDF page 79 -->

**Algorithm** \(\mathsf{Vistrutith.MixColumns}(\langle \boldsymbol{x}\rangle_{\lambda}^2, sq)\)

**Input:** \(\langle \boldsymbol{x}\rangle_{\lambda}^2 = (\langle x_0\rangle_{\lambda}^2, \ldots, \langle x_{15}\rangle_{\lambda}^2)\), where each \(\langle x_i\rangle_{\lambda}^2\) is a degree-2 commitment to \(x_i \in \mathbb{F}_{2^8} \subseteq \mathbb{F}_{2^{\lambda}}\); a flag \(sq \in \{\mathsf{true}, \mathsf{false}\}\) \
**Output:** \(\langle \boldsymbol{y}\rangle_{\lambda}^2 = (\langle y_0\rangle_{\lambda}^2, \ldots, \langle y_{15}\rangle_{\lambda}^2)\), where each \(\langle y_i\rangle_{\lambda}^2\) is a degree-2 commitment to \(y_i \in \mathbb{F}_{2^8} \subseteq \mathbb{F}_{2^{\lambda}}\)

1: Let \(\nu_1 \leftarrow \mathsf{Vistrutith.ByteCombine}(\mathsf{ToBits}(\mathsf{01}))\) \
2: Let \(\nu_2 \leftarrow \mathsf{Vistrutith.ByteCombine}(\mathsf{ToBits}(\mathsf{02}))\) \
3: Let \(\nu_3 \leftarrow \mathsf{Vistrutith.ByteCombine}(\mathsf{ToBits}(\mathsf{03}))\) \
4: **if** \(sq = 1\) **then** \
5: &emsp; \(\nu_1 \leftarrow \nu_1^2, \quad \nu_2 \leftarrow \nu_2^2, \quad \nu_3 \leftarrow \nu_3^2\) \
6: **end if** \
7: **for** \(c \in [0 \,..\, 4)\) **do** \
8: &emsp; \(i_0 \leftarrow 4c, \quad i_1 \leftarrow 4c+1, \quad i_2 \leftarrow 4c+2, \quad i_3 \leftarrow 4c+3\) \
9: &emsp; \(\langle y_{i_0}\rangle_{\lambda}^2 \leftarrow \nu_2 \cdot \langle x_{i_0}\rangle_{\lambda}^2 + \nu_3 \cdot \langle x_{i_1}\rangle_{\lambda}^2 + \nu_1 \cdot \langle x_{i_2}\rangle_{\lambda}^2 + \nu_1 \cdot \langle x_{i_3}\rangle_{\lambda}^2\) \
10: &emsp; \(\langle y_{i_1}\rangle_{\lambda}^2 \leftarrow \nu_1 \cdot \langle x_{i_0}\rangle_{\lambda}^2 + \nu_2 \cdot \langle x_{i_1}\rangle_{\lambda}^2 + \nu_3 \cdot \langle x_{i_2}\rangle_{\lambda}^2 + \nu_1 \cdot \langle x_{i_3}\rangle_{\lambda}^2\) \
11: &emsp; \(\langle y_{i_2}\rangle_{\lambda}^2 \leftarrow \nu_1 \cdot \langle x_{i_0}\rangle_{\lambda}^2 + \nu_1 \cdot \langle x_{i_1}\rangle_{\lambda}^2 + \nu_2 \cdot \langle x_{i_2}\rangle_{\lambda}^2 + \nu_3 \cdot \langle x_{i_3}\rangle_{\lambda}^2\) \
12: &emsp; \(\langle y_{i_3}\rangle_{\lambda}^2 \leftarrow \nu_3 \cdot \langle x_{i_0}\rangle_{\lambda}^2 + \nu_1 \cdot \langle x_{i_1}\rangle_{\lambda}^2 + \nu_1 \cdot \langle x_{i_2}\rangle_{\lambda}^2 + \nu_2 \cdot \langle x_{i_3}\rangle_{\lambda}^2\) \
13: **end for** \
14: **return** \(\langle \boldsymbol{y}\rangle_{\lambda}^2\)

**BitInvMixColumns.** The function Vistrutith.BitInvMixColumns implements the InvMixColumns transformation directly on committed state bits. The input is a committed 128-bit state \(\langle \boldsymbol{s}\rangle\), viewed as 16 committed bytes arranged into 4 columns. For each column \(c \in [0 \,..\, 4)\), the algorithm first extracts the four byte vectors \(\langle \boldsymbol{a}^{(0)}\rangle, \ldots, \langle \boldsymbol{a}^{(3)}\rangle\), each consisting of 8 committed bits.

For each such byte \(\langle \boldsymbol{a}^{(r)}\rangle\), the InvMixColumns step requires multiplication by the AES-field constants `09`, `0b`, `0d`, and `0e`. These multiplications are represented by fixed \(\mathbb{F}_2\)-linear maps \(\varGamma_{\mathtt{09}}, \varGamma_{\mathtt{0b}}, \varGamma_{\mathtt{0d}}, \varGamma_{\mathtt{0e}} : \mathbb{F}_2^8 \to \mathbb{F}_2^8\). Concretely, for each column, the output bytes \(\langle \boldsymbol{o}_{4c}\rangle, \ldots, \langle \boldsymbol{o}_{4c+3}\rangle\) are computed as linear combinations of the four input bytes after applying the corresponding maps \(\varGamma_{\eta}\), according to the InvMixColumns matrix.

**Algorithm** \(\mathsf{Vistrutith.BitInvMixColumns}(\langle \boldsymbol{s}\rangle)\)

**Input:** \(\langle \boldsymbol{s}\rangle = (\langle s_0\rangle, \ldots, \langle s_{127}\rangle)\), a tuple of committed state bits \
**Output:** \(\langle \boldsymbol{o}\rangle = (\langle o_0\rangle, \ldots, \langle o_{127}\rangle)\), the committed bits after inverse MixColumns

1: **for** \(c \in [0 \,..\, 4)\) **do** \
2: &emsp; **for** \(r \in [0 \,..\, 4)\) **do** \
3: &emsp;&emsp; \(\langle \boldsymbol{a}^{(r)}\rangle \leftarrow (\langle s_{32c+8r}\rangle, \ldots, \langle s_{32c+8r+7}\rangle)\) \
4: &emsp; **end for** \
5: &emsp; \(\langle \boldsymbol{o}_{4c+0}\rangle \leftarrow \varGamma_{\mathtt{0e}}(\langle \boldsymbol{a}^{(0)}\rangle) + \varGamma_{\mathtt{0b}}(\langle \boldsymbol{a}^{(1)}\rangle) + \varGamma_{\mathtt{0d}}(\langle \boldsymbol{a}^{(2)}\rangle) + \varGamma_{\mathtt{09}}(\langle \boldsymbol{a}^{(3)}\rangle)\) \
6: &emsp; \(\langle \boldsymbol{o}_{4c+1}\rangle \leftarrow \varGamma_{\mathtt{09}}(\langle \boldsymbol{a}^{(0)}\rangle) + \varGamma_{\mathtt{0e}}(\langle \boldsymbol{a}^{(1)}\rangle) + \varGamma_{\mathtt{0b}}(\langle \boldsymbol{a}^{(2)}\rangle) + \varGamma_{\mathtt{0d}}(\langle \boldsymbol{a}^{(3)}\rangle)\) \
7: &emsp; \(\langle \boldsymbol{o}_{4c+2}\rangle \leftarrow \varGamma_{\mathtt{0d}}(\langle \boldsymbol{a}^{(0)}\rangle) + \varGamma_{\mathtt{09}}(\langle \boldsymbol{a}^{(1)}\rangle) + \varGamma_{\mathtt{0e}}(\langle \boldsymbol{a}^{(2)}\rangle) + \varGamma_{\mathtt{0b}}(\langle \boldsymbol{a}^{(3)}\rangle)\) \
8: &emsp; \(\langle \boldsymbol{o}_{4c+3}\rangle \leftarrow \varGamma_{\mathtt{0b}}(\langle \boldsymbol{a}^{(0)}\rangle) + \varGamma_{\mathtt{0d}}(\langle \boldsymbol{a}^{(1)}\rangle) + \varGamma_{\mathtt{09}}(\langle \boldsymbol{a}^{(2)}\rangle) + \varGamma_{\mathtt{0e}}(\langle \boldsymbol{a}^{(3)}\rangle)\) \
9: **end for** \
10: **return** \(\langle \boldsymbol{o}_0\rangle \parallel \langle \boldsymbol{o}_1\rangle \parallel \cdots \parallel \langle \boldsymbol{o}_{15}\rangle\)

The concrete constructions of \(\varGamma_{\mathtt{09}}, \varGamma_{\mathtt{0b}}, \varGamma_{\mathtt{0d}}, \varGamma_{\mathtt{0e}}\) are given as below.

**ShiftRows.** The function Vistrutith.ShiftRows applies the AES ShiftRows transformation to a committed state represented as an ordered list of 16 committed bytes. The input is a tuple \(\langle \boldsymbol{s}\rangle_{\lambda}^2\) of degree-2 VOLE commitments, where each committed value lies in \(\mathbb{F}_{2^8} \subseteq \mathbb{F}_{2^{\lambda}}\). Internally, the state is viewed as a \(4 \times 4\) byte matrix in column-major order, so that the byte \(\langle s_{4c+r}\rangle_{\lambda}^2\) corresponds to the entry in row \(r\) and column \(c\).

The transformation ShiftRows rotates each row \(r\) to the left by exactly \(r\) positions. In terms of the byte ordering, this means that for each row index \(r \in [0 \,..\, 4)\) and column index \(c \in [0 \,..\, 4)\), the

<!-- PDF page 80 -->

**Algorithm** \(\varGamma_{\mathtt{09}}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) \
**Output:** Committed bits \(\langle y_i\rangle\) for \(i \in [0 \,..\, 7]\)

1: \(\langle y_0\rangle \leftarrow \langle x_0\rangle + \langle x_5\rangle\) \
2: \(\langle y_1\rangle \leftarrow \langle x_1\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
3: \(\langle y_2\rangle \leftarrow \langle x_2\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
4: \(\langle y_3\rangle \leftarrow \langle x_0\rangle + \langle x_3\rangle + \langle x_5\rangle + \langle x_7\rangle\) \
5: \(\langle y_4\rangle \leftarrow \langle x_1\rangle + \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
6: \(\langle y_5\rangle \leftarrow \langle x_2\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
7: \(\langle y_6\rangle \leftarrow \langle x_3\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
8: \(\langle y_7\rangle \leftarrow \langle x_4\rangle + \langle x_7\rangle\) \
9: **return** \((\langle y_0\rangle, \ldots, \langle y_7\rangle)\)

**Algorithm** \(\varGamma_{\mathtt{0b}}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) **Output:** Committed bits \(\langle y_i\rangle\) for \(i \in [0 \,..\, 7]\)

1: \(\langle y_0\rangle \leftarrow \langle x_0\rangle + \langle x_5\rangle + \langle x_7\rangle\) \
2: \(\langle y_1\rangle \leftarrow \langle x_0\rangle + \langle x_1\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
3: \(\langle y_2\rangle \leftarrow \langle x_1\rangle + \langle x_2\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
4: \(\langle y_3\rangle \leftarrow \langle x_0\rangle + \langle x_2\rangle + \langle x_3\rangle + \langle x_5\rangle\) \
5: \(\langle y_4\rangle \leftarrow \langle x_1\rangle + \langle x_3\rangle + \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
6: \(\langle y_5\rangle \leftarrow \langle x_2\rangle + \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
7: \(\langle y_6\rangle \leftarrow \langle x_3\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
8: \(\langle y_7\rangle \leftarrow \langle x_4\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
9: **return** \((\langle y_0\rangle, \ldots, \langle y_7\rangle)\)

**Algorithm** \(\varGamma_{\mathtt{0d}}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) **Output:** Committed bits \(\langle y_i\rangle\) for \(i \in [0 \,..\, 7]\)

1: \(\langle y_0\rangle \leftarrow \langle x_0\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
2: \(\langle y_1\rangle \leftarrow \langle x_1\rangle + \langle x_5\rangle + \langle x_7\rangle\) \
3: \(\langle y_2\rangle \leftarrow \langle x_0\rangle + \langle x_2\rangle + \langle x_6\rangle\) \
4: \(\langle y_3\rangle \leftarrow \langle x_0\rangle + \langle x_1\rangle + \langle x_3\rangle + \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
5: \(\langle y_4\rangle \leftarrow \langle x_1\rangle + \langle x_2\rangle + \langle x_4\rangle + \langle x_5\rangle + \langle x_7\rangle\) \
6: \(\langle y_5\rangle \leftarrow \langle x_2\rangle + \langle x_3\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
7: \(\langle y_6\rangle \leftarrow \langle x_3\rangle + \langle x_4\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
8: \(\langle y_7\rangle \leftarrow \langle x_4\rangle + \langle x_5\rangle + \langle x_7\rangle\) \
9: **return** \((\langle y_0\rangle, \ldots, \langle y_7\rangle)\)

**Algorithm** \(\varGamma_{\mathtt{0e}}(\langle x_0\rangle, \ldots, \langle x_7\rangle)\)

**Input:** Committed bits \(\langle x_i\rangle\) for \(i \in [0 \,..\, 7]\) **Output:** Committed bits \(\langle y_i\rangle\) for \(i \in [0 \,..\, 7]\)

1: \(\langle y_0\rangle \leftarrow \langle x_5\rangle + \langle x_6\rangle + \langle x_7\rangle\) \
2: \(\langle y_1\rangle \leftarrow \langle x_0\rangle + \langle x_5\rangle\) \
3: \(\langle y_2\rangle \leftarrow \langle x_0\rangle + \langle x_1\rangle + \langle x_6\rangle\) \
4: \(\langle y_3\rangle \leftarrow \langle x_0\rangle + \langle x_1\rangle + \langle x_2\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
5: \(\langle y_4\rangle \leftarrow \langle x_1\rangle + \langle x_2\rangle + \langle x_3\rangle + \langle x_5\rangle\) \
6: \(\langle y_5\rangle \leftarrow \langle x_2\rangle + \langle x_3\rangle + \langle x_4\rangle + \langle x_6\rangle\) \
7: \(\langle y_6\rangle \leftarrow \langle x_3\rangle + \langle x_4\rangle + \langle x_5\rangle + \langle x_7\rangle\) \
8: \(\langle y_7\rangle \leftarrow \langle x_4\rangle + \langle x_5\rangle + \langle x_6\rangle\) \
9: **return** \((\langle y_0\rangle, \ldots, \langle y_7\rangle)\)

<!-- PDF page 81 -->

output byte is given by

\[
\langle s'_{4c+r} \rangle^2_\lambda = \langle s_{4((c+r) \bmod 4)+r} \rangle^2_\lambda .
\]

**\(\mathsf{Vistrutith.ShiftRows}(\langle \boldsymbol{s} \rangle^2_\lambda)\)**

**Input:** \(\langle \boldsymbol{s} \rangle^2_\lambda = (\langle s_0 \rangle^2_\lambda, \ldots, \langle s_{15} \rangle^2_\lambda)\) in byte order, where each \(\langle s_i \rangle^2_\lambda\) is a degree-2 commitment to \(s_i \in \mathbb{F}_{2^8}\) \
**Output:** \(\langle \boldsymbol{s}' \rangle^2_\lambda = (\langle s'_0 \rangle^2_\lambda, \ldots, \langle s'_{15} \rangle^2_\lambda)\) \
1: **for** \(r \in [0 \mathinner{.\,.} 4)\) **do** \
2: &emsp;**for** \(c \in [0 \mathinner{.\,.} 4)\) **do** \
3: &emsp;&emsp;\(\langle s'_{4c+r} \rangle^2_\lambda \leftarrow \langle s_{4((c+r) \bmod 4)+r} \rangle^2_\lambda\) \
4: &emsp;**end for** \
5: **end for** \
6: **return** \((\langle s'_0 \rangle^2_\lambda, \ldots, \langle s'_{15} \rangle^2_\lambda)\)

**BitInvShiftRows.** The function Vistrutith.BitInvShiftRows reverses the AES ShiftRows transformation on a committed bit-level state. Its input is a committed 128-bit state \(\langle \boldsymbol{s} \rangle\). The output is another 128-bit committed state \(\langle \boldsymbol{s}' \rangle\), obtained by undoing the row shifts in ShiftRows.

The forward ShiftRows transformation rotates row \(r\) to the left by \(r\) positions. Accordingly, the inverse transformation rotates row \(r\) to the right by \(r\) positions, which is equivalently expressed as a left rotation by \(-r \bmod 4\). Thus, for each row index \(r \in [0 \mathinner{.\,.} 4)\) and column index \(c \in [0 \mathinner{.\,.} 4)\), the byte occupying position \((r, c)\) in the inverse-shifted state is copied from position \(i = 4((c - r) \bmod 4) + r\) in the input state.

**\(\mathsf{Vistrutith.BitInvShiftRows}(\langle \boldsymbol{s} \rangle)\)**

**Input:** \(\langle \boldsymbol{s} \rangle = (\langle s_0 \rangle, \ldots, \langle s_{127} \rangle)\), a tuple of VOLE commitments to state bits \
**Output:** \(\langle \boldsymbol{s}' \rangle = (\langle s'_0 \rangle, \ldots, \langle s'_{127} \rangle)\) \
1: **for** \(r \in [0 \mathinner{.\,.} 4)\) **do** \
2: &emsp;**for** \(c \in [0 \mathinner{.\,.} 4)\) **do** \
3: &emsp;&emsp;\(i \leftarrow 4((c - r) \bmod 4) + r\) \
4: &emsp;&emsp;\((\langle s'_{8(4c+r)} \rangle, \ldots, \langle s'_{8(4c+r)+7} \rangle) \leftarrow (\langle s_{8i} \rangle, \ldots, \langle s_{8i+7} \rangle)\) \
5: &emsp;**end for** \
6: **end for** \
7: **return** \((\langle s'_0 \rangle, \ldots, \langle s'_{127} \rangle)\)

**BitAddRoundKey.** The function Vistrutith.BitAddRoundKey implements the AES AddRoundKey step directly on committed state bits. Its input consists of two 128-bit tuples of VOLE commitments, namely the committed state \(\langle \boldsymbol{s} \rangle\) and the committed round key \(\langle \boldsymbol{k} \rangle\). The output is a new tuple \(\langle \boldsymbol{o} \rangle\) of committed bits representing the updated state.

For each bit position \(i \in [0 \mathinner{.\,.} 128)\), the output bit is computed as

\[
\langle o_i \rangle = \langle s_i \rangle + \langle k_i \rangle,
\]

where the addition is over \(\mathbb{F}_2\), i.e., it corresponds to bitwise XOR. Thus, Vistrutith.BitAddRoundKey performs the key addition independently on every committed bit of the state.

**AddRoundKey.** The function Vistrutith.AddRoundKey implements the AES AddRoundKey step at the byte level. Its input consists of a tuple \(\langle \boldsymbol{s} \rangle^2_\lambda\) of degree-2 commitments to the 16 state bytes, together with a tuple \(\langle \boldsymbol{k} \rangle^d_\lambda\) of commitments to the corresponding round-key bytes, where the key commitments have degree \(d \in \{1, 2\}\). The output is a tuple \(\langle \boldsymbol{o} \rangle^d_\lambda\) of committed bytes representing the updated state after key addition.

For each byte position \(i \in [0 \mathinner{.\,.} 16)\), the output byte is computed as \(\langle o_i \rangle^d_\lambda = \langle s_i \rangle^2_\lambda + \langle k_i \rangle^d_\lambda\), where the addition is the field addition in \(\mathbb{F}_{2^\lambda}\), which corresponds to bytewise XOR on the embedded \(\mathbb{F}_{2^8}\) values.

<!-- PDF page 82 -->

**\(\mathsf{Vistrutith.BitAddRoundKey}(\langle \boldsymbol{s} \rangle, \langle \boldsymbol{k} \rangle)\)**

**Input:** \(\langle \boldsymbol{s} \rangle = (\langle s_0 \rangle, \ldots, \langle s_{127} \rangle)\) and \(\langle \boldsymbol{k} \rangle = (\langle k_0 \rangle, \ldots, \langle k_{127} \rangle)\), tuples of VOLE commitments to state bits and round-key bits \
**Output:** \(\langle \boldsymbol{o} \rangle = (\langle o_0 \rangle, \ldots, \langle o_{127} \rangle)\), a tuple of VOLE commitments to state bits after the AddRoundKey step \
1: **for** \(i \in [0 \mathinner{.\,.} 128)\) **do** \
2: &emsp;\(\langle o_i \rangle \leftarrow \langle s_i \rangle + \langle k_i \rangle\) \
3: **end for** \
4: **return** \((\langle o_0 \rangle, \ldots, \langle o_{127} \rangle)\)

**\(\mathsf{Vistrutith.AddRoundKey}(\langle \boldsymbol{s} \rangle^2_\lambda, \langle \boldsymbol{k} \rangle^d_\lambda)\)**

**Input:** \(\langle \boldsymbol{s} \rangle^2_\lambda = (\langle s_0 \rangle^2_\lambda, \ldots, \langle s_{15} \rangle^2_\lambda)\), a tuple of degree-2 commitments to state bytes; \(\langle \boldsymbol{k} \rangle^d_\lambda = (\langle k_0 \rangle^d_\lambda, \ldots, \langle k_{15} \rangle^d_\lambda)\), a tuple of degree-\(d\) commitments to round-key bytes, where \(d \in \{1, 2\}\) \
**Output:** \(\langle \boldsymbol{o} \rangle^d_\lambda = (\langle o_0 \rangle^d_\lambda, \ldots, \langle o_{15} \rangle^d_\lambda)\), a tuple of degree-\(d\) commitments to state bytes after AddRoundKey \
1: **for** \(i \in [0 \mathinner{.\,.} 16)\) **do** \
2: &emsp;\(\langle o_i \rangle^d_\lambda \leftarrow \langle s_i \rangle^2_\lambda + \langle k_i \rangle^d_\lambda\) \
3: **end for** \
4: **return** \((\langle o_0 \rangle^d_\lambda, \ldots, \langle o_{15} \rangle^d_\lambda)\)

**BitInvMix.** The function Vistrutith.BitInvMix implements the bit-level inverse of the public bytewise inter-branch permutation Vistrutah.Mix on the 512-bit state. Its input is a tuple \(\langle \boldsymbol{s} \rangle\) of committed state bits, which is viewed as 64 consecutive committed bytes \(\langle \boldsymbol{a}_0 \rangle, \ldots, \langle \boldsymbol{a}_{63} \rangle\), each consisting of 8 committed bits.

Recall that Vistrutah.Mix takes four 128-bit branches, each containing 16 bytes, and rearranges them according to the fixed permutation \(\pi_{\mathsf{mix}} = (0, 1, 2, 3, 8, 9, 10, 11, 4, 5, 6, 7, 12, 13, 14, 15)\), together with the interleaving of the four branches. Accordingly, Vistrutith.BitInvMix undoes this rearrangement by moving the byte \(\langle \boldsymbol{a}_{4j+b} \rangle\) back to position \(16b + \pi_{\mathsf{mix}}[j]\), for each \(j \in [0 \mathinner{.\,.} 16)\) and branch index \(b \in \{0, 1, 2, 3\}\).

**\(\mathsf{Vistrutith.BitInvMix}(\langle \boldsymbol{s} \rangle)\)**

**Input:** \(\langle \boldsymbol{s} \rangle = (\langle s_0 \rangle, \ldots, \langle s_{511} \rangle)\), a tuple of VOLE commitments to state bits \
**Output:** \(\langle \boldsymbol{o} \rangle = (\langle o_0 \rangle, \ldots, \langle o_{511} \rangle)\), a tuple of VOLE commitments to state bits after \(\mathsf{Vistrutah.Mix}^{-1}\) \
1: Let \(\pi_{\mathsf{mix}} = (0, 1, 2, 3, 8, 9, 10, 11, 4, 5, 6, 7, 12, 13, 14, 15)\). \
2: Parse \(\langle \boldsymbol{s} \rangle\) as 64 committed bytes \(\langle \boldsymbol{a}_0 \rangle, \langle \boldsymbol{a}_1 \rangle, \ldots, \langle \boldsymbol{a}_{63} \rangle\), &emsp; \(\langle \boldsymbol{a}_i \rangle \in \{0, 1\}^8\). \
3: **for** \(j \in [0 \mathinner{.\,.} 16)\) **do** \
4: &emsp;\(u \leftarrow \pi_{\mathsf{mix}}[j]\) \
5: &emsp;\(\langle \boldsymbol{o}_{16 \cdot 0 + u} \rangle \leftarrow \langle \boldsymbol{a}_{4j+0} \rangle\) \
6: &emsp;\(\langle \boldsymbol{o}_{16 \cdot 1 + u} \rangle \leftarrow \langle \boldsymbol{a}_{4j+1} \rangle\) \
7: &emsp;\(\langle \boldsymbol{o}_{16 \cdot 2 + u} \rangle \leftarrow \langle \boldsymbol{a}_{4j+2} \rangle\) \
8: &emsp;\(\langle \boldsymbol{o}_{16 \cdot 3 + u} \rangle \leftarrow \langle \boldsymbol{a}_{4j+3} \rangle\) \
9: **end for** \
10: **return** \(\langle \boldsymbol{o}_0 \rangle \parallel \langle \boldsymbol{o}_1 \rangle \parallel \cdots \parallel \langle \boldsymbol{o}_{63} \rangle\)

### 8.2 Witness Extension

The Vistrutith.ExtendWitness algorithm takes the Vistrutah master key \(\boldsymbol{k}\), the plaintext \(\boldsymbol{in}\), and the instance parameters \(\mathsf{param}\), and returns an extended witness \(\boldsymbol{w} \in \{0, 1\}^{\ell}\) for later use. The extended witness consists of three components, corresponding to the key part, the initial intermediate phase, and the intermediate encryption phases.

- **Key bits** (`key_bits`): the full 512-bit master key \(\boldsymbol{k}\). This contributes 512 bits.

<!-- PDF page 83 -->

- **Initial norm bits** (`init_norm_bits`): after the initial whitening step, the algorithm obtains the 512-bit state \(P = P_0 \parallel P_1 \parallel P_2 \parallel P_3\), and computes the inverse norm of each of its 64 bytes by applying Vistrutith.InvNorm. Since each inverse norm contributes 4 bits, this part contributes \(64 \cdot 4 = 256\) bits.
- **Intermediate encryption bits** (`enc_bits`): for each intermediate step \(i \in [1 \mathinner{.\,.} R/2)\), the algorithm first computes the 512-bit state

  \[
  \boldsymbol{M}_i = M_{i,0} \parallel M_{i,1} \parallel M_{i,2} \parallel M_{i,3}
  \]

  obtained after the zero-key AESRound layer, the mixing layer, the round-key update, and the round-key addition. It then appends both the full state \(\boldsymbol{M}_i\) and the packed inverse norms \(\boldsymbol{N}_i\), where \(\boldsymbol{N}_i\) contains the 4-bit output of Vistrutith.InvNorm for each of the 64 bytes of \(\boldsymbol{M}_i\). Thus, each intermediate step contributes \(512 + 64 \cdot 4 = 768\) bits, and over all intermediate steps this contributes \(768 \cdot (R/2 - 1)\) bits.

Therefore, the extended witness can be written as

\[
\boldsymbol{w} = \underbrace{\mathtt{key\_bits}}_{512} \parallel \underbrace{\mathtt{init\_norm\_bits}}_{256} \parallel \underbrace{\mathtt{enc\_bits}}_{768 \cdot (R/2 - 1)} .
\]

For Vistrutah where \(R = 18\), we have \(\ell = 512 + 256 + 768 \cdot 8 = 6912\).

### 8.3 Deriving Constraints for the Encryption

This section describes how to derive constraints for the encryption routine in Vistrutith.EncCstrnts. Below, we first introduce several sub-functions.

**ForwardByNorm.** The function Vistrutith.ForwardByNorm reconstructs one fixed-key AES-like round from a committed 512-bit state together with the corresponding inverse-norm witness bits. Its input consists of a committed state \(\langle \boldsymbol{S} \rangle\), the committed inverse-norm bits \(\langle \boldsymbol{N} \rangle\), and the committed fixed-key branches \(\langle FK_0 \rangle, \ldots, \langle FK_3 \rangle\). Its output is the committed byte state \(\langle \boldsymbol{A} \rangle_\lambda\) after the fixed-key AESRound, its bytewise Frobenius square \(\langle \boldsymbol{A}^{[2]} \rangle_\lambda\), and a commitment set \(\mathcal{Z}_{\mathsf{norm}}\) where every element should be a commitment to zero.

The algorithm proceeds branch by branch. For each 128-bit branch \(\langle \boldsymbol{S}_b \rangle\), it first computes, for every byte, all Frobenius conjugates of the input byte by calling Vistrutith.StateToConjugates. Thus, for each byte position \(u\), it obtains the committed values \(S_{b,u}, \ S^2_{b,u}, \ S^4_{b,u}, \ \ldots, \ S^{128}_{b,u}\). In parallel, the corresponding 4-bit inverse-norm witness is lifted by Vistrutith.InvNormToConjugates, yielding the conjugates of the subfield element \(S^{-17}_{b,u}\).

Using these two families of conjugates, the algorithm reconstructs the conjugates of the inverse byte. Since \(S^{-1}_{b,u} = S^{16}_{b,u} \cdot S^{-17}_{b,u}\), multiplying the appropriate conjugates of \(S^{16}_{b,u}\) and \(S^{-17}_{b,u}\) yields the full sequence \(S^{-1}_{b,u}, \ S^{-2}_{b,u}, \ \ldots, \ S^{-128}_{b,u}\). At the same time, the algorithm appends to \(\mathcal{Z}_{\mathsf{norm}}\) the constraint \(S^{-17}_{b,u} \cdot S^{16}_{b,u} \cdot S^2_{b,u} + S_{b,u}\), which is zero when the inverse-norm witness is correct. These relations certify that the supplied norm bits indeed match the corresponding byte inverse.

After reconstructing the inverse-byte conjugates, the algorithm applies Vistrutith.SBoxAffine twice: once in the ordinary mode and once in the squared mode. This produces, respectively, computes the affine S-box output and its bytewise Frobenius square. Each of these two byte states is then processed through the committed versions of ShiftRows and MixColumns. The appropriate branch round key is then added: the ordinary branch key for the unsquared state, and the squared branch key for the squared state.

At the end, the four branch outputs are concatenated to form the committed 512-bit state \(\langle \boldsymbol{A} \rangle_\lambda\) after the fixed-key AESRound, together with its bytewise square \(\langle \boldsymbol{A}^{[2]} \rangle_\lambda\).

Vistrutith.ForwardByNorm serves as the main routine that turns the compressed inverse-norm witness into the full committed forward computation of one AES-like round, while simultaneously producing the algebraic checks needed to validate the reconstruction.

**BackwardZeroRndByBits.** The function Vistrutith.BackwardZeroRndByBits reconstructs, at the bit level, the inverse-S-box outputs of the zero-key AESRound preceding the committed state \(\langle \boldsymbol{M}_i \rangle\).

<!-- PDF page 84 -->

**\(\mathsf{Vistrutith.ExtendWitness}(\boldsymbol{in}, \boldsymbol{k}, \mathsf{param})\)**

**Input:** \(\boldsymbol{in} \in \{0, 1\}^{512}\), \(\boldsymbol{k} \in \{0, 1\}^{512}\) \
**Output:** \(\boldsymbol{w} \in \{0, 1\}^{\ell}\) \
1: Parse \(\boldsymbol{in} = \boldsymbol{in}_0 \parallel \boldsymbol{in}_1 \parallel \boldsymbol{in}_2 \parallel \boldsymbol{in}_3\), &emsp; \(\boldsymbol{k} = \boldsymbol{k}_0 \parallel \boldsymbol{k}_1 \parallel \boldsymbol{k}_2 \parallel \boldsymbol{k}_3\) // all branches are 128 bits \
2: \(FK_0 \leftarrow \boldsymbol{k}_0\), &emsp; \(FK_1 \leftarrow \boldsymbol{k}_1\) \
3: \((FK_2 \parallel FK_3) \leftarrow \mathsf{Vistrutah.Shuffle}(\boldsymbol{k}_2 \parallel \boldsymbol{k}_3)\) \
4: \(RK_0 \leftarrow FK_1\), &emsp; \(RK_1 \leftarrow FK_0\), &emsp; \(RK_2 \leftarrow FK_3\), &emsp; \(RK_3 \leftarrow FK_2\) \
5: \(\boldsymbol{w} \leftarrow \boldsymbol{k}\) \
6: // Initial whitening state \
7: \(P_0 \leftarrow \boldsymbol{in}_0 \oplus RK_0\) \
8: \(P_1 \leftarrow \boldsymbol{in}_1 \oplus RK_1\) \
9: \(P_2 \leftarrow \boldsymbol{in}_2 \oplus RK_2\) \
10: \(P_3 \leftarrow \boldsymbol{in}_3 \oplus RK_3\) \
11: \(P \leftarrow P_0 \parallel P_1 \parallel P_2 \parallel P_3\) \
12: Parse \(P\) as 64 bytes \((P_0^{\mathsf{byte}}, \ldots, P_{63}^{\mathsf{byte}})\). \
13: **new** \(\boldsymbol{Q}_0 \in \{0, 1\}^{256}\) \
14: **for** \(t \in [0 \mathinner{.\,.} 64)\) **do** \
15: &emsp;\(\boldsymbol{Q}_0[4t \mathinner{.\,.} 4t + 3] \leftarrow \mathsf{Vistrutith.InvNorm}(P_t^{\mathsf{byte}})\) // Store the inverse norm of \(P\) \
16: **end for** \
17: \(\boldsymbol{w} \leftarrow \boldsymbol{w} \parallel \boldsymbol{Q}_0\) \
18: // Compute the first fixed-key AESRound, but do not store its output \
19: \(A_0 \leftarrow \mathsf{AESRound}(P_0, FK_0)\) \
20: \(A_1 \leftarrow \mathsf{AESRound}(P_1, FK_1)\) \
21: \(A_2 \leftarrow \mathsf{AESRound}(P_2, FK_2)\) \
22: \(A_3 \leftarrow \mathsf{AESRound}(P_3, FK_3)\) \
23: // Intermediate Vistrutah steps \
24: **for** \(i \in [1 \mathinner{.\,.} R/2)\) **do** \
25: &emsp;\(S_0 \leftarrow \mathsf{AESRound}(A_0, \mathbf{0}^{128})\) \
26: &emsp;\(S_1 \leftarrow \mathsf{AESRound}(A_1, \mathbf{0}^{128})\) \
27: &emsp;\(S_2 \leftarrow \mathsf{AESRound}(A_2, \mathbf{0}^{128})\) \
28: &emsp;\(S_3 \leftarrow \mathsf{AESRound}(A_3, \mathbf{0}^{128})\) \
29: &emsp;\((S_0, S_1, S_2, S_3) \leftarrow \mathsf{Vistrutah.Mix}(S_0, S_1, S_2, S_3)\) \
30: &emsp;\(RK_0 \leftarrow \mathsf{Vistrutah.RotByte}_{5}(RK_0)\) \
31: &emsp;\(RK_1 \leftarrow \mathsf{Vistrutah.RotByte}_{10}(RK_1)\) \
32: &emsp;\(RK_2 \leftarrow \mathsf{Vistrutah.RotByte}_{5}(RK_2)\) \
33: &emsp;\(RK_3 \leftarrow \mathsf{Vistrutah.RotByte}_{10}(RK_3)\) \
34: &emsp;\(M_{i,0} \leftarrow S_0 \oplus RK_0 \oplus RC_{i-1}\) \
35: &emsp;\(M_{i,1} \leftarrow S_1 \oplus RK_1\) \
36: &emsp;\(M_{i,2} \leftarrow S_2 \oplus RK_2\) \
37: &emsp;\(M_{i,3} \leftarrow S_3 \oplus RK_3\) \
38: &emsp;\(\boldsymbol{M}_i \leftarrow M_{i,0} \parallel M_{i,1} \parallel M_{i,2} \parallel M_{i,3}\) \
39: &emsp;Parse \(\boldsymbol{M}_i\) as 64 bytes \((M_{i,0}^{\mathsf{byte}}, \ldots, M_{i,63}^{\mathsf{byte}})\). \
40: &emsp;**new** \(\boldsymbol{N}_i \in \{0, 1\}^{256}\) \
41: &emsp;**for** \(t \in [0 \mathinner{.\,.} 64)\) **do** \
42: &emsp;&emsp;\(\boldsymbol{N}_i[4t \mathinner{.\,.} 4t + 3] \leftarrow \mathsf{Vistrutith.InvNorm}(M_{i,t}^{\mathsf{byte}})\) \
43: &emsp;**end for** \
44: &emsp;\(\boldsymbol{w} \leftarrow \boldsymbol{w} \parallel \boldsymbol{M}_i \parallel \boldsymbol{N}_i\) \
45: &emsp;\(A_0 \leftarrow \mathsf{AESRound}(M_{i,0}, FK_0)\) \
46: &emsp;\(A_1 \leftarrow \mathsf{AESRound}(M_{i,1}, FK_1)\) \
47: &emsp;\(A_2 \leftarrow \mathsf{AESRound}(M_{i,2}, FK_2)\) \
48: &emsp;\(A_3 \leftarrow \mathsf{AESRound}(M_{i,3}, FK_3)\) \
49: **end for** \
50: //The final output is not appended \
51: **return** \(\boldsymbol{w}\)

<!-- PDF page 85 -->

**\(\mathsf{Vistrutith.ForwardByNorm}(\langle \boldsymbol{S} \rangle, \langle \boldsymbol{N} \rangle, \langle FK_0 \rangle, \ldots, \langle FK_3 \rangle)\)**

**Input:** \(\langle \boldsymbol{S} \rangle\), a committed 512-bit state; \(\langle \boldsymbol{N} \rangle \in \mathbb{F}_2^{256}\), four InvNorm bits per byte; committed fixed-key branches \(\langle FK_0 \rangle, \ldots, \langle FK_3 \rangle\) \
**Output:** \((\langle \boldsymbol{A} \rangle_\lambda, \langle \boldsymbol{A}^{[2]} \rangle_\lambda, \mathcal{Z}_{\mathsf{norm}})\), where \(\boldsymbol{A}\) is the byte state after the fixed-key AESRound, and \(\boldsymbol{A}^{[2]}\) is its bytewise Frobenius square \
1: **new** \(\mathcal{Z}_{\mathsf{norm}}\) \
2: **for** \(b \in [0 \mathinner{.\,.} 4)\) **do** \
3: &emsp;Let \(\langle \boldsymbol{S}_b \rangle\) be the \(b\)-th 128-bit branch of \(\langle \boldsymbol{S} \rangle\) \
4: &emsp;\(\langle C_{b,u,0} \rangle_\lambda, \ldots, \langle C_{b,u,7} \rangle_\lambda \leftarrow \mathsf{Vistrutith.StateToConjugates}(\langle \boldsymbol{S}_b \rangle)\) // \(C_{b,u,j} = S_{b,u}^{2^j}\) for byte-indice \(u \in [0, 16)\), *i.e.*, \(S_{b,u}\) is the \(u\)-th byte in \(\boldsymbol{S}_b\) \
5: &emsp;**for** \(u \in [0 \mathinner{.\,.} 16)\) **do** \
6: &emsp;&emsp;\(t \leftarrow 16b + u\) \
7: &emsp;&emsp;\((\langle H_{b,u,0} \rangle_\lambda, \ldots, \langle H_{b,u,3} \rangle_\lambda) \leftarrow \mathsf{Vistrutith.InvNormToConjugates}(\langle N[4t] \rangle, \ldots, \langle N[4t + 3] \rangle)\). \
8: &emsp;&emsp;\(\langle z \rangle \leftarrow \langle H_{b,u,0} \rangle_\lambda \cdot \langle C_{b,u,4} \rangle_\lambda \cdot \langle C_{b,u,1} \rangle_\lambda + \langle C_{b,u,0} \rangle_\lambda\) // \(x^{-17} \cdot x^{16} \cdot x^2 + x = 0\) \
9: &emsp;&emsp;Append \(z\) to \(\mathcal{Z}_{\mathsf{norm}}\) \
10: &emsp;&emsp;**for** \(j \in [0 \mathinner{.\,.} 8)\) **do** \
11: &emsp;&emsp;&emsp;\(\langle P_{b,u,j} \rangle_\lambda \leftarrow \langle C_{b,u,(j+4) \bmod 8} \rangle_\lambda \cdot \langle H_{b,u,j \bmod 4} \rangle_\lambda\) // \(x^{-1}, x^{-2}, \ldots, x^{-128}\) \
12: &emsp;&emsp;**end for** \
13: &emsp;**end for** \
14: &emsp;**for** \(sq \in \{\mathsf{false}, \mathsf{true}\}\) **do** \
15: &emsp;&emsp;\(\langle \boldsymbol{A}_b^{sq} \rangle_\lambda \leftarrow \mathsf{Vistrutith.SBoxAffine}((\langle P_{b,0,0} \rangle_\lambda, \ldots, \langle P_{b,0,7} \rangle_\lambda), \ldots, (\langle P_{b,15,0} \rangle_\lambda, \ldots, \langle P_{b,15,7} \rangle_\lambda); 16, sq)\) \
16: &emsp;&emsp;\(\langle \boldsymbol{A}_b^{sq} \rangle_\lambda \leftarrow \mathsf{Vistrutith.ShiftRows}(\langle \boldsymbol{A}_b^{sq} \rangle_\lambda)\) \
17: &emsp;&emsp;\(\langle \boldsymbol{A}_b^{sq} \rangle_\lambda \leftarrow \mathsf{Vistrutith.MixColumns}(\langle \boldsymbol{A}_b^{sq} \rangle_\lambda, sq)\) \
18: &emsp;**end for** \
19: &emsp;\(\langle FK_b^{(0)} \rangle_\lambda \leftarrow \mathsf{Vistrutith.StateToBytes}(\mathsf{ConstantToVOLE}(FK_b))\) \
20: &emsp;\(\langle FK_b^{(1)} \rangle_\lambda \leftarrow \mathsf{Vistrutith.StateToBytes}(\mathsf{Vistrutith.SquareBits}(\mathsf{ConstantToVOLE}(FK_b)))\) \
21: &emsp;\(\langle \boldsymbol{A}_b^0 \rangle_\lambda \leftarrow \mathsf{Vistrutith.AddRoundKey}(\langle \boldsymbol{A}_b^{\mathsf{false}} \rangle_\lambda, \langle FK_b^{(0)} \rangle_\lambda)\) \
22: &emsp;\(\langle \boldsymbol{A}_b^1 \rangle_\lambda \leftarrow \mathsf{Vistrutith.AddRoundKey}(\langle \boldsymbol{A}_b^{\mathsf{true}} \rangle_\lambda, \langle FK_b^{(1)} \rangle_\lambda)\) \
23: **end for** \
24: \(\langle \boldsymbol{A} \rangle_\lambda \leftarrow \langle \boldsymbol{A}_0^0 \rangle_\lambda \parallel \langle \boldsymbol{A}_1^0 \rangle_\lambda \parallel \langle \boldsymbol{A}_2^0 \rangle_\lambda \parallel \langle \boldsymbol{A}_3^0 \rangle_\lambda\) \
25: \(\langle \boldsymbol{A}^{[2]} \rangle_\lambda \leftarrow \langle \boldsymbol{A}_0^1 \rangle_\lambda \parallel \langle \boldsymbol{A}_1^1 \rangle_\lambda \parallel \langle \boldsymbol{A}_2^1 \rangle_\lambda \parallel \langle \boldsymbol{A}_3^1 \rangle_\lambda\) \
26: **return** \((\langle \boldsymbol{A} \rangle_\lambda, \langle \boldsymbol{A}^{[2]} \rangle_\lambda, \mathcal{Z}_{\mathsf{norm}})\)

<!-- PDF page 86 -->

Its input is the committed 512-bit state after the application of Vistrutah.Mix and the subsequent round-key injection, together with the committed round-key branches \(\langle RK_0^{(i)} \rangle, \ldots, \langle RK_3^{(i)} \rangle\) and the public round constant \(RC_{i-1}\). Its output is a committed 512-bit bitstring \(\langle \boldsymbol{Y}_i \rangle\), representing the state immediately before the SubBytes layer of that zero-key AESRound.

The algorithm first parses \(\langle \boldsymbol{M}_i \rangle\) into four 128-bit branches \(\langle M_{i,0} \rangle, \ldots, \langle M_{i,3} \rangle\). It then removes the round-key injection: for the first branch, this means xoring both \(\langle RK_0^{(i)} \rangle\) and the round constant \(RC_{i-1}\), while for the remaining three branches it xors only the corresponding round-key branch. This yields the intermediate branches \(\langle U_0 \rangle, \ldots, \langle U_3 \rangle\).

Next, the algorithm inverts the public linear layers of the zero-key AESRound in reverse order. It first applies Vistrutith.BitInvMix to undo the inter-branch mixing step Vistrutah.Mix. Then, on each 128-bit branch separately, it applies Vistrutith.BitInvMixColumns to undo MixColumns, followed by Vistrutith.BitInvShiftRows to undo ShiftRows. At this point, each branch is in the bit representation of the affine S-box output. Finally, the algorithm applies Vistrutith.SBoxInvAffine to each branch, thereby recovering the committed bits of the patched inversions in S-boxes.

**\(\mathsf{Vistrutith.BackwardZeroRndByBits}(\langle \boldsymbol{M}_i \rangle, \langle RK_0^{(i)} \rangle, \ldots, \langle RK_3^{(i)} \rangle, RC_{i-1})\)**

**Input:** \(\langle \boldsymbol{M}_i \rangle\), the committed 512-bit state after Vistrutah.Mix and round-key injection; round-key branches \(\langle RK_0^{(i)} \rangle, \ldots, \langle RK_3^{(i)} \rangle\); round constant \(RC_{i-1}\) \
**Output:** \(\langle \boldsymbol{Y}_i \rangle\), the committed bit representation of the S-box inverse outputs of the preceding zero-key AESRound \
1: Parse \(\langle \boldsymbol{M}_i \rangle = \langle M_{i,0} \rangle \parallel \langle M_{i,1} \rangle \parallel \langle M_{i,2} \rangle \parallel \langle M_{i,3} \rangle\). \
2: \(\langle U_0 \rangle \leftarrow \langle M_{i,0} \rangle + \langle RK_0^{(i)} \rangle + \langle RC_{i-1} \rangle\). \
3: **for** \(b \in \{1, 2, 3\}\) **do** \
4: &emsp;\(\langle U_b \rangle \leftarrow \langle M_{i,b} \rangle + \langle RK_b^{(i)} \rangle\). \
5: **end for** \
6: \((\langle U_0 \rangle, \langle U_1 \rangle, \langle U_2 \rangle, \langle U_3 \rangle) \leftarrow \mathsf{Vistrutith.BitInvMix}(\langle U_0 \rangle, \langle U_1 \rangle, \langle U_2 \rangle, \langle U_3 \rangle)\). \
7: **for** \(b \in [0 \mathinner{.\,.} 4)\) **do** \
8: &emsp;\(\langle U_b \rangle \leftarrow \mathsf{Vistrutith.BitInvMixColumns}(\langle U_b \rangle)\). \
9: &emsp;\(\langle U_b \rangle \leftarrow \mathsf{Vistrutith.BitInvShiftRows}(\langle U_b \rangle)\). \
10: &emsp;\(\langle Y_b \rangle \leftarrow \mathsf{Vistrutith.SBoxInvAffine}(\langle U_b \rangle)\). \
11: **end for** \
12: **return** \(\langle \boldsymbol{Y}_i \rangle = \langle Y_0 \rangle \parallel \langle Y_1 \rangle \parallel \langle Y_2 \rangle \parallel \langle Y_3 \rangle\).

**AppendCstrntsByBits.** The function Vistrutith.AppendCstrntsByBits links a committed byte state \(\langle \boldsymbol{X} \rangle_\lambda\) and its bytewise square \(\langle \boldsymbol{X}^{[2]} \rangle_\lambda\) to a committed bit state \(\langle \boldsymbol{Y} \rangle\). It parses \(\langle \boldsymbol{Y} \rangle\) into 64 bytes, and for each byte position \(t\), reconstructs both the byte value \(\langle Y_t \rangle_\lambda\) and its bytewise square \(\langle Y_t^{[2]} \rangle_\lambda\) using Vistrutith.ByteCombine and Vistrutith.SquareAndCombine, respectively. It then appends two degree-at-most-3 constraints, \(\langle X_t^{[2]} \rangle_\lambda \cdot \langle Y_t \rangle_\lambda + \langle X_t \rangle_\lambda\) and \(\langle X_t \rangle_\lambda \cdot \langle Y_t^{[2]} \rangle_\lambda + \langle Y_t \rangle_\lambda\), which enforce consistency between the byte-level and bit-level representations.

**BackwardFinalRndByBits.** The function Vistrutith.BackwardFinalRndByBits reconstructs, at the bit level, the inverse-S-box outputs of the final AES round from the committed ciphertext and the committed final round keys. Its input consists of the committed 512-bit ciphertext \(\langle \boldsymbol{out} \rangle\), together with the final round-key branches \(\langle RK_0^{(T)} \rangle, \ldots, \langle RK_3^{(T)} \rangle\). Its output is a committed 512-bit bitstring \(\langle \boldsymbol{Y}_T \rangle\), representing the state immediately before SubBytes of the final AES round.

The algorithm first parses the ciphertext into four 128-bit branches \(\langle out_0 \rangle, \ldots, \langle out_3 \rangle\). For each branch \(b\), it removes the final AddRoundKey operation by xoring the corresponding committed round key \(\langle RK_b^{(T)} \rangle\). Since the final AES round does not contain a MixColumns layer, the algorithm then only applies the inverse row permutation Vistrutith.BitInvShiftRows, followed by the inverse affine map Vistrutith.SBoxInvAffine. This yields the committed bit representation of the inverse-S-box outputs for each branch. Finally, the four branches are concatenated to obtain \(\langle \boldsymbol{Y}_T \rangle\).

<!-- PDF page 87 -->

**\(\mathsf{Vistrutith.AppendCstrntsByBits}(\langle \boldsymbol{X} \rangle_\lambda, \langle \boldsymbol{X}^{[2]} \rangle_\lambda, \langle \boldsymbol{Y} \rangle)\)**

**Input:** \(\langle \boldsymbol{X} \rangle_\lambda\), a committed 512-bit byte state; \(\langle \boldsymbol{X}^{[2]} \rangle_\lambda\), its bytewise Frobenius square; \(\langle \boldsymbol{Y} \rangle\), a committed 512-bit bit state \
**Output:** \(\mathcal{Z}_{\mathsf{io}}\), a list of degree-at-most-3 constraints \
1: **new** \(\mathcal{Z}_{\mathsf{io}}\) \
2: **for** \(t \in [0 \mathinner{.\,.} 64)\) **do** \
3: &emsp;\(\langle Y_t \rangle_\lambda \leftarrow \mathsf{Vistrutith.ByteCombine}(\langle Y[8t] \rangle, \ldots, \langle Y[8t + 7] \rangle)\) \
4: &emsp;\(\langle Y_t^{[2]} \rangle_\lambda \leftarrow \mathsf{Vistrutith.SquareAndCombine}(\langle Y[8t] \rangle, \ldots, \langle Y[8t + 7] \rangle)\) \
5: &emsp;\(\langle z_t^{(0)} \rangle \leftarrow \langle X_t^{[2]} \rangle_\lambda \cdot \langle Y_t \rangle_\lambda + \langle X_t \rangle_\lambda\) \
6: &emsp;\(\langle z_t^{(1)} \rangle \leftarrow \langle X_t \rangle_\lambda \cdot \langle Y_t^{[2]} \rangle_\lambda + \langle Y_t \rangle_\lambda\) \
7: &emsp;Append \(\langle z_t^{(0)} \rangle\) and \(\langle z_t^{(1)} \rangle\) to \(\mathcal{Z}_{\mathsf{io}}\) \
8: **end for** \
9: **return** \(\mathcal{Z}_{\mathsf{io}}\)

**\(\mathsf{Vistrutith.BackwardFinalRndByBits}(\langle \boldsymbol{out} \rangle, \langle RK_0^{(T)} \rangle, \ldots, \langle RK_3^{(T)} \rangle)\)**

**Input:** \(\langle \boldsymbol{out} \rangle\), the committed 512-bit ciphertext; final round-key branches \(\langle RK_0^{(T)} \rangle, \ldots, \langle RK_3^{(T)} \rangle\) \
**Output:** \(\langle \boldsymbol{Y}_T \rangle\), the committed bit representation of the S-box inverse outputs of the final AES round \
1: Parse \(\langle \boldsymbol{out} \rangle = \langle out_0 \rangle \parallel \langle out_1 \rangle \parallel \langle out_2 \rangle \parallel \langle out_3 \rangle\). \
2: **for** \(b \in [0 \mathinner{.\,.} 4)\) **do** \
3: &emsp;\(\langle U_b \rangle \leftarrow \langle out_b \rangle + \langle RK_b^{(T)} \rangle\). \
4: &emsp;\(\langle U_b \rangle \leftarrow \mathsf{Vistrutith.BitInvShiftRows}(\langle U_b \rangle)\). \
5: &emsp;\(\langle Y_b \rangle \leftarrow \mathsf{Vistrutith.SBoxInvAffine}(\langle U_b \rangle)\). \
6: **end for** \
7: **return** \(\langle \boldsymbol{Y}_T \rangle = \langle Y_0 \rangle \parallel \langle Y_1 \rangle \parallel \langle Y_2 \rangle \parallel \langle Y_3 \rangle\).

**EncCstrnts.** Based on the building blocks above, the function Vistrutith.EncCstrnts constructs the full set of algebraic constraints certifying the correctness of the Vistrutah encryption relation. Its input consists of commitments to the plaintext \(\boldsymbol{in}\), the ciphertext \(\boldsymbol{out}\), and the extended witness \(\boldsymbol{w}\). Its output is a collection of degree-3 constraint commitments, organized into three lists \(\mathcal{Z}_{\mathsf{norm}}\), \(\mathcal{Z}_{\mathsf{io},0}\), and \(\mathcal{Z}_{\mathsf{io},1}\), all of which are required to open to zero.

The witness \(\boldsymbol{w}\) is first parsed into the committed master key \(\langle \boldsymbol{K} \rangle\), the initial inverse-norm bits \(\langle \boldsymbol{Q}_0 \rangle\), and the intermediate witness blocks \((\langle \boldsymbol{M}_i \rangle, \langle \boldsymbol{N}_i \rangle)\) for \(i = 1, \ldots, T - 1\), where \(T = R/2\). From the committed key, the algorithm reconstructs the fixed-key branches \(FK_0, \ldots, FK_3\) and all rotated round-key branches \(RK_0^{(j)}, \ldots, RK_3^{(j)}\) for \(j = 0, \ldots, T\). Thus, all round keys used by the encryption circuit are derived deterministically from the committed witness key.

The first phase checks the initial fixed-key AESRound. Starting from the committed plaintext, the algorithm first applies the committed bit-level AddRoundKey using the initial round keys \(RK_b^{(0)}\), obtaining the whitened state \(\langle \boldsymbol{P} \rangle\). It then invokes Vistrutith.ForwardByNorm on \(\langle \boldsymbol{P} \rangle\) and the committed inverse-norm bits \(\langle \boldsymbol{Q}_0 \rangle\). This produces the committed byte state after the first fixed-key AESRound, together with its bytewise Frobenius square and a collection of norm-consistency constraints. These constraints are appended to \(\mathcal{Z}_{\mathsf{norm}}\).

The second phase iterates through the intermediate Vistrutah steps. For each \(i \in [1 \mathinner{.\,.} T)\), the algorithm first calls Vistrutith.BackwardZeroRndByBits on the committed intermediate state \(\langle \boldsymbol{M}_i \rangle\), the corresponding rotated round keys, and the public round constant \(RC_{i-1}\). This reconstructs the committed bit-level S-box inputs of the preceding zero-key AESRound. The procedure Vistrutith.AppendCstrntsByBits is then used to enforce consistency between these reconstructed bit-level values and the previously computed byte-level forward state \(\langle \boldsymbol{A} \rangle_\lambda\) and its square \(\langle \boldsymbol{A}^{[2]} \rangle_\lambda\). The resulting constraints are appended to \(\mathcal{Z}_{\mathsf{io},0}\) and \(\mathcal{Z}_{\mathsf{io},1}\).

After this backward check, the algorithm performs the next forward fixed-key AESRound by calling Vistrutith.ForwardByNorm on \(\langle \boldsymbol{M}_i \rangle\) and the committed inverse-norm witness \(\langle \boldsymbol{N}_i \rangle\). This again yields a new byte-level forward state, its square, and additional norm-consistency constraints,

<!-- PDF page 88 -->

which are appended to \(\mathcal{Z}_{\mathsf{norm}}\). In this way, each intermediate witness block is checked both backward and forward, thereby linking consecutive rounds of the encryption computation.

The final phase checks the last AES round against the committed ciphertext. The algorithm invokes Vistrutith.BackwardFinalRndByBits on \(\langle \boldsymbol{out} \rangle\) and the final rotated round keys, obtaining the committed bit-level S-box inputs of the last AES round. It then calls Vistrutith.AppendCstrntsByBits once more to enforce consistency between this reconstructed final-round input and the last forward state \(\langle \boldsymbol{A} \rangle_\lambda\) together with its square \(\langle \boldsymbol{A}^{[2]} \rangle_\lambda\). The constraints are appended to \(\mathcal{Z}_{\mathsf{io},0}\) and \(\mathcal{Z}_{\mathsf{io},1}\).

Overall, Vistrutith.EncCstrnts combines three kinds of checks: the norm constraints validating the inverse-norm witness, the input/output consistency constraints linking byte-level and bit-level representations, and the final consistency check against the ciphertext. Hence, the concatenation \(\mathcal{Z}_{\mathsf{norm}} \parallel \mathcal{Z}_{\mathsf{io},0} \parallel \mathcal{Z}_{\mathsf{io},1}\) vanishes exactly when the committed witness \(\langle \boldsymbol{w} \rangle\) is consistent with a correct Vistrutah encryption from \(\boldsymbol{in}\) to \(\boldsymbol{out}\).

**\(\mathsf{Vistrutith.EncCstrnts}(\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \langle \boldsymbol{w} \rangle; \mathsf{param})\)**

**Input:** Commitments to \(\boldsymbol{in} \in \{0, 1\}^{512}\), \(\boldsymbol{out} \in \{0, 1\}^{512}\), and extended witness \(\boldsymbol{w}\) \
**Output:** Three lists of degree-3 commitments \(\mathcal{Z}_{\mathsf{norm}}, \mathcal{Z}_{\mathsf{io},0}, \mathcal{Z}_{\mathsf{io},1}\), all of which must open to zero \
1: \(T \leftarrow R/2\) \
2: **new** \(\mathcal{Z}_{\mathsf{norm}}, \mathcal{Z}_{\mathsf{io},0}, \mathcal{Z}_{\mathsf{io},1}\) \
3: Parse \(\langle \boldsymbol{w} \rangle = \langle \boldsymbol{K} \rangle \parallel \langle \boldsymbol{Q}_0 \rangle \parallel (\langle \boldsymbol{M}_1 \rangle \parallel \langle \boldsymbol{N}_1 \rangle) \parallel \cdots \parallel (\langle \boldsymbol{M}_{T-1} \rangle \parallel \langle \boldsymbol{N}_{T-1} \rangle)\) \
4: //\(\lvert \boldsymbol{K} \rvert = 512, \lvert \boldsymbol{Q}_0 \rvert = 256, \lvert \boldsymbol{M}_i \rvert = 512, \lvert \boldsymbol{N}_i \rvert = 256\) \
5: Parse \(\langle \boldsymbol{K} \rangle = \langle \boldsymbol{k}_0 \rangle \parallel \langle \boldsymbol{k}_1 \rangle \parallel \langle \boldsymbol{k}_2 \rangle \parallel \langle \boldsymbol{k}_3 \rangle\) \
6: //Compute the rotated round-key branches \
7: \(\langle FK_0 \rangle \leftarrow \langle \boldsymbol{k}_0 \rangle\), &emsp; \(\langle FK_1 \rangle \leftarrow \langle \boldsymbol{k}_1 \rangle\) \
8: \((\langle FK_2 \rangle \parallel \langle FK_3 \rangle) \leftarrow \mathsf{Vistrutah.Shuffle}(\langle \boldsymbol{k}_2 \rangle \parallel \langle \boldsymbol{k}_3 \rangle)\) \
9: **for** \(j \in [0, T]\) **do** \
10: &emsp;\(\langle RK_0^{(j)} \rangle \leftarrow \mathsf{Vistrutah.RotByte}_5^j(\langle FK_1 \rangle)\) \
11: &emsp;\(\langle RK_1^{(j)} \rangle \leftarrow \mathsf{Vistrutah.RotByte}_{10}^j(\langle FK_0 \rangle)\) \
12: &emsp;\(\langle RK_2^{(j)} \rangle \leftarrow \mathsf{Vistrutah.RotByte}_5^j(\langle FK_3 \rangle)\) \
13: &emsp;\(\langle RK_3^{(j)} \rangle \leftarrow \mathsf{Vistrutah.RotByte}_{10}^j(\langle FK_2 \rangle)\) \
14: **end for** \
15: //Forward-check the initial fixed-key AESRound using \(\boldsymbol{Q}_0\) \
16: Parse \(\langle \boldsymbol{in} \rangle = \langle \boldsymbol{in}_0 \rangle \parallel \langle \boldsymbol{in}_1 \rangle \parallel \langle \boldsymbol{in}_2 \rangle \parallel \langle \boldsymbol{in}_3 \rangle\). \
17: **for** \(b \in [0 \mathinner{.\,.} 4)\) **do** \
18: &emsp;\(\langle P_b \rangle \leftarrow \mathsf{Vistrutith.BitAddRoundKey}(\langle \boldsymbol{in}_b \rangle, \langle RK_b^{(0)} \rangle)\) \
19: **end for** \
20: \(\langle \boldsymbol{P} \rangle \leftarrow \langle P_0 \rangle \parallel \langle P_1 \rangle \parallel \langle P_2 \rangle \parallel \langle P_3 \rangle\). \
21: \((\langle \boldsymbol{A} \rangle_\lambda, \langle \boldsymbol{A}^{[2]} \rangle_\lambda, \mathcal{Z}) \leftarrow \mathsf{Vistrutith.ForwardByNorm}(\langle \boldsymbol{P} \rangle, \langle \boldsymbol{Q}_0 \rangle, \langle FK_0 \rangle, \ldots, \langle FK_3 \rangle)\) \
22: \(\mathcal{Z}_{\mathsf{norm}} \leftarrow \mathcal{Z}_{\mathsf{norm}} \parallel \mathcal{Z}\) \
23: // For each intermediate step, check the zero-key AESRound backwards and the following fixed-key AESRound forwards \
24: **for** \(i \in [1 \mathinner{.\,.} T)\) **do** \
25: &emsp;\(\langle \boldsymbol{Y}_i \rangle \leftarrow \mathsf{Vistrutith.BackwardZeroRndByBits}(\langle \boldsymbol{M}_i \rangle, \langle RK_0^{(i)} \rangle, \ldots, \langle RK_3^{(i)} \rangle, RC_{i-1})\) \
26: &emsp;Append \(\mathsf{Vistrutith.AppendCstrntsByBits}(\langle \boldsymbol{A} \rangle_\lambda, \langle \boldsymbol{A}^{[2]} \rangle_\lambda, \langle \boldsymbol{Y}_i \rangle)\) to \(\mathcal{Z}_{\mathsf{io},0}\) and \(\mathcal{Z}_{\mathsf{io},1}\). \
27: &emsp;\((\langle \boldsymbol{A} \rangle_\lambda, \langle \boldsymbol{A}^{[2]} \rangle_\lambda, \mathcal{Z}) \leftarrow \mathsf{Vistrutith.ForwardByNorm}(\langle \boldsymbol{M}_i \rangle, \langle \boldsymbol{N}_i \rangle, \langle FK_0 \rangle, \ldots, \langle FK_3 \rangle)\) \
28: &emsp;\(\mathcal{Z}_{\mathsf{norm}} \leftarrow \mathcal{Z}_{\mathsf{norm}} \parallel \mathcal{Z}\) \
29: **end for** \
30: // Check the final AES round backwards from the ciphertext \
31: \(\langle \boldsymbol{Y}_T \rangle \leftarrow \mathsf{Vistrutith.BackwardFinalRndByBits}(\langle \boldsymbol{out} \rangle, \langle RK_0^{(T)} \rangle, \ldots, \langle RK_3^{(T)} \rangle)\) \
32: Append \(\mathsf{Vistrutith.AppendCstrntsByBits}(\langle \boldsymbol{A} \rangle_\lambda, \langle \boldsymbol{A}^{[2]} \rangle_\lambda, \langle \boldsymbol{Y}_T \rangle)\) to \(\mathcal{Z}_{\mathsf{io},0}\) and \(\mathcal{Z}_{\mathsf{io},1}\) \
33: **return** \(\mathcal{Z}_{\mathsf{norm}} \parallel \mathcal{Z}_{\mathsf{io},0} \parallel \mathcal{Z}_{\mathsf{io},1}\)

<!-- PDF page 89 -->

### 8.4 Complete OWF Constraints

This section describes the final QuickSilver relation for the Vistrutah one-way function. We write the public key as \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2) \in \{0, 1\}^{512} \times \{0, 1\}^{512}\), where \(\mathsf{pk}_1\) is the public 512-bit input block and \(\mathsf{pk}_2\) is the public 512-bit output block. The extended witness is obtained from Vistrutith.ExtendWitness, namely \(\boldsymbol{w} = \boldsymbol{K} \parallel \boldsymbol{Q}_0 \parallel (\boldsymbol{M}_1 \parallel \boldsymbol{N}_1) \parallel \cdots \parallel (\boldsymbol{M}_{T-1} \parallel \boldsymbol{N}_{T-1})\) with \(T = R/2\).

Unlike the SM4 and Vistrutah-based variants, Vistrutith does not require a separate nonlinear key-expansion constraint routine. The first 512 witness bits already contain the master key, and all branch keys and rotated round-key branches used by the cipher are public \(\mathbb{F}_2\)-linear functions of it. Therefore the complete OWF relation consists only of two parts: the standard one-bit keyspace-reduction term and the encryption constraints returned by Vistrutith.EncCstrnts. Since the reduction term has degree 2 while Vistrutith.EncCstrnts returns degree-3 commitments, we first define a small lifting routine Deg2To3.

**Deg2To3.** The function Deg2To3 takes a scalar or vector of degree-2 commitments and lifts it to degree 3. It does so by multiplying each entry with a degree-1 commitment to the constant 1, obtained through ConstantToVOLE. Since 1 is the multiplicative identity in the embedded copy of \(\mathbb{F}_2 \subseteq \mathbb{F}_{2^\lambda}\), the committed value is unchanged.

**\(\mathsf{Deg2To3}(\langle \boldsymbol{x} \rangle^2_\lambda)\)**

**Input:** \(\langle \boldsymbol{x} \rangle^2_\lambda = (\langle x_0 \rangle^2_\lambda, \ldots, \langle x_{m-1} \rangle^2_\lambda)\), where \(m \ge 1\); a scalar input is treated as the case \(m = 1\) \
**Output:** \(\langle \boldsymbol{y} \rangle^3_\lambda = (\langle y_0 \rangle^3_\lambda, \ldots, \langle y_{m-1} \rangle^3_\lambda)\), where \(y_i = x_i\) for all \(i\) \
1: \(\langle 1 \rangle \leftarrow \mathsf{ConstantToVOLE}(1)\) \
2: **for** \(i \in [0..m)\) **do** \
3: &emsp;\(\langle y_i \rangle^3_\lambda \leftarrow \langle x_i \rangle^2_\lambda \cdot \langle 1 \rangle\) \
4: **end for** \
5: **return** \(\langle \boldsymbol{y} \rangle^3_\lambda\)

**Vistrutith.OWFConstraints.** This is the main routine that builds the complete Vistrutith OWF relation. It first parses the public key and allocates a fresh buffer \(\langle \boldsymbol{z} \rangle^3_\lambda\) for the accumulated constraints. It then appends the standard keyspace-reduction term \(\langle w[0] \rangle \cdot \langle w[1] \rangle\), lifted to degree 3 using Deg2To3. After that, it turns the public input and output blocks into bitwise VOLE commitments by calling ConstantToVOLE. Finally, it selects the Vistrutith witness slice and calls Vistrutith.EncCstrnts. Since Vistrutith.EncCstrnts already returns degree-3 commitments, no further lifting is needed. The output is the concatenation of the lifted keyspace-reduction term and the encryption constraints.

**\(\mathsf{Vistrutith.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk}; \mathsf{param})\)**

**Input:** Committed witness \(\langle \boldsymbol{w} \rangle\), where \(\boldsymbol{w} \in \mathbb{F}_2^{\ell}\) \
**Output:** Committed constraints \(\langle \boldsymbol{z} \rangle^3_\lambda\), where \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{\le C}\) and the verifier checks that \(\boldsymbol{z} = \mathbf{0}\) \
1: Parse \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2) \in \{0, 1\}^{512} \times \{0, 1\}^{512}\) \
2: **new** \(\langle \boldsymbol{z} \rangle^3_\lambda\), where \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{\le C}\) \
3: \(\langle \tilde{z} \rangle^3_\lambda \leftarrow \mathsf{Deg2To3}(\langle w[0] \rangle \cdot \langle w[1] \rangle)\) // reduce the keyspace by one bit \
4: \(\langle \boldsymbol{z} \rangle^3_\lambda \leftarrow \langle \boldsymbol{z} \rangle^3_\lambda \parallel \langle \tilde{z} \rangle^3_\lambda\) \
5: \(\langle \boldsymbol{in} \rangle \leftarrow \mathsf{ConstantToVOLE}(\mathsf{pk}_1)\) \
6: \(\langle \boldsymbol{out} \rangle \leftarrow \mathsf{ConstantToVOLE}(\mathsf{pk}_2)\) \
7: \(\langle \tilde{\boldsymbol{w}} \rangle \leftarrow \langle \boldsymbol{w}[0..\ell) \rangle\) // Vistrutith uses no separate key-expansion witness \
8: \(\langle \tilde{\boldsymbol{z}} \rangle^3_\lambda \leftarrow \mathsf{Vistrutith.EncCstrnts}(\langle \boldsymbol{in} \rangle, \langle \boldsymbol{out} \rangle, \langle \tilde{\boldsymbol{w}} \rangle; \mathsf{param}, \mathsf{param}_{\mathsf{OWF}})\) \
9: \(\langle \boldsymbol{z} \rangle^3_\lambda \leftarrow \langle \boldsymbol{z} \rangle^3_\lambda \parallel \langle \tilde{\boldsymbol{z}} \rangle^3_\lambda\) \
10: **return** \(\langle \boldsymbol{z} \rangle^3_\lambda\)

<!-- PDF page 90 -->

**Vistrutith.OWFProve and Vistrutith.OWFVerify.** The prover and verifier follow the standard degree-3 QuickSilver interface. The prover first turns every witness bit into a VOLE commitment using one row of \(\boldsymbol{V}\) as the tag. It then embeds the additional \(2\lambda\) mask rows into field elements, computes Vistrutith.OWFConstraints, and parses the resulting degree-3 vector as coefficient vectors \((\boldsymbol{a}_0, \boldsymbol{a}_1, \boldsymbol{a}_2)\). These are hashed together with the corresponding masks to produce \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2)\).

The verifier reconstructs the committed witness values from \(\boldsymbol{d}\), \(\boldsymbol{Q}\), and the challenge \(\Delta = \mathsf{ToField}(\mathsf{chall}_3; \lambda)\). It also reconstructs the mask contribution \(q^* = q_0^* + \Delta \cdot q_1^*\), recomputes \(\mathsf{Vistrutith.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk})\), and hashes the evaluated constraint vector. Finally, it subtracts the terms involving \(\tilde{a}_1\) and \(\tilde{a}_2\) to recover \(\tilde{a}_0\). If the proof is valid, the returned value must match the prover's \(\tilde{a}_0\).

**Vistrutith.OWFProve**\((\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param}, \mathsf{param}_{\mathsf{OWF}})\)

**Input:** \(\boldsymbol{w} \in \{0,1\}^{\ell}\), \(\boldsymbol{u} \in \{0,1\}^{2\lambda}\), \(\boldsymbol{V} \in \{0,1\}^{(\ell+2\lambda)\times\lambda}\), \(\mathsf{pk}\), and \(\mathsf{chall}_2\) \
**Output:** \(\tilde{a}_0, \tilde{a}_1, \tilde{a}_2 \in \mathbb{F}_{2^{\lambda}}\) \
1: **for** \(i \in [0, \ell)\) **do** \
2: &emsp;Let \(\langle w[i] \rangle \leftarrow (\boldsymbol{w}[i], \mathsf{ToField}(\boldsymbol{V}\vert_i; \lambda))\) \
3: **end for** \
4: **for** \(i \in [0, 2\lambda)\) **do** \
5: &emsp;\(v[i] \leftarrow \mathsf{ToField}(\boldsymbol{V}\vert_{\ell+i}; \lambda)\) \
6: **end for** \
7: **for** \(j \in [0, 2)\) **do** \
8: &emsp;\(u_j^* \leftarrow \mathsf{ToField}(\boldsymbol{u}[j\lambda..(j+1)\lambda); \lambda)\) \
9: &emsp;\(v_j^* \leftarrow \sum_{i \in [0..\lambda)} v[i + \lambda j]\alpha_{\lambda}^{i}\) \
10: **end for** \
11: // compute a degree-3 constraint vector \
12: \(\langle \boldsymbol{z} \rangle_{\lambda}^{3} \leftarrow \mathsf{Vistrutith.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk}; \mathsf{param}, \mathsf{param}_{\mathsf{OWF}})\) \
13: Parse \(\langle \boldsymbol{z} \rangle_{\lambda}^{3}\) as \((\boldsymbol{a}_0, \boldsymbol{a}_1, \boldsymbol{a}_2) \in (\mathbb{F}_{2^{\lambda}}^{C})^{3}\) \
14: \(\tilde{a}_0 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_0 \Vert v_0^*))\) \
15: \(\tilde{a}_1 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_1 \Vert (u_0^* + v_1^*)))\) \
16: \(\tilde{a}_2 \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_2 \Vert u_1^*))\) \
17: **return** \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2)\)

**Vistrutith.OWFVerify**\((\boldsymbol{d}, \boldsymbol{Q}, \mathsf{pk}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \tilde{a}_2; \mathsf{param})\)

**Input:** \(\boldsymbol{d} \in \{0,1\}^{\ell}\), \(\boldsymbol{Q} \in \{0,1\}^{(\ell+2\lambda)\times\lambda}\), \(\mathsf{pk}\), \(\mathsf{chall}_2\), \(\mathsf{chall}_3\), \(\tilde{a}_1\), and \(\tilde{a}_2\) \
**Output:** \(\tilde{a}_0 \in \mathbb{F}_{2^{\lambda}}\) \
1: \(\Delta \leftarrow \mathsf{ToField}(\mathsf{chall}_3; \lambda)\) \
2: **for** \(i \in [0..\ell)\) **do** \
3: &emsp;Let \(\langle w[i] \rangle \leftarrow \mathsf{ToField}(\boldsymbol{Q}\vert_i; \lambda) + \boldsymbol{d}[i] \cdot \Delta\) \
4: **end for** \
5: **for** \(i \in [0..2\lambda)\) **do** \
6: &emsp;\(q[i] \leftarrow \mathsf{ToField}(\boldsymbol{Q}\vert_{\ell+i}; \lambda)\) \
7: **end for** \
8: **for** \(j \in [0..2)\) **do** \
9: &emsp;\(q_j^* \leftarrow \sum_{i \in [0..\lambda)} q[i + \lambda j]\alpha_{\lambda}^{i}\) \
10: **end for** \
11: \(q^* \leftarrow q_0^* + \Delta \cdot q_1^*\) \
12: // compute the evaluated constraint vector \
13: \(\langle \boldsymbol{z} \rangle_{\lambda}^{3} \leftarrow \mathsf{Vistrutith.OWFConstraints}(\langle \boldsymbol{w} \rangle, \mathsf{pk}; \mathsf{param}, \mathsf{param}_{\mathsf{OWF}})\) \
14: Parse \(\langle \boldsymbol{z} \rangle_{\lambda}^{3}\) as \(\boldsymbol{b} \in \mathbb{F}_{2^{\lambda}}^{C}\) // \(\boldsymbol{b} = \boldsymbol{a}_0 + \Delta\boldsymbol{a}_1 + \Delta^2\boldsymbol{a}_2\) \
15: \(\tilde{q} \leftarrow \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{b} \Vert q^*))\) \
16: // recover the prover's \(\tilde{a}_0\) \
17: **return** \(\tilde{q} - \tilde{a}_1 \cdot \Delta - \tilde{a}_2 \cdot \Delta^2\)

<!-- PDF page 91 -->

### 8.5 Construction of Vistrutith

Based on the building blocks and functions described above, this section gives the formal construction of the Vistrutith signature scheme.

#### 8.5.1 Key Generation

The Vistrutith.KeyGen algorithm describes the key generation procedure for Vistrutith based on Vistrutah. On input the public parameters param, the algorithm first samples a key vector \(\boldsymbol{k} \in \{0,1\}^{\lambda}\) uniformly at random, subject to the condition that the first two bits do not simultaneously satisfy \(k[0] \wedge k[1] = 1\). It then samples an input vector \(\boldsymbol{x} \in \{0,1\}^{\lambda}\) uniformly at random.

The algorithm computes \(\boldsymbol{y} \leftarrow \mathsf{Vistrutah}_{\boldsymbol{k}}(\boldsymbol{x})\), sets \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\), and outputs \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\), where \(\boldsymbol{k}\) is treated as the secret Vistrutah key and \(\boldsymbol{x}\) as the public input. The algorithm then returns \((\mathsf{sk}, \mathsf{pk})\).

**Vistrutith.KeyGen**\((\mathsf{param})\)

**Input:** Public parameters \(\mathsf{param}\) \
**Output:** Secret key \(\mathsf{sk} \in (\{0,1\}^{\lambda}, \{0,1\}^{\lambda})\) and public key \(\mathsf{pk} \in (\{0,1\}^{\lambda}, \{0,1\}^{\lambda})\) \
1: **repeat** \
2: &emsp;\(\boldsymbol{k} \leftarrow \{0,1\}^{\lambda}\) \
3: **until** \(\boldsymbol{k}[0] \wedge \boldsymbol{k}[1] = 0\) \
4: \(\boldsymbol{x} \leftarrow \{0,1\}^{\lambda}\) \
5: \(\boldsymbol{y} \leftarrow \mathsf{Vistrutah}_{\boldsymbol{k}}(\boldsymbol{x})\) \
6: \(\mathsf{sk} \leftarrow (\boldsymbol{x}, \boldsymbol{k})\) // public input, secret Vistrutah key \
7: \(\mathsf{pk} \leftarrow (\boldsymbol{x}, \boldsymbol{y})\) // public input, public output \
8: **return** \((\mathsf{sk}, \mathsf{pk})\)

<!-- PDF page 92 -->

#### 8.5.2 Signing

**Vistrutith.Sign**\((\mathsf{msg}, \mathsf{sk}, \mathsf{pk}; \mathsf{param})\)

**Input:** Message \(\mathsf{msg}\), secret key \(\mathsf{sk} = (\mathsf{sk}_1, \mathsf{sk}_2)\), public key \(\mathsf{pk} = (\mathsf{pk}_1, \mathsf{pk}_2)\), public parameters \(\mathsf{param}\) \
**Output:** Signature \(\sigma\) \
1: \(\mathsf{ctr} \leftarrow 0\) // 32-bit int \
2: \(\rho \leftarrow \{0,1\}^{\xi}\) // Signature randomness \
3: \(\mu \leftarrow \mathsf{H}_2^0(\mathsf{pk} \parallel \mathsf{msg}; 2\lambda)\) \
4: \((r, \mathsf{iv}^{\mathsf{pre}}) \leftarrow \mathsf{H}_3(\mathsf{sk}_2 \parallel \mu \parallel \rho; \lambda + \lambda_{\mathsf{iv}})\) \
5: \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\) \
6: \((\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow \mathsf{VOLECommit}(r, \mathsf{iv}, \ell + 3\lambda + B; \mathsf{param})\) // \(d = 3\) for Vistrutith \
7: \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda + 64)\) \
8: // VOLE consistency check \
9: \(\tilde{\boldsymbol{u}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{u}) \in \{0,1\}^{\lambda+B}\) \
10: \(\tilde{\boldsymbol{V}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{V}) \in \{0,1\}^{(\lambda+B)\times\lambda}\) \
11: \(\boldsymbol{w} \leftarrow \mathsf{Vistrutith.ExtendWitness}(\mathsf{sk}_2, \mathsf{sk}_1; \mathsf{param}) \in \{0,1\}^{\ell}\) \
12: \(\boldsymbol{d} \leftarrow \boldsymbol{w} \oplus \boldsymbol{u}_{[0,\ell)}\) // Mask extended witness \
13: \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}} \parallel \boldsymbol{d}; 3\lambda + 64)\) \
14: // QuickSilver proof \
15: \(\boldsymbol{u} \leftarrow \boldsymbol{u}_{[\ell,\ell+2\lambda)}\) // drop last \(\lambda + B\) bits \
16: \(\boldsymbol{V} \leftarrow \boldsymbol{V}_{[0,\ell+2\lambda)} \in \{0,1\}^{(\ell+2\lambda)\times\lambda}\) // drop last \(\lambda + B\) rows \
17: \((\tilde{a}_0, \tilde{a}_1, \tilde{a}_2) \leftarrow \mathsf{Vistrutith.OWFProve}(\boldsymbol{w}, \boldsymbol{u}, \boldsymbol{V}, \mathsf{pk}, \mathsf{chall}_2; \mathsf{param})\) \
18: **repeat** \
19: &emsp;\(\mathsf{chall}_3 \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \tilde{a}_2 \parallel \mathsf{ctr}; \lambda)\) \
20: &emsp;**if** \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}, \lambda) \neq 0^{w_{\mathsf{grind}}}\) **then** \
21: &emsp;&emsp;\(\mathsf{ctr} \leftarrow \mathsf{ctr} + 1\) \
22: &emsp;&emsp;**continue** \
23: &emsp;**end if** \
24: &emsp;\(I \leftarrow \mathsf{DecodeChall}(\mathsf{chall}_3[0, \lambda - w_{\mathsf{grind}}); \mathsf{param})\) \
25: &emsp;\(\mathsf{decom}_I \leftarrow \mathsf{BAVC.Open}(\mathsf{decom}, I; \mathsf{param})\) \
26: **until** \(\mathsf{decom}_I \neq \perp\) \
27: **return** \(\sigma \leftarrow (\{\boldsymbol{c}_i\}_{i \in [1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \tilde{a}_2, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr})\)

Compared with uBlockith, the signing procedures of Vistrutith follow exactly the same high-level structure, including message binding and IV derivation, VOLE commitment and consistency checking, OWF proof generation, and the final grinding-based opening step. The degrees of constraints are both 3. The only difference is that Vistrutith invokes the OWF functions corresponding to Vistrutah instead of uBlock. Further, as the key schedule routine of Vistrutah does not involve any non-linear S-boxes, we do not introduce any EM variants.

<!-- PDF page 93 -->

#### 8.5.3 Verifying

**Vistrutith.Verify**\((\mathsf{msg}, \mathsf{pk}, \sigma; \mathsf{param})\)

**Input:** Message \(\mathsf{msg}\), public key \(\mathsf{pk}\), signature \(\sigma\), public parameters \(\mathsf{param}\) \
**Output:** \(\mathsf{true}\) or \(\mathsf{false}\) \
1: Parse \(\sigma = \left(\{\boldsymbol{c}_i\}_{i \in [1,\tau)}, \tilde{\boldsymbol{u}}, \boldsymbol{d}, \tilde{a}_1, \tilde{a}_2, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr}\right)\) \
2: \(\mu \leftarrow \mathsf{H}_2^0(\mathsf{pk} \parallel \mathsf{msg}; 2\lambda)\) \
3: \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}}; \lambda_{\mathsf{iv}})\) \
4: **if** \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}, \lambda) \neq 0^{w_{\mathsf{grind}}}\) **then** \
5: &emsp;**return** \(\mathsf{false}\) \
6: **end if** \
7: // Reconstruct VOLEs and check commitment \
8: \((\mathsf{com}, \boldsymbol{Q}) \leftarrow \mathsf{VOLEReconstruct}(\mathsf{decom}_I, \mathsf{chall}_3[0, \lambda - w_{\mathsf{grind}}), \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}; \mathsf{param})\) \
9: **if** \(\mathsf{VOLEReconstruct}\) returned \(\perp\) **then** \
10: &emsp;**return** \(\mathsf{false}\) \
11: **end if** \
12: \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \parallel \mathsf{com} \parallel \boldsymbol{c}_1 \parallel \cdots \parallel \boldsymbol{c}_{\tau-1} \parallel \mathsf{iv}; 5\lambda + 64)\) \
13: // Apply the VOLE correction values and check consistency \
14: \(\tilde{\boldsymbol{Q}} \leftarrow \mathsf{VOLEHash}(\mathsf{chall}_1, \boldsymbol{Q}) \in \{0,1\}^{(\lambda+B)\times\lambda}\) \
15: Parse \(\mathsf{chall}_3 = (\delta_0, \ldots, \delta_{\lambda-1}) \in \{0,1\}^{\lambda}\) \
16: \(\tilde{\boldsymbol{V}}' \leftarrow \tilde{\boldsymbol{Q}} \oplus [\delta_0 \cdot \tilde{\boldsymbol{u}} \;\; \cdots \;\; \delta_{\lambda-1} \cdot \tilde{\boldsymbol{u}}]\) \
17: \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2(\mathsf{chall}_1 \parallel \tilde{\boldsymbol{u}} \parallel \tilde{\boldsymbol{V}}' \parallel \boldsymbol{d}; 3\lambda + 64)\) \
18: // Compute \(\tilde{a}_0\) \
19: \(\tilde{a}_0 \leftarrow \mathsf{Vistrutith.OWFVerify}(\boldsymbol{d}, \boldsymbol{Q}_{[0,\ell+2\lambda)}, \mathsf{chall}_2, \mathsf{chall}_3, \tilde{a}_1, \tilde{a}_2, \mathsf{pk}; \mathsf{param})\) \
20: Compute \(\mathsf{chall}_3' \leftarrow \mathsf{H}_2^3(\mathsf{chall}_2 \parallel \tilde{a}_0 \parallel \tilde{a}_1 \parallel \tilde{a}_2 \parallel \mathsf{ctr}; \lambda)\) \
21: **return** \(\mathsf{true}\) if \(\mathsf{chall}_3 = \mathsf{chall}_3'\) else \(\mathsf{false}\)

Relative to uBlockith, the Vistrutith differs only in the concrete OWF instantiation, *i.e.*, using Vistrutith.OWFVerify instead of uBlockith.OWFVerify. The remaining steps are identical.

## 9 Security Statements and Analysis

This section presents the security statements and analyses of our signature schemes. Since our schemes preserve the protocol structure of FAEST and only replace the concrete instantiations of the underlying cryptographic primitives, such as using a larger field and replacing the PRGs and hash functions, our security proofs essentially follow those of FAEST, with the corresponding assumptions and parameters adjusted accordingly.

### 9.1 Theoretical Security

#### 9.1.1 Security Targets and Model

We prove the *existential unforgeability against chosen-message attacks* (EUF-CMA) security of our signature schemes in both the ROM and the QROM. We first establish *existential unforgeability against key-only attacks* (EUF-KO), where the adversary is given only the public key and must output a valid forgery. We then extend this notion to EUF-CMA, where the adversary is additionally given access to a signing oracle, which returns a valid signature given a message.

**Definition 4 (EUF-CMA and EUF-KO Security in the ROM or QROM).** Let \(\mathsf{M} \in \{\mathrm{ROM}, \mathrm{QROM}\}\). A signature scheme

\[
\mathsf{SIG} = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})
\]

<!-- PDF page 94 -->

**\(\boxed{\mathsf{ExpEUFCMA}}\) \(\mathsf{ExpEUFKO}\)** \
1 : \(\mathcal{M} := \emptyset\) \
2 : \((\mathsf{pk}, \mathsf{sk}) \leftarrow \mathsf{KeyGen}(\mathsf{param})\) \
3 : \((\mathsf{msg}, \sigma) \leftarrow \mathcal{A}^{\mathsf{H}_{\mathsf{M}}, \boxed{\mathsf{OSign}}}(\mathsf{param}, \mathsf{pk})\) \
4 : **return** \(\mathsf{Verify}^{\mathsf{H}_{\mathsf{M}}}(\mathsf{msg}, \mathsf{pk}, \sigma; \mathsf{param}) \wedge \mathsf{msg} \notin \mathcal{M}\)

**\(\mathsf{OSign}(\mathsf{msg})\)** \
1 : \(\mathcal{M} := \mathcal{M} \cup \{\mathsf{msg}\}\) \
2 : **return** \(\mathsf{Sign}^{\mathsf{H}_{\mathsf{M}}}(\mathsf{sk}, \mathsf{msg})\)

**Fig. 3:** The \(\boxed{\mathsf{EUF\text{-}CMA}}\) and EUF-KO security experiments in the ROM/QROM. Here \(\mathsf{M} \in \{\mathrm{ROM}, \mathrm{QROM}\}\), and \(\mathsf{H}_{\mathsf{M}}\) denotes classical access to the random oracle(s) in the ROM and quantum access in the QROM. Only in EUF-CMA does \(\mathcal{A}\) get access to \(\mathsf{OSign}\).

is EUF-CMA (resp., EUF-KO) secure in model \(\mathsf{M}\) if every efficient adversary has at most negligible advantage of winning the EUF-CMA (resp., EUF-KO) security experiment in Figure 3.

In the ROM, the adversary is a PPT algorithm with classical oracle access to the random oracle(s). In the QROM, the adversary is a QPT algorithm with quantum access to the random oracle(s). In both models, the signing oracle \(\mathsf{OSign}\) is classical. We write

\[
\mathsf{AdvEUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}} = \mathrm{Pr}[\mathsf{ExpEUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}} = 1],
\]

and analogously

\[
\mathsf{AdvEUFKO}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}} = \mathrm{Pr}[\mathsf{ExpEUFKO}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}} = 1].
\]

The security proofs follow the same high-level strategy as FAEST. In the ROM, we first prove EUF-KO security by viewing a valid signature forgery as an accepting non-interactive ZKP. The proof proceeds through a sequence of games: the public key is first replaced by a lossy and random-looking instance under the pseudo-randomness of block ciphers, and then any accepting forgery is reduced to breaking the soundness of the corresponding interactive ZKP, except with negligible probability due to random-oracle collisions, preimage attacks, or incorrect guesses of Fiat–Shamir challenges. The EUF-KO result is then lifted to EUF-CMA security by simulating the signing oracle using the honest-verifier zero-knowledge property of the proof system and programming the Fiat–Shamir random oracles. Intuitively, the honest-verifier zero-knowledge property guarantees that such transcripts can be generated without knowing the witness, namely the secret key, while remaining indistinguishable from honestly generated transcripts. Therefore, in the security reduction, the simulator can answer signing queries even though it only receives the public key and does not know the corresponding secret key. To make the simulated transcript pass verification after applying the Fiat–Shamir transform, the simulator programs the random oracles so that the hash outputs coincide with the simulated challenges. The unpredictability of the commitments ensures that the adversary has not queried these random-oracle inputs in advance, except with negligible probability, and hence the programming is not detected.

In the QROM, the same conceptual reduction from EUF-CMA to EUF-KO is used, but the proof must account for quantum superposition queries to the random oracles. Hence, ordinary random-oracle programming is replaced by standard QROM reprogramming tools, such as adaptive reprogramming and compressed-oracle arguments. Following the FAEST proof, the non-interactive proof is interpreted as a Fiat–Shamir transform of a suitable multi-round interactive proof, so that round-by-round (RBR) soundness can be applied in the presence of quantum-accessible random oracles. The resulting bounds differ from the ROM bounds mainly by the usual quantum query losses and by replacing classical unpredictability arguments with their quantum analogues.

**Multi-key EUF-CMA.** We additionally define the multi-key EUF-CMA security, which captures the security of a signature scheme when an adversary is given several independently generated public keys and may adaptively request signatures under any of them. The adversary wins if it outputs a valid signature on a fresh message under one of these public keys.

This notion is needed due to the limitation of FAEST's proof to meet the NGGC's signing-query requirement. NGGC requires that a single key pair should support signing and verification

<!-- PDF page 95 -->

**\(\mathsf{ExpMK\text{-}EUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}}(U)\)** \
1 : \(\mathcal{M} := \emptyset\) \
2 : **for** \(i \in [U]\) **do** \
&emsp;\((\mathsf{pk}_i, \mathsf{sk}_i) \leftarrow \mathsf{KeyGen}(\mathsf{param})\) \
3 : \((i^{\star}, \mathsf{msg}^{\star}, \sigma^{\star}) \leftarrow \mathcal{A}^{\mathsf{H}_{\mathsf{M}}, \mathsf{OSign}}(\mathsf{param}, \mathsf{pk}_1, \ldots, \mathsf{pk}_U)\) \
4 : **return** \(i^{\star} \in [U] \wedge \mathsf{Verify}^{\mathsf{H}_{\mathsf{M}}}(\mathsf{msg}^{\star}, \mathsf{pk}_{i^{\star}}, \sigma^{\star}; \mathsf{param})\) \
&emsp;\(\wedge (i^{\star}, \mathsf{msg}^{\star}) \notin \mathcal{M}\)

**\(\mathsf{OSign}(i, \mathsf{msg})\)** \
1 : **if** \(i \notin [U]\) **then return** \(\perp\) \
2 : \(\mathcal{M} := \mathcal{M} \cup \{(i, \mathsf{msg})\}\) \
3 : **return** \(\mathsf{Sign}^{\mathsf{H}_{\mathsf{M}}}(\mathsf{sk}_i, \mathsf{msg})\)

**Fig. 4:** The multi-key EUF-CMA security experiment in the ROM/QROM for \(U\) keys, where \([U] = \{1, \ldots, U\}\). Here \(\mathsf{M} \in \{\mathrm{ROM}, \mathrm{QROM}\}\), and \(\mathsf{H}_{\mathsf{M}}\) denotes classical access to the random oracle(s) in the ROM and quantum access in the QROM. The signing oracle is classical and records queried pairs \((i, \mathsf{msg})\).

for at least \(2^{64}\) distinct messages, and the overall EUF-CMA experiment should allow \(Q_{\mathsf{sig}} = 2^{80}\) signing queries. However, for our signature schemes and FAEST, the EUF-CMA proof relies on the PRGs using a 128-bit IV, and the hiding and simulation arguments use a divergence-based analysis that is bounded for at most \(2^{64}\) signing queries under a fixed key. Although this can be handled by enlarging the size of IV to 256 bits, at the 128-bit security, the maximum size of IV is 128 bits when using PRGs with a block size of 128 bits. Then, requiring one key pair to answer \(2^{80}\) signing queries would fall outside the range covered by the existing proof.

We address this mismatch by interpreting the NGGC bound in a multi-key setting. Concretely, we consider \(U = 2^{16}\) independently generated key pairs, and each key is used for at most \(q = 2^{64}\) signing queries. The total number of signing queries is then \(Q_{\mathsf{sig}} = U \cdot q = 2^{16} \cdot 2^{64} = 2^{80}\). This preserves the per-key bound as in the FAEST proof while matching the global signing-query bound and single-key-signing bound required by NGGC.

**Definition 5 (Multi-key EUF-CMA Security in the ROM or QROM).** Let \(U = U(\lambda)\) be the number of keys and \(\mathsf{M} \in \{\mathrm{ROM}, \mathrm{QROM}\}\). A signature scheme

\[
\mathsf{SIG} = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})
\]

is \(U\)-key EUF-CMA secure in model \(\mathsf{M}\) if every efficient adversary has at most negligible advantage of winning \(\mathsf{ExpMK\text{-}EUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}}(U)\).

In the ROM, the adversary is a PPT algorithm with classical oracle access to the random oracle(s). In the QROM, the adversary is a QPT algorithm with quantum access to the random oracle(s). In both models, the signing oracle is classical.

We write

\[
\mathsf{AdvMK\text{-}EUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}}(U) = \mathrm{Pr}[\mathsf{ExpMK\text{-}EUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}}(U) = 1].
\]

According to the union bound, the advantage of any multi-key adversary \(\mathcal{A}\) can be bounded by the sum of its success probabilities for forging under each individual public key. Therefore, for suitable single-key adversaries \(\mathcal{B}_i\) derived from \(\mathcal{A}\), we have

\[
\mathsf{AdvMK\text{-}EUFCMA}_{\mathcal{A},\mathsf{M}}^{\mathsf{SIG}}(U) \le \sum_{i \in [U]} \mathsf{AdvEUFCMA}_{\mathcal{B}_i,\mathsf{M}}^{\mathsf{SIG}} \le U \cdot \max_{i \in [U]} \mathsf{AdvEUFCMA}_{\mathcal{B}_i,\mathsf{M}}^{\mathsf{SIG}}. \tag{28}
\]

#### 9.1.2 Building Blocks

This section gives basic notations and premilinaries that will be used in the following context.

**PRP advantage.** We use the standard PRP advantage notation. Let \(P : \mathcal{K} \times \mathcal{M} \to \mathcal{M}\) be a block cipher, where for every key \(k \in \mathcal{K}\), the map \(P(k, \cdot)\) is a permutation over \(\mathcal{M}\). A PRP distinguisher \(\mathcal{D}\) is an oracle algorithm that is given oracle access to a pair of permutations \((O, O^{-1})\) and outputs

<!-- PDF page 96 -->

a bit. Its goal is to distinguish whether \(O = P(k, \cdot)\) for a uniformly random key \(k \leftarrow \mathcal{K}\), or whether \(O = \pi\) for a uniformly random permutation \(\pi \leftarrow \mathrm{Perm}(\mathcal{M})\), where \(\mathrm{Perm}(\mathcal{M})\) denotes the set of all permutations over \(\mathcal{M}\). We define the PRP advantage of \(\mathcal{D}\) against \(P\) as

\[
\mathsf{AdvPRP}_{\mathcal{D}}^{P} = \left\lvert \mathrm{Pr}\left[\mathcal{D}^{P(k,\cdot),P^{-1}(k,\cdot)} = 1 : k \leftarrow \mathcal{K}\right] - \mathrm{Pr}\left[\mathcal{D}^{\pi,\pi^{-1}} = 1 : \pi \leftarrow \mathrm{Perm}(\mathcal{M})\right] \right\rvert. \tag{29}
\]

When we want to make the query budget explicit, we write \(\mathsf{AdvPRP}_{\mathcal{D}}^{P}[q]\) for the same advantage, under the additional restriction that \(\mathcal{D}\) makes at most \(q\) oracle queries in total to its challenge oracles. Here the query count includes both forward and inverse oracle queries. We also write

\[
\mathsf{AdvPRP}^{P}[q] = \max_{\mathcal{D} : Q_{\mathcal{D}} \le q} \mathsf{AdvPRP}_{\mathcal{D}}^{P}
\]

for the maximum advantage over all distinguishers making at most \(q\) oracle queries.

**OWF advantage.** We also use the standard OWF advantage notation. Let \(F : \mathcal{X} \to \mathcal{Y}\) be a deterministic function. An OWF adversary \(\mathcal{A}\) is given \(y = F(x)\) for a uniformly random \(x \leftarrow \mathcal{X}\), and outputs a candidate preimage \(x' \in \mathcal{X}\). We define the OWF advantage of \(\mathcal{A}\) against \(F\) as

\[
\mathsf{AdvOWF}_{\mathcal{A}}^{F} = \mathrm{Pr}[F(x') = y : x \leftarrow \mathcal{X},\ y := F(x),\ x' \leftarrow \mathcal{A}(y)]\,. \tag{30}
\]

**Almost-injective PRG.** We use the almost-injective property of PRGs [21]. For a fixed IV and tweak, consider the function that maps a PRG key \(k\) to the output \(\mathsf{PRG}(k, \mathsf{iv}, \mathsf{twk})\). The property says that it should be hard to find an output value \(y\) that can be produced by two distinct keys. Equivalently, except with negligible probability, there should not exist \(k \neq k'\) such that

\[
\mathsf{PRG}(k, \mathsf{iv}, \mathsf{twk}) = \mathsf{PRG}(k', \mathsf{iv}, \mathsf{twk}) = y.
\]

This property is stronger than ordinary collision resistance in the following sense: the adversary does not need to output two colliding keys, but only an output value that has at least two distinct preimages. In our security proof, this property is used to rule out extraction failures in PRG-based leaf commitments. We next recall the definitions.

**Definition 6 (Almost-injective PRG [21]).** Let \(\mathsf{PRG}(k, \mathsf{iv}, \mathsf{twk})\) be an IV-based tweakable PRG as defined in the PRG algorithm, where \(k \in \mathcal{K}_{\lambda} = \{0,1\}^{\lambda}\), \(\mathsf{iv} \in \mathcal{I}_{\lambda}\), and \(\mathsf{twk} \in \mathcal{T}_{\lambda}\). Consider the following game, parameterized by \(Q_{\mathsf{out}}\).

1. The adversary \(\mathcal{A}\) outputs an IV \(\mathsf{iv} \in \mathcal{I}_{\lambda}\) together with \(Q_{\mathsf{out}}\) tuples \(\left(\mathsf{twk}_j, y_j\right)_{j \in [1..Q_{\mathsf{out}}]}\)
2. If, for some \(j \in [1..Q_{\mathsf{out}}]\), there exist two distinct keys \(k \neq k'\) in \(\mathcal{K}_{\lambda}\) such that \(\mathsf{PRG}(k, \mathsf{iv}, \mathsf{twk}_j) = y_j = \mathsf{PRG}(k', \mathsf{iv}, \mathsf{twk}_j)\), then the game outputs 1; otherwise, it outputs 0.

We define the advantage of \(\mathcal{A}\) in this game as

\[
\mathsf{AdvInj}_{\mathcal{A}}^{\mathsf{PRG}}[Q_{\mathsf{out}}] = \mathrm{Pr}[\text{the game outputs } 1].
\]

We say that PRG is almost injective if, for every polynomial-time adversary \(\mathcal{A}\) and every polynomial \(Q_{\mathsf{out}}\), the advantage \(\mathsf{AdvInj}_{\mathcal{A}}^{\mathsf{PRG}}[Q_{\mathsf{out}}]\) is negligible.

We assume our PRGs are almost-injective if modeling them as ideal ciphers. Following the heuristic analysis of FAEST, the almost-injectivity advantage is estimated as as

\[
\mathsf{AdvInj}_{\mathcal{A}}^{\mathsf{PRG}}[Q_{\mathsf{out}}] \lesssim \frac{Q_{\mathsf{C}}(Q_{\mathsf{C}} - Q_{\mathsf{out}})}{2^{2\lambda}} + \frac{Q_{\mathsf{out}}}{2^{2\lambda}}, \tag{31}
\]

where we model the block cipher \(\mathsf{C}\) as an ideal cipher and assume a bound \(Q_{\mathsf{C}}\) on ideal cipher queries. Basically, the adversary gets non-negligible advantages only when the query numbers are larger than \(2^{\lambda}\).

Definition 6 describes the case of a single IV, which can be naturally extended to the case of multiple IVs as described in Definition 7.

<!-- PDF page 97 -->

**Definition 7 (Multi-IV almost-injective PRG).** Let \(\mathsf{PRG}(k, \mathsf{iv}, \mathsf{twk})\) be an IV-based tweakable PRG as in Definition 6. Consider the following game, parameterized by \(Q_{\mathsf{iv}}\) and \(Q_{\mathsf{out}}\).

1. The adversary \(\mathcal{A}\) outputs \(Q_{\mathsf{iv}}\) IVs

    \[
    \mathsf{iv}_i \in \mathcal{I}_{\lambda} \quad \text{for } i \in [1..Q_{\mathsf{iv}}],
    \]

    together with \(Q_{\mathsf{out}}\) tuples for each IV,

    \[
    \left(\mathsf{twk}_{i,j}, y_{i,j}\right)_{j \in [1..Q_{\mathsf{out}}]}.
    \]

2. If there exist \(i \in [1..Q_{\mathsf{iv}}]\), \(j \in [1..Q_{\mathsf{out}}]\), and two distinct keys \(k \neq k'\) in \(\mathcal{K}_{\lambda}\) such that

    \[
    \mathsf{PRG}(k, \mathsf{iv}_i, \mathsf{twk}_{i,j}) = y_{i,j} = \mathsf{PRG}(k', \mathsf{iv}_i, \mathsf{twk}_{i,j}),
    \]

    then the game outputs 1; otherwise, it outputs 0.

We define the advantage of \(\mathcal{A}\) in this game as

\[
\mathsf{AdvInj}_{\mathcal{A}}^{\mathsf{PRG}}[Q_{\mathsf{iv}}, Q_{\mathsf{out}}] = \mathrm{Pr}[\text{the game outputs } 1].
\]

We say that PRG is multi-IV almost injective if, for every polynomial-time adversary \(\mathcal{A}\) and every polynomials \(Q_{\mathsf{iv}}\) and \(Q_{\mathsf{out}}\), the advantage \(\mathsf{AdvInj}_{\mathcal{A}}^{\mathsf{PRG}}[Q_{\mathsf{iv}}, Q_{\mathsf{out}}]\) is negligible.

The single-IV notion of Definition 6 corresponds to the special case that \(Q_{\mathsf{iv}} = 1\). By a union-bound argument, if the single-IV advantage is bounded by \(\epsilon(Q_{\mathsf{out}})\), then the multi-IV advantage is bounded by \(Q_{\mathsf{iv}} \cdot \epsilon(Q_{\mathsf{out}})\).

**Keyed-hash PRF advantage.** Let \(\mathcal{K} = \{0,1\}^{\lambda}\), let \(\mathcal{X}\) be an input domain, and let \(\mathcal{Y}\) be an output range. For a random oracle \(H : \{0,1\}^* \to \mathcal{Y}\), define the keyed-hash function

\[
F_k^H(x) := H(x \Vert k).
\]

A PRF distinguisher \(\mathcal{A}\) is given oracle access to the public random oracle \(H\) and to a challenge oracle \(O : \mathcal{X} \to \mathcal{Y}\), and outputs a bit. Its goal is to distinguish whether \(O = F_k^H\) for a uniformly random key \(k \leftarrow \mathcal{K}\), or whether \(O = R\) for a uniformly random function \(R \leftarrow \mathrm{Func}(\mathcal{X}, \mathcal{Y})\) independent of \(H\). We define

\[
\begin{aligned}
\mathsf{AdvPRF}_{\mathcal{A}}^{\mathsf{KH}} &= \left\lvert \mathrm{Pr}\left[\mathcal{A}^{H,F_k^H} = 1 : H \leftarrow \mathrm{Func}(\{0,1\}^*, \mathcal{Y}),\ k \leftarrow \mathcal{K}\right] \right. \\
&\quad \left. - \mathrm{Pr}\left[\mathcal{A}^{H,R} = 1 : H \leftarrow \mathrm{Func}(\{0,1\}^*, \mathcal{Y}),\ R \leftarrow \mathrm{Func}(\mathcal{X}, \mathcal{Y})\right] \right\rvert.
\end{aligned} \tag{32}
\]

When the query budget is explicit, we write \(\mathsf{AdvPRF}_{\mathcal{A}}^{\mathsf{KH}}[q_H, q_F]\) for adversaries making at most \(q_H\) queries to \(H\) and at most \(q_F\) queries to the challenge oracle \(O\).

Let \(\epsilon := \max_{x \in \mathcal{X},\, u \in \{0,1\}^*} \mathrm{Pr}_{k \leftarrow \mathcal{K}}[\mathsf{enc}(x, k) = u]\). By the standard split-key PRF bound for hash-based constructions in the ROM, we have \(\mathsf{AdvPRF}_{\mathcal{A}}^{\mathsf{KH}}[q_H, q_F] \le q_H\, 2^{-\lambda}\) [44]. A looser per-query hybrid bound, useful when each of the \(q_F\) invocations uses an independent hidden seed, is

\[
\mathsf{AdvPRF}_{\mathcal{A}}^{\mathsf{KH}}[q_H, q_F] \le q_H q_F\, 2^{-\lambda}.
\]

In the QROM, the split-key PRF bound of Don, Fehr, and Huang [45] gives

\[
\mathsf{AdvQPRF}_{\mathcal{A}}^{\mathsf{KH}}[q_H, q_F] \le 4\sqrt{2q_F^2 q_H \epsilon} + 4\sqrt{2q_H^2 q_F \epsilon}.
\]

Thus, for a uniform \(\lambda\)-bit hidden key,

\[
\mathsf{AdvQPRF}_{\mathcal{A}}^{\mathsf{KH}}[q_H, q_F] \le 4\sqrt{\frac{2q_F^2 q_H}{2^{\lambda}}} + 4\sqrt{\frac{2q_H^2 q_F}{2^{\lambda}}}. \tag{33}
\]

<!-- PDF page 98 -->

#### 9.1.3 Security Analysis of Block Ciphers as OWFs

The formal security proof of our signature schemes relies on the PRG security, which seems stronger than the one-wayness. However, from the perspective of practical attacks, it is easy to break the security of signature schemes by breaking the one-wayness of OWFs to recover the secret key, and we are not aware of any attack strategy for forging a signature without actually inverting the OWFs. Hence, we provide some formal analysis of the one-wayness of our two OWF instantiations.

**Standard block ciphers.** As in Lemma 6, Chase *et al.* [37] show that it is feasible to use a block cipher, with key size equal to the block size and viewed as a PRP, to instantiate an OWF.

**Lemma 6 (Security of block-cipher-based OWFs [37]).** Let \(P : \mathcal{K} \times \mathcal{M} \to \mathcal{M}\) be a PRP. For any fixed \(x \in \mathcal{M}\), define

\[
F_x(k) = P(k, x).
\]

Then \(F_x\) is an OWF. Concretely, any adversary \(\mathcal{A}\) against the OWF \(F_x\) can be turned into an adversary \(\mathcal{A}'\) against the PRP \(P\), such that

\[
\mathsf{AdvOWF}_{\mathcal{A}}^{F_x} \le \left(1 + \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert}\right) \mathsf{AdvPRP}_{\mathcal{A}'}^{P} + \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert(\lvert\mathcal{M}\rvert - 1)}.
\]

The reduction is tight such that the adversary \(\mathcal{A}'\) makes at most 2 queries to the PRP oracle and takes computation similar to \(\mathcal{A}\) plus one extra PRP evaluation.

In Chinith, we use block ciphers with \(\lvert\mathcal{K}\rvert = \lvert\mathcal{M}\rvert = 2^{\lambda}\) as OWFs and assume that they are PRP-secure. By Lemma 6, for every OWF adversary \(\mathcal{A}\), there exists a PRP adversary \(\mathcal{A}'\) such that

\[
\mathsf{AdvOWF}_{\mathcal{A}}^{F_x} \le 2 \cdot \mathsf{AdvPRP}_{\mathcal{A}'}^{P} + \frac{1}{2^{\lambda} - 1} \le 2 \cdot \mathsf{AdvPRP}_{\mathcal{A}'}^{P} + 2^{-\lambda+1}. \tag{34}
\]

**Even-Mansour Constructions.** The Even-Mansour construction [36] is a way to construct a block cipher \(F\) from a random permutation \(\pi\). We follow the proof of [38] and give a lemma below.

**Lemma 7 (Security of Even–Mansour-based OWFs [38]).** Let \(\mathcal{M} = \{0,1\}^{\lambda}\) and let \(P : \mathcal{X} \times \mathcal{M} \to \mathcal{M}\) be a block cipher. For a fixed public value \(x \in \mathcal{X}\), write \(\pi_x(\cdot) = P(x, \cdot)\). In the ideal-permutation model, \(\pi_x\) is modeled as a uniformly random permutation over \(\mathcal{M}\). Define the Even–Mansour OWF

\[
F_{\pi_x}(k) = \pi_x(k) \oplus k = P(x, k) \oplus k.
\]

Then \(F_{\pi_x}\) is an OWF in the ideal-permutation model. Concretely, for any adversary \(\mathcal{A}\) making at most \(q\) adaptive queries to \(\pi_x\) and \(\pi_x^{-1}\), we have

\[
\mathsf{AdvOWF}_{\mathcal{A}}^{F_{\pi_x}} \le \frac{2(q+1)}{2^{\lambda} - 1} \le 4(q+1) \cdot 2^{-\lambda}.
\]

The running time is that of \(\mathcal{A}\) plus one extra ideal-permutation query.

**Accounting for the reduced key space.** For the modular proof in the QROM, we restrict the valid secret-key space to be 3/4 of the standard \(\lambda\)-bit key space, as presented in the SM4th.KeyGen, uBlockith.KeyGen, and Vistrutith.KeyGen algorithms. This restriction is used in the lossy-key argument. After replacing an honestly generated public key by a uniformly random instance, a constant fraction of public keys no longer have any valid preimage under the OWF. For such public keys, the statement proved by the signature proof system is false. Therefore, any accepting forgery can be reduced to ordinary soundness of the underlying proof system, rather than to knowledge soundness.

This distinction is useful because knowledge soundness would require an extractor that recovers a valid secret key from an accepting Fiat–Shamir transcript. Such extraction is delicate in the QROM, since the adversary may query the random oracles in superposition and ordinary rewinding or random-oracle programming techniques do not apply directly. By contrast, ordinary soundness only needs to show that no prover can make the verifier accept a false statement, which can be

<!-- PDF page 99 -->

handled through the round-by-round soundness analysis used in the FAEST proof. The price of this argument is a small loss in OWF security: an attacker can discard the 1/4 of the key space that violates the constraint, so the remaining search space has size \(3 \cdot 2^{\lambda-2}\), corresponding to a loss of about \(\log_2(4/3) \approx 0.42\) bits. For simplicity, we upper bound this loss by 0.5 bits.

Note that the full key space could be recovered if one only required a modular proof in the ROM, where the corresponding extraction and programming arguments are easier to carry out.

### 9.1.4 Security Analysis of VOLE Commitments

This section claims the security properties of VOLECommit as proved in FAEST [21].

**Binding.** We argue that the VOLE commitments as in VOLECommit are binding, by showing that there is an extractor algorithm that is allowed to observe random oracle queries, and will successfully extract the adversary's committed message with high probability.

**Lemma 8 (VOLE commitment is extractable binding [21]).** Consider the extractable binding game below for (VOLECommit, VOLEReconstruct), a stateful PPT adversary \(\mathcal{A}\) and a straightline extractor \(\mathcal{E}\):

1. Commit-Phase: Let \(\mathcal{C} = \{\}\) be an empty associative array.
    - (a) \(\mathcal{C} = (\mathsf{com}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}^{\mathsf{pre}}) \leftarrow \mathcal{A}^{\mathsf{H}_1,\mathsf{H}_2,\mathsf{H}_4}(\mathsf{commit})\).
    - (b) \(\mathcal{D} = (\boldsymbol{u}_i^*, \boldsymbol{V}_i^*)_{i\in[0,\tau)} \leftarrow \mathcal{E}^{\mathsf{H}_4}(\mathcal{L}_1, \mathcal{L}_2, \mathsf{com}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}^{\mathsf{pre}})\), where \(\mathcal{L}_b\) is a set \(\{(x_i, \mathsf{H}_b(x_i))\}\) of query–response pairs from queries \(\mathcal{A}\) made to the random oracle \(\mathsf{H}_b\).
    - (c) Set \(\mathcal{C}[\mathcal{C}] = \mathcal{D}\). Note that \(\mathcal{D} = \perp\) is allowed.
    - (d) \(\mathcal{A}\) can choose to go to Step 1a or it outputs \(\mathcal{C}\) and the game continues below.
2. Decommitment-Phase: Parse \(\mathcal{C} = (\mathsf{com}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}^{\mathsf{pre}})\).
3. \([\mathsf{chall}_3, \mathsf{decom}_I] \leftarrow \mathcal{A}^{\mathsf{H}_1,\mathsf{H}_2,\mathsf{H}_4}(\mathsf{open})\), where \(I = (\Delta_0, \ldots, \Delta_{\tau-1}) \leftarrow\) DecodeChall\((\mathsf{chall}_3)\).
4. If \(I = \perp\) then output 0 (failure).
5. Let \(\mathsf{iv} = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}})\).
6. For \(i \in [0 \,..\, \tau)\): \((\delta_{i,0}, \ldots, \delta_{i,k_i}) \leftarrow \mathsf{BitDec}(\Delta_i, k_i)\).
7. \((\overline{\mathsf{com}}, Q) \leftarrow\) VOLEReconstruct\(^{\mathsf{H}_1,\mathsf{H}_2}(\mathsf{chall}_3, \mathsf{decom}_I, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \mathsf{iv}, \hat{\ell}, \mathsf{param})\).
8. Parse \([Q_0 \cdots Q_{\tau-1} 0_{\hat{\ell},w}] = Q\), where \(Q_i \in \mathbb{F}_2^{\hat{\ell}\times k_i}\).
9. Output 0 (failure) if
    - (a) \(\overline{\mathsf{com}} = \perp\) or \(\mathsf{com} \neq \overline{\mathsf{com}}\) (i.e., verifier rejects), or
    - (b) \(Q_i = \boldsymbol{V}_i^* \oplus [\delta_{i,0} \cdot (\boldsymbol{u}_i^* \oplus \boldsymbol{c}_i), \ldots, \delta_{i,k_i} \cdot (\boldsymbol{u}_i^* \oplus \boldsymbol{c}_i)]\) for \(i \in [0,\tau)\) (i.e., extraction correct).
10. Output 1 (success) otherwise.

Suppose \(\mathcal{A}\) makes at most \(Q_1, Q_2\) queries to the oracles \(\mathsf{H}_1, \mathsf{H}_2\), respectively. Moreover, suppose that \(\mathcal{A}\) checks whether VOLEReconstruct returns \(\perp\) for the purported opening \(\mathsf{decom}_I\), and outputs \(\perp\) if that happens. There is a deterministic (unbounded) straightline extractor \(\mathcal{E}\) which is allowed to program \(\mathsf{H}_4\), such that the advantage of \(\mathcal{A}\) in the above game is at most

\[
\frac{(Q_1+1)^2}{2^{2\lambda}} + \mathsf{AdvInj}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[L, Q_4],
\]

which is no more than

\[
\frac{(Q_1+1)^2}{2^{2\lambda}} + L \cdot \mathsf{AdvInj}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[Q_4] \tag{35}
\]

according to Definition 7. The running time of \(\mathcal{B}\) is roughly that of \(\mathcal{A}\).

Lemma 8 shows that, after switching iv to an injective mode, a valid commitment determines a unique value that can be extracted. Hence, any accepted opening that disagrees with the extracted value can only occur through a bad event, such as a random-oracle collision, an unexpected preimage, or a violation of the injectivity of the underlying PRG. The probability of these events gives the advantage bound in the lemma. The extractor may be inefficient, since it can brute-force preimages. This is not an issue here, because the extractor is used only in the security proof, and the resulting binding property is statistical.

**Hiding.** We claim that VOLECommit is hiding, *i.e.*, any PPT adversary can not distinguish the VOLE-related messages of a signer \((\boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u})\) with random bit vectors.

<!-- PDF page 100 -->

**Lemma 9 (VOLECommit is multi-hiding [21]).** Let \(\mathsf{H}_1\) be random oracles. Consider the following multi-hiding experiment for VOLECommit\(^{\mathsf{H}_1}\) and a \(Q\)-query PPT adversary \(\mathcal{A}\), defined for some arbitrary \(\hat{\ell}\) and param.

1. Sample \(b^* \leftarrow \{0,1\}\).
2. For \(j \in [1, Q]\):
    - \(r^j \leftarrow \{0,1\}^{\lambda}\), \(\mathsf{iv}^j \leftarrow \{0,1\}^{\lambda_{\mathsf{iv}}}\).
    - \((\mathsf{com}^j, \mathsf{decom}^j, (\boldsymbol{c}_i^j)_{i\in[1,\tau)}, \boldsymbol{u}^j, \boldsymbol{V}^j) :=\) VOLECommit\((r^j, \mathsf{iv}^j, \hat{\ell}, \mathsf{param})\).
    - Sample \(\mathsf{chall}_3^j \leftarrow \{0,1\}^{\lambda-w_{\mathsf{grind}}} \times 0^{w_{\mathsf{grind}}}\) uniformly, conditioned on BAVC.Open not aborting for \(I^j = (\Delta_0^j, \ldots, \Delta_{\tau-1}^j) :=\) DecodeChall\(_3(\mathsf{chall}_3^j; \mathsf{param})\).
    - \(\mathsf{decom}_{I^j} :=\) BAVC.Open\((\mathsf{decom}^j, I^j)\).
    - Let \(\boldsymbol{u}^j \leftarrow \mathbb{F}_2^{\hat{\ell}}\) and define

\[
(\overline{\boldsymbol{u}}^j, \overline{\boldsymbol{c}}_1^j, \ldots, \overline{\boldsymbol{c}}_{\tau-1}^j) = \begin{cases} (\boldsymbol{u}^j, \boldsymbol{c}_1^j, \ldots, \boldsymbol{c}_{\tau-1}^j) & \text{if } b^* = 0, \\ \text{random from } (\mathbb{F}_2^{\hat{\ell}})^{\tau} & \text{if } b^* = 1. \end{cases}
\]

3. \(b \leftarrow \mathcal{A}^{\mathsf{H}_1}\Big(\big((\overline{\boldsymbol{u}}^j, (\overline{\boldsymbol{c}}_i^j)_{i\in[1,\tau)}), (\mathsf{decom}^j)_{i\in[0..\tau)}, \mathsf{chall}_3^j, \mathsf{com}^j\big)_{j\in[1,N]}\Big)\).
4. Output 1 (success) if \(b = b^*\). Else output 0 (failure).

Write PRG\(_{\mathrm{len}(s)}\) = PRG\((s; \mathrm{len})\) and \(\beta = \lceil \frac{\lambda}{N_{\mathsf{block}}} \rceil\). Let \(G_i^*\) be the hiding game with \(b^* = i\). Then there exist PRP adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3\), whose running times are roughly that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\Pr[G_0^* = 1] &\le e^{Q\tau\left(4\lceil\log(L)\rceil\beta^2 + 4\beta^2 N_0^2 + \lceil \hat{\ell}/N_{\mathsf{block}} \rceil^2\right)/2^{N_{\mathsf{block}}}} \cdot \Big(\Pr[G_1^* = 1] + \\
&\qquad Q\tau \cdot \Big(\lceil\log(L)\rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}_1}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1] + \mathsf{AdvPRP}_{\mathcal{B}_2}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[N_0] + \mathsf{AdvPRP}_{\mathcal{B}_3}^{\mathsf{PRG}_{\hat{\ell}}}[1]\Big)\Big).
\end{aligned} \tag{36}
\]

The same holds against quantum adversaries, in which case the advantage terms are with respect to quantum adversaries.

**Unpredictability.** We recall that VOLECommit has the unpredictability property, *i.e.*, any PPT adversary cannot predict, before the commitment is generated, the commitment string together with its associated correction vectors.

**Lemma 10 (VOLECommit is unpredictable [21]).** Fix some \(\hat{\ell} \in \mathbb{N}\) and admissible param. Let \(\mathcal{A}\) be a PPT adversary in the following game \(\mathsf{ExpUnpred}_{b,\mathcal{A}}^{\mathsf{VOLECommit},\hat{\ell},\mathsf{param}}(\lambda)\):

1. \((\mathcal{L}_{\mathsf{com}}, \mathsf{state}) \leftarrow \mathcal{A}^{\mathsf{H}_1}(1^{\lambda})\). Here \(\mathcal{L}_{\mathsf{com}}\) is a list of commitment guesses.
2. \(r \leftarrow \{0,1\}^{\lambda}\), \(\mathsf{iv} \leftarrow \{0,1\}^{\lambda_{\mathsf{iv}}}\).
3. \(C = (\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow\) VOLECommit\((r, \mathsf{iv}, \hat{\ell}; \mathsf{param})\).
4. Let \(b' \leftarrow \mathcal{A}^{\mathsf{H}_1}(\mathsf{state}, C)\).
5. If \((\mathsf{com}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}) \in \mathcal{L}_{\mathsf{com}}\) and \(b = 1\), output 0. Else output \(b'\).

For brevity, let \(G_b\) denote \(\mathsf{ExpUnpred}_{b,\mathcal{A}}^{\mathsf{VOLECommit},\hat{\ell},\mathsf{param}}\) for \(b \in \{0,1\}\). Also let \(\beta = \lceil \frac{\lambda}{N_{\mathsf{block}}} \rceil\). For any adversary \(\mathcal{A}\) which makes at most \(Q_1\) queries to \(\mathsf{H}_1\), and outputs lists \(\mathcal{L}\) of size at most \(Q_{\mathsf{com}}\), we have

\[
\begin{aligned}
\Pr[G_0 = 1] &\le e^{(4\lceil\log(L)\rceil\beta^2 + 4\beta^2)/2^{N_{\mathsf{block}}}} \cdot \Big(\Pr[G_1 = 1] \\
&\quad + \lceil\log(L)\rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1] + (2Q_1 + Q_{\mathsf{com}}) \cdot 2^{-2\lambda}\Big).
\end{aligned}
\]

<!-- PDF page 101 -->

### 9.1.5 Existentially Unforgeable against Chosen Message Attacks in the ROM

This section presents the EUF-CMA security of our signature schemes. We first claim the EUF-KO property in Theorem 1, which is later extended into EUF-CMA in Theorem 2.

**Theorem 1 (EUF-KO in the ROM [21]).** Let \(\mathsf{H}_1, \{\mathsf{H}_2^i\}_{i\in[0,3]}\) and \(\mathsf{H}_4\) be modeled as random oracles and param be the parameters of our signature schemes. Let \(\mathcal{A}\) be an adversary which, for simplicity, runs Verify on its purported forgery and outputs \(\perp\) if the verification fails. Let \(Q_1, Q_{2,i}, Q_3\) and \(Q_4\) denote the upper bounds on the number of queries of \(\mathcal{A}\) to \(\mathsf{H}_1, \mathsf{H}_2^i, \mathsf{H}_3\), and \(\mathsf{H}_4\), respectively, and let \(Q_2 = Q_{2,1} + Q_{2,2} + Q_{2,3}\). Suppose that \(\hat{\ell} \le 2^{13}\) and \(2\log\tau \le \min\{B, 50\}\). Then, we have

\[
\mathsf{Adv}_{\mathcal{A}}^{\text{EUF-KO}} \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \left(\mathsf{AdvSnd}_{\mathcal{B}_2}^{\mathsf{Sig}} + \mathsf{AdvPRG}_{\mathcal{B}_1}^{\mathsf{OWF}}\right).
\]

where OWF is the OWF (more precisely, PRG) defined by param, and

\[
\begin{aligned}
\mathsf{AdvSnd}_{\mathcal{B}_2}^{\mathsf{Sig}} &\le \frac{(Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + 4)^2}{2^{2\lambda}} \\
&\quad + \frac{(Q_1 + 1)^2 + (Q_{\mathsf{C}} + 1)^2}{2^{2\lambda}} \\
&\quad + \frac{(Q_{2,1} + Q_{2,2} + Q_{2,3} + 9) \cdot d}{2^{\lambda_{\mathbb{F}}}}.
\end{aligned} \tag{37}
\]

Recall that the concrete value of \(\mathsf{AdvPRG}_{\mathcal{B}_1}^{\mathsf{OWF}}\) is defined in Equation (34).

In our signature schemes, the key generation algorithm KeyGen excludes keys with bits \(k[0] = k[1] = 1\). Thus, we have

\[
\frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})} = \frac{3}{4} \quad \text{and} \quad \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} = 4.
\]

Intuitively, in Equation (37), the first term comes from the soundness of the underlying interactive proof. The second term comes from the transformation of the state-restoration soundness for interactive proof to the soundness for interactive oracle proof. The third term comes from the transformation of the state-restoration soundness for interactive oracle proof to the round-by-round soundness. Such transformations are adapted from [46].

We next state the EUF-CMA property as in Theorem 2.

**Theorem 2 (EUF-CMA in the ROM [21]).** Let \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\) and \(\mathsf{H}_4\) be modeled as random oracles. Let \(\mathsf{H}_3\) be a PRF. For any PPT adversary \(\mathcal{A}\) which makes \(Q_{\mathsf{sig}}\) queries to \(\mathcal{O}_{\mathsf{sig}}\) and \(Q_0, Q_1, Q_{2,1}, Q_{2,2}\) and \(Q_{2,3}\) queries to \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^1, \mathsf{H}_2^2\), and \(\mathsf{H}_2^3\), respectively. Then, we have

\[
\begin{aligned}
\mathsf{AdvEUFCMA}_{\mathcal{A}}^{\mathsf{Sig}}[Q_{\mathsf{sig}}] &\le \rho \cdot \mathsf{AdvEUFKO}^{\mathsf{Sig}} \\
&\quad + \rho \cdot Q_{\mathsf{sig}} \cdot \left(\mathsf{AdvPRF}^{\mathsf{H}_3} + \lceil\log(L)\rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1] + \mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1]\right) \\
&\quad + \rho \cdot Q_{\mathsf{sig}} \cdot \left(\frac{2Q_1 + Q_{2,1}}{2^{2\lambda}} + \frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{5\lambda_{\mathbb{F}}+64}} + \frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda_{\mathbb{F}}+64}}\right),
\end{aligned} \tag{38}
\]

where we have

\[
\rho = e^{Q_{\mathsf{sig}}\cdot(4\lceil\log(L)\rceil\beta^2 + 4\beta^2)/2^{N_{\mathsf{block}}} + Q\tau\left(4\lceil\log(L)\rceil\beta^2 + 4\beta^2 N_0^2 + \lceil\hat{\ell}/N_{\mathsf{block}}\rceil^2\right)/2^{N_{\mathsf{block}}}}
\]

is bounded by 2 for all proposed parameter sets. The reduction and bound hold for both non-EM and EM variants.

The reduction in Equation (38) combines Theorem 1, Lemma 9, Lemma 10, and random oracles.

According to Theorem 2, the EUF-CMA security of our signature schemes follows from the EUF-KO security of the underlying construction, the PRF security of \(\mathsf{H}_3\), the pseudorandomness of the PRG calls, and the unpredictability and multi-hiding properties of VOLECommit. The reduction incurs only small constant multiplicative factors in the main terms, while the remaining additive losses are proportional to the number of signing queries and random-oracle queries.

<!-- PDF page 102 -->

### 9.1.6 Existentially Unforgeable against Chosen Message Attacks in the QROM

This section claims the EUF-CMA security in the QROM, which, similar to the variant in the ROM, is later extended into the EUF-CMA security.

**Theorem 3 (EUF-KO in the QROM [21]).** Let \(\mathcal{A}^{\mathsf{H}_1,\mathsf{H}_2^0,\mathsf{H}_2^1,\mathsf{H}_2^2,\mathsf{H}_2^3,\mathsf{H}_3,\mathsf{H}_4}\) be a QROM EUF-KO adversary that makes a total of \(Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}, Q_3, Q_4\) queries to its oracles. Then there exist a quantum PRG adversary \(\mathcal{B}_2\) against OWF, a QROM adversary \(\mathcal{B}_1^{\mathsf{H}_1,\mathsf{H}_2^0,\mathsf{H}_2^1,\mathsf{H}_2^2,\mathsf{H}_2^3,\mathsf{H}_4}\) against the \(\mathsf{Sig}_r^{\mathrm{elc}}\) that makes at most a total of \(Q_1 + \tau + 1\), \(Q_{2,0} + 1\), \(Q_{2,1} + 1\), \(Q_{2,2} + 1\), \(Q_{2,3} + 1\), and \(Q_4 + 1\) queries to its oracles, and an adversary \(\mathcal{B}_3\) against the almost injectiveity of PRG (as in Equation (31)) such that

\[
\mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathsf{Sig}} \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \left(\mathsf{AdvSnd}_{\mathcal{B}_1}^{\mathsf{Sig}_r^{\mathrm{elc}}} + \mathsf{AdvPRG}_{\mathcal{B}_2}^{\mathsf{OWF}} + \mathsf{AdvInj}_{\mathcal{B}_3}^{\mathsf{PRG}_{2\lambda}}[L]\right),
\]

where \(\mathsf{Sig}_r^{\mathrm{elc}}\) is a variant of our signatures with "explicit leaf commitment" for ease of security proof. Specifically, we have

\[
\mathsf{AdvSnd}_{\mathcal{B}}^{\mathsf{Sig}_r^{\mathrm{elc}}} \le 10(\tau+1) \cdot Q^3 \cdot 2^{-2\lambda} + 10 \cdot Q^2 \cdot d \cdot 2^{-\lambda_{\mathbb{F}}}.
\]

Here, we have

\[
Q = Q_1 + Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + Q_4 + 3\tau + 19.
\]

We give a slightly different quantum generalization of Lemma 10.

**Lemma 11 (VOLECommit is quantum-guess unpredictable [21]).** Fix some \(\hat{\ell} \in \mathbb{N}\) and admissible param. Let \(\mathcal{A}\) be an adversary in the following game \(\mathsf{ExpQUnpred}_{b,\mathcal{A}}^{\mathsf{VOLECommit},\hat{\ell},\mathsf{param}}\).

1. \((L, \mathsf{state}) \leftarrow \mathcal{A}^{\mathsf{H}_1}(1^{\lambda})\), where \(L\) is a quantum register with the right number of qubits to hold a superposition of lists \(\mathcal{L}_{\mathsf{com}}\) of commitment guesses.
2. \(r \leftarrow \{0,1\}^{\lambda}\), \(\mathsf{iv} \leftarrow \{0,1\}^{\lambda_{\mathsf{iv}}}\).
3. \(C = (\mathsf{com}, \mathsf{decom}, \boldsymbol{c}_1, \ldots, \boldsymbol{c}_{\tau-1}, \boldsymbol{u}, \boldsymbol{V}) \leftarrow\) VOLECommit\((r, \mathsf{iv}, \hat{\ell}; \mathsf{param})\).
4. Set \(b' = 1\). If \(b = 1\), apply the binary measurement to \(L\) that tests membership of com in the list \(\mathcal{L}_{\mathsf{com}}\) contained in the register \(L\) in superposition. If the measurement outputs 1, set \(b' = 0\).
5. If \(b' = 1\), set \(b' \leftarrow \mathcal{A}^{\mathsf{H}_1}(\mathsf{state}, L, C)\).
6. Output \(b'\).

For brevity, let \(G_b\) denote \(\mathsf{ExpQUnpred}_{b,\mathcal{A}}^{\mathsf{VOLECommit},\hat{\ell},\mathsf{param}}\) for \(b \in \{0,1\}\). Also let \(\beta = \lceil \frac{\lambda}{N_{\mathsf{block}}} \rceil\). For any adversary \(\mathcal{A}\) which makes at most \(Q_1\) queries to \(\mathsf{H}_1\), and outputs lists \(\mathcal{L}\) of size at most \(Q_{\mathsf{com}}\), we have

\[
\begin{aligned}
\Pr[G_0 = 1] &\le e^{(4\lceil\log(L)\rceil\beta^2 + 16\beta^2)/2^{N_{\mathsf{block}}}} \cdot \Big(\Pr[G_1 = 1] + \lceil\log(L)\rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1] \\
&\qquad + \mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1] + \big(3\sqrt{Q_1} + 2\sqrt{Q_{\mathsf{com}}}\big) \cdot 2^{-\lambda} + Q_{\mathsf{com}} \cdot 2^{-2\lambda}\Big).
\end{aligned}
\]

We finally give the security claim of EUF-CMA.

**Theorem 4 (EUF-CMA in the QROM [21]).** Let \(\mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\) and \(\mathsf{H}_4\) be modeled as quantum-accessible random oracles, and let \(\mathsf{H}_3\) be a PRF. Then, for any quantum polynomial-time adversary \(\mathcal{A}\) which makes \(Q_{\mathsf{sig}}\) queries to \(\mathcal{O}_{\mathsf{Sig}}\) and \(Q_1, Q_{2,1}, Q_{2,2}, Q_{2,3}\) queries to \(\mathsf{H}_1, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\), respectively, we have

\[
\begin{aligned}
\mathsf{AdvEUFCMA}_{\mathcal{A}}^{\mathsf{Sig}}[Q_{\mathsf{sig}}] &\le \rho \cdot \mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathsf{Sig}} \\
&\quad + \rho \cdot Q_{\mathsf{sig}} \cdot \left(\mathsf{AdvPRF}^{\mathsf{H}_3} + \lceil\log(L)\rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1] + \mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1]\right) \\
&\quad + \rho \cdot Q_{\mathsf{sig}} \cdot \Bigl(\big(3\sqrt{Q_1} + 2\sqrt{Q_{2,1}}\big) \cdot 2^{-\lambda} + Q_{2,1} \cdot 2^{-2\lambda} \\
&\quad + \frac{3}{2}\sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{5\lambda_{\mathbb{F}}+64}}} + \frac{3}{2}\sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda_{\mathbb{F}}+64}}}\Bigr),
\end{aligned}
\]

where \(\rho\) is bounded by 2 for all proposed parameter sets.

<!-- PDF page 103 -->

The reduction in Theorem 4 shows that the EUF-CMA security of Sig in the QROM follows from the corresponding EUF-KO security, the PRF security of \(\mathsf{H}_3\), the pseudorandomness of the PRG calls used in the VOLE commitment, and the bounds for quantum random-oracle bad events. In particular, the first term captures the reduction to key-only unforgeability, while the second term accounts for the cost of replacing the signing randomness and PRG-generated values by random ones in the simulation of signing queries. The remaining terms bound the probability that a quantum adversary guesses or hits certain random-oracle values involved in the signing simulation. Overall, the theorem states that chosen-message security is preserved up to a linear loss in the number of signing queries and additional QROM query-dependent error terms.

### 9.1.7 Query Complexity Analysis in Bits

This section gives a security analysis in bits for our signature schemes in the ROM and QROM according to Section 9.1.5 and 9.1.6. Specifically, we estimate the query complexity to random oracles or block ciphers needed for achieving the target security. Results show that the query costs of all our schemes are close to the target security bits of ICCS. Since each query also incurs a nontrivial computational cost, these estimates provide conservative evidence that our schemes meet the requirements of ICCS. We also estimate the concrete security bits from the best-known concrete attacks in Section 9.2.

**Methodology, assumptions, and estimations.** We adapt the methodology in SPHINCS<sup>+</sup> [30]. That is, given fixed signing-query parameters, we set the total advantage to one and solve the number of queries to random oracles, block ciphers, and/or hash functions as the results.

For the SM4-based loose variants, namely SM4th-d3-128s-lo, SM4th-d3-128f-lo, SM4th-EM-d2-128s-lo, and SM4th-EM-d2-128f-lo, we use the multi-key interpretation with \(U = 2^{16}\) independently generated key pairs and \(q_{\mathsf{sig}} = 2^{64}\) signing queries per key. For all other parameter sets, we use the single-key interpretation with \(U = 1\) and \(q_{\mathsf{sig}} = 2^{80}\). Equivalently, we define

\[
(\mu_{\mathsf{mk}}, q_{\mathsf{sig}}) = \begin{cases} (16, 2^{64}) & \text{for the SM4-based loose variants,} \\ (0, 2^{80}) & \text{for all other variants,} \end{cases}
\]

where \(\mu_{\mathsf{mk}} = \log_2 U\). The multi-key union bound multiplies the single-key advantage by \(U\), and hence subtracts \(\mu_{\mathsf{mk}}\) bits from linear advantage terms and \(\mu_{\mathsf{mk}}/2\) bits from quadratic collision-type query bounds. To compute the concrete security in bits as described in Theorem 2 and Theorem 4, we make the following assumptions and estimations.

1. We estimate that \(\mathsf{AdvPRP}^{\mathsf{PRG}_{kN_{\mathsf{block}}}}[1] \approx 2^{-N_{\mathsf{block}}-15}\) in the ROM, and \(\mathsf{AdvPRP}^{\mathsf{PRG}_{kN_{\mathsf{block}}}}[1] \le 2^{(-N_{\mathsf{block}}-15)/2}\) in the QROM by the direct upper bound of Grover's algorithm, where \(k = 1\) or 2. When \(N_{\mathsf{block}} = 128\) for SM4 in SM4th, we estimate that \(\mathsf{AdvPRP}^{\mathsf{PRG}_{N_{\mathsf{block}}}}[1] \le 2^{-143}\) in the ROM and \(\mathsf{AdvPRP}^{\mathsf{PRG}_{N_{\mathsf{block}}}}[1] \le 2^{-112}\) in the QROM according to [34, 35].
2. We estimate the OWF advantages for the non-EM constructions according to Lemma 6. That is, in the ROM, it loses 1-2 bits based on the PRG advantage. We assume that it also loses 1-2 bits in the QROM based on the PRG advantage in the QROM. We also assume that the advantages of OWFs \(\mathsf{AdvOWF}\) for Even–Mansour constructions in the ROM and QROM are close to those of the non-EM ones in the same model.
3. We assume that \(\mathsf{H}_3\) is modeled as a keyed-hash PRF as described in Section 9.1.2 with a randomness of \(\xi\) bits as keys [21]. Then, we have \(\mathsf{AdvPRF}^{\mathsf{H}_3} = Q_3/2^{\xi}\) in the ROM and \(\mathsf{AdvPRF}^{\mathsf{H}_3} = \sqrt{Q_3/2^{\xi}}\) in the QROM, where \(Q_3\) is the quantum or classical random-oracle query number to \(\mathsf{H}_3\).
4. We assume that the concrete cost to query SM3 one time in the quantum model is \(2^{30}\) according to the estimation of SM3 quantum circuits [39].

We give several explanations about our estimations and assumptions above.

*Concrete security of PRGs in the classical model.* The NIST post-quantum standardization call evaluates concrete security using the gate complexity of classical circuits. In the classical model, NIST's reference estimates assign exhaustive key recovery against \(\lambda\)-bit-key AES a cost of \(2^{\lambda} \cdot 2^{C_{\mathsf{AES}}}\),

<!-- PDF page 104 -->

where \(C_{\mathsf{AES}}\) is the base-2 logarithm of the classical gate cost of one AES evaluation in NIST's metric. From NIST's estimates, \(C_{\mathsf{AES}} \approx 15\) for AES-128 and AES-192, and \(C_{\mathsf{AES}} \approx 16\) for AES-256.

Since exact gate-level cost estimates for SM4, Ballet, uBlock, and Vistrutah are not available, we use the AES-128 constant as a conservative lower-bound normalization. Namely, we set \(C_{\mathrm{SM4}} = C_{\mathrm{Ballet}} = C_{\mathrm{uBlock}} = C_{\mathrm{Vistrutah}} = 15\). This is justified by the fact that these primitives have circuit sizes at least comparable to AES-128, so using the AES-128 constant does not overestimate the brute-force cost of the corresponding PRG instances.

*Concrete security of PRGs in the quantum model.* NIST considers the concrete costs of attacking AES-128 by key recovery as \(2^{170}/\mathsf{MAXDEPTH}\), where the term \(2^{170}\) is drawn from [40], and the parameter MAXDEPTH means the maximum allowed serial quantum circuit depth, which is set as \(2^{40}\), \(2^{64}\) or \(2^{96}\) in NIST's proposal [34] and later updated into \(2^{48}\) or \(2^{56}\) [35].

Let \(k = 128\) be the AES key size, let \(D_{\mathrm{AES}}\) denote the effective logical depth of one AES Grover iteration (*e.g.*, T-depth), and let \(W_{\mathrm{AES}}\) denote the number of logical qubits in the AES circuit. For the AES-128 circuit used in the NIST accounting, the parameters are reproduced as

\[
D_{\mathrm{AES}} = 110799, \qquad W_{\mathrm{AES}} = 984
\]

A serial Grover search would require approximately \(R_{\mathrm{AES}} = \frac{\pi}{4} \cdot 2^{k/2} = \frac{\pi}{4} \cdot 2^{64}\) iterations. Under a maximum-depth restriction \(D_{\max}\), one Grover instance can perform only \(N_{\mathrm{iter}} = \frac{D_{\max}}{D_{\mathrm{AES}}}\) iterations. Therefore, the attack must be parallelized. Using the standard parallel Grover relation \(N_{\mathrm{iter}} = \frac{(\pi/4)\cdot 2^{k/2}}{\sqrt{S}}\), the required number of parallel Grover instances is

\[
S = \left(\frac{(\pi/4) \cdot 2^{k/2} \cdot D_{\mathrm{AES}}}{D_{\max}}\right)^2.
\]

The depth-limited logical circuit-size, or logical qubit-cycle cost, is then

\[
C_{\mathrm{AES}} = D_{\max} \cdot S \cdot W_{\mathrm{AES}} = \frac{(\pi/4)^2 2^k D_{\mathrm{AES}}^2 W_{\mathrm{AES}}}{D_{\max}}.
\]

Substituting \(k = 128\), \(D_{\mathrm{AES}} = 110799\), and \(W_{\mathrm{AES}} = 984\), one obtains

\[
\log_2\left((\pi/4)^2 2^{128} \cdot 110799^2 \cdot 984\right) = 170.76.
\]

Thus, up to rounding and constant-factor conventions,

\[
C_{\text{AES-128}} \approx \frac{2^{170.8}}{D_{\max}} \simeq \frac{2^{170}}{\mathsf{MAXDEPTH}},
\]

which is the origin of the NIST AES-128 reference number.

The same normalization can be transferred to SM4 by comparing the implementation cost of SM4 and AES-128 under the same depth-limited Grover metric. However, we failed to find a quantum circuit analysis for SM4 using exactly the same gate-counting convention as the NIST AES baseline. We then use Lin *et al.* [47] to estimate the relative implementation gap between SM4 and AES-128 under a common Toffoli-depth and width metric, and anchor this relative gap to the NIST AES-128 baseline. This assumes that the relative depth gap measured in Toffoli depth is a reasonable proxy for the corresponding relative logical-depth gap under the NIST normalization.

Lin *et al.* report that their lowest-depth SM4 implementation, corresponding to 8 parallel S-boxes, has Toffoli depth \(\Delta_{\mathrm{SM4}} = 2244\) and width \(Q_{\mathrm{SM4}} = 368\). For the AES-128 implementation of Grassl *et al.* used in the same table, they report Toffoli depth \(\Delta_{\mathrm{AES}} = 12672\) and width \(Q_{\mathrm{AES}} = 984\). In the Grover key-search circuit, Lin *et al.* use two plaintext-ciphertext pairs and implement the oracle by running two encryptions and two inverse encryptions as in Equations (10) and (11) [47], therefore giving the per-iteration Toffoli depth and width as \(D_{\mathrm{iter}} = 2\Delta\) and \(W_{\mathrm{iter}} = 2Q+1\). Hence, we have \(D_{\mathrm{SM4}} = 4488\), \(W_{\mathrm{SM4}} = 737\), \(D_{\mathrm{AES}} = 25344\), and \(W_{\mathrm{AES}} = 1969\).

<!-- PDF page 105 -->

Under a maximum-depth bound \(D_{\max}\), the depth-limited Grover cost scales as \(R^2 \cdot D_{\mathrm{iter}}^2 \cdot W_{\mathrm{iter}}/D_{\max}\), where \(R = (\pi/4)2^{64}\) for 128-bit key search. Since SM4 and AES-128 have the same key size, the Grover factor \(R^2\) cancels in the relative comparison. The relevant gap is therefore

\[
\Delta_{\mathrm{SM4/AES}} = \log_2\left(\frac{D_{\mathrm{SM4}}^2 W_{\mathrm{SM4}}}{D_{\mathrm{AES}}^2 W_{\mathrm{AES}}}\right) = \log_2\left(\frac{4488^2 \cdot 737}{25344^2 \cdot 1969}\right) \approx -6.41.
\]

Using the unrounded AES-128 normalization derived from the NIST baseline, \(C_{\text{AES-128}} \approx 2^{170.76}/\mathsf{MAXDEPTH}\), this gives

\[
C_{\mathrm{SM4}} \approx \frac{2^{170.76-6.41}}{\mathsf{MAXDEPTH}} = \frac{2^{164.35}}{\mathsf{MAXDEPTH}}.
\]

For \(\mathsf{MAXDEPTH} = 2^{56}\), which corresponds to the number of 200ns cycles that can be completed in roughly 500 years [35], this gives a cost of approximately \(2^{108}\). This satisfies the ICCS security requirement of 80 bits in the quantum model.

We failed to find the implementations of quantum circuits for uBlock, Ballet, and Vistrutah. Hence, we use the upper bound of Grover's algorithm. That is, for a \(N_{\mathsf{block}}\)-bit block OWF, we estimate that \(\mathsf{AdvOWF} \le 2^{(-N_{\mathsf{block}}-15)/2+2}\). However, we note that the above analysis could be naturally generalized if such quantum circuits are given in the future.

*Concrete security of guessing a bad challenge in the quantum model.* We now consider a different task: not breaking SM3 as a hash function, but finding an input transcript or randomness value for which the Fiat–Shamir challenge generated by SM3 satisfies a target event of probability \(p = d \cdot 2^{-128}\), which is at most \(p = 2^{-126}\) where \(d = 2\) or 3 in our schemes. This probability is an assumption of the Fiat–Shamir search problem, not a property of SM3 itself. We are not aware of any better attacks than Grover's search in the quantum model. The Grover search for an event of probability \(p\) requires approximately

\[
R_{\mathrm{FS}} = \frac{\pi}{4}\frac{1}{\sqrt{p}} = \frac{\pi}{4} \cdot 2^{63} \approx 2^{62.651}
\]

iterations. For the SM3 circuit, we use the low-\(T\)-depth implementation of [39], which reports

\[
D_{T,\mathrm{SM3}} = 4528, \qquad W_{\mathrm{SM3}} = 1369, \qquad T_{\mathrm{SM3}} = 977920.
\]

Here \(D_{T,\mathrm{SM3}}\) is the \(T\)-depth, and \(W_{\mathrm{SM3}}\) is the number of logical qubits. It gives a total \(T\)-count \(T_{\mathrm{SM3}} = 977920\), obtained by adding the 965632 \(T\)-gates from the adders and the 12288 \(T\)-gates from the Boolean components.

Using a very coarse estimate, we charge one SM3 evaluation per Grover iteration and set \(D_{T,\mathrm{iter}} = D_{T,\mathrm{SM3}}\), \(W_{\mathrm{iter}} = W_{\mathrm{SM3}}\), and \(T_{\mathrm{iter}} = T_{\mathrm{SM3}}\). This ignores the extra cost of checking the challenge predicate, diffusion, and possible uncomputation, and therefore gives a synchronized baseline estimate in terms of the reported SM3 circuit itself. Thus \(D_{T,\mathrm{iter}} = 4528 \approx 2^{12.145}\), \(W_{\mathrm{iter}} = 1369 \approx 2^{10.419}\), and \(T_{\mathrm{iter}} = 977920 \approx 2^{19.899}\).

If one additionally imposes a maximum-depth bound \(D_{\max}\), then the same parallel-Grover normalization gives

\[
C_{\mathrm{FS}}(D_{\max}) = \frac{R_{\mathrm{FS}}^2 D_{T,\mathrm{iter}}^2 W_{\mathrm{iter}}}{D_{\max}} \approx \frac{2^{160.011}}{D_{\max}},
\]

as long as \(D_{\max} < R_{\mathrm{FS}} \cdot D_{T,\mathrm{iter}} \approx 2^{74.796}\). For \(D_{\max} = 2^{56}\), this gives

\[
C_{\mathrm{FS}}(2^{56}) \approx 2^{104.011}.
\]

Thus, even under this simplified one-SM3-per-iteration accounting and using the larger bad-challenge probability bound \(p \le 2^{-126}\), the estimated depth-limited quantum cost is about \(2^{104}\) at \(\mathsf{MAXDEPTH} = 2^{56}\).

<!-- PDF page 106 -->

**ROM query-cost estimates.** We write the three terms in Equation (38) as

\[
\begin{aligned}
T_1 &:= \rho \cdot \mathsf{AdvEUFKO}^{\mathsf{Sig}}, \\
T_2 &:= \rho \cdot Q_{\mathsf{sig}} \left(\mathsf{AdvPRF}^{\mathsf{H}_3} + (\lceil\log L\rceil + 1)\mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1]\right), \\
T_3 &:= \rho \cdot Q_{\mathsf{sig}} \left(\frac{2Q_1 + Q_{2,1}}{2^{2\lambda}} + \frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{5\lambda_{\mathbb{F}}+64}} + \frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda_{\mathbb{F}}+64}}\right).
\end{aligned}
\]

We estimate the query cost by setting each term equal to one and solving for the corresponding query budgets. We ignore small additive constants in the following estimates; the repetition factor satisfies \(\rho \le 2\), and hence only costs at most one bit.

For the first term, using the EUF-KO bound and the fact that \(\mathsf{dom}(\mathsf{OWF})/\,\mathsf{cod}(\mathsf{OWF}) = 3/4\) in Theorem 1, we get

\[
T_1 \lesssim 4\rho \left(\frac{Q_{2,\Sigma}^2 + Q_1^2 + Q_{\mathsf{C}}^2}{2^{2\lambda}} + \frac{d Q_{2,\Sigma}}{2^{\lambda_{\mathbb{F}}}} + \mathsf{AdvOWF}\right),
\]

where \(Q_{2,\Sigma} = Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3}\). In the ROM, we estimate \(\mathsf{AdvOWF} \approx 2^{-N_{\mathsf{block}}-15}\). After applying the possible multi-key loss \(2^{\mu_{\mathsf{mk}}}\), the corresponding query complexities are

\[
Q_1,\ Q_{2,\Sigma} \approx 2^{\lambda-4-\mu_{\mathsf{mk}}/2}, \qquad Q_{2,\Sigma} \approx \frac{2^{\lambda_{\mathbb{F}}-\mu_{\mathsf{mk}}}}{d}, \qquad Q_{\mathsf{OWF}} \approx 2^{N_{\mathsf{block}}+15-\mu_{\mathsf{mk}}}.
\]

Considering that \(4\rho \le 8\), we have

\[
Q_{\mathsf{ROM,ti}}^{(1)} \approx \min\left\{2^{\lambda-2-\mu_{\mathsf{mk}}/2}, \frac{2^{\lambda_{\mathbb{F}}-3-\mu_{\mathsf{mk}}}}{d}, 2^{N_{\mathsf{block}}+12-\mu_{\mathsf{mk}}}\right\} \tag{39}
\]

after considering the loss of constant terms.

For the second term, since \(\mathsf{H}_3\) is instantiated as a keyed random-oracle-style hash with a hidden seed of \(\xi = \lambda + 128\) bits, we use

\[
\mathsf{AdvPRF}^{\mathsf{H}_3}[Q_{\mathsf{H}_3}] \lesssim \frac{Q_{\mathsf{H}_3}}{2^{\lambda+128}}.
\]

Setting \(T_2 = 1\) and \(\rho = 2\) gives

\[
Q_{\mathsf{H}_3}^{(2)} \approx \frac{2^{\lambda+127}}{Q_{\mathsf{sig}}}. \tag{40}
\]

Note that the AdvPRP term gives roughly

\[
\lambda - \log_2 Q_{\mathsf{sig}} - \log_2(\lceil\log L\rceil + 1) - 1
\]

bits of security, which is not related to the queries of random oracles and block ciphers.

For the third term, solving the three summands separately gives

\[
\begin{aligned}
Q_1^{(3)}, Q_{2,1}^{(3)} &\approx \frac{2^{2\lambda-1-\mu_{\mathsf{mk}}}}{Q_{\mathsf{sig}}}, \\
Q_{2,2}^{(3)} \approx \frac{2^{5\lambda+63}}{Q_{\mathsf{sig}}}, \qquad Q_{2,3}^{(3)} &\approx \frac{2^{3\lambda+63}}{Q_{\mathsf{sig}}}.
\end{aligned}
\]

The first summand is therefore dominant, so

\[
Q_{\mathsf{ROM}}^{(3)} \approx \frac{2^{2\lambda-1-\mu_{\mathsf{mk}}}}{Q_{\mathsf{sig}}}. \tag{41}
\]

Combining the three estimates and applying the multi-key union bound when needed, the ROM query complexity is bounded by

\[
Q_{\mathsf{ROM}} \approx \min\left\{2^{\lambda-2-\mu_{\mathsf{mk}}/2}, \frac{2^{\lambda_{\mathbb{F}}-3-\mu_{\mathsf{mk}}}}{d}, \frac{2^{\lambda+127-\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}}, \frac{2^{2\lambda-1-\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}}, 2^{N_{\mathsf{block}}+12-\mu_{\mathsf{mk}}}\right\}. \tag{42}
\]

<!-- PDF page 107 -->

**Table 12:** Query costs for the proposed signature schemes in the ROM

| Scheme | \(\log_2 Q_{\mathsf{ROM}}\) | Dominant term |
| --- | --- | --- |
| SM4th-d3-128s-lo | 107.4 | \((2^{\lambda_{\mathbb{F}}-3-\mu_{\mathsf{mk}}})/d\) |
| SM4th-d3-128f-lo | 107.4 | \((2^{\lambda_{\mathbb{F}}-3-\mu_{\mathsf{mk}}})/d\) |
| SM4th-EM-d2-128s-lo | 108 | \((2^{\lambda_{\mathbb{F}}-3-\mu_{\mathsf{mk}}})/d\) |
| SM4th-EM-d2-128f-lo | 108 | \((2^{\lambda_{\mathbb{F}}-3-\mu_{\mathsf{mk}}})/d\) |
| SM4th-d3-128s-ti | 126.0 | \(2^{\lambda-2}\) |
| SM4th-d3-128f-ti | 126.0 | \(2^{\lambda-2}\) |
| SM4th-EM-d2-128s-ti | 126.0 | \(2^{\lambda-2}\) |
| SM4th-EM-d2-128f-ti | 126.0 | \(2^{\lambda-2}\) |
| uBlockith-d3-256s | 251.4 | \(2^{\lambda_{\mathbb{F}}-3}/d\) |
| uBlockith-d3-256f | 251.4 | \(2^{\lambda_{\mathbb{F}}-3}/d\) |
| uBlockith-EM-d3-256s | 251.4 | \(2^{\lambda_{\mathbb{F}}-3}/d\) |
| uBlockith-EM-d3-256f | 251.4 | \(2^{\lambda_{\mathbb{F}}-3}/d\) |
| Vistrutith-d3-512s | 507.4 | \(2^{\lambda_{\mathbb{F}}-3}/d\) |
| Vistrutith-d3-512f | 507.4 | \(2^{\lambda_{\mathbb{F}}-3}/d\) |

Table 12 reports the query exponents obtained by solving the conservative ROM proof bound of Equation (42). These values should be interpreted as proof-bound random-oracle query thresholds, rather than as the final NGGC attack-cost security strengths. Consequently, the entries can be a few bits below the nominal NGGC security targets even when no known concrete attack reaches the corresponding cost. For the SM4-based loose variants, the bound should be interpreted in the multi-key EUF-CMA sense. Concretely, these variants support \(q_{\mathsf{sig}} = 2^{64}\) signing queries per key and use \(2^{16}\) independent key pairs to meet the global \(2^{80}\)-query requirement. All other parameter sets can directly support \(Q_{\mathsf{sig}} = q_{\mathsf{sig}} = 2^{80}\) signing queries under a single key.

In Table 12, we omit the AdvPRP contribution from the final query-cost estimate. This is because the AdvPRP term is not governed by the random-oracle or block-cipher query budgets solved in Equation (42); under our concrete PRP estimates, its security contribution remains negative in the advantage exponent independently of the query-complexity term. However, our SM4th-ti variants meet the strict security requirements due to the 256-bit PRGs, where the PRP term satisfies \(Q_{\mathsf{sig}} \cdot \mathsf{AdvPRP} \le 2^{80} \cdot 2^{-256} \cdot C_{\mathrm{Ballet}}^{-1} = 2^{-193}\) and is smaller than \(2^{-128}\). It is also natural to use larger block ciphers as PRGs for uBlockith and Vistrutith if such a strict requirement is preferred.

Note that the actual computational cost of an adversary is expected to be higher than the reported query-complexity exponent. This is because each query corresponds to at least one concrete evaluation of the underlying hash function, random-oracle instantiation, or block cipher, and collision-type attacks may also require substantial memory or time-space tradeoffs.

**QROM query-cost estimates.** We follow the same strategy as in the ROM case. Let

\[
Q_{\Sigma} := Q_1 + Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + Q_4.
\]

By Theorem 3, the QROM proof uses \(Q = Q_{\Sigma} + 3\tau + 19\). In the following concrete estimates we absorb the additive term \(3\tau + 19\) into the constants. We follow the notations of \(q_{\mathsf{sig}}\) and \(\mu_{\mathsf{mk}}\) as in the ROM case. We write the three terms in Theorem 4 as

\[
\begin{aligned}
T_1^{\mathsf{Q}} &:= \rho \cdot \mathsf{AdvEUFKO}^{\mathsf{Sig}}, \\
T_2^{\mathsf{Q}} &:= \rho \cdot Q_{\mathsf{sig}} \left(\mathsf{AdvPRF}^{\mathsf{H}_3} + (\lceil\log L\rceil + 1)\mathsf{AdvPRP}^{\mathsf{PRG}_{2N_{\mathsf{block}}}}[1]\right), \\
T_3^{\mathsf{Q}} &:= \rho \cdot Q_{\mathsf{sig}} \left(\big(3\sqrt{Q_1} + 2\sqrt{Q_{2,1}}\big) \cdot 2^{-\lambda} + Q_{2,1} \cdot 2^{-2\lambda} \right. \\
&\qquad \left. + \frac{3}{2}\sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{5\lambda_{\mathbb{F}}+64}}} + \frac{3}{2}\sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda_{\mathbb{F}}+64}}}\right).
\end{aligned}
\]

<!-- PDF page 108 -->

For the first term, using \(\mathrm{dom}(\mathsf{OWF})/\mathrm{cod}(\mathsf{OWF}) = 3/4\) and \(\rho \le 2\), we get

\[
T_1^{\mathsf{Q}} \lesssim 8\left(10(\tau+1)Q_\Sigma^3 \cdot 2^{-2\lambda} + 10dQ_\Sigma^2 \cdot 2^{-\lambda_{\mathbb{F}}} + \mathsf{AdvPRG}^{\mathsf{OWF}} + \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}[L]\right).
\]

Solving the two soundness terms gives

\[
Q_\Sigma \approx \left(\frac{2^{2\lambda-\mu_{\mathsf{mk}}}}{80(\tau+1)}\right)^{1/3}, \qquad Q_\Sigma \approx \left(\frac{2^{\lambda_{\mathbb{F}}-\mu_{\mathsf{mk}}}}{80d}\right)^{1/2}.
\]

For the almost-injectivity term, Equation (31) gives

\[
\mathsf{AdvInj}_{\mathcal{A}}^{\mathsf{PRG}}[Q_{\mathsf{out}}] \lesssim \frac{Q_{\mathsf{C}}(Q_{\mathsf{C}}-Q_{\mathsf{out}})}{2^{2\lambda}} + \frac{Q_{\mathsf{out}}}{2^{2\lambda}}.
\]

Thus this term only becomes relevant when the ideal-cipher query budget is close to \(2^\lambda\). We denote the concrete quantum cost of the OWF or PRG term by

\[
\kappa_{\mathsf{OWF}}^{\mathsf{Q}} := -\log_2(\mathsf{AdvPRG}^{\mathsf{OWF}}).
\]

Therefore,

\[
Q_{\mathsf{QROM}}^{(1)} \approx \min\left\{\left(\frac{2^{2\lambda-\mu_{\mathsf{mk}}}}{80(\tau+1)}\right)^{1/3}, \left(\frac{2^{\lambda_{\mathbb{F}}-\mu_{\mathsf{mk}}}}{80d}\right)^{1/2}, 2^{\kappa_{\mathsf{OWF}}^{\mathsf{Q}}-\mu_{\mathsf{mk}}}, 2^{\lambda-\mu_{\mathsf{mk}}/2}\right\}. \tag{43}
\]

For the loose variants of SM4th, we use the concrete term \(2^{160-\mu_{\mathsf{mk}}}/\mathsf{MAXDEPTH}\) to substitute the term \(\left(\frac{2^{\lambda_{\mathbb{F}}-\mu_{\mathsf{mk}}}}{80d}\right)^{1/2}\) as described in Section 9.1.7. Then we have

\[
Q_{\mathsf{QROM,lo}}^{(1)} \approx \min\left\{\left(\frac{2^{2\lambda-\mu_{\mathsf{mk}}}}{80(\tau+1)}\right)^{1/3}, \frac{2^{160-\mu_{\mathsf{mk}}}}{\mathsf{MAXDEPTH}}, 2^{\kappa_{\mathsf{OWF}}^{\mathsf{Q}}-\mu_{\mathsf{mk}}}, 2^{\lambda-\mu_{\mathsf{mk}}/2}\right\}. \tag{44}
\]

For the second term, following the estimate in Section 9.1.2, we use

\[
\mathsf{AdvPRF}^{\mathsf{H}_3}[Q_{\mathsf{H}_3}] \lesssim \sqrt{\frac{Q_{\mathsf{H}_3}}{2^{\xi}}}, \qquad \xi = \lambda + 128.
\]

Setting \(T_2^{\mathsf{Q}} = 1\) gives

\[
Q_{\mathsf{H}_3}^{(2)} \approx \frac{2^{\lambda+128-2\mu_{\mathsf{mk}}}}{\rho^2 q_{\mathsf{sig}}^2} \gtrsim \frac{2^{\lambda+126-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}. \tag{45}
\]

The PRP term is checked independently by the concrete quantum PRP estimate for the underlying block cipher. For the third term, solving the square-root summands gives

\[
Q_1^{(3)}, Q_{2,1}^{(3)} \approx \frac{2^{2\lambda-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}.
\]

The linear term \(Q_{2,1} \cdot 2^{-2\lambda}\) gives the weaker condition \(Q_{2,1} \approx 2^{2\lambda-\mu_{\mathsf{mk}}}/q_{\mathsf{sig}}\). The remaining two terms give

\[
Q_{2,2}^{(3)} \approx \frac{2^{5\lambda_{\mathbb{F}}+64-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}, \qquad Q_{2,3}^{(3)} \approx \frac{2^{3\lambda_{\mathbb{F}}+64-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}.
\]

Hence the first square-root term is dominant:

\[
Q_{\mathsf{QROM}}^{(3)} \approx \frac{2^{2\lambda-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}. \tag{46}
\]

<!-- PDF page 109 -->

**Table 13:** Query costs for the proposed signature schemes in the QROM

| Scheme | \(\log_2 Q_{\mathsf{QROM}}\) | Dominant term |
| --- | --- | --- |
| SM4th-d3-128s-lo | 76.7 | \(\left(2^{2\lambda-\mu_{\mathsf{mk}}}/(80(\tau+1))\right)^{1/3}\) |
| SM4th-d3-128f-lo | 76.5 | \(\left(2^{2\lambda-\mu_{\mathsf{mk}}}/(80(\tau+1))\right)^{1/3}\) |
| SM4th-EM-d2-128s-lo | 76.7 | \(\left(2^{2\lambda-\mu_{\mathsf{mk}}}/(80(\tau+1))\right)^{1/3}\) |
| SM4th-EM-d2-128f-lo | 76.5 | \(\left(2^{2\lambda-\mu_{\mathsf{mk}}}/(80(\tau+1))\right)^{1/3}\) |
| SM4th-d3-128s-ti | 76.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| SM4th-d3-128f-ti | 76.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| SM4th-EM-d2-128s-ti | 76.3 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| SM4th-EM-d2-128f-ti | 76.3 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| uBlockith-d3-256s | 124.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| uBlockith-d3-256f | 124.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| uBlockith-EM-d3-256s | 124.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| uBlockith-EM-d3-256f | 124.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| Vistrutith-d3-512s | 252.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |
| Vistrutith-d3-512f | 252.0 | \(\left(2^{\lambda_{\mathbb{F}}}/(80d)\right)^{1/2}\) |

Combining the above estimates, the QROM query complexity, after applying the possible multi-key loss, is

\[
Q_{\mathsf{QROM}} \approx \min\left\{\left(\frac{2^{2\lambda-\mu_{\mathsf{mk}}}}{80(\tau+1)}\right)^{1/3}, \left(\frac{2^{\lambda_{\mathbb{F}}-\mu_{\mathsf{mk}}}}{80d}\right)^{1/2}, 2^{\kappa_{\mathsf{OWF}}^{\mathsf{Q}}-\mu_{\mathsf{mk}}}, 2^{\lambda-\mu_{\mathsf{mk}}/2}, \frac{2^{\lambda+126-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}, \frac{2^{2\lambda-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}\right\}, \tag{47}
\]

and for the loose variants, the query complexity is

\[
Q_{\mathsf{QROM,lo}} \approx \min\left\{\left(\frac{2^{2\lambda-\mu_{\mathsf{mk}}}}{80(\tau+1)}\right)^{1/3}, \frac{2^{160-\mu_{\mathsf{mk}}}}{\mathsf{MAXDEPTH}}, 2^{\kappa_{\mathsf{OWF}}^{\mathsf{Q}}-\mu_{\mathsf{mk}}}, 2^{\lambda-\mu_{\mathsf{mk}}/2}, \frac{2^{\lambda+126-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}, \frac{2^{2\lambda-2\mu_{\mathsf{mk}}}}{q_{\mathsf{sig}}^2}\right\}, \tag{48}
\]

Table 13 reports the query exponents obtained by solving the conservative QROM proof bound of Theorem 4. These values should be interpreted as proof-bound random-oracle query thresholds, rather than as the final NGGC quantum attack-cost security strengths. The loss comes mainly from the explicit constants in the round-by-round QROM soundness analysis. Consequently, the entries can be a few bits below the nominal NGGC quantum-security targets even when no known concrete quantum attack reaches the corresponding cost.

As in the ROM case, the SM4-based loose variants are interpreted in the multi-key EUF-CMA setting, where each key supports \(q_{\mathsf{sig}} = 2^{64}\) signing queries and \(2^{16}\) independent keys are used to match the global \(Q_{\mathsf{sig}} = 2^{80}\)-query requirement. The remaining parameter sets are evaluated with a direct single-key bound for \(Q_{\mathsf{sig}} = q_{\mathsf{sig}} = 2^{80}\). We again omit the \(\mathsf{AdvPRP}\) contribution from the table, since it is not related to the random-oracle or block-cipher query budget solved in the QROM query-complexity calculation.

For the SM4-based tight variants and the larger-block variants, the dominant loss comes from the square-root field-size term in the QROM soundness bound. For the SM4-based loose variants, after replacing the field-size term by the concrete Grover's cost of guessing a bad Fiat–Shamir challenge, the dominant term becomes the cubic-root soundness term.

We again note that the actual computational cost of an adversary is expected to be higher than the reported query-complexity exponent.

<!-- PDF page 110 -->

### 9.2 Practical Security against Known Attacks

Section 9.1.7 and Section 9.1.7 estimate the concrete query-costs for our signature schemes in the ROM and QROM. This section describes the best-known concrete attacks against our schemes, which also guides us to give the concrete estimated security bits. Results show that all our schemes satisfy the security-bit requirements of ICCS.

#### 9.2.1 Brute Force the Public Key

The simplest attack strategy for VOLEitH-based signatures is to invert the OWF value contained in the public key and thereby recover a valid secret key. For our schemes, this corresponds to a key-recovery attack on the underlying block-cipher-based OWF. In the standard variants, the public key contains values of \(E_{\boldsymbol{k}}(\boldsymbol{x})\) for fixed public inputs \(\boldsymbol{x}\), so the attack is essentially exhaustive search over the block-cipher key \(\boldsymbol{k}\). In the EM variants, the public key contains values of \(E_{\boldsymbol{x}}(\boldsymbol{k}) \oplus \boldsymbol{k}\), and the attack similarly amounts to finding a preimage key \(\boldsymbol{k}\) for this public OWF output.

There are two minor differences from ordinary block-cipher key recovery. First, our key-generation algorithm rejects keys whose first two bits are both 1, so the effective secret-key space has size \(3 \cdot 2^{N_{\mathsf{block}}-2}\), which causes a loss of only \(\log_2(4/3) \approx 0.42\) bits. Second, because the public key contains only a small number of block-cipher output blocks, there may exist collisions, so an attacker may find a different key \(k'\) that is still a valid preimage of the OWF. As discussed in the OWF analysis in Section 9.1.3, this collision effect has at most a small impact (*i.e.*, 2-3 bits) on the concrete security compared with the security of PRGs.

Based on the above two differences, for the non-EM variants, we estimate the costs of brute-forcing the public key to be about \(2^{N_{\mathsf{block}}-1-2-0.42}\) block-cipher evaluations, while for the EM variants we conservatively estimate it as about \(2^{N_{\mathsf{block}}-1-3-0.42}\) evaluations. Thus, compared with brute-forcing key recovery on the underlying block cipher, our OWF instantiations lose only a small constant number of bits of security. According to the estimation in Section 9.1.3, we obtain Table 14. For the QROM estimate, we use a quantum-search cost model rather than simply dividing the classical ROM exponent by two. For SM4-based variants, Section 9.1.3 gives a dedicated depth-limited Grover estimate for full 128-bit SM4 key recovery. Under the bound \(\mathsf{MAXDEPTH} = 2^{56}\), this cost is about \(2^{108}\) logical gate-level operations. Therefore, for the SM4th public-key brute-force attack, we start from this baseline and subtract only the constant-bit losses caused by the OWF encoding: the collision/preimage loss and the \(\log_2(4/3)\)-bit keyspace-reduction loss. This gives \(2^{108-2-\log_2(4/3)}\) for the non-EM SM4th variants and \(2^{108-3-\log_2(4/3)}\) for the EM variants.

For uBlockith and Vistrutith, we are not aware of comparable depth-limited quantum circuit estimates for uBlock or Vistrutah. We therefore do not assign a precise gate-level constant to one coherent OWF evaluation. Let \(C_E^{\mathsf{Q}}\) denote the base-2 gate-cost exponent of one reversible evaluation of the corresponding OWF, including coherent checking and uncomputation overhead up to constant factors. If the effective classical search space has exponent \(s\), then generic Grover search requires about \(2^{s/2}\) OWF evaluations, and hence has gate cost \(2^{s/2+C_E^{\mathsf{Q}}}\). Here \(s = N_{\mathsf{block}} - 3 - \log_2(4/3)\) for the non-EM variants and \(s = N_{\mathsf{block}} - 4 - \log_2(4/3)\) for the EM variants. The table therefore keeps the uBlock and Vistrutah QROM costs symbolic. These estimates already meet the NGGC targets for very small values of \(C_E^{\mathsf{Q}}\), namely \(C_E^{\mathsf{Q}} \ge 2.3\) for the uBlock-EM case and \(C_E^{\mathsf{Q}} \ge 1.8\) for the Vistrutith case. Any nontrivial reversible implementation of a 256-bit or 512-bit block-cipher evaluation is expected to cost far more than this.

As shown from Table 14, all our signature schemes satisfy the concrete-bit requirements of ICCS in the ROM and QROM.

#### 9.2.2 Brute Force the PRG and Multi-Key Attacks

Another possible attack strategy is to recover the signing key by attacking the PRG calls used inside BAVC.Commit, VOLECommit, and the conversion procedures that derive VOLE-related randomness. In our schemes, these PRGs are instantiated from the underlying block ciphers, namely SM4, Ballet, or Vistrutah, using a per-signature IV and domain-separated tweaks. Given one signature, an attacker may try to guess an unrevealed PRG seed and test whether the expanded output

<!-- PDF page 111 -->

**Table 14:** Estimated ROM and QROM gate-level costs of brute-forcing the public key

| Scheme | ROM gate-level cost | QROM gate-level cost |
| --- | --- | --- |
| SM4th-d3-128s/f-lo/ti | \(2^{139.6}\) | \(2^{105.6}\) |
| SM4th-EM-d2-128s/f-lo/ti | \(2^{138.6}\) | \(2^{104.6}\) |
| uBlockith-d3-256s/f | \(2^{267.6}\) | \(2^{126.3+C_{\mathrm{uBlock}}^{\mathsf{Q}}}\) |
| uBlockith-EM-d3-256s/f | \(2^{266.6}\) | \(2^{125.8+C_{\mathrm{uBlock}}^{\mathsf{Q}}}\) |
| Vistrutith-d3-512s/f | \(2^{523.6}\) | \(2^{254.3+C_{\mathrm{Vistrutah}}^{\mathsf{Q}}}\) |

is consistent with the public transcript and the revealed openings. If the same \((\mathsf{iv}, \mathsf{twk})\) pair were reused across many PRG calls, this could lead to a multi-target attack, where one guessed seed is tested against many possible targets. Such attacks can sometimes reduce the cost compared with attacking each PRG output independently, and are a form of time-space tradeoff attack.

Our parameterization avoids this issue by assigning distinct tweaks to the different PRG invocations. First, consider the length-doubling tweakable PRGs used in the tree-based vector commitment BAVC.Commit. At each tree level, a signature reveals all but one of the node seeds on the authentication path. Given a candidate guess \(g\) for a missing seed, the attacker can expand \(g\) with the corresponding tweak and compare the resulting child seeds with the known neighboring values. A match would identify the missing seed, except with the negligible probability of a PRG-output collision, and could eventually reveal the hidden leaf information. Second, PRG calls are also used when deriving the VOLE-related masks. There, all but one of the relevant seeds may be exposed, so an attacker could again guess the missing seed, expand it, and test whether the resulting mask is consistent with the transcript or with a candidate signing key. However, these two kinds of PRG calls use different tweaks, and different locations in the commitment tree or VOLE generation also use domain-separated tweaks. Therefore, outputs from different roles cannot be combined into a single multi-target search instance.

Consequently, recovering the signing key through these PRG calls has essentially the same cost as attacking a single target of the underlying block-cipher-based PRG, which satisfies the concrete security-bit requirements of ICCS in both the ROM and QROM.

#### 9.2.3 Attack Soundness of the ZK Protocol

Instead of recovering the secret key from the public key or from PRG seeds, an attacker may try to forge a signature by violating the soundness of the underlying ZKP. In this attack, the adversary uses an invalid witness for the public statement and attempts to produce an accepting Fiat–Shamir transcript. This type of attack is captured by the EUF-KO bound in Theorem 1.

We now explain why the concrete terms in the soundness bound do not give effective attacks when the hash functions are modeled as random oracles. The first two quadratic terms in Equation (37),

\[
\frac{(Q_{2,0}+Q_{2,1}+Q_{2,2}+Q_{2,3}+4)^2}{2^{2\lambda}} \quad \text{and} \quad \frac{(Q_1+1)^2+(Q_{\mathsf{C}}+1)^2}{2^{2\lambda}},
\]

correspond to finding collisions or bad preimages in random-oracle outputs of length at least \(2\lambda\). For a random oracle, such events require about \(2^\lambda\) queries by a generic birthday attack. In our concrete instantiations, the random oracles are implemented with hash functions such as SM3-based domain-separated hashes, so the corresponding generic attack is a collision search against these hash outputs. The third term in Equation (37),

\[
\frac{(Q_{2,1}+Q_{2,2}+Q_{2,3}+9)d}{2^{\lambda_{\mathbb{F}}}},
\]

comes from the round-by-round soundness of the underlying proof system over the field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Intuitively, after the adversary fixes a false transcript, it can only pass the verifier if a Fiat–Shamir challenge falls into a small bad set. For a degree-\(d\) consistency check, this bad set has size at most

<!-- PDF page 112 -->

**Table 15:** Estimated ROM and QROM gate-level costs of attacking ZK soundness

| Scheme | ROM gate-level cost | QROM gate-level cost |
| --- | --- | --- |
| SM4th-d3-128s/f-lo | \(G_{\mathsf{ROM}}(128, 128, 3) = 2^{144.4}\) | \(G_{\mathsf{QROM}}(128, 128, 3) = 2^{104.4}\) |
| SM4th-EM-d2-128s/f-lo | \(G_{\mathsf{ROM}}(128, 128, 2) = 2^{145.0}\) | \(G_{\mathsf{QROM}}(128, 128, 2) = 2^{105.0}\) |
| SM4th-d3-128s/f-ti | \(G_{\mathsf{ROM}}(128, 160, 3) = 2^{146.0}\) | \(G_{\mathsf{QROM}}(128, 160, 3) = 2^{105.2}\) |
| SM4th-EM-d2-128s/f-ti | \(G_{\mathsf{ROM}}(128, 160, 2) = 2^{146.0}\) | \(G_{\mathsf{QROM}}(128, 160, 2) = 2^{105.2}\) |
| uBlockith-d3-256s/f | \(G_{\mathsf{ROM}}(256, 256, 3) = 2^{272.4}\) | \(G_{\mathsf{QROM}}(256, 256, 3) = 2^{190.6}\) |
| uBlockith-EM-d3-256s/f | \(G_{\mathsf{ROM}}(256, 256, 3) = 2^{272.4}\) | \(G_{\mathsf{QROM}}(256, 256, 3) = 2^{190.6}\) |
| Vistrutith-d3-512s/f | \(G_{\mathsf{ROM}}(512, 512, 3) = 2^{528.4}\) | \(G_{\mathsf{QROM}}(512, 512, 3) = 2^{361.2}\) |

a \(d/2^{\lambda_{\mathbb{F}}}\) fraction of all possible challenges. Thus, for a random oracle, the best generic strategy is exhaustive search over challenges, requiring about \(2^{\lambda_{\mathbb{F}}}/d\) trials.

For the EM variants, the soundness reduction also relies on the almost-injectivity of the PRG-based leaf commitments. As discussed in Definition 6 and Equation (31), this assumption rules out the event that a commitment value has two distinct PRG-key preimages. We are not aware of an attack substantially better than a generic collision or exhaustive-search attack against the underlying block-cipher-based PRG. This term therefore becomes relevant only when the ideal-cipher query budget approaches the \(2^{N_{\mathsf{block}}}\) scale.

Overall, generic attacks against the soundness of the ZK protocol have two main branches. The first branch searches for collisions or bad preimages in random-oracle outputs of length at least \(2\lambda\). The second branch searches for a bad Fiat–Shamir challenge for the degree-\(d\) consistency check over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). In the ROM, the first branch requires about \(2^\lambda\) classical random-oracle evaluations, while the second branch requires about \(2^{\lambda_{\mathbb{F}}}/d\) evaluations. Let \(C_{\mathsf{H}}^{\mathsf{cl}}\) denote the base-2 logarithm of the classical gate cost of one SM3-based random-oracle evaluation. Following the NIST normalization for SHA3-256 collision search [34], we use \(C_{\mathsf{H}}^{\mathsf{cl}} = 18\). Thus the ROM cost estimate is \(G_{\mathsf{ROM}}(\lambda, \lambda_{\mathbb{F}}, d) = \min\{2^{\lambda+C_{\mathsf{H}}^{\mathsf{cl}}}, 2^{\lambda_{\mathbb{F}}-\log_2 d+C_{\mathsf{H}}^{\mathsf{cl}}}\}\). In the QROM, according to the Brassard–Hoyer–Tapp quantum collision-finding algorithm [48], the random-oracle collision branch is estimated by the generic quantum collision-search complexity \(2^{2\lambda/3}\) for a \(2\lambda\)-bit output. Let \(C_{\mathsf{H}}^{\mathsf{q}}\) denote the base-2 logarithm of the cost of one quantum-accessible SM3 oracle evaluation. Using the SM3 quantum circuit of [39], which has \(T_{\mathrm{SM3}} = 977920\), we set \(C_{\mathsf{H}}^{\mathsf{q}} = \log_2(977920) \approx 19.90\). For the bad-challenge branch, we use the same depth-limited parallel Grover model as in Section 9.1.3. With \(D_{T,\mathrm{SM3}} = 4528\), \(W_{\mathrm{SM3}} = 1369\), and \(\mathsf{MAXDEPTH} = 2^{56}\), the base-2 cost exponent is \(\lambda_{\mathbb{F}} - \log_2 d + 2\log_2(\pi/4) + 2\log_2(4528) + \log_2(1369) - 56 = \lambda_{\mathbb{F}} - \log_2 d + 34.012 - 56\). Therefore the QROM cost estimate is \(G_{\mathsf{QROM}}(\lambda, \lambda_{\mathbb{F}}, d) = \min\{2^{2\lambda/3+C_{\mathsf{H}}^{\mathsf{q}}}, 2^{\lambda_{\mathbb{F}}-\log_2 d+34.012-56}\}\).

Table 15 summarizes the resulting estimates. For the SM4-based tight variants, the larger field size increases the bad-challenge branch, but the collision branch still depends on the \(2\lambda\)-bit random-oracle output with \(\lambda = 128\), and therefore dominates the table entry.

As shown from Table 15, all our signature schemes satisfy the concrete-bit requirements of ICCS in the ROM and QROM.

## 10 Performance Evaluation

### 10.1 Performance Analysis

This section gives the performance analysis of transmission costs for our signature schemes. Recall that in Section 3 we describe the main parameter param of our signature schemes, which include

\[
\mathsf{param} = (\lambda, \lambda_{\mathsf{Q}}, \lambda_{\mathbb{F}}, \tau, w_{\mathsf{grind}}, T_{\mathsf{open}}, d, B, \mathrm{OWF}, \ell, \lambda_{\mathsf{iv}}, N_{\mathsf{block}}).
\]

<!-- PDF page 113 -->

**Table 16:** Transmission sizes for all parameter sets

| Scheme | Sizes in Bytes / sk | Sizes in Bytes / pk | Sizes in Bytes / signature |
| --- | --- | --- | --- |
| SM4th-d3-128s-lo | 32 | 32 | 5 056 |
| SM4th-d3-128f-lo | 32 | 32 | 6 724 |
| SM4th-EM-d2-128s-lo | 32 | 32 | 3 818 |
| SM4th-EM-d2-128f-lo | 32 | 32 | 4 932 |
| SM4th-d3-128s-ti | 32 | 32 | 9 176 |
| SM4th-d3-128f-ti | 32 | 32 | 11 864 |
| SM4th-EM-d2-128s-ti | 32 | 32 | 7 556 |
| SM4th-EM-d2-128f-ti | 32 | 32 | 9 450 |
| uBlockith-d3-256s | 64 | 64 | 24 144 |
| uBlockith-d3-256f | 64 | 64 | 31 556 |
| uBlockith-EM-d3-256s | 64 | 64 | 19 056 |
| uBlockith-EM-d3-256f | 64 | 64 | 25 028 |
| Vistrutith-d3-512s | 128 | 128 | 83 004 |
| Vistrutith-d3-512f | 128 | 128 | 106 788 |

The main parameter can determine the public key size, the secret key size, and the signature size (in bits) as below. The size of the public key is

\[
\underbrace{\lambda}_{\text{public input size of OWFs}} + \underbrace{\lambda}_{\text{public output size of OWFs}}.
\]

The size of the secret key is

\[
\underbrace{\lambda}_{\text{public input size of OWFs}} + \underbrace{\lambda}_{\text{secret key size of OWFs}}.
\]

As for the signature size, it is

\[
\underbrace{\tau \cdot (\ell + (d-1)\lambda_{\mathbb{F}} + \lambda_{\mathbb{F}} + B)}_{\substack{\text{witness/mask commitment} \\ \text{+ responses to VOLE/ZK checks}}} + \underbrace{T_{\mathsf{open}} \cdot N_{\mathsf{block}} + 2N_{\mathsf{block}}\tau}_{\text{GGM tree opening}} + \underbrace{\lambda_{\mathbb{F}}}_{\Delta\ \text{challenge}} + \underbrace{\lambda_{\mathsf{iv}}}_{\mathsf{iv}^{\mathsf{pre}}} + \underbrace{32}_{\text{counter}}.
\]

Table 16 reports the transmission sizes for all signature schemes based on the performance analysis above, including the public key, secret key, and signature size.

### 10.2 Detailed Configuration of Implementation Platforms

We provide two implementations, as required by NGGC of ICCS. The first is a reference implementation in standard C, designed for portability and clarity. The second is an optimized implementation written in C with architecture-specific extensions, targeting x86-64 platforms equipped with instruction set extensions commonly found in modern Intel and AMD processors. For SM4th-lo, we also provide the optimized implementation using the SM4 instruction set in a Hygon processor. All reference and optimized implementations for the same scheme are identical in signature results, which output the same known-answer tested (KAT) vectors.

We evaluate most implementations on a workstation featuring an Intel Xeon 6982P-C processor at 3.85 GHz and 14 GiB memory. These experiments are performed on Linux 6.12.57, with the implementations compiled using GCC 14.2.0. The SM4th-lo implementation is also run on a server equipped with dual-socket Hygon C86-4G (OPN:7490) processors running at approximately 3.00 GHz and 2.2 TiB of memory. These experiments are performed on Alibaba Cloud Linux 3 (Soaring

<!-- PDF page 114 -->

**Table 17:** Instruction sets used by the optimized implementations

| Protocol | CPU / Platform | Instruction sets used |
| --- | --- | --- |
| SM4th-lo | x86-64 Intel CPU | SSE2/XMM, SSSE3, AVX2, AES-NI, PCLMULQDQ |
| SM4th-lo | Hygon CPU with CIS support | SSE2/XMM, AVX2, Hygon CIS SM4, PCLMULQDQ |
| SM4th-ti | x86-64 Intel CPU | SSE2/XMM, AVX2, PCLMULQDQ |
| uBlockith | x86-64 Intel CPU | SSE2/XMM, AVX2, PCLMULQDQ |
| Vistrutith | x86-64 Intel CPU | SSE2/XMM, AVX2, AES-NI, PCLMULQDQ |

**Table 18:** Open-source libraries and reference code sources used by implementations

| Protocol | Open-source libraries / imported sources |
| --- | --- |
| SM4th-lo | SM4; SM4-NI or Hygon CIS SM4 ISA; shared FAEST-style protocol components |
| SM4th-ti | SM4; Ballet; shared FAEST-style protocol components |
| uBlockith | uBlock; Ballet; shared FAEST-style protocol components |
| Vistrutith | Vistrutah; shared FAEST-style protocol components |

Falcon) with Linux kernel `6.6.47-004.ant8.x86_64`, and the implementations are compiled using GCC 10.2.1 20200825 (Alibaba 10.2.1-3.9 2.32). The implementation is written in C, with routines implemented in assembly. All experiments use only a single CPU core.

**Instruction sets.** Table 17 reports the ISA used in the optimized implementations of our signature schemes. As shown, all implementations rely on SIMD acceleration through SSE2/XMM and AVX2 instructions. The implementation of SM4th further exploits AES-NI and SSSE3 on Intel x86-64 processors, while a dedicated implementation is provided for Hygon processors with CIS support. Vistrutith additionally leverages AES-NI to accelerate AES-based Vistrutah. PCLMULQDQ is employed whenever carry-less finite-field arithmetic is required.

**Crypto libraries.** Table 18 summarizes the open-source libraries and reference code sources used in our implementations. For the OWF in SM4th, the implementation uses SM4-related reference code by OpenSSL<sup>5</sup>. For the PRG in SM4th-lo, we use platform-specific acceleration based on either SM4-NI<sup>6</sup> or the Hygon CIS SM4 ISA<sup>7</sup>. For the PRGs in uBlockith and SM4th-ti, we use Ballet. For OWFs in uBlockith, we use components from uBlock<sup>8</sup>. For Vistrutith, the implementation is based on the Vistrutah reference code in C<sup>9</sup>. All implementations also share FAEST-style protocol components for the common MPC-in-the-head and VOLE-based building blocks<sup>10</sup>.

### 10.3 Acceleration Techniques

This section introduces the acceleration techniques worth mentioning in our implementations.

#### 10.3.1 Acceleration Techniques of PRGs

In the reference implementations of our signature schemes, a major part of the signing and verifying time is spent in PRGs, making instruction-set architecture (ISA) acceleration crucial. We build platform-and-scheme-specific optimized implementations inspired by the following two observations. First, different from FAEST, we can not use the AES-specific ISA AES-NI on modern Intel and AMD CPUs due to using different PRGs. Second, PRGs in our schemes are invoked in several

<sup>5</sup> https://github.com/openssl/openssl/blob/master/crypto/sm4/sm4.c

<sup>6</sup> https://github.com/mjosaarinen/sm4ni

<sup>7</sup> https://gitee.com/anolis/cloud-kernel/pulls/6631

<sup>8</sup> Ballet and uBlock both at https://sfjs.cacrnet.org.cn/site/term/list\_76\_1.html

<sup>9</sup> https://github.com/jedisct1/vistrutah

<sup>10</sup> https://github.com/faest-sign/faest-ref

<!-- PDF page 115 -->

specific modes, which inspires us to make scheme-specific optimizations. Below, we first describe general acceleration techniques for these specific modes, and then present several platform-specific and scheme-specific techniques in different schemes, respectively.

**General techniques for specific PRG modes.** We make the following two observations: (1) PRGs in BAVC.LeafCommit and ConvertToVOLE share the same keys, so their key schedule routines only need to run once. (2) In ConvertToVOLE, there are \(\tau\) sub-GGM trees. For a fixed sub-tree with index \(i\), PRGs are evaluated in parallel for different keys but the tweak/counter base derived from \(i\) is shared. This creates a fixed-tweak, multiple-keys workload, *e.g..*, \(\mathsf{PRG}(k_0, \mathsf{iv}, \mathsf{twk}_i), \ldots, \mathsf{PRG}(k_{m-1}, \mathsf{iv}, \mathsf{twk}_i)\). To achieve acceleration in the second case, we implement a fixed-tweak batched PRG core with variable output length. The key idea is to separate key-dependent work from tweak-dependent work: for a fixed index \(i\), the counter base derived from \(\mathsf{iv} + \mathsf{twk}_i\) is prepared once and reused across all lanes, while each lane derives its own round-key or prepared-key state only once and then reuses it across all counter blocks required by that PRG instance.

**PRG design in SM4th.** We design SM4-CTR-style PRGs that combine existing instruction sets and scheme properties. In particular, we use either SM4-NI (computing S-boxes of SM4 via AES-NI) on Intel CPUs or the SM4 ISA on Hygon CPUs. We also exploit the three output regimes of PRGs in SM4th-lo: \(2\lambda\) bits, and VOLE-related 276 bytes for non-EM variants, and 162 bytes for EM variants. Below, we describe the techniques on Intel and Hygon CPUs, respectively.

*On Intel CPUs.* For the \(2\lambda\)-bit PRG in the seed expansion procedure of BAVC.Commit (*i.e.*, \(\mathsf{PRG}(k_\alpha, \mathsf{iv}, \alpha; 2\lambda)\)), there is no available open-source dedicated 2-block SM4 kernel. The open-source SM4-NI backend provides a 4-block same-key encryption-routine implementation, which does not directly match our target workload. To reduce repeated schedule overhead, we make two key observations: (1) Any 4 sets of 2-block key expansion routine can be seen as 2 independent sets of 4-block key expansion routine; (2) The key expansion and encryption routines of SM4 are similar. Based on these observations, we modify the open-source 4-block same-key encryption-routine implementation, and implement an 4-block key-expansion-routine backend, as well as a 4-block different-key encryption-routine backend. To run four sets of \(\{\mathsf{PRG}(k_{\alpha+i}, \mathsf{iv}, \alpha+i; 2\lambda)\}_{i \in [0,4)}\), the former backend is invoked once, and the latter back end is invoked twice. This produces exactly \(2\lambda\)-bit-output blocks per key for four PRG instances in parallel.

For \(\hat{\ell}\)-bit outputs, we exploit the open-source 16-block same-key SM4-NI kernel<sup>11</sup> whenever profitable. For \(\hat{\ell} = 276\) (17 full blocks plus 4 bytes), we first pre-compute the fixed-tweak counter sequence, then evaluate the first 16 counters with one 16-block call, generate the remaining counters with one extra 4-block call, and finally keep the first 20 bytes of the tail buffer. For \(\hat{\ell} = 162\) (10 full blocks plus 2 bytes), experiments show that forcing a 16-block call would over-generate and reduce efficiency. We therefore reuse the 4-block different-key encryption-routine backend and obtain the final outputs by truncation.

*On Hygon CPUs.* Hygon CPUs provide native SM4 instructions for both round-key generation and round evaluation, which we denote by `SM4RK` and `SM4RND`.

For the \(2\lambda\)-bit PRG in the seed expansion procedure of BAVC.Commit, we batch four independent PRG instances in one Hygon helper. Given four keys and four pairs of counter blocks, the helper first generates four SM4 key schedules with `SM4RK`, and then encrypts the two counter blocks of each lane with `SM4RND`. Thus, one invocation produces the two SM4 output blocks required by \(\{\mathsf{PRG}(k_{\alpha+i}, \mathsf{iv}, \alpha+i; 2\lambda)\}_{i \in [0,4)}\), which differs from the Intel path.

For fixed-tweak long-output PRGs, the Hygon backend exploits the fact that all lanes use the same counter sequence under different keys. For \(\hat{\ell} = 276\), we precompute the two counters for the \(2\lambda\) output, the first 16 counters for the first 256 bytes of the 276-byte output, and two additional counters for the 20-byte tail. The fused Hygon helper processes eight keys at a time as two four-key groups. For each group, it builds four key schedules, encrypts the shared counter sequence under the four keys, writes the \(2\lambda\) outputs, writes the first 256 bytes, and copies only the first 20 bytes of the tail. For \(\hat{\ell} = 162\), we precompute 11 counters, encrypt the first ten full blocks and one tail block with the same expanded key, and copy only the first two bytes of the tail block. Since this

<sup>11</sup> https://git.fh-aachen.de/tb3838s/linux/-/blob/c291c9cfd76a8fb92ef3d66567e507009236ce90/arch/x86/crypto/sm4-aesni-avx2-asm\_64.S

<!-- PDF page 116 -->

output is much shorter, we avoid the 16-block strategy used for the 276-byte case and instead reuse one Hygon key schedule for the \(2\lambda\) and 162-byte outputs of each key.

Overall, the Hygon path keeps the same PRG semantics and counter layout as the Intel implementation, but replaces the AES-NI-based SM4 emulation with native SM4 instructions and uses Hygon-specific fused helpers where they reduce scheduling overhead.

**PRG design in uBlockith.** For the Ballet-CTR-style [5] PRG in uBlockith, we use a lane-packed round-key representation to align multiple-key batching with batched counter-mode encryption.

For the \(2\lambda\)-bit PRG with \(\lambda = 256\), we implement a 4-lane batched design for both key scheduling and encryption. Concretely, four independent seed keys are expanded into lane-packed round-key states, which are then consumed directly by the 4-key batched encryption kernel. For \(\hat{\ell}\)-bit outputs, we use the same fixed-tweak batched PRG core with variable output length.

**PRG design in Vistrutith.** Vistrutith uses Vistrutah-CTR-style PRG with security level \(\lambda = 512\) and 64-byte counter blocks. Vistrutah uses AES-based rounds as building blocks, so we use AES-NI for acceleration. For the \(2\lambda\)-bit PRG, we prepare the Vistrutah key once and implement a dedicated 2-block encryption helper for counter and counter+1. For \(\hat{\ell}\)-bit outputs, we use the same fixed-tweak batched PRG core with variable output length.

#### 10.3.2 Acceleration Techniques of Field Operations

**Basic field operations.** All optimized implementations enable x86 carry-less multiplication with the `PCLMULQDQ` ISA for \(\mathbb{F}_{2^n}\) arithmetic, where \(n\) is expected to be an integer multiple of 64. For \(\mathbb{F}_{2^{160}}\) in SM4th, field elements are represented using three 64-bit limbs, where only the lower 32 bits of the most significant limb are part of the canonical representation. The optimized multiplication path treats the element as a padded 192-bit value, computes the unreduced carry-less product with `PCLMULQDQ`, and then reduces the resulting 320-bit product modulo this trinomial-like defining polynomial. For \(\mathbb{F}_{2^{256}}\) in uBlockith, the optimized code uses a 2-way Karatsuba decomposition [49] to lower the number of 128-bit carry-less subproducts versus the naive split-product formulation. For \(\mathbb{F}_{2^{512}}\) in Vistrutith, we represent elements as eight 64-bit limbs and use `PCLMULQDQ` with recursive 2-way Karatsuba, followed by tailored reduction modulo \(m(t) = t^{512} + t^8 + t^5 + t^2 + 1\).

**Constraints in SM4th.** We give several acceleration techniques in SM4th.

*Precomputing the embedding from* \(\mathbb{F}_{2^8}\) *to* \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\)*.* In the SM4-based variants of SM4th, the native SM4 byte operations are defined over \(\mathbb{F}_{2^8}\), whereas the ZKP constraints are evaluated over the larger field \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Our implementation embeds an SM4 byte \(b = \sum_{i=0}^{7} b_i \alpha^i\) into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) using precomputed powers of \(\alpha\). We further precompute the embeddings of all byte constants under their Frobenius conjugates, *i.e.*, the successive SM4 byte-field squarings. As a result, byte reconstruction, byte squaring, and norm-basis expansion become fixed linear combinations over \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), instead of repeatedly recomputing byte-field constants and their embeddings. In the optimized implementation, these linear combinations and the resulting \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) multiplications are accelerated with `PCLMULQDQ` and fused carry-less product accumulation.

*Reducing repeated embeddings and field reductions.* For SM4th-d3, we specialize the SM4 norm path for the linearized maps used by the byte-level affine layers. For such an affine map \(M\), write \(M(z) = c + \sum_{i=0}^{7} a_i z^{2^i}\) over the SM4 byte field, where \(z \in \mathbb{F}_{2^8}\) is the input byte, \(c \in \mathbb{F}_{2^8}\) is the affine constant, and the coefficients \(a_i \in \mathbb{F}_{2^8}\) are fixed by \(M\). For the \(r\)-th Frobenius conjugate, the embedded value is \(\langle M(z)^{2^r} \rangle_{\lambda_{\mathbb{F}}} = \langle c^{2^r} \rangle_{\lambda_{\mathbb{F}}} + \sum_{i=0}^{7} \langle a_i^{2^r} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle z^{2^{i+r}} \rangle_{\lambda_{\mathbb{F}}}\). After embedding into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\), each term \(\langle a_i^{2^r} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle z^{2^{i+r}} \rangle_{\lambda_{\mathbb{F}}}\) is evaluated as a multiplication in \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). Concretely, the processor first computes an unreduced \(2\lambda_{\mathbb{F}}\)-bit carry-less product and then obtain a \(\lambda_{\mathbb{F}}\)-bit field element. Thus, a direct evaluation of one byte-level conjugate performs one \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) multiplication and one field reduction for each nonzero coefficient \(a_i\).

We denote the modular reduction from an unreduced \(2\lambda_{\mathbb{F}}\)-bit carry-less product to the \(\lambda_{\mathbb{F}}\)-bit field representation by \(\mathrm{Red}_{\lambda_{\mathbb{F}}}\). A direct implementation reduces each product separately, computing \(\langle c^{2^r} \rangle_{\lambda_{\mathbb{F}}} + \bigoplus_i \mathrm{Red}_{\lambda_{\mathbb{F}}}(\langle a_i^{2^r} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle z^{2^{i+r}} \rangle_{\lambda_{\mathbb{F}}})\). Our implementation instead precomputes the \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) embeddings of the fixed SM4 byte-field constants and accumulates the unreduced carry-less products before applying one reduction, computing \(\langle c^{2^r} \rangle_{\lambda_{\mathbb{F}}} + \mathrm{Red}_{\lambda_{\mathbb{F}}}(\bigoplus_i \langle a_i^{2^r} \rangle_{\lambda_{\mathbb{F}}} \cdot \langle z^{2^{i+r}} \rangle_{\lambda_{\mathbb{F}}})\). Since \(\mathrm{Red}_{\lambda_{\mathbb{F}}}\) is

<!-- PDF page 117 -->

\(\mathbb{F}_2\)-linear, the two expressions are equivalent, while the latter avoids repeated reductions inside each fixed linear combination. For the word-level maps \(L\), \(L'\), \(L^{-1}\), and \((L')^{-1}\), we apply the same idea across all products contributing to one output-byte conjugate. The norm-anchor check \(h \cdot x^{16} \cdot x^2 + x = 0\) also uses the optimized \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\) multiplication path for its two field multiplications, namely first \(\langle h\rangle_{\lambda_{\mathbb{F}}} \cdot \langle x^{16}\rangle_{\lambda_{\mathbb{F}}}\) and then the product with \(\langle x^2\rangle_{\lambda_{\mathbb{F}}}\).

*Only computing and storing necessary conjugate tuples.* In SM4th-d3, there are two kinds of constraint checks. The non-anchor checks verify the patched inversion relations \(x^2y + x = 0\) and \(xy^2 + y = 0\) in S-boxes, where \(x\) and \(y\) are the input and output of the patched inversion function. The norm-anchor checks verify \(h \cdot x^{16} \cdot x^2 + x = 0\), where \(x\) is the affine S-box input and \(h\) is the claimed norm witness corresponding to \(x^{-17}\).

For a byte value \(z \in \mathbb{F}_{2^8}\), we call \((\langle z\rangle_{\lambda_{\mathbb{F}}}, \langle z^2\rangle_{\lambda_{\mathbb{F}}}, \ldots, \langle z^{128}\rangle_{\lambda_{\mathbb{F}}})\) its full conjugate tuple after embedding into \(\mathbb{F}_{2^{\lambda_{\mathbb{F}}}}\). This tuple is only a local representation used by the constraint computation; it is not an additional component of the extended witness.

At a norm-anchor position, the full inverse byte is not stored as committed witness bits. The witness contains only the norm coordinate for \(h = x^{-17}\). After checking \(h \cdot x^{16} \cdot x^2 + x = 0\), the implementation reconstructs the inverse byte as \(x^{-1} = x^{16} \cdot h\) and then applies the SM4 output affine map to obtain the S-box output byte. This reconstructed byte becomes a virtual key or state byte used by later SM4 rounds. Since such a virtual byte is not backed by committed output bits, its later propagation through byte-level affine maps and the word-level linear layers \(L\) and \(L'\) cannot recover the needed Frobenius conjugates by reloading witness bits. Therefore, the constraint computation materializes and carries the full conjugate tuple for these reconstructed virtual bytes.

For non-anchor positions, the corresponding byte values are already present in the extended witness. The patched-inversion check itself only needs \(\langle x\rangle_{\lambda_{\mathbb{F}}}\), \(\langle x^2\rangle_{\lambda_{\mathbb{F}}}\), \(\langle y\rangle_{\lambda_{\mathbb{F}}}\), and \(\langle y^2\rangle_{\lambda_{\mathbb{F}}}\). Thus, the implementation does not keep a full conjugate tuple solely for this check. If such a byte is later consumed by a linearized affine map or by the SM4 word-level linear layers, its tuple can be constructed on demand from the committed bits. This avoids carrying unnecessary conjugates for ordinary S-box positions, while still retaining full tuples for norm-anchor bytes whose reconstructed virtual values must continue through the SM4 computation.

### 10.4 Performance Test Results

Table 19 and Table 20 report the performance of our signature schemes for the reference implementation and the x86-64 architecture specific implementation, respectively.

The optimized implementations use accelerations of including PRGs and field operations. As required, the hash-function implementations use the auxiliary functions of SM3 and SM3-based XOFs provided by ICCS without any accelerations. Most implementations were run on a machine with an Intel CPU at 3.85 GHz. For SM4th-lo using SM4 as PRGs, Table 20 also provides the performance for the x86-64 architecture specific implementation on a Hygon CPU at 3.00 GHz, which supports the native SM4 instruction set. All implementations were run using a single core<sup>12</sup>. The running times, averaged 1000 runs, are given in milliseconds and million CPU cycles.

All signatures have close signing and verifying times. The term “dn” means the constraint systems in ZKPs are degree-\(n\). The “s” variants have smaller signature sizes but slower running times, while the “f” variants have faster running times but larger signature sizes, achieving different trade-offs by using different VOLE parameters. The EM variants use the Even-Mansour constructions as OWFs with shorter witness and fewer constraints, hence leading to smaller signature sizes and faster running times. The secret-witness keyspace-reduction constraint contributes only one additional OWF constraint in the EM variants and does not change any transmission-size term. For better performance, we recommend to use “EM-s” variants if smaller signature sizes are preferred, and to use “EM-f” variants if the running times are more important.

For SM4th variants, the sizes of the public key and the secret key are both 32 bytes. The key generation times are 3-5 µs. On Intel CPUs, the signing and verifying times are either 3-5 ms for “f” variants, or 23-35 ms for “s” variants for the optimized implementations, regardless of the loose

<sup>12</sup> We plan to implement multi-core parallelization in the future if needed.

<!-- PDF page 118 -->

or tight variants. The CPU cycles of SM4th-lo on Hygon CPUs are around 25%-40% smaller than those on Intel CPUs, which benefits from the SM4-specific instruction set instead of accelerating SM4 with AES-NI. As for the reference implementation, the running times are 2-10\(\times\) slower than those on Intel CPUs. The smallest signature size for loose variants is 3 818 bytes for “EM-d2-128s-lo”, and the largest one is 6 724 bytes for “d3-128f-lo”. Tight variants feature 1.8-2\(\times\) larger signature sizes than loose ones. The peak memories for optimized implementations are less than 23 MB for the “s” variants, and less than 5 MB for the “f” variants.

For uBlockith variants, the sizes of the public key and the secret key are both 64 bytes, and the key generation times are 7-9 µs. The signing and verifying times are either around 10 ms for the “f” variant, or 80-90 ms for “s” variants for the optimized implementation. As for the reference implementation, the running times are 2-4\(\times\) slower. The smallest signature size is 19 056 bytes for the “EM-d3-256s” variant, and the largest one is 31 556 bytes for the “d3-256f” one. The peak memories are around 26 MB for the “s” variants, and around 5 MB for the “f” variants.

For Vistrutith variants, the sizes of the public key and the secret key are both 128 bytes, and the key generation times are 5 µs. The signing and verifying times are around 50 ms for the “f” variant, or larger than 300 ms for “s” variants for the optimized implementation. The running times of the optimized implementation are 5-7\(\times\) faster than the reference one, benefiting from the AES-NI instruction-set accelerations. The “s” variant has a larger signature size of 83 004 bytes, while the “f” variant requires 106 788 bytes. The peak memories are around 97 MB for the “s” variant, and around 13 MB for the “f” variant.

**Table 19:** Benchmark results for the reference implementation

| Scheme | Runtimes in ms, Mcyc. / KeyGen | Runtimes in ms, Mcyc. / KeyGen | Runtimes in ms, Mcyc. / Sign | Runtimes in ms, Mcyc. / Sign | Runtimes in ms, Mcyc. / Verify | Runtimes in ms, Mcyc. / Verify | Sizes in B / sk | Sizes in B / pk | Sizes in B / Sig | Peak memory (KB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SM4th-d3-128s-lo | 0.004 | 0.011 | 87.652 | 245.426 | 72.949 | 204.257 | 32 | 32 | 5 056 | 16 480 |
| SM4th-EM-d2-128s-lo | 0.004 | 0.011 | 47.970 | 134.316 | 45.503 | 127.408 | 32 | 32 | 3 818 | 11 108 |
| SM4th-d3-128f-lo | 0.003 | 0.008 | 32.688 | 91.526 | 21.587 | 60.444 | 32 | 32 | 6 724 | 3 512 |
| SM4th-EM-d2-128f-lo | 0.003 | 0.008 | 7.384 | 20.675 | 7.054 | 19.751 | 32 | 32 | 4 932 | 2 896 |
| SM4th-EM-d2-128s-ti | 0.004 | 0.011 | 60.585 | 169.638 | 58.149 | 162.817 | 32 | 32 | 7 556 | 15 844 |
| SM4th-d3-128s-ti | 0.004 | 0.011 | 109.378 | 306.258 | 87.655 | 245.434 | 32 | 32 | 9 176 | 22 716 |
| SM4th-d3-128f-ti | 0.004 | 0.011 | 51.077 | 143.016 | 31.561 | 88.371 | 32 | 32 | 11 864 | 4 744 |
| SM4th-EM-d2-128f-ti | 0.004 | 0.011 | 9.010 | 25.228 | 8.602 | 24.086 | 32 | 32 | 9 450 | 3 564 |
| uBlockith-d3-256s | 0.010 | 0.036 | 239.959 | 850.291 | 241.414 | 860.909 | 64 | 64 | 24 144 | 25 564 |
| uBlockith-EM-d3-256s | 0.009 | 0.034 | 202.116 | 716.432 | 198.611 | 709.134 | 64 | 64 | 19 056 | 24 412 |
| uBlockith-d3-256f | 0.008 | 0.027 | 45.085 | 159.644 | 47.546 | 169.479 | 64 | 64 | 31 556 | 5 160 |
| uBlockith-EM-d3-256f | 0.007 | 0.025 | 36.000 | 128.247 | 37.913 | 135.849 | 64 | 64 | 25 028 | 4 896 |
| Vistrutith-d3-512s | 0.007 | 0.024 | 1780.279 | 6329.695 | 1749.544 | 6236.407 | 128 | 128 | 83 004 | 97 540 |
| Vistrutith-d3-512f | 0.007 | 0.024 | 340.649 | 1210.835 | 308.497 | 1100.714 | 128 | 128 | 106 788 | 18 012 |

**Timing decomposition.** Figure 5, Figure 6, Figure 7, Figure 8, and Figure 9 show the timing distributions of the optimized x86-64 accelerated implementations for the SM4th-EM-d2-lo, SM4th-EM-d2-ti, uBlockith-EM-d3, and Vistrutith-d3 instances. The total running time is divided into five categories: PRG, Hash, VOLE Com, ZKP, and Other. Here, the PRG category includes all pseudorandom generation costs, including seed generation, leaf commitment generation, and PRG calls inside the VOLE conversion procedure. The Hash category includes all hash-related operations. The VOLE Com category records the remaining VOLE commitment overhead after removing the PRG- and hash-related parts, while ZKP measures the OWF proving and verifying times. The Other category collects the residual cost not covered by the previous four classes.

<!-- PDF page 119 -->

**Table 20:** Benchmark results for the architecture specific implementation on x86-64 CPUs

| Scheme | CPU | Runtimes in ms, Mcyc. / KeyGen | Runtimes in ms, Mcyc. / KeyGen | Runtimes in ms, Mcyc. / Sign | Runtimes in ms, Mcyc. / Sign | Runtimes in ms, Mcyc. / Verify | Runtimes in ms, Mcyc. / Verify | Sizes in B / sk | Sizes in B / pk | Sizes in B / Sig | Peak memory (KB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SM4th-d3-128s-lo | Intel | 0.004 | 0.011 | 27.931 | 78.209 | 23.767 | 66.565 | 32 | 32 | 5 056 | 16 496 |
| SM4th-d3-128s-lo | Hygon | 0.004 | 0.011 | 17.394 | 51.972 | 12.957 | 38.859 | 32 | 32 | 5 056 | 16 704 |
| SM4th-EM-d2-128s-lo | Intel | 0.004 | 0.011 | 26.231 | 73.450 | 23.887 | 66.891 | 32 | 32 | 3 818 | 11 112 |
| SM4th-EM-d2-128s-lo | Hygon | 0.004 | 0.011 | 15.250 | 45.688 | 12.377 | 37.119 | 32 | 32 | 3 818 | 11 324 |
| SM4th-d3-128f-lo | Intel | 0.004 | 0.011 | 3.859 | 10.805 | 3.526 | 9.876 | 32 | 32 | 6 724 | 3 484 |
| SM4th-d3-128f-lo | Hygon | 0.004 | 0.011 | 2.758 | 8.263 | 2.303 | 6.905 | 32 | 32 | 6 724 | 3 624 |
| SM4th-EM-d2-128f-lo | Intel | 0.003 | 0.010 | 3.557 | 9.958 | 3.376 | 9.453 | 32 | 32 | 4 932 | 2 924 |
| SM4th-EM-d2-128f-lo | Hygon | 0.004 | 0.011 | 2.113 | 6.337 | 1.869 | 5.605 | 32 | 32 | 4 932 | 3 228 |
| SM4th-d3-128s-ti | Intel | 0.005 | 0.016 | 34.979 | 124.918 | 30.878 | 110.259 | 32 | 32 | 9 176 | 22 752 |
| SM4th-EM-d2-128s-ti | Intel | 0.004 | 0.015 | 31.600 | 112.916 | 28.936 | 103.383 | 32 | 32 | 7 556 | 15 916 |
| SM4th-d3-128f-ti | Intel | 0.004 | 0.015 | 5.047 | 18.047 | 4.428 | 15.835 | 32 | 32 | 11 864 | 4 880 |
| SM4th-EM-d2-128f-ti | Intel | 0.004 | 0.015 | 4.042 | 14.461 | 3.787 | 13.550 | 32 | 32 | 9 450 | 3 712 |
| uBlockith-d3-256s | Intel | 0.009 | 0.033 | 89.265 | 312.614 | 87.927 | 312.270 | 64 | 64 | 24 144 | 25 480 |
| uBlockith-EM-d3-256s | Intel | 0.009 | 0.032 | 85.265 | 299.861 | 79.367 | 282.958 | 64 | 64 | 19 056 | 24 128 |
| uBlockith-d3-256f | Intel | 0.007 | 0.025 | 12.200 | 42.756 | 11.610 | 41.544 | 64 | 64 | 31 556 | 5 292 |
| uBlockith-EM-d3-256f | Intel | 0.007 | 0.025 | 10.954 | 38.449 | 10.412 | 37.258 | 64 | 64 | 25 028 | 5 060 |
| Vistrutith-d3-512s | Intel | 0.005 | 0.017 | 328.160 | 1150.404 | 322.205 | 1144.536 | 128 | 128 | 83 004 | 97 656 |
| Vistrutith-d3-512f | Intel | 0.005 | 0.016 | 51.107 | 179.236 | 46.720 | 166.249 | 128 | 128 | 106 788 | 12 912 |

From the distributions, one can see that the SM4th-EM-d2-lo instances are overwhelmingly dominated by the PRG cost, which accounts for roughly 70% of the total running times on Intel CPUs and around 30-40% on Hygon CPUs. The Hash part accounts for around 25% for loose variants on Intel CPUs, but explicitly increases on Hygon CPUs due to the more efficient SM4 ISA. The ZKP-specific cost is only less than 3%. In contrast, for the SM4th-ti, uBlockith-EM-d3, and Vistrutith-d3 instances, the hash component becomes substantially dominant, the relative shares of VOLE commitment become smaller, and the ZKP component becomes more visible. The “fast” variants exhibit a noticeably larger ZKP share than the corresponding “small” variants. Overall, these figures highlight that, under the optimized implementation, PRG and hash computations are the main performance bottlenecks, whereas the remaining overhead is comparatively small. Note that as required by ICCS, we use the C reference implementation of SM3 without any ISA. This also implies that our implementations would achieve better performance after modifying the underlying hash functions into accelerated versions.

**Fig. 5:** The timing distributions for SM4th-EM-d2-128s-lo and SM4th-EM-d2-128f-lo under the x86-64 accelerated optimized implementation on Intel CPUs

> **[Figure description]** Two pie charts with legends. (a) SM4th-EM-d2-128s-lo: PRG — 71.306% (orange), Hash — 27.397% (teal), VOLE Com — 0.969% (blue), ZKP — 0.132% (grey), Other — 0.197% (beige). (b) SM4th-EM-d2-128f-lo: PRG — 73.292% (orange), Hash — 24.444% (teal), VOLE Com — 0.801% (blue), ZKP — 0.938% (grey), Other — 0.524% (beige).

<!-- PDF page 120 -->

**Fig. 6:** The timing distributions for SM4th-EM-d2-128s-lo and SM4th-EM-d2-128f-lo under the x86-64 accelerated optimized implementation on Hygon CPUs

> **[Figure description]** Two pie charts with legends. (a) SM4th-EM-d2-128s-lo: PRG — 33.032% (orange), Hash — 63.596% (teal), VOLE Com — 2.741% (blue), ZKP — 0.366% (grey), Other — 0.265% (beige). (b) SM4th-EM-d2-128f-lo: PRG — 42.260% (orange), Hash — 51.361% (teal), VOLE Com — 2.583% (blue), ZKP — 2.540% (grey), Other — 1.256% (beige).

**Fig. 7:** The timing distributions for SM4th-EM-d2-128s-tight and SM4th-EM-d2-128f-tight under the x86-64 accelerated optimized implementation

> **[Figure description]** Two pie charts with legends. (a) SM4th-EM-d2-128s-tight: PRG — 24.126% (orange), Hash — 74.247% (teal), VOLE Com — 1.403% (blue), ZKP — 0.182% (grey), Other — 0.041% (beige). (b) SM4th-EM-d2-128f-tight: PRG — 22.714% (orange), Hash — 74.433% (teal), VOLE Com — 1.269% (blue), ZKP — 1.380% (grey), Other — 0.204% (beige).

**Fig. 8:** The timing distributions for uBlockith-EM-d3-256s and uBlockith-EM-d3-256f under the x86-64 accelerated optimized implementation

> **[Figure description]** Two pie charts with legends. (a) uBlockith-EM-d3-256s: PRG — 36.574% (orange), Hash — 60.022% (teal), VOLE Com — 2.590% (blue), ZKP — 0.563% (grey), Other — 0.251% (beige). (b) uBlockith-EM-d3-256f: PRG — 32.287% (orange), Hash — 60.072% (teal), VOLE Com — 2.077% (blue), ZKP — 5.088% (grey), Other — 0.476% (beige).

**Fig. 9:** The timing distributions for Vistrutith-d3-512s and Vistrutith-d3-512f under the x86-64 accelerated optimized implementation

> **[Figure description]** Two pie charts with legends. (a) Vistrutith-d3-512s: PRG — 28.844% (orange), Hash — 64.189% (teal), VOLE Com — 4.532% (blue), ZKP — 2.314% (grey), Other — 0.121% (beige). (b) Vistrutith-d3-512f: PRG — 21.189% (orange), Hash — 61.771% (teal), VOLE Com — 1.997% (blue), ZKP — 14.698% (grey), Other — 0.345% (beige).

<!-- PDF page 121 -->

## 11 Feature Statements

This section summarizes notable features of our signature schemes, including the features required by NGGC, and several additional advantages and limitations.

### 11.1 Features Required by ICCS

**Innovativeness.** One of our main contribution is to show that despite USA cryptographic primitives, Chinese block ciphers can also serve as efficient building blocks for VOLEitH-based post-quantum signature schemes. This includes two parts, ZKPs and PRGs. For the former, we propose three proving methods of S-boxes for SM4 and uBlock, achieving optimized signature sizes in VOLEitH-based constructions. For non-EM variants of SM4-based OWFs, we modify the norm technique in FAEST to make it compatible with SM4, which can not be directly instantiated due to the iterative structure of SM4. We also apply this technique to both the key expansion and encryption routines instead of the sole encryption routine as in FAEST. For the EM variants, we directly commit the output bytes of each S-box. For the uBlock with boolean-circuit-based S-Boxes, we use a “meet-in-the-middle” approach to avoid trivially committing all outputs of S-boxes. Our techniques may be helpful if using other block ciphers as OWFs for VOLE-based ZKPs in the future, as many block ciphers use S-boxes belonging to these two categories.

For PRGs, we propose a multiple-key-schedule ISA based on SM4-NI for the Chinese national standard SM4, which may be helpful for other cryptographic applications using SM4. Observing that many PRGs used in the signatures share a common plaintext, we also propose a fixed-plaintext batched PRG core, which may be generally useful for other VOLEitH-based protocols.

From the theoretical perspective, we give a concrete security analysis of VOLEitH-based signature schemes, which are not given explicitly in previous works [20–22].

**Simplicity.** Our signature schemes have a structurally simple and modular design. All concrete instantiations follow the same VOLEitH and QuickSilver-style three-challenge protocol: the signer first generates VOLE commitments, then commits to the extended witness derived from the block-cipher-based OWF, and finally proves the correctness of the low-degree constraints. Thus, the protocol logic is independent of the particular block ciphers used in the OWF and PRG.

The main scheme-specific part is the representation of the underlying block cipher inside the zero-knowledge proof. The remaining components, including BAVC-based VOLE commitments, transcript hashing, Fiat-Shamir transformation, field arithmetic, and the compressed VOLE/ZK checks, are shared across SM4th, uBlockith, and Vistrutith. This separation makes the construction easier to analyze and implement: PRGs can be chosen for software or hardware efficiency, OWFs can be chosen for ZKP-friendly constraint systems, and hash functions can be instantiated according to the required random-oracle and domain-separation properties.

Moreover, the size and performance behavior of the schemes is governed by a small set of explicit parameters. Public-key size, secret-key size, and signature size are derived directly from the main parameter tuple, while the trade-off between signing time and signature size is mainly controlled by VOLE parameters such as \(\tau\), \(w_{\mathsf{grind}}\), and \(T_{\mathsf{open}}\). This gives the schemes a transparent tuning methodology and makes future variants easier to audit.

**Flexibility.** Our signatures achieve flexible trade-offs in running times and transmission costs by using different VOLE parameters. Although this document provides two variants (“s” and “f”) for each scheme, more parameter choices are naturally feasible if one wants more aggressive trade-offs.

**Compatibility.** Our signature schemes use basically existing cryptographic primitives including Chinese-designed block ciphers SM4, uBlock, and Ballet, and Chinese national standard hash functions SM3 [2]. This implies a good compatibility when instantiated with existing Chinese national standard cryptographic optimizations and acceleration hardware.

**Extensibility.** Our signature schemes use an extensible design in VOLE commitments and ZKPs. The PRGs, OWFs, and hash functions can be easily changed with other alternatives that may improve performance or security. Note that the PRG and OWF may use different block ciphers as built in uBlockith. This means one can separately choose or design software-friendly PRGs to improve speeds and ZKP-friendly PRGs to optimize signature sizes.

<!-- PDF page 122 -->

**Performance advantages on variant platforms.** The proposed signatures are well-suited for platform-specific optimization because their dominant operations are symmetric-key computations, hash evaluations, finite-field arithmetic, and VOLE-related linear operations. These operations can naturally benefit from modern vector and cryptographic instruction sets. For example, SM4th can exploit SM4-specific instructions on platforms with native SM4 support such as Hygon CPUs, while still allowing efficient emulation or batching on general Intel or AMD x86-64 processors equipped with AES-NI. uBlockith benefits from vectorized implementations of Ballet-based PRGs, and Vistrutith can take advantage of AES-NI due to the AES-based structures inside Vistrutah.

The modular design further helps performance portability. The common VOLE commitment, BAVC opening, Fiat-Shamir transcript, and ZK checking logic are shared by all variants, while the platform-dependent optimization is mostly confined to the PRG backends. Therefore, new hardware accelerations or optimized cryptographic libraries can be integrated without changing the overall signature scheme. This makes the schemes attractive for various deployment environments, ranging from portable reference implementations to architecture-specific optimized ones.

### 11.2 Additional Advantages

**Minimal assumptions.** Our signature schemes use only symmetric primitives, with security relying on the one-wayness, pseudo-randomness, and ideal-cipher properties of PRGs as well as the random-oracle and pseudo-randomness properties of hash functions. They do not assume any number-theoretical and structured assumptions. For the 128-bit loose instantiations, our scheme solely relies on the Chinese national standard primitives SM4 and SM3.

**Small sizes for keys and “keys + signatures”.** The public-key sizes of our signatures at classical 128, 256, and 512-bit security, are 32, 64, and 128 bytes respectively. These are the same as SLH-DSA, and are 10\(\times\) smaller than ML-DSA and FL-DSA. As a result, the combined sizes of the public key and the signature are comparably small, *e.g.*, 3 818 bytes for SM4th-EM-d2-128s-lo, which is very close to the 3 732 bytes of ML-DSA, and smaller than the 3 938 bytes of AES-based FAEST-EM-128s.

Compared with the 7 888 bytes of SLH-DSA-short at 128-bit security, the signature sizes of SM4th-d3-128s-lo and SM4th-EM-d2-128s-lo are 50% and 71% smaller, and the sizes of uBlockith-EM-d3-256s and uBlockith-EM-d3-256f are 38% and 49% smaller in the same security levels, respectively.

**Good, general-purpose performance.** Our signatures achieve a good trade-off across public key and signature sizes, signing time and verifying time. This makes them stand out for general-purpose usage. Compared with SPHINCS<sup>+</sup>-Haraka (also using PRGs and hashes), apart from the smaller signatures, our signatures also have 2-5\(\times\) faster signing times, but with 100\(\times\) slower verifying times according to its reported figures [30]. Note that our implementations use the C reference hash functions required by ICCS, which would be further improved if using acceleration.

### 11.3 Limitations

**Verifying times.** Due to the linear verifier complexity of QuickSilver, our signature schemes feature very close times for signing and verifying. This is in contrast to ML-DSA, FL-DSA and SLH-DSA, where the verifying efficiency can be several times faster than the signing efficiency.

**Signature sizes.** The signature sizes of our schemes are generally larger than lattice-based schemes. They are also somewhat larger than the combination of VOLEitH and other OWFs based on structured assumptions such as syndrome decoding and the multivariate quadratic problem.

<!-- PDF page 123 -->

## Reference

[1] Goldwasser S, Micali S, Rackoff C. The knowledge complexity of interactive proof-systems (extended abstract)[C]//ACM Symposium on Theory of Computing (STOC). New York: ACM, 1985: 291–304.

[2] Information security technology—SM3 cryptographic hash algorithm: GB/T 32905-2016[S]. Standardization Administration of China, 2016.

[3] Information security technology—SM4 block cipher algorithm: GB/T 32907-2016[S]. Standardization Administration of China, 2016.

[4] Wu W, Zhang L, Zheng Y, et al. The design of uBlock block cipher (in Chinese)[EB/OL]. (2019-12-10)[2026-04-01]. https://sfjs.cacrnet.org.cn/site/term/list\_76\_1.html.

[5] Cui T, Wang M, Fan Y, et al. The design of Ballet block cipher (in Chinese)[EB/OL]. (2019-12-10)[2026-04-01]. https://sfjs.cacrnet.org.cn/site/term/list\_76\_1.html.

[6] Avanzi R, Chakraborti A, Chakraborty B, et al. The large block cipher Vistrutah[J]. IACR Trans. Symmetric Cryptol., 2025, 2025(3): 1–150.

[7] Fiat A, Shamir A. How to prove yourself: Practical solutions to identification and signature problems[C]//Annual International Cryptology Conference (CRYPTO). Berlin: Springer, 1986: 186–194.

[8] Baum C, Dittmer S, Scholl P, et al. Sok: vector ole-based zero-knowledge protocols[J]. Design, Codes and Cryptography, 2023, 91(11): 3527–3561.

[9] Baum C, Braun L, de Saint Guilhem C D, et al. Publicly verifiable zero-knowledge and post-quantum signatures from VOLE-in-the-head[C]//Annual Cryptology Conference (CRYPTO). Berlin: Springer, 2023: 581–615.

[10] Yang K, Sarkar P, Weng C, et al. Quicksilver: Efficient and affordable zero-knowledge proofs for circuits and polynomials over any field[C]//ACM SIGSAC Conference on Computer and Communications Security (CCS). New York: ACM, 2021: 2986–3001.

[11] Chase M, Derler D, Goldfeder S, et al. Post-quantum zero-knowledge and signatures from symmetric-key primitives[C]//ACM SIGSAC Conference on Computer and Communications Security (CCS). New York: ACM, 2017: 1825–1842.

[12] Ishai Y, Kushilevitz E, Ostrovsky R, et al. Zero-knowledge from secure multiparty computation[C]//ACM Symposium on Theory of Computing (STOC). New York: ACM, 2007: 21–30.

[13] Albrecht M R, Rechberger C, Schneider T, et al. Ciphers for MPC and FHE[C]//Annual International Conference on the Theory and Applications of Cryptographic Techniques (EUROCRYPT). Berlin: Springer, 2015: 430–454.

[14] Feneuil T, Rivain M. Threshold computation in the head: Improved framework for post-quantum signatures and zero-knowledge arguments[J]. Journal of Cryptology, 2025, 38(3): 28.

[15] Baum C, de Saint Guilhem C D, Kales D, et al. Banquet: Short and fast signatures from AES [C]//Public-Key Cryptography (PKC). Berlin: Springer, 2021: 266–297.

[16] Adj G, Aragon N, Barbero S, et al. Mirath signature scheme: Algorithm specifications and supporting documentation, version 2.0[EB/OL]. (2025-07-25)[2026-04-01]. https://pqc-mirath.org/assets/downloads/mirath\_v2.0.1.pdf.

[17] Benadjila R, Feneuil T, Rivain M. MQ on my mind: Post-quantum signatures from the non-structured multivariate quadratic problem[C]//IEEE European Symposium on Security and Privacy (EuroS&P). Los Alamitos: IEEE, 2024: 468–485.

[18] Bettaieb S, Bidoux L, Dyseryn V, et al. PERK: compact signature scheme based on a new variant of the permuted kernel problem[J]. Design, Codes and Cryptography, 2024, 92(8): 2131–2157.

[19] Bidoux L, Chi-Domínguez J, Feneuil T, et al. RYDE: A digital signature scheme based on Rank-Syndrome-Decoding problem with MPCitH paradigm[J]. CoRR, 2023, abs/2307.08726.

[20] Melchor C A, Bettaieb S, Bidoux L, et al. The syndrome decoding in the head (SD-in-the-head) signature scheme: Algorithm specifications and supporting documentation, version 2.0 [EB/OL]. (2025-02-05)[2026-04-01]. https://sdith.org/docs/sdith-v2.0.pdf.

<!-- PDF page 124 -->

[21] Baum C, Beullens W, Braun L, et al. FAEST v2: Algorithm specifications version 2.0[EB/OL]. (2025)[2026-04-01]. https://faest.info/faest-spec-v2.0.pdf.

[22] Cui H, Liu H, Yan D, et al. ReSolveD: Shorter signatures from regular syndrome decoding and VOLE-in-the-head[C]//Public-Key Cryptography (PKC). Berlin: Springer, 2024.

[23] Bai S, Ducas L, Kiltz E, et al. CRYSTALS-Dilithium algorithm specifications and supporting documentation (version 3.1)[EB/OL]. (2021-02-08)[2026-04-01]. https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf.

[24] Fouque P A, Lyubashevsky V, Hoffstein J, et al. Falcon: Fast-Fourier lattice-based compact signatures over NTRU[EB/OL]. (2021-01-10)[2026-04-01]. https://falcon-sign.info/falcon.pdf.

[25] Bos J W, Bronchain O, Ducas L, et al. HAWK: Version 1.1[EB/OL]. (2025-02-05)[2026-04-01]. https://hawk-sign.info/hawk-spec.pdf.

[26] Baldi M, Barenghi A, Battagliola M, et al. CROSS: Codes and restricted objects signature scheme, algorithm specifications and supporting documentation, version 2.2[EB/OL]. (2025-07-31)[2026-04-01]. https://www.cross-crypto.com/CROSS\_Specification\_v2.2.pdf.

[27] Baldi M, Barenghi A, Beckwith L, et al. LESS: Linear equivalence signature scheme[EB/OL]. 2025-02-07[2026-04-25]. https://www.less-project.com/LESS-2025-02-07.pdf.

[28] Beullens W, Campos F, Celi S, et al. MAYO: Round 2 version[EB/OL]. (2025)[2026-04-25]. https://pqmayo.org/assets/specs/mayo-round2.pdf.

[29] Aardal M A, Adj G, Aranha D F, et al. SQIsign: Algorithm specifications and supporting documentation, version 2.0.1[EB/OL]. (2025-07-07)[2026-04-25]. https://sqisign.org/spec/sqisign-20250707.pdf.

[30] Aumasson J P, Bernstein D J, Beullens W, et al. SPHINCS+: Submission to the NIST post-quantum project, v.3.1[EB/OL]. (2022-06-10)[2026-04-01]. https://sphincs.org/data/sphincs+-r3.1-specification.pdf.

[31] Goldreich O, Goldwasser S, Micali S. How to construct random functions (extended abstract) [C]//Annual Symposium on Foundations of Computer Science (FOCS). Los Alamitos: IEEE, 1984: 464–479.

[32] Baum C, Beullens W, Mukherjee S, et al. One tree to rule them all: Optimizing GGM trees and owfs for post-quantum signatures[C]//International Conference on the Theory and Application of Cryptology and Information Security (ASIACRYPT). Berlin: Springer, 2024: 463–493.

[33] Roy L. Softspokenot: Quieter OT extension from small-field silent VOLE in the minicrypt model[C]//Annual International Cryptology Conference (CRYPTO). Berlin: Springer, 2022: 657–687.

[34] National Institute of Standards and Technology. Submission requirements and evaluation criteria for the Post-Quantum Cryptography standardization process[EB/OL]. 2016. https://csrc.nist.gov/csrc/media/projects/post-quantum-cryptography/documents/call-for-proposals-final-dec-2016.pdf.

[35] Sarah D., Peter C. On the practical cost of Grover for AES key recovery[C]//The 5th NIST PQC Standardization Conference. 2024.

[36] Even S, Mansour Y. A construction of a cipher from a single pseudorandom permutation[J]. Journal of Cryptology, 1997, 10(3): 151–162.

[37] Chiesa A, Ojha D, Spooner N. Fractal: Post-quantum and transparent recursive proofs from holography[C]//Annual International Conference on the Theory and Applications of Cryptographic Techniques (EUROCRYPT). Berlin: Springer, 2020: 769–793.

[38] Dobraunig C, Kales D, Rechberger C, et al. Shorter signatures based on Tailor-Made minimalist symmetric-key crypto[C]//ACM SIGSAC Conference on Computer and Communications Security (CCS). New York: ACM, 2022: 843–857.

[39] Zou J, Guo N, Li J. Efficient quantum circuit implementations of SM3 and RIPEMD-160 hash functions (in Chinese)[J]. Journal on Communications, 2025, 46(12): 222–233.

[40] Grassl M, Langenberg B, Roetteler M, et al. Applying grover’s algorithm to AES: quantum resource estimates[C]//Post-Quantum Cryptography - International Workshop (PQCrypto). Berlin: Springer, 2016: 29–43.

[41] Liu M, Chen J. Improved linear attacks on the Chinese block cipher standard[J]. Journal of Computer Science and Technology, 2014, 29(6): 1123–1133.

<!-- PDF page 125 -->

[42] Wang C, Cui J, Li M, et al. Improved integral cryptanalysis on block cipher uBlock (in Chinese)[J]. Journal of Electronics & Information Technology, 2024, 46(5): 2149–2158.

[43] Liu F, Ji W, Hu L, et al. Analysis of the SMS4 block cipher[C]//Information Security and Privacy - Australasian Conference (ACISP). Berlin: Springer, 2007: 472–492.

[44] Giacon F, Heuer F, Poettering B. KEM combiners[C]//Public-Key Cryptography (PKC). Berlin: Springer, 2018: 190–218.

[45] Don J, Fehr S, Huang Y. Adaptive versus static multi-oracle algorithms, and quantum security of a split-key PRF[C]//Theory of Cryptography - International Conference (TCC). Berlin: Springer, 2022: 33–51.

[46] Chiesa A, Yogev E. Building cryptographic proofs from hash functions[EB/OL]. (2024)[2026-04-01]. https://snargsbook.org/.

[47] Lin D, Xiang Z, Zhang R, et al. Quantum implementation of SM4 (in Chinese)[J]. Journal of Cryptologic Research, 2021, 8(6): 999–1018.

[48] Brassard G, Høyer P, Tapp A. Quantum cryptanalysis of hash and claw-free functions[C]// LATIN 1998: Theoretical Informatics. 1998: 163–169.

[49] Karatsuba A, Ofman Y. Multiplication of many-digital numbers by automatic computers[J]. Proceedings of the USSR Academy of Sciences, 1962, 145: 293–294.
