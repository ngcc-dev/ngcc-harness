<!-- PDF page 1 -->

# Aigis-Sig\(^{+}\)

Algorithm Specifications and Supporting Documentation (version 1.1)

Jiang Zhang<sup>1</sup>, Yu Yu<sup>2,5</sup>, Shuqin Fan<sup>1</sup>, Kang Yang<sup>1</sup>, Debiao He<sup>3</sup>, Runqing Xu<sup>3</sup>, Jiangxia Ge<sup>4</sup>, Yuanmi Chen<sup>5</sup>, Weijia Wang<sup>6</sup>, Cong Peng<sup>3</sup>, Di Yan<sup>1</sup>, Hui Guo<sup>1</sup>, Hui Zhu<sup>7</sup>, Ruikang Liu<sup>7</sup>, and Jing Pan<sup>7</sup>

<sup>1</sup> State Key Laboratory of Cryptology, Beijing, China \
<sup>2</sup> Shanghai Jiao Tong University, Shanghai, China \
<sup>3</sup> Wuhan University, Wuhan, China \
<sup>4</sup> China Telecom Quantum Group Ltd., Hefei, China \
<sup>5</sup> East China Normal University, Shanghai, China \
<sup>6</sup> Shandong University, Qingdao, China \
<sup>7</sup> Xidian University, Xi’an, China

June 28, 2026

<!-- PDF page 2 -->

## Table of Contents

1 Introduction ... 1 \
1.1 Feature Statements ... 1 \
1.2 Overview of Design Approach ... 2 \
2 Preliminaries ... 7 \
2.1 Notation ... 7 \
2.2 Syntax of Digital Signature ... 8 \
2.3 Hardness Assumptions ... 9 \
3 Specification of Aigis-Sig\(^{+}\) Signature ... 10 \
3.1 High/Low Order Bits and Hints. ... 10 \
3.2 Description of the Aigis-Sig\(^{+}\) Scheme ... 12 \
3.3 Correctness ... 13 \
3.4 Number of Repetitions ... 14 \
4 Concrete Parameters ... 14 \
5 Implementation Details ... 15 \
5.1 Polynomial Multiplication ... 16 \
5.2 Initialization for XOF and CRH ... 18 \
5.3 Encode and Decode ... 19 \
5.4 Sampling Algorithms ... 25 \
5.5 The Aigis-Sig\(^{+}\) Scheme ... 28 \
6 Performance and Comparison ... 31 \
6.1 Performance on x86 ... 31 \
6.2 Performance on ARM ... 33 \
7 Provable Security ... 35 \
7.1 SUF-CMA Security Proof of Aigis-Sig\(^{+}\) in the ROM ... 35 \
7.2 SUF-CMA Security Proof of Aigis-Sig\(^{+}\) in the QROM ... 35 \
7.3 Tightness of the Security Bound ... 36 \
8 Known Attacks ... 37 \
8.1 Attacks against ALWE ... 37 \
8.2 Attacks against ASIS ... 43 \
8.3 Concrete Security Estimates ... 45 \
8.4 Attacks against Symmetric Primitives ... 46 \
9 Side-Channel Vulnerabilities and Countermeasures ... 46 \
9.1 Security Analysis ... 46 \
9.2 A Discussion on Masking Countermeasures ... 48 \
A Proof of Theorem 1 ... 52 \
A.1 Rewrite Aigis-Sig\(^{+}\) via the FSwA Transformation ... 53 \
A.2 SUF-CMA-to-UF-NMA Reduction of Aigis-Sig\(^{+}\) in the ROM ... 57 \
A.3 Prove the UF-NMA Security and CUR Property ... 62 \
A.4 Putting Everything Together ... 64 \
A.5 Proof of Lemma 4 ... 66 \
A.6 Proof of Lemma 5 ... 68 \
A.7 Proof of Lemma 6 ... 74

<!-- PDF page 3 -->

B Proof of Theorem 2 ... 80 \
B.1 New Proof of Eq. (26) and Lemma 5 in the QROM ... 81 \
B.2 New Proof of Eq. (34) and Lemma 6 in the QROM ... 84 \
B.3 Putting Everything Together ... 88

<!-- PDF page 4 -->

## 1 Introduction

### 1.1 Feature Statements

This document presents a digital signature scheme Aigis-Sig\(^{+}\), an improved version of Aigis-Sig from [35] based on the asymmetric MSIS and MLWE problems (namely, AMLWE and AMSIS). The scheme is designed to be easy to implement securely, to offer highly competitive overall performance, and to support flexible parameter choices. The following summarizes several advantages of Aigis-Sig\(^{+}\):

- **Enhanced rejection conditions and provable security:** Aigis-Sig\(^{+}\) inherits the asymmetric design philosophy of Aigis-sig [35] and deliberately introduces several enhanced rejection conditions both to facilitate the security proof and to boost performance. Formal and detailed security proofs are provided under the AMLWE and AMSIS assumptions, in both the random oracle model (ROM) and the quantum random oracle model (QROM).
- **Easy to implement securely:** Aigis-Sig\(^{+}\) prioritizes ease of implementation and side-channel protection as Dilithium [19] by purposely avoiding complex operations—such as Gaussian distribution sampling or floating-/fixed-point computation—that are notoriously difficult to secure. Instead, it relies solely on uniform integer sampling and a fixed NTT-friendly ring \(R_q = \mathbb{Z}_q[X]/(X^n + 1)\) (\(n = 512\) and \(q = 4171777\)) across all parameter sets. This simplicity, grounded in basic integer arithmetic, greatly facilitates protection against timing and power analysis attacks.
- **Conservative security estimates:** Our concrete security analysis adopts a conservative approach, relying primarily on the Core-SVP model introduced in [4]—a standard and widely referenced methodology for estimating the hardness of lattice problems. However, recognizing recent progress in hybrid attacks on LWE, as discussed in [13], we also account for the MATZOV algorithm [30], which represents a significant improvement in attacks against certain LWE parameter regimes. By including this algorithm in our estimates, we ensure that our security claims remain valid under the latest cryptanalytic understanding, particularly for long-term security requirements.
- **Competitive performance:** Even under several key conservative design principles—such as protection against side-channel leakage and the use of conservative security parameters mentioned above—Aigis-Sig\(^{+}\) achieves highly competitive performance. The scheme achieves the smallest public key and signature sizes (e.g., 928 + 2014 = 2942 bytes at 128-bit classical security) of any lattice-based signature not using (discrete) Gaussian sampling or complex float/fix point arithmetic at the same security level. The total timing for key generation, signing and verification at 128-bit classical security are less than 0.29 ms for reference implementation and 0.07 ms for AVX optimizations.
- **Patent relevance:** We have filed two Chinese patent applications for Aigis-Sig\(^{+}\): CN202610440090.9, pertaining to the application of enhanced rejection sampling; and CN201910339823.X, filed in early 2019, pertaining to the application of asymmetric MSIS and MLWE. To ensure freedom to operate, we have submitted the necessary statements of free use as required.

<!-- PDF page 5 -->

### 1.2 Overview of Design Approach

The signature scheme Aigis-Sig\(^{+}\) is derived from the Fiat–Shamir heuristic [20] as applied to three-move identification protocols. To assist readers who may not be acquainted with the aforementioned framework, we first present the identification protocol between two parties \(A\) and \(B\), which rests on the \(\mathrm{MSIS}^{\infty}_{n,q,k,\ell,\beta}\) problem [19]. For any positive integer \(n\) and \(q\), let \(R = \mathbb{Z}[x]/(x^n+1)\) (resp., \(R_q = \mathbb{Z}_q[x]/(x^n+1)\)). Let \(\mathsf{H} : \{0, 1\}^{*} \to R_2\) be a hash function, \(k, \ell, \eta\) be positive integers, and \(\gamma, \beta > 0\) be reals. Formally, user \(A\) owns a pair of public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t} = \mathbf{A}\mathbf{x}) \in R_q^{k\times\ell} \times R_q^{k}\) and secret key \(\mathsf{sk} = \mathbf{x} \in R_q^{\ell}\). In order to convince another user \(B\) (who knows the public key \(\mathsf{pk}\)) of his ownership of \(\mathsf{sk}\), \(A\) and \(B\) can execute the following protocol: 1) \(A\) first chooses a vector \(\mathbf{y} \in R^{\ell}\) from some distribution, and sends \(\mathbf{w} = \mathbf{A}\mathbf{y}\) to user \(B\); 2) \(B\) randomly chooses an element \(c \in R_q\), and sends it as a challenge to \(A\); 3) \(A\) computes \(\mathbf{z} := \mathbf{y} + c\mathbf{x}\) and sends it back to \(B\); \(B\) will accept the response \(\mathbf{z}\) by check if \(\mathbf{A}\mathbf{z} = \mathbf{w} + c\mathbf{t}\).

For the soundness (i.e., user \(A\) cannot cheat user \(B\)), \(B\) also has to make sure that \(\gamma = \lVert\mathbf{z}\rVert_\infty\) is sufficiently small (to ensure that the \(\mathrm{MSIS}^{\infty}_{n,q,k,\ell,\gamma}\) problem is hard), otherwise anyone can easily complete the proof by solving a linear equation. Moreover, we require that \(\lVert\mathbf{y}\rVert_\infty \gg \lVert\mathbf{x}\rVert_\infty = \beta\) (and thus \(\gamma \gg \beta\)) holds to prevent user \(B\) from recovering the secret \(\mathbf{x}\) from the public key \(\mathsf{pk}\) and the response \(\mathbf{z}\). Typically, we should require \(\gamma/\beta > 2^{\omega(\log \kappa)}\), where \(\kappa\) is the security parameter. This means that the identification protocol as well as its derived signature from the Fiat-Shamir heuristic will have a very large parameter size. To solve this problem, Lyubashevsky [28,29] introduced the rejection sampling, which allows \(A\) to abort and restart the protocol (by choosing another \(\mathbf{y}\)) if he thinks \(\mathbf{z}\) might leak the information of \(\mathbf{x}\). This technique could greatly reduce the size of \(\mathbf{z}\) (since it allows to set \(\gamma/\beta = \mathsf{poly}(\kappa)\)), but the cost is painful for an interactive identification protocol. Fortunately, this technique will only increase the computation time of the signer when we transform the identification protocol into a signature scheme.

For any positive integer \(\eta\), \(S_\eta\) denotes the set of elements of \(R\) that each coefficient is taken from \(\{-\eta, -\eta + 1 \ldots, \eta\}\). By the Fiat-Shamir heuristic, one can construct a signature scheme from the MSIS problem as follows:

- **Key generation**: randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k\times\ell}, \mathbf{x} \xleftarrow{\$} S_\eta^{\ell}\), and compute \(\mathbf{t} = \mathbf{A}\mathbf{x}\). Return the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t})\) and secret key \(\mathsf{sk} = (\mathbf{x}, \mathsf{pk})\).
- **Signing**: given the secret key \(\mathsf{sk} = (\mathbf{x}, \mathsf{pk})\) and a message \(\mu \in \{0, 1\}^{*}\),
  1. Randomly choose \(\mathbf{y} \xleftarrow{\$} S_{\gamma-1}^{\ell}\);
  2. Compute \(\mathbf{w} = \mathbf{A}\mathbf{y}\) and \(c = \mathsf{H}(\mathbf{w}\Vert\mu)\);
  3. Compute \(\mathbf{z} = \mathbf{y} + c\mathbf{x}\);
  4. If \(\lVert\mathbf{z}\rVert_\infty \ge \gamma - \beta\), restart the computation from step 1, where \(\beta\) is a bound such that \(\lVert c\mathbf{x}\rVert_\infty \le \beta\) for all possible \(c\) and \(\mathbf{x}\). Otherwise, return the signature \(\sigma = (\mathbf{z}, c)\).
- **Verification**: given the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t})\), a message \(\mu \in \{0, 1\}^{*}\) and a signature \(\sigma = (\mathbf{z}, c)\), if \(\lVert\mathbf{z}\rVert_\infty < \gamma-\beta\) and \(c = \mathsf{H}(\mathbf{A}\mathbf{z}-c\mathbf{t}\Vert\mu)\), return 1, otherwise return 0.

<!-- PDF page 6 -->

Informally, we require the \(\mathrm{MSIS}^{\infty}_{n,q,k,\ell,\eta}\) problem to be hard for the security of the secret key (i.e., it is computationally infeasible to compute \(\mathsf{sk}\) from \(\mathsf{pk}\)). Moreover, we also require the \(\mathrm{MSIS}^{\infty}_{n,q,k,\ell,2\gamma}\) problem to be hard for the unforgeability of signatures (i.e., it is computationally infeasible to forge a valid signature). Since \(\lVert c\mathbf{x}\rVert_\infty \le \beta\), for any \((c, \mathbf{x})\) and \(\mathbf{z}\) output by the signing algorithm there always exists a \(\mathbf{y} \in S_\gamma^{\ell}\) such that \(\mathbf{z} = \mathbf{y} + c\mathbf{x}\), which guarantees that the signature will not leak the information of the secret key. In terms of efficiency, the signing algorithm will repeat about \(\left(\frac{2(\gamma-\beta)-1}{2\gamma-1}\right)^{-n\cdot\ell}\) times to output a signature with size about \(n\ell\lceil\log_2(2(\gamma - \beta) - 1)\rceil + n\) bits. Ideally, we wish to set \(\ell\) as small as possible to obtain the most compact signature size, but for the hardness of the underlying MSIS problems we have to choose a relatively large \(\ell\).

To mediate the above conflict, one can use the MLWE problem, which can be seen as a special MSIS problem, to reduce the size of the key and signature [7]. Formally, we can obtain the following improved signature scheme:

- **Key generation**: randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k\times\ell}\), and \(\mathbf{s}_1 \xleftarrow{\$} S_\eta^{\ell}, \mathbf{s}_2 \xleftarrow{\$} S_\eta^{k}\), compute \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Return the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t})\) and secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk})\).
- **Signing**: given the secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk})\) and a message \(\mu \in \{0, 1\}^{*}\),
  1. Randomly choose \(\mathbf{y} \xleftarrow{\$} S_{\gamma-1}^{\ell+k}\);
  2. Compute \(\mathbf{w} = (\mathbf{A}\Vert\mathbf{I}_k)\mathbf{y}\) and \(c = \mathsf{H}(\mathbf{w}\Vert\mu)\);
  3. Compute \(\mathbf{z} = \mathbf{y} + c\begin{pmatrix}\mathbf{s}_1 \\ \mathbf{s}_2\end{pmatrix}\);
  4. If \(\lVert\mathbf{z}\rVert_\infty \ge \gamma - \beta\), restart the computation from step 1, where \(\beta\) is a bound such that \(\lVert c\mathbf{s}_1\rVert_\infty, \lVert c\mathbf{s}_2\rVert_\infty \le \beta\) holds for all possible \(c, \mathbf{s}_1, \mathbf{s}_2\). Otherwise, output the signature \(\sigma = (\mathbf{z}, c)\).
- **Verification**: given the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t})\), a message \(\mu \in \{0, 1\}^{*}\) and a signature \(\sigma = (\mathbf{z}, c)\), if \(\lVert\mathbf{z}\rVert_\infty < \gamma - \beta\) and \(c = \mathsf{H}((\mathbf{A}\Vert\mathbf{I}_k)\mathbf{z} - c\mathbf{t}\Vert\mu)\), return 1, otherwise return 0.

Furthermore, since \(\mathbf{w} = (\mathbf{A}\Vert\mathbf{I}_k)\mathbf{y} = \mathbf{A}\mathbf{y}_1 + \mathbf{y}_2\) where \(\mathbf{y} = (\mathbf{y}_1^T, \mathbf{y}_2^T)\) and \(\gamma \ll q\), we have that the higher order bits of (each coefficient of) \(\mathbf{w}\) is almost determined by higher order bits of (the corresponding coefficient of) \(\mathbf{A}\mathbf{y}_1\). This fact has been utilized by [7,19] to compress the signature size. Formally, let \(\mathsf{HighBits}(\mathbf{z}, 2\gamma_2)\) and \(\mathsf{LowBits}(\mathbf{z}, 2\gamma_2)\) be polynomial vector defined by the higher order bits and lower order bits of a polynomial vector \(\mathbf{z} \in R_q^{k}\) related to a parameter \(\gamma_2\). We can obtain the following signature scheme:

- **Key generation**: randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k\times\ell}\), and \(\mathbf{s}_1 \xleftarrow{\$} S_\eta^{\ell}, \mathbf{s}_2 \xleftarrow{\$} S_\eta^{k}\), compute \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Return the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t})\) and secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk})\).
- **Signing**: given the secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk})\) and a message \(\mu \in \{0, 1\}^{*}\),
  1. Randomly choose \(\mathbf{y} \xleftarrow{\$} S_{\gamma_1-1}^{\ell}\);
  2. Compute \(\mathbf{w} = \mathbf{A}\mathbf{y}\) and \(c = \mathsf{H}(\mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\Vert\mu)\);
  3. Compute \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\);

<!-- PDF page 7 -->

4. If \(\lVert\mathbf{z}\rVert_\infty \ge \gamma_1-\beta\) or \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}-c\mathbf{s}_2, 2\gamma_2) \ge \gamma_2-\beta\), restart the computation from step 1, where \(\beta\) is a bound such that \(\lVert c\mathbf{s}_1\rVert_\infty, \lVert c\mathbf{s}_2\rVert_\infty \le \beta\) hold for all possible \(c, \mathbf{s}_1, \mathbf{s}_2\). Otherwise, output the signature \(\sigma = (\mathbf{z}, c)\).

- **Verification**: given the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t})\), a message \(\mu \in \{0, 1\}^{*}\) and a signature \(\sigma = (\mathbf{z}, c)\), if \(\lVert\mathbf{z}\rVert_\infty < \gamma_1 - \beta\) and \(c = \mathsf{H}(\mathsf{HighBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2)\Vert\mu)\), return 1, otherwise return 0.

Essentially, the checks in step 4 are used to ensure that 1) the signature \((\mathbf{z}, c)\) will not leak the information of \(\mathbf{s}_1\) and \(\mathbf{s}_2\); and 2) \(\mathsf{HighBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2) = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) (note that \(\mathbf{w} = \mathbf{A}\mathbf{y} = \mathbf{A}\mathbf{y} - c\mathbf{s}_2 + c\mathbf{s}_2\), \(\mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2) < \gamma_2 - \beta\) and \(\lVert c\mathbf{s}_2\rVert_\infty \le \beta\)). By setting \(\gamma_2 \le \gamma_1\), we require the \(\mathrm{MLWE}_{n,q,k,\ell,\eta}\) problem and the (variant of) \(\mathrm{MSIS}^{\infty}_{n,q,k,(\ell+k+1),2\gamma_1+2}\) problem to be hard to ensure the security of the secret key and the unforgeability of the signature, respectively.

By a careful examination on the above scheme, one can find that the computational efficiency of the signing algorithm is determined by the expected number of repetitions in step 4:

\[
\underbrace{\left(\frac{2(\gamma_1 - \beta) - 1}{2\gamma_1 - 1}\right)^{-n\cdot\ell}}_{=N_1} \cdot \underbrace{\left(\frac{2(\gamma_2 - \beta) - 1}{2\gamma_2 - 1}\right)^{-n\cdot k}}_{=N_2},
\]

where \(N_1\) and \(N_2\) are determined by the first and second checks in step (4), respectively. Clearly, it is possible to modify \(N_1\) and \(N_2\) while keeping the total number of repetitions \(N = N_1 \cdot N_2\) unchanged. Note that the size of the signature is related to \(\gamma_1\) and is irrelevant to \(\gamma_2\), which means that a shorter signature can be obtained by using a smaller \(\gamma_1\). However, simply using a smaller \(\gamma_1\) will also lead to a bigger \(N_1\), and thus a worse computational efficiency. In order to obtain a short signature size without (significantly) affecting the computational efficiency:

- We use the AMLWE problem for the security of the secret key, which allows us to use a smaller \(\gamma_1\) by reducing \(\lVert\mathbf{s}_1\rVert_\infty\) (and thus \(\beta = \lVert c\mathbf{s}_1\rVert_\infty\) in the expression of \(N_1\));
- We use the AMSIS problem for the unforgeability of the signatures, which further allows us to use a smaller \(\gamma_1\) by increasing \(\gamma_2\) to keep \(N = N_1 \cdot N_2\) unchanged.

Note that reducing \(\lVert\mathbf{s}_1\rVert_\infty\) (by simply choosing \(\mathbf{s}_1 \xleftarrow{\$} S_{\eta_1}\) with a smaller \(\eta_1\)) may weaken the hardness of the underlying AMLWE problem (if we do not change other parameters). Our idea is to choose \(\mathbf{s}_2 \xleftarrow{\$} S_{\eta_2}\) with a larger \(\eta_2\) (and thus \(\lVert\mathbf{s}_2\rVert_\infty\)) to remain the hardness. Similarly, increasing \(\gamma_2\) will weaken the hardness of the underlying AMSIS problem, and we choose to reduce \(\gamma_1\) to remain the hardness. Both strategies crucially rely on the asymmetries of the underlying problems. The strategy of only taking the higher order bits of \(\mathbf{w}\) to compute the challenge \(\mathbf{c}\) also provides a natural way to compress the public key size by simply cutting off the lower \(d\) bits \(\mathbf{t}_0\) of \(\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0\). For this, two additional algorithms \(\mathsf{MakeHint}\) and \(\mathsf{UseHint}\) are defined to ensure the correctness of the resulting scheme [19]. Formally, we have the following signature scheme Aigis-Sig from AMLWE and AMSIS:

<!-- PDF page 8 -->

- **Key generation**: randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k\times\ell}\), and \(\mathbf{s}_1 \xleftarrow{\$} S_{\eta_1}^{\ell}, \mathbf{s}_2 \xleftarrow{\$} S_{\eta_2}^{k}\), compute \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Let \(\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0\), return the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\) and secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk}, \mathbf{t}_0)\).
- **Signing**: given the secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk}, \mathbf{t}_0)\) and a message \(\mu \in \{0, 1\}^{*}\),
  1. Randomly choose \(\mathbf{y} \xleftarrow{\$} S_{\gamma_1-1}^{\ell}\);
  2. Compute \(\mathbf{w} = \mathbf{A}\mathbf{y}\), \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) and \(c = \mathsf{H}(\mathbf{w}_1\Vert\mu)\);
  3. Compute \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) and \(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2)\);
  4. If \(\lVert\mathbf{z}\rVert_\infty \ge \gamma_1 - \beta_1\) or \(\lVert\mathbf{r}\rVert_\infty \ge \gamma_2 - \beta_2\), restart the computation from step 1, where \(\beta_1\) (resp., \(\beta_2\)) is a bound such that \(\lVert c\mathbf{s}_1\rVert_\infty \le \beta_1\) (resp., \(\lVert c\mathbf{s}_2\rVert_\infty \le \beta_2\)) holds for all possible \(c, \mathbf{s}_1\) (resp., \(c, \mathbf{s}_2\));
  5. Compute \(\mathbf{v} = c\mathbf{t}_0\) and \(\mathbf{h} = \mathsf{MakeHint}_q(-\mathbf{v}, \mathbf{A}\mathbf{y} - c\mathbf{s}_2 + \mathbf{v}, 2\gamma_2)\). If \(\lVert\mathbf{v}\rVert_\infty \ge \gamma_2\) or the number of 1's in \(\mathbf{h}\) is greater than \(\omega\), restart the computation from step 1;
  6. Finally, output the signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\).
- **Verification**: given the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\), a message \(\mu \in \{0, 1\}^{*}\) and a signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\) as inputs, compute \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\), if \(\lVert\mathbf{z}\rVert_\infty < \gamma_1 - \beta_1, c = \mathsf{H}(\mathbf{w}_1'\Vert\mu)\) and the number of 1's in \(\mathbf{h}\) is \(\le \omega\), return 1, otherwise return 0.

At first glance, the strategy of using \(\mathsf{MakeHint}\) and \(\mathsf{UseHint}\) [19] to compress the public key seems to be irrelevant to the scheme's security, but it indeed poses new restrictions on the parameters for concrete security. In particular, the condition \(2\gamma_2 \le \gamma_1\) is required for the hardness of the MSIS problem in security proof [19], which means that we have to halve the magnitude of \(\gamma_2\) to maintain the same security as that without using \(\mathsf{MakeHint}\) and \(\mathsf{UseHint}\). The loss of a factor of 2 in \(\gamma_2\) also appears in the security proof of Aigis-Sig [35], which requires the \(\mathrm{AMLWE}_{n,q,k,\ell,\eta_1,\eta_2}\) and \(\mathrm{AMSIS}^{\infty}_{n,q,k,\ell,k+1,4\gamma_2+2,2\gamma_1}\) assumptions (note that by setting \(\gamma_1 = 2\gamma_2\), we have \(2\gamma_1 \approx 4\gamma_2 + 2\)).

To solve the above problem, we introduce an enhanced check with another parameter \(\gamma_3 \ll 2\gamma_2\) in both the signing and verification algorithms, so that we can use much larger \(\gamma_2\) to obtain better computational efficiency and smaller public key sizes without affecting the concrete security. Moreover, we optimize the hint sizes by forcing the signing algorithm to only accept an hint \(\mathbf{h}\) belongs to some admissible set \(A_\omega\). Formally, let \(\bar{S}_\alpha \in R\) be the set of polynomials with coefficients belongs to \(\{-\alpha + 1, \ldots, \alpha\}\), we also replace the symmetric distribution in the signing algorithm with \(\bar{S}_\alpha\) for ease of implementation. Our improved signature scheme Aigis-Sig\(^{+}\) from AMLWE and AMSIS is described as below:

- **Key generation**: randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k\times\ell}\), and \(\mathbf{s}_1 \xleftarrow{\$} S_{\eta_1}^{\ell}, \mathbf{s}_2 \xleftarrow{\$} S_{\eta_2}^{k}\), compute \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Let \(\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0\), return the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\) and secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk}, \mathbf{t}_0)\).
- **Signing**: given the secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk}, \mathbf{t}_0)\) and a message \(\mu \in \{0, 1\}^{*}\),
  1. Randomly choose \(\mathbf{y} \xleftarrow{\$} \bar{S}_{\gamma_1}^{\ell}\);
  2. Compute \(\mathbf{w} = \mathbf{A}\mathbf{y}\), \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) and \(c = \mathsf{H}(\mathbf{w}_1\Vert\mu)\);
  3. Compute \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) and \(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2)\);

<!-- PDF page 9 -->

4. If \(\mathbf{z} \notin \bar{S}_{\gamma_1-\beta_1}^{\ell}\) or \(\mathbf{r} \notin \bar{S}_{\gamma_2-\beta_2}^{k}\), restart the computation from step 1, where \(\beta_1\) (resp., \(\beta_2\)) is a bound such that \(\lVert c\mathbf{s}_1\rVert_\infty \le \beta_1\) (resp., \(\lVert c\mathbf{s}_2\rVert_\infty \le \beta_2\)) holds for all possible \(c, \mathbf{s}_1\) (resp., \(c, \mathbf{s}_2\));
5. If \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0 \notin \bar{S}_{\gamma_3}^{k}\), restart the computation from step 1;
6. Compute \(\mathbf{h} = \mathsf{MakeHint}(-c\mathbf{t}_0, \mathbf{A}\mathbf{y} - c\mathbf{s}_2 + c\mathbf{t}_0, 2\gamma_2)\). If \(\mathbf{h} \notin A_\omega\) for some admissible set \(A_\omega\), restart the computation from step 1;
7. Finally, output the signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\).

- **Verification**: given the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\), a message \(\mu \in \{0, 1\}^{*}\) and a signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\), compute \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\), if \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\), \(\mathbf{h} \in A_\omega\), \(\mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1' \cdot 2\gamma_2 \in \bar{S}_{\gamma_3}^{k}\) and \(c = \mathsf{H}(\mathbf{w}_1'\Vert\mu)\), return 1, otherwise return 0.

For correctness, we will show that for any \(\mathbf{h} = \mathsf{MakeHint}(-c\mathbf{t}_0, \mathbf{A}\mathbf{y} - c\mathbf{s}_2 + c\mathbf{t}_0, 2\gamma_2)\) computed in step 6 of the signing algorithm, we always have \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2) = \mathbf{w}_1\) as long as \(\gamma_3 < 2\gamma_2\). In fact, we will present a pair of modified \(\mathsf{MakeHint}\) and \(\mathsf{UseHint}\) algorithms which are functionally equivalent to the original ones for \(\gamma_3 < 2\gamma_2\) but admitting more useful properties for both correctness and security. Given this, the security of the above scheme can be reduced to \(\mathrm{AMLWE}_{n,q,k,\ell,\eta_1,\eta_2}\) and \(\mathrm{AMSIS}^{\infty}_{n,q,k,\ell,k+1,2\gamma_3,2\gamma_1}\) (which is much weaker than the previous \(\mathrm{AMSIS}^{\infty}_{n,q,k,\ell,k+1,4\gamma_2,2\gamma_1}\) for Aigis-Sig in [36] when \(\gamma_3 \ll 2\gamma_2\), and allows us to choose smaller parameters for the same security). In practice, we will choose parameter \(\gamma_3\) such that the rejection probability in step 5 of the signing algorithm is less than 1%. Our concrete parameters show that \(\gamma_3\) can actually be 1.2 \(\sim\) 1.7 times smaller than \(2\gamma_2\). Moreover, the check in step 6 is to optimize the sizes of storing \(\mathbf{h}\), and the set \(A_\omega\) is chosen to ensure that \(\mathbf{h} \notin A_\omega\) is less than 1%.

The last thing we have to deal with is that \(\mathbf{w}_1\) is required to have high min-entropy so that it is hard for an adversary to guess when simulating the random oracle \(\mathsf{H}(\mathbf{w}_1\Vert *)\) in existing security proofs [26,8,17,24], which in turn incurs extra restrictions on parameters such as \(\gamma_1 > \gamma_2\) (see [26, Lem.4.7 and C.1]), and thus prevent us from reducing the signature size by setting \(\gamma_1 \ll \gamma_2\). We address this problem by employing a slightly stricter rejection strategy on \(\mathbf{r}\), which basically allows us to replace \(\mathbf{w} = \mathbf{A}\mathbf{y}\) with \(\mathbf{w} = \mathbf{A}\mathbf{y}+\mathbf{e} \in R_q^{k}\) for some \(\mathbf{e} \in R_q^{k}\) in the security proof. Consequently, we can directly prove that guessing the higher bits \(\mathbf{w}_1\) of \(\mathbf{w}\) is computationally hard for any PPT adversary under the AMLWE assumption. Our final signature is described as below:

- **Key generation**: randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k\times\ell}\), and \(\mathbf{s}_1 \xleftarrow{\$} S_{\eta_1}^{\ell}, \mathbf{s}_2 \xleftarrow{\$} S_{\eta_2}^{k}\), compute \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Let \(\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0\), return the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\) and secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk}, \mathbf{t}_0)\).
- **Signing**: given the secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{pk}, \mathbf{t}_0)\) and a message \(\mu \in \{0, 1\}^{*}\),
  1. Randomly choose \(\mathbf{y} \xleftarrow{\$} \bar{S}_{\gamma_1}^{\ell}\);
  2. Compute \(\mathbf{w} = \mathbf{A}\mathbf{y}\), \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) and \(c = \mathsf{H}(\mathbf{w}_1\Vert\mu)\);
  3. Compute \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) and \(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2)\);
  4. If \(\mathbf{z} \notin \bar{S}_{\gamma_1-\beta_1}^{\ell}\) or \(\mathbf{r} \notin \bar{S}_{\gamma_2-\beta_2-\eta_1}^{k}\), restart the computation from step 1, where \(\beta_1\) (resp., \(\beta_2\)) is a bound such that \(\lVert c\mathbf{s}_1\rVert_\infty \le \beta_1\) (resp., \(\lVert c\mathbf{s}_2\rVert_\infty \le \beta_2\)) holds for all possible \(c, \mathbf{s}_1\) (resp., \(c, \mathbf{s}_2\))

<!-- PDF page 10 -->

5. If \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0 \notin \bar{S}_{\gamma_3}^{k}\), restart the computation from step 1;
6. Compute \(\mathbf{h} = \mathsf{MakeHint}(-c\mathbf{t}_0, \mathbf{A}\mathbf{y} - c\mathbf{s}_2 + c\mathbf{t}_0, 2\gamma_2)\). If \(\mathbf{h} \notin A_\omega\) for some admissible set \(A_\omega\), restart the computation from step 1;
7. Finally, output the signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\).

- **Verification**: given the public key \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\), a message \(\mu \in \{0, 1\}^{*}\) and a signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\), compute \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\), if \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\), \(\mathbf{h} \in A_\omega\), \(\mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1' \cdot 2\gamma_2 \in \bar{S}_{\gamma_3}^{k}\) and \(c = \mathsf{H}(\mathbf{w}_1'\Vert\mu)\), return 1, otherwise return 0.

Since \(\eta_1 \ll \beta_2 \ll \gamma_2\), the new rejection condition \(\mathbf{r} \notin \bar{S}_{\gamma_2-\beta_2-\eta_1}^{k}\) will only slightly increase the number of repetitions (less than 1% for our concrete parameters) to generate a signature. Moreover, for any \(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2) \in \bar{S}_{\gamma_2-\beta_2-\eta_1}^{k}\), we always have that

\[
\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y}) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e})
\]

for all \(\mathbf{e} \xleftarrow{\$} S_{\eta_1}^{k}\). This directly allows us to show that the probability for all PPT adversaries to guess \(\mathbf{w}_1\) is negligible under the \(\mathrm{AMLWE}_{n,q,k,\ell,\gamma_1,\eta_1}\) assumption (i.e., \(\mathbf{A}\mathbf{y} + \mathbf{e}\) is computationally indistinguishable from uniform). Finally, it is worth to note that the \(\mathrm{AMLWE}_{n,q,k,\ell,\gamma_1,\eta_1}\) assumption can be essentially used in the security proof for free, because the \(\mathrm{AMLWE}_{n,q,k,\ell,\eta_1,\eta_2}\) assumption for \(\eta_2 \ll \gamma_1\) is already required to ensure the security of the signing key. In other words, the above strategy does not introduce any additional assumptions.

## 2 Preliminaries

### 2.1 Notation

We denote by \(R\) the ring \(R = \mathbb{Z}[X]/(X^n+1)\) and by \(R_q\) the ring \(R_q = \mathbb{Z}_q[X]/(X^n+1)\), where \(n\) is a power of 2 so that \(X^n + 1\) is a cyclotomic polynomial. The regular font letters (e.g., \(a, b\)) represent elements in \(R\) or \(R_q\) (including elements in \(\mathbb{Z}\) or \(\mathbb{Z}_q\)), and bold lower-case letters (e.g., \(\mathbf{a}\), \(\mathbf{b}\)) denote vectors with coefficients in \(R\) or \(R_q\). By default, all vectors will be column vectors. Bold upper-case letters (e.g., \(\mathbf{A}\), \(\mathbf{B}\)) represent matrices.

For any positive integer \(\eta\), define the integer sets \(S_\eta = \{-\eta, \ldots, \eta\}\) and \(\bar{S}_\eta = \{-\eta + 1, \ldots, \eta\}\). We slightly abuse notation by also using \(S_\eta\) (resp., \(\bar{S}_\eta\)) to denote the set of polynomials in \(R_q\) all of whose coefficients lie in \(\{-\eta, \ldots, \eta\}\) (resp., \(\{-\eta + 1, \ldots, \eta\}\)). Let \(B_\tau\) denotes the set consists of elements in \(R\) which contains \(\tau\) coefficients of \(-1, 1\) and others 0. Obviously, we have \(\lvert B_\tau\rvert = 2^\tau \cdot \binom{n}{\tau}\). We denote by \(x \xleftarrow{\$} D\) sampling \(x\) according to a distribution \(D\) and by \(x \xleftarrow{\$} S\) denote sampling \(x\) from a set \(S\) uniformly at random. For two bit-strings \(s\) and \(t\), \(s\Vert t\) denotes the concatenation of \(s\) and \(t\). We use \(\log_b\) to denote the logarithm function in base \(b\) (e.g., 2 or natural constant \(e\)) and \(\log\) to represent \(\log_e\). We say that a function \(f : \mathbb{N} \to [0, 1]\) is *negligible*, if for every positive \(c\) and all sufficiently large \(\kappa\) it holds that \(f(\kappa) < 1/\kappa^c\). We denote by \(\mathsf{negl} : \mathbb{N} \to [0, 1]\) an (unspecified) negligible function. We say that \(f\) is *overwhelming* if \(1 - f\) is negligible.

<!-- PDF page 11 -->

**Modular reductions.** For an even positive integer \(\alpha\), we define \(r' = r \bmod^{\pm} \alpha\) as the unique element in the range \(\bar{S}_{\alpha/2} = (-\frac{\alpha}{2}, \frac{\alpha}{2}]\) such that \(r' = r \bmod \alpha\). For an odd positive integer \(\alpha\), we define \(r' = r \bmod^{\pm} \alpha\) as the unique element in the range \(S_{(\alpha-1)/2} = [-\frac{\alpha-1}{2}, \frac{\alpha-1}{2}]\) such that \(r' = r \bmod \alpha\). For any positive integer \(\alpha\), we define \(r' = r \bmod^{+} \alpha\) as the unique element in the range \([0, \alpha)\) such that \(r' = r \bmod \alpha\). When the exact representation is not important, we simply write \(r \bmod \alpha\).

**Sizes of elements.** For an element \(w \in \mathbb{Z}_q\), we write \(\lVert w\rVert_\infty\) to mean \(\lvert w \bmod^{\pm} q\rvert\). The \(\ell_\infty\) and \(\ell_2\) norms of a ring element \(w = w_0 + w_1 X + \cdots + w_{n-1} X^{n-1} \in R\) are defined as follows:

\[
\lVert w\rVert_\infty = \max_i \lVert w_i\rVert_\infty, \ \lVert w\rVert = \sqrt{\lVert w_0\rVert_\infty^2 + \ldots + \lVert w_{n-1}\rVert_\infty^2} \ .
\]

Similarly, for \(\mathbf{w} = (w_1, \ldots, w_k) \in R^k\), we define

\[
\lVert \mathbf{w}\rVert_\infty = \max_i \lVert w_i\rVert_\infty, \ \lVert \mathbf{w}\rVert = \sqrt{\lVert w_1\rVert^2 + \ldots + \lVert w_k\rVert^2} \ .
\]

### 2.2 Syntax of Digital Signature

A digital signature scheme \(\mathit{\Pi}_{sig} = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})\) consists of three PPT algorithms:

- \(\mathsf{KeyGen}(1^\kappa)\): given the security parameter \(\kappa\) as input, output a verification key \(\mathsf{vk}\) and a secret signing key \(\mathsf{sk}\), denoted as \((\mathsf{vk}, \mathsf{sk}) \leftarrow \mathsf{KeyGen}(1^\kappa)\).
- \(\mathsf{Sign}(\mathsf{sk}, M)\): given the signing key \(\mathsf{sk}\) and a message \(M \in \{0,1\}^*\) as inputs, output a signature \(\sigma\) on \(M\), denoted as \(\sigma \leftarrow \mathsf{Sign}(\mathsf{sk}, M)\).
- \(\mathsf{Verify}(\mathsf{vk}, C)\): given the verification key \(\mathsf{vk}\), message \(M \in \{0,1\}^*\) and a string \(\sigma \in \{0,1\}^*\) as inputs, output 1 if \(\sigma\) is a valid signature on \(M\), otherwise 0, denoted as \(1/0 \leftarrow \mathsf{Verify}(\mathsf{vk}, M, \sigma)\).

For correctness, we require that for any \((\mathsf{vk}, \mathsf{sk}) \leftarrow \mathsf{KeyGen}(1^\kappa)\), any message \(M \in \{0,1\}^*\), and any \(\sigma \leftarrow \mathsf{Sign}(\mathsf{sk}, M)\), the equation \(\mathsf{Verify}(\mathsf{vk}, M, \sigma) = 1\) holds with overwhelming probability, where the probability is taken over the choices of the random coins used in KeyGen, Sign and Verify.

For security, we consider both existential unforgeability against chosen message attacks (UF-CMA) and strong UF-CMA (SUF-CMA), which are modeled by the following security game between a challenger \(\mathcal{C}\) and a forger \(\mathcal{F}\):

**KeyGen.** The challenger \(\mathcal{C}\) first runs \((\mathsf{vk}, \mathsf{sk}) \leftarrow \mathsf{KeyGen}(1^\kappa)\) with the security parameter \(\kappa\). Then, it gives the verification key \(\mathsf{vk}\) to the forger \(\mathcal{F}\), and keeps the signing secret key \(\mathsf{sk}\) to itself.

**Signing.** The forger \(\mathcal{F}\) is allowed to ask the signature on any message \(M\). The challenger \(\mathcal{C}\) computes and sends \(\sigma \leftarrow \mathsf{Sign}(\mathsf{sk}, M)\) to the forger \(\mathcal{F}\). The forger can repeat this any polynomial number of times.

**Forge.** \(\mathcal{F}\) outputs a message-signature pair \((M^*, \sigma^*)\).

Let \(\mathcal{Q}_m\) be the set of all messages queried by \(\mathcal{F}\) in the signing phase. We say that \(\mathcal{F}\) wins the EUF-CMA security game if \(M^* \notin \mathcal{Q}_m\) and \(\mathsf{Verify}(\mathsf{vk}, M^*, \sigma^*) = 1\). Denote \(\mathrm{Adv}^{\text{uf-cma}}_{\mathit{\Pi}_{sig}, \mathcal{F}}(1^\kappa)\) as the advantage of \(\mathcal{F}\) wins in the EUF-CMA security game.

<!-- PDF page 12 -->

**Definition 1 (UF-CMA).** Let \(\kappa\) be the security parameter. A signature scheme \(\mathit{\Pi}_{sig}\) is said to be existentially unforgeable against chosen message attacks if the advantage \(\mathrm{Adv}^{\text{uf-cma}}_{\mathit{\Pi}_{sig}, \mathcal{F}}(1^\kappa)\) is negligible in \(\kappa\) for any PPT forger \(\mathcal{F}\).

Let \(\mathcal{Q}_{ms}\) be the set of all message-signature pairs obtained by \(\mathcal{F}\) in the signing phase. We say that \(\mathcal{F}\) wins the SUF-CMA security game if \((M^*, \sigma^*) \notin \mathcal{Q}_{ms}\) and \(\mathsf{Verify}(\mathsf{vk}, M^*, \sigma^*) = 1\). Denote \(\mathrm{Adv}^{\text{suf-cma}}_{\mathit{\Pi}_{sig}, \mathcal{F}}(1^\kappa)\) as the advantage of \(\mathcal{F}\) wins in the SUF-CMA security game.

**Definition 2 (SUF-CMA).** Let \(\kappa\) be the security parameter. A signature scheme \(\mathit{\Pi}_{sig}\) is said to be strongly existentially unforgeable against chosen message attacks if the advantage \(\mathrm{Adv}^{\text{suf-cma}}_{\mathit{\Pi}_{sig}, \mathcal{F}}(1^\kappa)\) is negligible in \(\kappa\) for any PPT forger \(\mathcal{F}\).

### 2.3 Hardness Assumptions

Aigis-Sig<sup>+</sup> is based on the asymmetric variant of the MLWE and MSIS assumptions formally defined in [36]. Let \(n, q\) be positive integers with \(n\) being a powers of 2. Let \(R = \mathbb{Z}[X]/(X^n + 1)\) (resp., \(R_q = \mathbb{Z}_q[X]/(X^n + 1)\)) be integer polynomials of degree less than \(n\).

**2.3.1 The AMLWE Assumption.** Let \(k, \ell \ge 1, \alpha_1, \alpha_2\) be positive integers. Let \(\chi_{\alpha_1}, \chi_{\alpha_2}\) be two distribution over \(R\). The decisional AMLWE problem \(\mathrm{ALWE}_{n,q,k,\ell,\alpha_1,\alpha_2}\) asks to distinguish \((\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e})\) and uniform over \(R_q^{k \times \ell} \times R_q^k\), where \(\mathbf{A} \xleftarrow{\$} R_q^{k \times \ell}, \mathbf{s} \xleftarrow{\$} \chi_{\alpha_1}^{\ell}, \mathbf{e} \xleftarrow{\$} \chi_{\alpha_2}^{k}\). When \(\alpha_1 = \alpha_2\), the AMLWE problem is the standard MLWE problem. Given the current state of known attacks against (M)LWE, we have the following hardness relations:

\[
\mathrm{MLWE}_{n,q,k,\ell,\min(\alpha_1,\alpha_2)} \le \mathrm{AMLWE}_{n,q,k,\ell,\alpha_1,\alpha_2} \le \mathrm{MLWE}_{n,q,k,\ell,\max(\alpha_1,\alpha_2)} .
\]

For our purpose, we are particularly interested in the problem \(\mathrm{AMLWE}_{n,q,k,\ell,\eta_1,\eta_2}\) with uniform distributions \(\mathbf{s} \xleftarrow{\$} (S_{\eta_1}^n)^{\ell}, \mathbf{e} \xleftarrow{\$} (S_{\eta_2}^n)^{k}\). The AMLWE assumption says that it is hard for any (quantum) PPT algorithms to solve the decisional \(\mathrm{AMLWE}_{n,q,k,\ell,\eta_1,\eta_2}\) problem with non-negligible advantage over a random guess.

**2.3.2 The AMSIS Assumption.** Given a uniform matrix \(\mathbf{A} \in R^{k \times (\ell_1+\ell_2-k)}\), the (Hermite Normal Form) AMSIS problem \(\mathrm{AMSIS}^{\infty}_{n,q,k,\ell_1,\ell_2,\beta_1,\beta_2}\) over ring \(R_q\) asks to find a non-zero vector \(\mathbf{x} \in R_q^{\ell_1+\ell_2} \setminus \{\mathbf{0}\}\) such that \((\mathbf{I}_k \Vert \mathbf{A})\mathbf{x} = \mathbf{0} \bmod q\), \(\lVert \mathbf{x}_1\rVert_\infty \le \beta_1\) and \(\lVert \mathbf{x}_2\rVert_\infty \le \beta_2\), where \(\mathbf{x} = \begin{pmatrix} \mathbf{x}_1 \\ \mathbf{x}_2 \end{pmatrix} \in R_q^{\ell_1+\ell_2}, \mathbf{x}_1 \in R_q^{\ell_1}, \mathbf{x}_2 \in R_q^{\ell_2}\). When \(\beta_1 = \beta_2\), the AMSIS problem is the standard MSIS problem. In particular, we are easy to prove the following hardness relation of MSIS and AMSIS problems:

\[
\mathrm{MSIS}^{\infty}_{n,q,k,\ell_1+\ell_2,\max(\beta_1,\beta_2)} \le \mathrm{AMSIS}^{\infty}_{n,q,k,\ell_1,\ell_2,\beta_1,\beta_2} \le \mathrm{MSIS}^{\infty}_{n,q,k,\ell_1+\ell_2,\min(\beta_1,\beta_2)} .
\]

The AMSIS assumption says that it is hard for any (quantum) PPT algorithms to solve the \(\mathrm{AMSIS}^{\infty}_{n,q,k,\ell_1,\ell_2,\beta_1,\beta_2}\) problem with non-negligible advantage.

<!-- PDF page 13 -->

**2.3.3 The SelfTargetAMSIS Assumption.** Let \(\mathsf{H} : \mathcal{B}^{48} \times R_q^k \to B_h\) be a hash function. Given a uniformly random matrix \(\mathbf{A} \in R_q^{k \times (\ell_1+\ell_2-k)}\) and a uniform ring element \(\mathbf{t} \in R_q^k\), the SelfTargetAMSIS problem asks to find a vector \(\mathbf{x} = \begin{pmatrix} \mathbf{x}_1 \\ \mathbf{x}_2 \\ c \end{pmatrix}\) and \(\mu \in \{0,1\}^*\), such that \(\lVert \mathbf{x}_1\rVert_\infty \le \beta_1, \lVert \mathbf{x}_2\rVert_\infty \le \beta_2, \lVert c\rVert_\infty \le 1\) and \(\mathsf{H}(\mu, (\mathbf{I}_k \vert\vert \mathbf{A} \vert\vert \mathbf{t})\mathbf{x}) = c\) holds. When \(\mathsf{H}\) is modeled as a classical random oracle, there is a (non-tight) reduction from AMSIS to SelfTargetAMSIS, which is the same as the one from MSIS to SelfTargetMSIS [19]. The SelfTargetAMSIS assumption says that it is hard for any (quantum) PPT algorithms to solve the \(\mathrm{SelfTargetAMSIS}^{\infty}_{n,q,k,\ell_1,\ell_2,\beta_1,\beta_2}\) problem with non-negligible advantage.

## 3 Specification of Aigis-Sig<sup>+</sup> Signature

Aigis-Sig<sup>+</sup> will adopt the ideas in Dilithium [19] to extract the "higher-order" bits and "lower-order" bits from elements in \(\mathbb{Z}_q\). The goal is that given an arbitrary element \(r \in \mathbb{Z}_q\) and another small element \(z \in \mathbb{Z}_q\), we would like to recover the higher order bits of \(r + z\) without needing to store \(z\). We start by defining several supporting algorithms and then re-establish two technical lemmas that are essential to the correctness and security of our signature scheme.

### 3.1 High/Low Order Bits and Hints.

Algorithms 1–4 closely follow those of Dilithium [19], except that our \(\mathsf{MakeHint}_q\) is described in a way to accommodate our enhanced rejection conditions. It is, however, functionally equivalent to Dilithium's \(\mathsf{MakeHint}_q\) up to input differences.

**Algorithm 1:** \(\mathsf{Power2Round}_q(r, d)\)

1 \(r := r \bmod^{+} q\); \
2 \(r_0 := r \bmod^{\pm} 2^d\); \
3 \(r_1 := (r - r_0)/2^d\); \
4 **return** \((r_1, r_0)\);

**Algorithm 2:** \(\mathsf{Decompose}_q(r, \alpha)\)

1 \(r := r \bmod^{+} q\); \
2 \(r_0 := r \bmod^{\pm} \alpha\); \
3 **if** \(r - r_0 = q - 1\) **then** \
4 &emsp;\(r_1 := 0\); \
5 &emsp;\(r_0 := r_0 - 1\); \
6 **else** \
7 &emsp;\(r_1 := (r - r_0)/\alpha\); \
8 **end** \
9 **return** \((r_1, r_0)\);

<!-- PDF page 14 -->

**Algorithm 3:** \(\mathsf{MakeHint}_q(z, r_1, \alpha)\)

1 \(z' = z \bmod^{+} q\); \
2 **if** \(z' \le \alpha/2 \ \mathit{or} \ z' > q - \alpha/2 \ \mathit{or} \ (z' = q - \alpha/2 \ \mathit{and} \ r_1 = 0)\) **then** \
3 &emsp;\(h := 0\); \
4 **else** \
5 &emsp;\(h := 1\); \
6 **end** \
7 **return** \(h\);

**Algorithm 4:** \(\mathsf{UseHint}_q(h, r, \alpha)\)

1 \(k := (q - 1)/\alpha\); \
2 \((r_1, r_0) := \mathsf{Decompose}_q(r, \alpha)\); \
3 **if** \(h = 1 \ \mathit{and} \ r_0 > 0\) **then** \
4 &emsp;\(r_1 := (r_1 + 1) \bmod^{+} k\); \
5 **end** \
6 **if** \(h = 1 \ \mathit{and} \ r_0 \le 0\) **then** \
7 &emsp;\(r_1 := (r_1 - 1) \bmod^{+} k\); \
8 **end** \
9 **return** \(r_1\);

The above algorithms are described for integers in \(\mathbb{Z}_q\), but can be naturally extended to \(\mathbb{Z}_q^n\) or \(R_q\) by applying them independently to each coefficients. The following two lemmas prove several useful properties of the above algorithms, which are crucial for the correctness and security of our signature scheme.

**Lemma 1.** Let \(q\) and \(\alpha\) be positive integers such that \(q > 2\alpha\), \(q \bmod \alpha = 1\) and \(\alpha\) is even. Suppose that \(r \in \mathbb{Z}_q, z \in \mathbb{Z}\) are integers, where \(\lvert z\rvert \le \beta < \alpha/2\). Let \((r_1, r_0) = \mathsf{Decompose}_q(r, \alpha)\) and \((r_1', r_0') = \mathsf{Decompose}_q(r + z, \alpha)\). Then,

1. \(r_0 + z \in \bar{S}_{\alpha/2-\beta} \Rightarrow r_1' = r_1 \wedge r_0' = r_0 + z\);
2. \(r_0' \in \bar{S}_{\alpha/2-\beta} \Rightarrow r_1' = r_1 \wedge r_0' = r_0 + z\).

*Proof.* By the definition of \(\mathsf{Decompose}_q\), we have \(r + z = r_1\alpha + r_0 + z \bmod^{+} q\) and \(-\alpha/2 - \beta \le r_1\alpha + r_0 + z < q\). We distinguish the following two cases:

- For \(0 \le r_1\alpha + r_0 + z < q\), we have \(r + z \bmod^{+} q = r_1\alpha + r_0 + z\). Since \(r_0 + z \in \bar{S}_{\alpha/2-\beta}\), we have \(r_1' = r_1\) and \(r_0' = (r + z \bmod^{+} q) \bmod^{\pm} \alpha = r_0 + z\);
- For \(-\alpha/2 - \beta \le r_1\alpha + r_0 + z < 0\), we have \(r_1 = 0\) and \(r + z \bmod^{+} q = q + r_0 + z\). Since \(r_0 + z \in \bar{S}_{\alpha/2-\beta}\), we have \((r + z \bmod^{+} q) \bmod^{\pm} \alpha = 1 + r_0 + z\), which means that \(r_1' = r_1 = 0\) and \(r_0' = r_0 + z\).

This completes the proof of the first claim. Similarly, we distinguish the following two cases to prove the second claim:

- For \(0 \le r_1\alpha + r_0 + z < q\), we have \(r + z \bmod^{+} q = r_1\alpha + r_0 + z\) and \(-\alpha/2 - \beta < r_0 + z \le \alpha/2 + \beta\). Now, we claim that \(-\alpha/2 < r_0 + z \le \alpha/2\), which implies

<!-- PDF page 15 -->

that \(r_1' = r_1\) and \(r_0' = (r + z \bmod^{+} q) \bmod^{\pm} \alpha = r_0 + z\). Otherwise, we have \((r + z \bmod^{+} q) \bmod^{\pm} \alpha > \alpha/2 - \beta\) or \((r + z \bmod^{+} q) \bmod^{\pm} \alpha \le -\alpha/2 + \beta\), which is contradictory to \(r_0' \in \bar{S}_{\alpha/2-\beta}\);

- For \(-\alpha/2 - \beta \le r_1\alpha + r_0 + z < 0\), we have \(r_1 = 0\) and \(r + z \bmod^{+} q = q + r_0 + z\). Now, we claim that \(-\alpha/2 \le r_0 + z < 0\) and \((r + z \bmod^{+} q) \bmod^{\pm} \alpha = 1 + r_0 + z\), which in turn implies that \(r_1' = r_1 = 0\) and \(r_0' = r_0 + z\). Otherwise, we have \(r_0' = (r + z \bmod^{+} q) \bmod^{\pm} \alpha = \alpha + 1 + r_0 + z \ge \alpha/2 - \beta + 1\), which is contradictory to \(r_0' \in \bar{S}_{\alpha/2-\beta}\);

This completes the proof of Lemma 1.

**Lemma 2.** Let \(q\) and \(\alpha > \beta > \alpha/2\) be positive integers such that \(q > 2\alpha\), \(q \bmod \alpha = 1\) and \(\alpha\) is even. Let \(r \in \mathbb{Z}_q\) and \((r_1, r_0) = \mathsf{Decompose}_q(r, \alpha)\). Let \(z\) be an integer satisfying \(r_0 + z \in \bar{S}_\beta\) and \((r_1', r_0') = \mathsf{Decompose}_q(r + z, \alpha)\). Then

1. if \(h = \mathsf{MakeHint}_q(r_0 + z, r_1, \alpha)\) and \(v_1 = \mathsf{UseHint}_q(h, r + z, \alpha)\), we have that \(v_1 = r_1\) and \(r + z - v_1 \cdot \alpha \bmod^{\pm} q \in \bar{S}_\beta\). Furthermore, if \(h = 0\), we have that \(\lvert r + z - v_1 \cdot \alpha \bmod^{\pm} q\rvert \le \alpha/2\).
2. For any \(h, h' \in \{0,1\}\), if \(\mathsf{UseHint}_q(h, r, \alpha) = \mathsf{UseHint}_q(h', r, \alpha)\), then \(h = h'\).

*Proof.* By the definition of \(\mathsf{Decompose}_q\), we have \(r + z = r_1\alpha + r_0 + z \bmod^{+} q\) and \(-\beta < r_1\alpha + r_0 + z < q\). If \(v_1 = r_1\), then we have \(r + z - v_1\alpha = r_0 + z \bmod^{+} q\). Since \(r_0 + z \in \bar{S}_\beta\), we have \(r + z - v_1\alpha \bmod^{\pm} q = r_0 + z\), which implies that \(r + z - v_1\alpha \bmod^{\pm} q \in \bar{S}_\beta\). Furthermore, if \(h = 0\), we have \(v_1 = r_1'\), which implies that \(\lvert r + z - v_1\alpha \bmod^{\pm} q\rvert = \lvert r_0'\rvert \le \alpha/2\). Thus, to prove the first claim it suffices to show that \(v_1 = r_1\). By the definition of \(\mathsf{MakeHint}_q\),

- For \(h = 0\), we have \(-\alpha/2 < r_0 + z \le \alpha/2\) or \(r_1 = 0 \wedge r_0 + z = -\alpha/2\). We distinguish the following two cases:
    - For \(0 \le r_1\alpha + r_0 + z < q\), we have \(r + z \bmod^{+} q = r_1\alpha + r_0 + z\), which implies that \(v_1 = r_1' = r_1\).
    - For \(-\beta < r_1\alpha + r_0 + z < 0\), we have \(r_1 = 0\) and \(r + z \bmod^{+} q = q + r_0 + z\). Thus, \((r + z \bmod^{+} q) \bmod^{\pm} \alpha = 1 + r_0 + z\), which means that \(v_1 = r_1' = r_1 = 0\).
- For \(h = 1\), we have \(-\beta < r_0 + z \le -\alpha/2\) or \(\alpha/2 < r_0 + z \le \beta\). Let \(k = (q-1)/\alpha\). We distinguish the following two cases:
    - For \(0 \le r_1\alpha + r_0 + z < q\), we have \(r + z \bmod^{+} q = r_1\alpha + r_0 + z\). This implies that either \(r_1' = r_1 + 1 \bmod^{+} k\) and \(r_0' = r_0 + z - \alpha < 0\) for \(r_0 + z > \alpha/2\) or \(r_1' = r_1 - 1 \bmod^{+} k\) and \(r_0' = r_0 + z + \alpha > 0\) for \(r_0 + z \le -\alpha/2\).
    - For \(-\beta < r_1\alpha + r_0 + z < 0\), we have \(r_1 = 0\), \(r_0 + z < -\alpha/2\) and \(r + z \bmod^{+} q = q + r_0 + z\). Thus, \(r_1' = r_1 - 1 \bmod^{+} k = k - 1\) and \(r_0' = (r + z \bmod^{+} q) \bmod^{\pm} \alpha = 1 + r_0 + z + \alpha > 0\).

Clearly, for all cases, we have \(v_1 = r_1\). This completes the proof of the first claim. This second claim directly follows from the definition of \(\mathsf{UseHint}_q\).

### 3.2 Description of the Aigis-Sig<sup>+</sup> Scheme

Let \(n, q, k, \ell, d, \eta_1, \eta_2, \beta_1, \beta_2, \gamma_1, \gamma_2, \gamma_3, \tau, \omega\) be integers such that \(\beta_1, \beta_2 \ll \gamma_1, \gamma_2 < \gamma_3\). Let \(B_\tau\) denote the set consists of elements in \(R\) which contains \(\tau\) coefficients

<!-- PDF page 16 -->

of \(-1, 1\) and others 0. Let \(\mathsf{H} : \{0,1\}^* \to B_\tau\) be a hash function. Let \(A_\omega\) be some admissible set \(A_\omega \subset R_2^k\). We now give our signature scheme Aigis-Sig<sup>+</sup>, which consists of the following three algorithms (KeyGen, Sign, Verify):

- Aigis-Sig<sup>+</sup>.KeyGen(\(\kappa\)): given the security parameter \(\kappa\) as input, first randomly choose \(\mathbf{A} \xleftarrow{\$} R_q^{k \times \ell}\), and \(\mathbf{s}_1 \xleftarrow{\$} S_{\eta_1}^{\ell}, \mathbf{s}_2 \xleftarrow{\$} S_{\eta_2}^{k}\). Then, compute \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\) and \((\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}_q(\mathbf{t}, d)\) such that \(\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0\). Finally, return the public key \(\mathsf{vk} = (\mathbf{A}, \mathbf{t}_1)\) and secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{vk}, \mathbf{t}_0)\).
- Aigis-Sig<sup>+</sup>.Sign(\(\mathsf{sk}, \mu\)): given the secret key \(\mathsf{sk} = (\mathbf{s}_1, \mathbf{s}_2, \mathsf{vk}, \mathbf{t}_0)\) and a message \(\mu \in \{0,1\}^*\) as inputs, perform the following computation:
    1. Randomly choose \(\mathbf{y} \xleftarrow{\$} \bar{S}_{\gamma_1}^{\ell}\);
    2. Compute \(\mathbf{w} = \mathbf{A}\mathbf{y}\), \((\mathbf{w}_1, \mathbf{w}_0) = \mathsf{Decompose}_q(\mathbf{w}, 2\gamma_2)\) and \(c = \mathsf{H}(\mathbf{w}_1 \Vert \mu)\);
    3. Compute \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) and \(\mathbf{r}_0 = \mathbf{w}_0 - c\mathbf{s}_2\);
    4. If \(\mathbf{z} \notin \bar{S}_{\gamma_1-\beta_1}^{\ell}\) or \(\mathbf{r}_0 \notin \bar{S}_{\gamma_2-\beta_2-\eta_1}^{k}\), restart the computation from step 1, where \(\beta_1\) (resp., \(\beta_2\)) is a bound such that \(\lVert c\mathbf{s}_1\rVert_\infty \le \beta_1\) (resp., \(\lVert c\mathbf{s}_2\rVert_\infty \le \beta_2\)) holds for all possible \(c, \mathbf{s}_1\) (resp., \(c, \mathbf{s}_2\))
    5. If \(\mathbf{v} = \mathbf{r}_0 + c\mathbf{t}_0 \notin \bar{S}_{\gamma_3}^{k}\), restart the computation from step 1;
    6. Compute \(\mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\). If \(\mathbf{h} \notin A_\omega\), restart the computation from step 1;
    7. Finally, output the signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\).
- Aigis-Sig<sup>+</sup>.Verify(\(\mathsf{vk}, \mu, \sigma\)): given the public key \(\mathsf{vk} = (\mathbf{A}, \mathbf{t}_1)\), a message \(\mu \in \{0,1\}^*\) and a signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\) as inputs, first compute \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\). Then, return 1 if \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\), \(\mathbf{h} \in A_\omega\), \(\mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1' \cdot 2\gamma_2 \in \bar{S}_{\gamma_3}^{k}\) and \(c = \mathsf{H}(\mathbf{w}_1' \Vert \mu)\), otherwise 0.

### 3.3 Correctness

Let \(\mathsf{HighBits}_q\) (resp., \(\mathsf{LowBits}_q\)) be a function that takes the inputs as \(\mathsf{Decompose}_q\) and returns the first (resp., second) output of \(\mathsf{Decompose}_q\). Note that \(\mathbf{w} = \mathbf{A}\mathbf{y}, \mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\) and \(\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0\), we have that

\[
\begin{aligned}
\mathbf{w} - c\mathbf{s}_2 &= \mathbf{A}\mathbf{y} - c\mathbf{s}_2 = \mathbf{A}(\mathbf{z} - c\mathbf{s}_1) - c\mathbf{s}_2 = \mathbf{A}\mathbf{z} - c\mathbf{t}, \\
\mathbf{w} - c\mathbf{s}_2 + c\mathbf{t}_0 &= \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d .
\end{aligned}
\]

Since \(\mathbf{r}_0 = \mathbf{w}_0 - c\mathbf{s}_2 \in \bar{S}_{\gamma_2-\beta_2-\eta_1}^{k}\) and \(\lVert c\mathbf{s}_2\rVert_\infty \le \beta_2 \ll \gamma_2\), by Lemma 1 we have

\(\mathsf{HighBits}_q(\mathbf{w} - c\mathbf{s}_2, 2\gamma_2) = \mathsf{HighBits}_q(\mathbf{w}, 2\gamma_2) = \mathbf{w}_1\) and \(\mathbf{r}_0 = \mathsf{LowBits}_q(\mathbf{w} - c\mathbf{s}_2, 2\gamma_2)\).

Moreover, since \(\mathbf{v} = \mathbf{r}_0 + c\mathbf{t}_0\) and \(\lVert \mathbf{v}\rVert_\infty \le \gamma_3 < 2\gamma_2\), by Lemma 2 we have

\[
\mathbf{w}_1' = \mathsf{UseHint}_q(\mathbf{h}, \mathbf{w} - c\mathbf{s}_2 + c\mathbf{t}_0, 2\gamma_2) = \mathsf{HighBits}_q(\mathbf{w} - c\mathbf{s}_2, 2\gamma_2) = \mathbf{w}_1
\]

and \(\mathbf{A}\mathbf{z} - c\mathbf{t}_1 - \mathbf{w}_1' \cdot 2\gamma_2 \in \bar{S}_{\gamma_3}^{k}\). Hence, the value of \(\mathbf{w}_1'\) computed by the verification algorithm is the same as \(\mathbf{w}_1\) in the signing algorithm, and thus the verification algorithm will always return 1.

<!-- PDF page 17 -->

### 3.4 Number of Repetitions

Since our scheme uses the rejection sampling [28,29] to generate a signature \(\sigma = (\mathbf{z}, c, \mathbf{h})\), the efficiency of the signing algorithm is determined by the number of repetitions that will be caused by step 4 of the signing algorithm. We first estimate the probability that \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\) holds. Assuming that \(\lVert c\mathbf{s}_1\rVert_\infty \le \beta_1\) holds, then for any \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\) there exists a \(\mathbf{y} \in \bar{S}_{\gamma_1}^{\ell}\). The size of this range is \(2(\gamma_1 - \beta_1)\). Note that each coefficient of \(\mathbf{y}\) is chosen randomly from \(2\gamma_1\) possible values. That is, for a fixed \(c\mathbf{s}_1\), each coefficient of vector \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) has \(2\gamma_1\) possibilities. Therefore, the probability that \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\) is

\[
\left(\frac{2(\gamma_1 - \beta_1)}{2\gamma_1}\right)^{n \cdot \ell} = \left(1 - \frac{\beta_1}{\gamma_1}\right)^{n \cdot \ell} \approx e^{-n\ell\beta_1/\gamma_1} .
\]

Now, we estimate the probability that

\[
\mathbf{r}_0 = \mathbf{w_0} - c\mathbf{s}_2 \in \bar{S}_{\gamma_2-\beta_2-\eta_1}^{\ell}
\]

holds. If we (heuristically) assume that each coefficient of \(\mathbf{w}_0\) is uniformly distributed over \(\bar{S}_{\gamma_2}\), the probability that \(\mathbf{r}_0 \in \bar{S}_{\gamma_2-\beta_2-\eta_1}^{\ell}\) is

\[
\left(\frac{2(\gamma_2 - \beta_2 - \eta_1)}{2\gamma_2}\right)^{n \cdot k} \approx e^{-nk(\beta_2+\eta_1)/\gamma_2} .
\]

Finally, under our choice of parameters, the probability that steps 5 and 6 of the signing algorithm will cause a repetition is less than 2%. Thus, the expected number of repetitions is roughly \(e^{n(\ell\beta_1/\gamma_1 + k(\beta_2+\eta_1)/\gamma_2)}\).

## 4 Concrete Parameters

In Table 1, we select three parameter sets based AMLWE and AMSIS, targeted \(\ge\)128/256/512 classical (and \(\ge\)80/128/256 quantum) bits security. Let \(\mathbf{B}_{64,15,\omega} \subset R_q^k\) be the set of polynomial vectors \(\mathbf{f} = (f_0, \ldots, f_{k-1}) \in R_2^k\) with binary coefficients \(f_i = f_{i,0} + f_{i,1}X + \cdots + f_{i,n-1}X^{n-1} \in R_2\) such that (1) the number of ones in each consecutive 64 coefficients of \(f_i\) is at most 15, namely, \(\lVert (f_{i,64\ell}, \ldots, f_{i,64\ell+63})\rVert_1 \le 15\) holds for all \(i \in \{0, \ldots, k-1\}\) and \(\ell \in \{0, \ldots, 7\}\); and (2) the total non-zero coefficients in \(\mathbf{f}\) is at most \(\omega\), namely, \(\lVert (f_{0,0}, f_{0,1}, \ldots, f_{k-1,n-1})\rVert_1 \le \omega\). We fix \(n = 512, q = 4171777\) and \(A_\omega = \mathbf{B}_{64,15,\omega}\) for all the three parameter sets.

In Table 2, we present the number of repetitions in the signing algorithm, the sizes of the public key and signature, as well as the estimated security of the above three parameter sets. The second column gives the expected number of parameters estimated by using the formula \(e^{n(\ell\beta_1/\gamma_1 + k(\beta_2+\eta_1)/\gamma_2)}\). The third and fourth columns present the corresponding sizes of public key (\(\lvert\mathsf{pk}\rvert\)) and signature (\(\lvert\sigma\rvert\)) in bytes. The fifth column gives the estimated security for the underlying AMLWE problem using the core-SVP model [4], where C/Q denotes the lowest classical/quantum bits. Given the recent progress of dual-hybrid LWE attacks, we believe it is prudent to consider the (refined) MATZOV model in concrete security

<!-- PDF page 18 -->

estimates as also commented in [22]. For this, we also present the estimated security bits in a (refined) MATZOV model (see Section 8) recently shown to have lowered the concrete security estimates of Kyber below the NIST requirements [13]. The last two columns give the estimated security for the underlying AMSIS problem corresponding to UF-CMA and SUF-CMA using the model for asymmetric MSIS problem in [35] (see Section 8), which in turn is adapted from the model [19].

**Table 1:** Concrete Parameters for Aigis-Sig<sup>+</sup>

| Parameter Sets | \((n, k, \ell, q, d, \omega)\) | \((\eta_1, \eta_2)\) | \(\tau\) | \((\beta_1, \beta_2)\) | \((\gamma_1, \gamma_2, \gamma_3)\) | \(A_\omega\) |
| --- | --- | --- | --- | --- | --- | --- |
| **PARAMS I** | \((512, 2, 2, 4171777, 15, 72)\) | \((1, 5)\) | \(24\) | \((24, 120)\) | \((2^{14}, (q-1)/12, 504000)\) | \(\mathbf{B}_{64,15,\omega}\) |
| **PARAMS II** | \((512, 4, 4, 4171777, 15, 176)\) | \((1, 1)\) | \(44\) | \((44, 44)\) | \((2^{16}, (q-1)/12, 575000)\) | \(\mathbf{B}_{64,15,\omega}\) |
| **PARAMS III** | \((512, 8, 7, 4171777, 13, 102)\) | \((1, 1)\) | \(118\) | \((118, 118)\) | \((2^{19}, (q-1)/8, 612000)\) | \(\mathbf{B}_{64,15,\omega}\) |

**Table 2:** Repetitions, Sizes and Estimated Security of Aigis-Sig<sup>+</sup> (where the numbers in parentheses for SIS Hardness are for SUF-CMA security)

| Parameter Sets | Repetitions | \(\lvert\mathsf{pk}\rvert\) (Bytes) | \(\lvert\sigma\rvert\) (Bytes) | AMLWE Hardness (C/Q) / Primal | AMLWE Hardness (C/Q) / Dual | AMLWE Hardness (C/Q) / MATZOV<sup>†</sup> | AMSIS Hardness (C/Q) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **PARAMS I** | 6.41 | 928 | 2015 | 134/117 | **133/117** | 144/133 | 139/122 (129/113) |
| **PARAMS II** | 5.16 | 1824 | 4533 | 287/252 | 286/251 | **271/228** | 285/250 (274/241) |
| **PARAMS III** | 5.71 | 4672 | 9134 | 561/494 | 559/492 | **521/431** | 585/514 (551/484) |

## 5 Implementation Details

We have implemented our schemes on both x86 and ARM platforms. For each platform, we provide two implementations: a reference C version and a version optimized with vector instructions (AVX2 for x86, NEON for ARM). The following details highlight the implementation choices that most significantly affect performance, with a primary focus on the x86 platform.

Before presenting implementation details, we first outline the conventions of the pseudocode used to describe the algorithms.

**Arrays.** We write \(B[i]\) for the entry of an array \(B\) at index \(i\). This notation applies to bit strings, byte strings, and integer arrays. All arrays are indexed from 0. For integers \(0 \le k \le m\), we write

\[
B[k : m] = (B[k], B[k+1], \ldots, B[m-1])
\]

for the subarray of \(B\) consisting of the entries with indices from \(k\) to \(m - 1\). An element \(f \in R_q\) is a polynomial of the form

\[
f = f_0 + f_1 X + \cdots + f_{511} X^{511} .
\]

<!-- PDF page 19 -->

In the pseudocode, we represent \(f\) by the array

\[
(f_0, f_1, \ldots, f_{511}) \in \mathbb{Z}_q^{512}, \tag{1}
\]

whose entries are the coefficients of \(f\). By slight abuse of notation, we also denote this array by \(f\), and the array entry \(f[i]\) denotes the coefficient \(f_i\) for \(0 \le i < 512\).

**Vectors and Matrices.** For a vector \(\mathbf{v} \in R_q^{\ell}\), we denote its entries by

\[
\mathbf{v}[0], \mathbf{v}[1], \ldots, \mathbf{v}[\ell - 1],
\]

where each \(\mathbf{v}[i] \in R_q\). For a matrix \(\mathbf{A} \in R_q^{k \times \ell}\), we denote its entries by \(\mathbf{A}[i, j]\), where \(0 \le i < k\) and \(0 \le j < \ell\). Since each entry of \(\mathbf{v}\) and \(\mathbf{A}\) is itself a polynomial in \(R_q\), we use nested indexing to refer to polynomial coefficients. Accordingly, we write \(\mathbf{v}[i][t]\) for the coefficient of degree \(t\) of the polynomial \(\mathbf{v}[i]\), and \(\mathbf{A}[i, j][t]\) for the coefficient of degree \(t\) of the polynomial \(\mathbf{A}[i, j]\), where \(0 \le t < 512\).

### 5.1 Polynomial Multiplication

The polynomial multiplications of Aigis-Sig<sup>+</sup> are implemented by two approaches, NTT and Parallel Small Polynomial Multiplication (PSPM). PSPM is used to compute multiplications of small coefficient polynomials, while other multiplications are computed by NTT.

Let \(\zeta = 1327 \in \mathbb{Z}_q\) is a primitive 1024-th root of unity modulo \(q\). Define \(\mathsf{BitRev}_9(r)\) to be the integer represented by bit-reversing the unsigned 9-bit value that corresponds to the input integer \(r \in \{0, \ldots, 511\}\). Specifically, if \(r = r_0 + 2r_1 + 4r_2 + \cdots + 256r_8\) with \(r_i \in \{0, 1\},\), then \(\mathsf{Bitkev}_9(r) = r_8 + 2r_7 + 4r_6 + \cdots + 256r_0\). The \(\mathsf{NTT}\) and \(\mathsf{NTT}^{-1}\) algorithms are defined in Algorithms 5 and 6. \(\mathsf{NTT}\) takes an array \(f \in \mathbb{Z}_q^{512}\) (representing an element of \(R_q\)) as input and outputs another array \(\hat{f} \in \mathbb{Z}_q^{512}\) (representing an element of the ring \(\prod_{j=0}^{512} \mathbb{Z}_q\)).

If the \(\mathsf{NTT}\) algorithm is invoked on a vector \(\mathbf{s} \in (\mathbb{Z}_q^{512})^k\) (representing an element of \(R_q^k\)) with the pseudocode statement

\[
\hat{\mathbf{s}} \leftarrow \mathsf{NTT}(\mathbf{s}), \tag{2}
\]

the result is a vector \(\hat{\mathbf{s}} \in (\mathbb{Z}_q^{512})^k\) such that \(\hat{\mathbf{s}}[i] = \mathsf{NTT}(\mathbf{s}[i])\) for all \(i \in \{0, 1, \ldots, k-1\}\). The vector \(\hat{\mathbf{s}}\) represents an element of \((\mathbb{Z}_q^{512})^k\). The computation of eq. 2 involves running the \(\mathsf{NTT}\) algorithm \(k\) times.

The PSPM algorithm in Algorithm 7 is a slight modification of the method of [37]. In Aigis-Sig<sup>+</sup>, PSPM is used to compute products \(ca\) where \(c \in B_\tau\) is a sparse ternary polynomial and \(a \in S_U\) is a small-coefficient polynomial. In particular, PSPM is used for the products \(cs_1\), \(cs_2\), \(ct_0\), and \(ct_1\). Concretely, \(c\) has exactly \(\tau\) nonzero coefficients in \(\{-1, 1\}\), and the coefficients of \(a\) satisfy \(a_i \in \{-U, -U+1, \ldots, U-1, U\}\) for all \(0 \le i < n\).

<!-- PDF page 20 -->

**Algorithm 5:** \(\mathsf{NTT}(f)\)

**Input:** Integer array \(f \in \mathbb{Z}_q^{512}\). \
**Output:** Integer array \(\hat{f} \in \mathbb{Z}_q^{512}\). \
1: \(\hat{f} := f\); \
2: \(r := 0\); \
3: **for** \(len := 256; len > 1; len := len/2\) **do** \
4: &emsp;**for** \(start := 0; start < 512; start := start + len\) **do** \
5: &emsp;&emsp;\(\mathrm{zeta} := \zeta^{\mathsf{BitRev}_9(r)} \bmod q\); \
6: &emsp;&emsp;\(r := r + 1\); \
7: &emsp;&emsp;**for** \(j := start; j < start + len; j ++\) **do** \
8: &emsp;&emsp;&emsp;\(t := \mathrm{zeta} \cdot \hat{f}[i + j + \mathrm{len}]\); \
9: &emsp;&emsp;&emsp;\(\hat{f}[i + j + \mathrm{len}] := \hat{f}[i + j] - t\); \
10: &emsp;&emsp;&emsp;\(\hat{f}[i + j] := \hat{f}[i + j] + t\); \
11: &emsp;&emsp;**end** \
12: &emsp;**end** \
13: **end** \
14: **return** \(\hat{f}\);

**Algorithm 6:** \(\mathsf{NTT}^{-1}(\hat{f})\)

**Input:** Integer array \(\hat{f} \in \mathbb{Z}_q^{512}\). \
**Output:** Integer array \(f \in \mathbb{Z}_q^{512}\). \
1: \(f := \hat{f}\); \
2: \(r := 511\); \
3: **for** \(len := 1; len \le 512; len := 2 \cdot len\) **do** \
4: &emsp;**for** \(start := 0; start < 512; start := start + len\) **do** \
5: &emsp;&emsp;\(\mathrm{zeta} := \zeta^{\mathsf{BitRev}_9(r)} \bmod q\); \
6: &emsp;&emsp;\(r := r - 1\); \
7: &emsp;&emsp;**for** \(j := start; j < start + len; j ++\) **do** \
8: &emsp;&emsp;&emsp;\(t := f[i + j]\); \
9: &emsp;&emsp;&emsp;\(f[i + j] := t + f[i + j + \mathrm{len}]\); \
10: &emsp;&emsp;&emsp;\(f[i + j + \mathrm{len}] := \mathrm{zeta} \cdot (t - f[i + j + \mathrm{len}])\); \
11: &emsp;&emsp;**end** \
12: &emsp;**end** \
13: **end** \
14: \(f := f \cdot 4163629 \bmod q\) ; &emsp; // \(4163629 \equiv 512^{-1} \bmod q\) \
15: **return** \(f\);

<!-- PDF page 21 -->

**Algorithm 7:** \(\mathsf{PSPM}(ca)\)

**Input:** Polynomial \(c \in B_\tau\), and polynomial \(a \in S_U\). \
**Output:** Polynomial \(u = c \cdot a \in R_q\). \
1: **for** \(i : 0 \to n - 1\) **do** \
2: &emsp;\(w[i] := 0\); \
3: &emsp;\(v[i] := U + a[i]\); \
4: &emsp;\(v[n + i] := U - a[i]\); \
5: &emsp;\(v[2n + i] := U + a[i]\); \
6: **end** \
7: **for** \(i : 0 \to n - 1\) **do** \
8: &emsp;**if** \(c[i] \ne 0\) **then** \
9: &emsp;&emsp;\(t := n - i + c[i](c[i] - 1)n/2\); \
10: &emsp;&emsp;**for** \(j : 0 \to n - 1\) **do** \
11: &emsp;&emsp;&emsp;\(w[j] := w[j] + v[t + j]\); \
12: &emsp;&emsp;**end** \
13: &emsp;**end** \
14: **end** \
15: **for** \(i : 0 \to n - 1\) **do** \
16: &emsp;\(u[i] := w[i] - \tau U \pmod{q}\) \
17: **end** \
18: **return** \(u\)

### 5.2 Initialization for XOF and CRH

In our default implementations, we use SHA-3 family as the hash functions and the extendable-output functions (XOFs). Given an input bit string \(N\) and an output length \(d\), and following the notation of \(\text{KECCAK}[c](N, d)\) in [32], we recall that SHA3-256 and SHA3-512 are specified as follows:

\[
\begin{aligned}
\text{SHA3-256}(M) &= \text{KECCAK}[512](M \Vert 01, 256)\ ; \\
\text{SHA3-512}(M) &= \text{KECCAK}[1024](M \Vert 01, 512)\ .
\end{aligned}
\]

Then, We define three extendable-output functions as follows, where XOF-128 and XOF-256 coincide with SHAKE128 and SHAKE256, respectively:

\[
\begin{aligned}
\mathsf{XOF\text{-}128}(M, d) &= \text{KECCAK}[256](M \Vert 1111, d) = \text{SHAKE128}(M, d); \\
\mathsf{XOF\text{-}256}(M, d) &= \text{KECCAK}[512](M \Vert 1111, d) = \text{SHAKE256}(M, d); \\
\mathsf{XOF\text{-}512}(M, d) &= \text{KECCAK}[1024](M \Vert 1111, d).
\end{aligned}
\]

The instantiating of \(\mathsf{XOF}_1\), \(\mathsf{XOF}_2\), \(\mathsf{CRH}\) , and \(\mathsf{H}\) is listed in Table 3.

XOFs can be used to absorb a sequence of arbitrary-length strings and squeeze a sequence of arbitrary-length strings. These functions perform buffering to handle any incomplete data blocks while absorbing or squeezing. For example, for \(\mathsf{XOF}_2\):

- \(ctx \leftarrow \mathsf{XOF}_2.\mathsf{Init}()\) \
  Initializes a hash function context.

<!-- PDF page 22 -->

**Table 3:** Instantiating of XOF and CRH

|  | \(\mathsf{XOF}_1(M, d)\) | \(\mathsf{XOF}_2(M, d)\) | \(\mathsf{CRH}(M)\) | \(\mathsf{H}(M)\) | \(\kappa_1\) | \(\kappa_2\) |
| --- | --- | --- | --- | --- | --- | --- |
| **PARAMS I** | \(\mathsf{XOF\text{-}128}(M, d)\) | \(\mathsf{XOF\text{-}256}(M, d)\) | \(\mathsf{XOF\text{-}256}(M, 48)\) | SHA3-256\((M)\) | 32 | 48 |
| **PARAMS II** | \(\mathsf{XOF\text{-}128}(M, d)\) | \(\mathsf{XOF\text{-}256}(M, d)\) | \(\mathsf{XOF\text{-}256}(M, 48)\) | SHA3-256\((M)\) | 32 | 48 |
| **PARAMS III** | \(\mathsf{XOF\text{-}128}(M, d)\) | \(\mathsf{XOF\text{-}512}(M, d)\) | \(\mathsf{XOF\text{-}512}(M, 96)\) | SHA3-512\((M)\) | 64 | 96 |

- \(ctx \leftarrow \mathsf{XOF}_2.\mathsf{Absorb}(ctx, str)\) \
  Injects data to be used in the absorbing phase of \(\mathsf{XOF}_2\) and updates context ctx.
- \((ctx, \mathrm{out}) \leftarrow \mathsf{XOF}_2.\mathsf{Squeeze}(ctx, r)\) \
  Extracts \(r\) output bytes produced during the squeezing phase of \(\mathsf{XOF}_2\) and updates context \(ctx\).

### 5.3 Encode and Decode

In Aigis-Sig\(^+\), we need to encode the polynomials (or integer arrays) into byte arrays and decode the byte arrays into polynomials (or integer arrays).

The Algorithms from 8 to 11 specify the conversion among bit arrays, byte arrays, and integers. Based on these algorithms, let \(\alpha \in \mathbb{Z}\) be the length of the byte string \(B\), we can define the folding functions:

- \(\mathsf{IntegerToBytes}(x, \alpha) = \mathsf{BitsToBytes}(\mathsf{IntegerToBits}(x, 8\alpha), 8\alpha)\);
- \(\mathsf{BytesToInteger} = \mathsf{BitsToInteger}(\mathsf{BytesToBits}(B, \alpha), 8\alpha)\).

Then, we define the encode function Encode to encode polynomials into byte arrays, and the decode function Decode as the inverse of the Encode. The descriptions of Encode and Decode are presented in the Algorithm 12 and Algorithm 13.

Additionally, we need the function HintPack and its inverse HintUnpack. The polynomials in \(\mathbf{B}_{64,15,\omega}\) can be transformed into byte strings by function HintPack. The length of the result byte string is depended on its inputs. The variable-length output of HintPack leads to non-fixed signature lengths. The functions HintPack and HintUnpack are described in the Algorithm 14 and 15.

Algorithms 16 to 21 present the packing/unpacking functions of public keys, secret keys, and signatures, respectively.

**Algorithm 8:** \(\mathsf{BitsToBytes}(y, \alpha)\)

**Input:** Bit string \(y\) of length \(\alpha\). \
**Output:** Byte string \(z\) of length \(\lceil \alpha/8 \rceil\). \
1: \(z \in \mathcal{B}^{\lceil \alpha/8 \rceil} := 0^{\lceil \alpha/8 \rceil}\); \
2: **for** \(i : 0 \to \alpha - 1\) **do** \
3: &emsp;\(z\,[\lfloor i/8 \rfloor] := z\,[\lfloor i/8 \rfloor] + y[i] \cdot 2^{i \bmod 8}\); \
4: **end** \
5: **return** \(z\);

<!-- PDF page 23 -->

**Algorithm 9:** \(\mathsf{BytesToBits}(z, \alpha)\)

**Input:** Byte string \(z\) of length \(\alpha\). \
**Output:** Bit string \(y\) of length \(8\alpha\). \
1: **for** \(i : 0 \to \alpha - 1\) **do** \
2: &emsp;**for** \(j : 0 \to 7\) **do** \
3: &emsp;&emsp;\(y[8i + j] := z[i] \bmod 2\); \
4: &emsp;&emsp;\(z[i] := \lfloor z[i]/2 \rfloor\); \
5: &emsp;**end** \
6: **end** \
7: **return** \(y\);

**Algorithm 10:** \(\mathsf{BitsToInteger}(y, \alpha)\)

**Input:** Positive integer \(\alpha\) and bit string \(y\) of length \(\alpha\). \
**Output:** Nonnegative integer \(x\). \
1: \(x := 0\); \
2: **for** \(i : 1 \to \alpha\) **do** \
3: &emsp;\(x := 2x + y[\alpha - i]\); \
4: **end** \
5: **return** \(x\);

**Algorithm 11:** \(\mathsf{IntegerToBits}(x, \alpha)\)

**Input:** Nonnegative integer \(x\) and positive integer \(\alpha\). \
**Output:** Bit string \(y\) of length \(\alpha\). \
1: **for** \(i : 0 \to \alpha - 1\) **do** \
2: &emsp;\(y[i] := x \bmod 2\); \
3: &emsp;\(x := \lfloor x/2 \rfloor\); \
4: **end** \
5: **return** \(y\);

**Algorithm 12:** \(\mathsf{Encode}_r(f, u, t)\)

**Input :** Integer array \(f \in \mathbb{Z}_q^t\) and non-negative integer \(u \in \mathbb{Z}\). \
**Output:** Byte string of length \(\lceil rt/8 \rceil\). \
1: **for** \(i : 0 \to t\) **do** \
2: &emsp;**if** \(u \ne 0\) **then** \
3: &emsp;&emsp;\(f[i] := u - f[i]\); \
4: &emsp;**end** \
5: &emsp;\(b := b \Vert \mathsf{IntegerToBits}(f[i], r)\); \
6: **end** \
7: **return** \(\mathsf{BitsToBytes}(b)\);

<!-- PDF page 24 -->

**Algorithm 13:** \(\mathsf{Decode}_r(B, u, t)\)

**Input :** Byte string \(B\), non-negative integer \(u \in \mathbb{Z}\), and non-negative integer \(t \in \mathbb{Z}\). \
**Output:** Integer array \(f \in \mathbb{Z}_q^t\). \
1: \(b := \mathsf{BytesToBits}(B, \lceil rt/8 \rceil)\); \
2: **for** \(i : 0 \to t\) **do** \
3: &emsp;\(f[i] := \mathsf{BitsToInteger}(b[ir : ir + r], r)\); \
4: &emsp;**if** \(u \ne 0\) **then** \
5: &emsp;&emsp;\(f[i] := u - f[i]\); \
6: &emsp;**end** \
7: **end** \
8: **return** \(f\);

**Algorithm 14:** \(\mathsf{HintPack}(\mathbf{h})\)

**Input :** Polynomial vector \(\mathbf{h} \in \mathbf{B}_{64,15,\omega}\) \
**Output:** Byte array \(b\) and its length \(len\). \
1: \(max := 0\); \
2: \(index := 0\); \
3: \(u := n/64\); \
4: \(y \in \mathbb{Z}_{64}^{\omega} := (0, \ldots, 0)\); \
5: \(t \in \mathbb{Z}_{16}^{ku} := (0, \ldots, 0)\); \
6: **for** \(i : 0 \to k - 1\) **do** \
7: &emsp;**for** \(j : 0 \to u - 1\) **do** \
8: &emsp;&emsp;\(m := index\); \
9: &emsp;&emsp;**for** \(r : 0 \to 63\) **do** \
10: &emsp;&emsp;&emsp;**if** \(\mathbf{h}[i][64j + r] = 1\) **then** \
11: &emsp;&emsp;&emsp;&emsp;\(y[index] := r\); \
12: &emsp;&emsp;&emsp;&emsp;\(index := index + 1\); \
13: &emsp;&emsp;&emsp;**end** \
14: &emsp;&emsp;**end** \
15: &emsp;&emsp;\(t[iu + j] = index - m\); \
16: &emsp;&emsp;**if** \(t[iu + j] \ne 0\) **then** \
17: &emsp;&emsp;&emsp;\(max := iu + j + 1\); \
18: &emsp;&emsp;**end** \
19: &emsp;**end** \
20: **end** \
21: \(b[0] := \mathsf{IntegerToBytes}(max, 1)\); \
22: \(b := b \Vert \mathsf{Encode}_4(t, 0, max)\); \
23: \(b := b \Vert \mathsf{Encode}_6(y, 0, index)\); \
24: \(len := \lceil max/2 \rceil + \lceil 6index/8 \rceil + 1\); \
25: **return** \((b, len)\);

<!-- PDF page 25 -->

**Algorithm 15:** \(\mathsf{HintUnpack}(b)\)

**Input :** Byte array \(b\). \
**Output:** Polynomial vector \(\mathbf{h} \in \mathbf{B}_{64,15,\omega}\) \
1: \(index := 0\); \
2: \(u := n/64\); \
3: **for** \(i : 0 \to k - 1\) **do** \
4: &emsp;**for** \(j : 0 \to n - 1\) **do** \
5: &emsp;&emsp;\(\mathbf{h}[i][j] = 0\); \
6: &emsp;**end** \
7: **end** \
8: \(max := \mathsf{BytesToInteger}(b[0], 1)\); \
9: \(t := \mathsf{Decode}_4(b[1 : max + 1], 0, max)\); \
10: **for** \(i : 0 \to max - 1\) **do** \
11: &emsp;\(index := index + t[i]\); \
12: **end** \
13: \(y := \mathsf{Decode}_6(b[max + 2 : max + 2 + index], 0, index)\); \
14: \(r := 0\); \
15: **for** \(z : 0 \to max - 1\) **do** \
16: &emsp;\(i = z/u\); \
17: &emsp;\(j = z \bmod u\); \
18: &emsp;**for** \(m : 0 \to t[z] - 1\) **do** \
19: &emsp;&emsp;\(\mathbf{h}[i][64j + y[r]] = 1\); \
20: &emsp;&emsp;\(r := r + 1\); \
21: &emsp;**end** \
22: **end** \
23: **return** \(\mathbf{h}\);

**Algorithm 16:** \(\mathsf{pkPack}(\rho, \mathbf{t}_1)\)

**Input :** Byte string \(\rho \in \mathcal{B}^{\kappa_1}\) and polynomial vector \(\mathbf{t}_1 \in R_q^k\). \
**Output:** Public key \(pk \in \mathcal{B}^{\kappa_1 + kn(22-d)/8}\). \
1: **for** \(i : 0 \to k - 1\) **do** \
2: &emsp;\(pk := \rho \Vert \mathsf{Encode}_{22-d}(\mathbf{t}_1[i], 0, n)\); \
3: **end** \
4: **return** \(pk\);

<!-- PDF page 26 -->

**Algorithm 17:** \(\mathsf{pkUnpack}(pk)\)

**Input :** Public key \(pk \in \mathcal{B}^{\kappa_1 + kn(22-d)/8}\). \
**Output:** Byte string \(\rho \in \mathcal{B}^{\kappa_1}\) and polynomial vector \(\mathbf{t}_1 \in R_q^k\). \
1: \(\rho := pk[0 : \kappa_1]\); \
2: \(z := \kappa_1\); \
3: **for** \(i : 0 \to k - 1\) **do** \
4: &emsp;\(\mathbf{t}_1[i] := \mathsf{Decode}_{22-d}(pk[z : z + n(22 - d)/8], 0, n)\); \
5: &emsp;\(z := z + n(22 - d)/8\); \
6: **end** \
7: **return** \((\rho, \mathbf{t}_1)\);

**Algorithm 18:** \(\mathsf{skPack}(\rho, K, tr, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_0)\)

**Input :** Byte string \(\rho \in \mathcal{B}^{\kappa_1}, K \in \mathcal{B}^{\kappa_1}, tr \in \mathcal{B}^{\kappa_2}\) and polynomial vector \(\mathbf{s}_1 \in R_q^{\ell}, \mathbf{s}_2 \in R_q^k, \mathbf{t}_0 \in R_q^k\). \
**Output:** Secret key \(sk \in \mathcal{B}^{\kappa_1 + \kappa_1 + \kappa_2 + (2n\ell + kn \cdot bitlen(2\eta_2) + knd)/8}\). \
1: \(sk := \rho \Vert K \Vert tr\); \
2: **for** \(i : 0 \to \ell - 1\) **do** \
3: &emsp;\(sk := sk \Vert \mathsf{Encode}_2(\mathbf{s}_1[i], \eta_1, n)\); \
4: **end** \
5: **for** \(i : 0 \to k - 1\) **do** \
6: &emsp;\(sk := sk \Vert \mathsf{Encode}_{\mathsf{bitlen}(2\eta_2)}(\mathbf{s}_2[i], \eta_2, n)\); \
7: **end** \
8: **for** \(i : 0 \to k - 1\) **do** \
9: &emsp;\(sk := sk \Vert \mathsf{Encode}_d(\mathbf{t}_0[i], 2^{d-1}, n)\); \
10: **end** \
11: **return** \(sk\);

<!-- PDF page 27 -->

**Algorithm 19:** \(\mathsf{skUnpack}(sk)\)

**Input :** Secret key \(sk \in \mathcal{B}^{\kappa_1 + \kappa_1 + \kappa_2 + (2n\ell + kn \cdot bitlen(2\eta_2) + knd)/8}\). \
**Output:** Byte string \(\rho \in \mathcal{B}^{\kappa_1}, K \in \mathcal{B}^{\kappa_1}, tr \in \mathcal{B}^{\kappa_2}\) and polynomial vector \(\mathbf{s}_1 \in R_q^{\ell}, \mathbf{s}_2 \in R_q^k, \mathbf{t}_0 \in R_q^k\). \
1: \(\rho := sk[0 : \kappa_1]\); \
2: \(K := sk[\kappa_1 : 2\kappa_1]\); \
3: \(tr := sk[2\kappa_1 : 2\kappa_1 + \kappa_2]\); \
4: \(z := 2\kappa_1 + \kappa_2\); \
5: **for** \(i : 0 \to \ell - 1\) **do** \
6: &emsp;\(\mathbf{s}_1[i] := \mathsf{Decode}_2(sk[z : z + n/4], \eta_1, n)\); \
7: &emsp;\(z := z + n/4\); \
8: **end** \
9: **for** \(i : 0 \to k - 1\) **do** \
10: &emsp;\(\mathbf{s}_2[i] := \mathsf{Decode}_{\mathsf{bitlen}(2\eta_2)}(sk[z : z + n \cdot \mathsf{bitlen}(2\eta_2)/8], \eta_2, n)\); \
11: &emsp;\(z := z + n \cdot \mathsf{bitlen}(2\eta_2)/8\); \
12: **end** \
13: **for** \(i : 0 \to k - 1\) **do** \
14: &emsp;\(\mathbf{t}_0[i] := \mathsf{Decode}_d(sk[z : z + nd/8], 2^{d-1}, n)\); \
15: &emsp;\(z := z + nd/8\); \
16: **end** \
17: **return** \((\rho, K, tr, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_0)\);

**Algorithm 20:** \(\mathsf{sigPack}(\mathbf{z}, \tilde{c}, \mathbf{h})\)

**Input :** Polynomial \(\mathbf{z} \in R_q^{\ell}\), byte string \(\tilde{c} \in \mathcal{B}^{\kappa_1}\), polynomial \(\mathbf{h} \in \mathbf{B}_{64,15,\omega}\). \
**Output:** Signature \(\sigma \in \mathcal{B}^{n\ell \cdot \mathsf{bitlen}(2\gamma_1)/8 + \kappa_1 + hlen}\), and integer \(siglen\). \
1: **for** \(i : 0 \to \ell - 1\) **do** \
2: &emsp;\(\sigma := \sigma \Vert \mathsf{Encode}_{\mathsf{bitlen}(2\gamma_1)}(\mathbf{z}[i], \gamma_1, n)\); \
3: **end** \
4: \(\sigma := \sigma \Vert \tilde{c}\); \
5: \((b, hlen) := \mathsf{HintPack}(\mathbf{h})\); \
6: \(\sigma := \sigma \Vert b\); \
7: \(siglen := n\ell \cdot \mathsf{bitlen}(2\gamma_1)/8 + \kappa_1 + hlen\); \
8: **return** \(\sigma\);

<!-- PDF page 28 -->

**Algorithm 21:** \(\mathsf{sigUnpack}(\sigma)\)

**Input :** Signature \(\sigma \in \mathcal{B}^{n\ell \cdot \mathsf{bitlen}(2\gamma_1)/8 + \kappa_1 + hlen}\). \
**Output:** Polynomial \(\mathbf{z} \in R_q^{\ell}\), byte string \(\tilde{c} \in \mathcal{B}^{\kappa_1}\), polynomial \(\mathbf{h} \in \mathbf{B}_{64,15,\omega}\). \
1: \(r := 0\); \
2: **for** \(i : 0 \to \ell - 1\) **do** \
3: &emsp;\(\mathbf{z}[i] := \mathsf{Decode}_{\mathsf{bitlen}(2\gamma_1)}(\sigma[r : r + n \log 2\gamma_1/8], \gamma_1, n)\); \
4: &emsp;\(r := r + n \log 2\gamma_1/8\); \
5: **end** \
6: \(\tilde{c} := \sigma[r : r + \kappa_1]\); \
7: \(r := r + \kappa_1\); \
8: \(\mathbf{h} := \mathsf{HintUnpack}(\sigma[r : r + hlen])\); \
9: **return** \((\mathbf{z}, \tilde{c}, \mathbf{h})\);

### 5.4 Sampling Algorithms

**Uniformly sample polynomials in \(\boldsymbol{R_q}\).** We will use the function Parse in Algorithm 22 to do deterministic sample uniform elements in \(R_q\). Since the NTT transformation maps uniformly distributed elements in \(R_q\) to uniformly distributed vector in \(\mathbb{Z}_q^n\), we can assume that the output of Parse is the result of the NTT transformation of a random element. The function ExpandA in Algorithm 23 uses Parse to generate the polynomial matrix \(\mathbf{A}\).

**Algorithm 22:** \(\mathsf{Parse}(\tilde{\rho})\)

**Input :** Byte string \(\tilde{\rho} \in \mathcal{B}^{\kappa_1+1}\) \
**Output:** Polynomial \(\hat{a} \in R_q\) \
1: \(j := 0\); \
2: \(ctx := \mathsf{XOF}_1.\mathsf{Init}()\); \
3: \(ctx := \mathsf{XOF}_1.\mathsf{Absorb}(ctx, \tilde{\rho})\); \
4: **while** \(j < n\) **do** \
5: &emsp;\((ctx, z) := \mathsf{XOF}_1.\mathsf{Squeeze}(ctx, 11)\); \
6: &emsp;\(t := \mathsf{Decode}_{22}(z, 0, 4)\); \
7: &emsp;**for** \(i : 0 \to 3\) **do** \
8: &emsp;&emsp;**if** \(t[i] < q\) **and** \(j < n\) **then** \
9: &emsp;&emsp;&emsp;\(\hat{a}[j] := t[i]\); \
10: &emsp;&emsp;&emsp;\(j := j + 1\); \
11: &emsp;&emsp;**end** \
12: &emsp;**end** \
13: **end** \
14: **return** \(\hat{a}\);

<!-- PDF page 29 -->

**Algorithm 23** \(\mathsf{ExpandA}(\rho)\)

**Input:** Byte string \(\rho \in \mathcal{B}^{\kappa_1}\) \
**Output:** Polynomial \(\mathbf{A} \in R_q^{k \times l}\) \
1 **for** \(i : 0 \to k - 1\) **do** \
2 &emsp;**for** \(j : 0 \to \ell - 1\) **do** \
3 &emsp;&emsp;\(b := \mathsf{IntegerToBits}(i, 4) \Vert \mathsf{IntegerToBits}(j, 4)\); \
4 &emsp;&emsp;\(\hat{\mathbf{A}}[i, j] := \mathsf{Parse}(\rho \Vert \mathsf{BitsToBytes}(b, 8))\); \
5 &emsp;**end** \
6 **end** \
7 **return** \(\mathbf{A}\);

**Sample from \(B_h\).** Let \(B_h\) denotes the set consists of elements in \(R\) which contains \(h\) coefficients of \(-1, 1\) and others 0. Obviously, we have \(\lvert B_h \rvert = 2^h \cdot \binom{n}{h}\). In Aigis-Sig<sup>+</sup>, a deterministic function can be sampled from \(B_h\) for several different \(h\), where \(n = 512\). The SampleInBall is described in algorithm 24, which uses Fisher-Yates Shuffle algorithm [21] to map uniform byte strings to the elements in \(B_h\).

**Algorithm 24** \(\mathsf{SampleInBall}(\tilde{c})\)

**Input:** Byte string \(\tilde{c} \in \mathcal{B}^{\kappa_1}\). \
**Output:** Polynomial \(c \in B_h\). \
1 \(k := 0\); \
2 **for** \(i : 0 \to n - 1\) **do** \
3 &emsp;\(c[i] := 0\); \
4 **end** \
5 \(ctx := \mathsf{XOF}_2.\mathsf{Init}()\); \
6 \(ctx := \mathsf{XOF}_2.\mathsf{Absorb}(ctx, \tilde{c})\); \
7 \((ctx, b) := \mathsf{XOF}_1.\mathsf{Squeeze}(ctx, \lceil h/8 \rceil)\); \
8 \(s := \mathsf{BytesToBits}(b, \lceil h/8 \rceil)\); \
9 \(i := n - h\); \
10 **while** \((i < n)\) **do** \
11 &emsp;\((ctx, b) := \mathsf{XOF}_1.\mathsf{Squeeze}(ctx, 9)\); \
12 &emsp;\(t := \mathsf{Decode}_9(b, 0, 8)\); \
13 &emsp;**for** \(j : 0 \to 8\) **do** \
14 &emsp;&emsp;\(d := t[j]\) ; \
15 &emsp;&emsp;**if** \(d \le i\) **and** \(i < n\) **then** \
16 &emsp;&emsp;&emsp;\(c[i] := c[d]\); \
17 &emsp;&emsp;&emsp;\(c[d] := (-1)^{s[i+h-n]}\); \
18 &emsp;&emsp;&emsp;\(i := i + 1\); \
19 &emsp;&emsp;**end** \
20 &emsp;**end** \
21 **end** \
22 **return** \(c\);

<!-- PDF page 30 -->

**Randomly sample from \(S_\eta\) and \(\bar{S}_\eta\).** For any positive integer \(\eta\), we define the set \(S_\eta\) (resp., \(\bar{S}_\eta\)) consists of polynomials in \(R_q\) whose every coefficient belongs to \(\{-\eta, -\eta + 1, \ldots, \eta\}\) (resp., \(\{-\eta + 1, -\eta, \ldots, \eta\}\)). In Aigis-Sig<sup>+</sup>, we use the function ExpandMask in Algorithm 25 to sample a vector \(\mathbf{y} \in R_q^{\ell}\), which guarantees that every coefficients of \(\mathbf{y}\) is uniformly sampled from \(\bar{S}_{\gamma_1} = \{-\gamma_1 + 1, \ldots, \gamma_1\}\) as the input is uniformly random.

**Algorithm 25** \(\mathsf{ExpandMask}(K, \mu, N)\)

**Input:** Byte string \(K \in \mathcal{B}^{\kappa_1}\), \(\mu \in \mathcal{B}^{\kappa_2}\), and integer \(N\). \
**Output:** Polynomial \(\mathbf{y} \in \bar{\mathbf{S}}_{\boldsymbol{\gamma_1}}^{\ell}\) \
1 **for** \(i : 0 \to \ell - 1\) **do** \
2 &emsp;\(b := \mathsf{XOF}_2(K \Vert \mu \Vert \mathsf{IntegerToBytes}(N + i, 2), n \log 2\gamma_1)\); \
3 &emsp;\(\mathbf{y}[i] := \mathsf{Decode}_{\mathsf{bitlen}(2\gamma_1)}(b, \gamma_1, n)\); \
4 **end** \
5 **return** \(\mathbf{y}\);

Similarly, for any positive integer \(\eta \in \mathbb{Z}\), we can sample uniformly random elements from the set \(S_\eta = \{-\eta, \ldots, \eta\}\) defined by integer \(\eta\) by using rejected sampling. Algorithms 26–28 present the sampling functions to generate secret keys.

**Algorithm 26** \(\mathsf{RejEta5}(\rho)\)

**Input:** A seed \(\rho \in \mathcal{B}^{\kappa_1+1}\). \
**Output:** A polynomial \(a \in R\). \
1 \(j := 0\); \
2 \(ctx := \mathsf{XOF}_2.\mathsf{Init}()\); \
3 \(ctx := \mathsf{XOF}_2.\mathsf{Absorb}(ctx, \rho)\); \
4 **while** \(j < n\) **do** \
5 &emsp;\((ctx, b) := \mathsf{XOF}_2.\mathsf{Squeeze}(ctx, 1)\); \
6 &emsp;\(z = \mathsf{BytesToInteger}(\mathsf{b}, 1)\); \
7 &emsp;\(z_0 := z \bmod 16\); \
8 &emsp;\(z_1 := \lfloor z/16 \rfloor\); \
9 &emsp;**if** \(z_0 < 11\) **then** \
10 &emsp;&emsp;\(a[j] := 5 - z_0\); \
11 &emsp;&emsp;\(j := j + 1\); \
12 &emsp;**end** \
13 &emsp;**if** \(z_1 < 11\) ***and*** \(j < n\) **then** \
14 &emsp;&emsp;\(a[j] := 5 - z_1\); \
15 &emsp;&emsp;\(j := j + 1\); \
16 &emsp;**end** \
17 **end** \
18 **return** \(a\);

<!-- PDF page 31 -->

**Algorithm 27** \(\mathsf{RejEta1}(\rho)\)

**Input:** A seed \(\rho \in \mathcal{B}^{\kappa_1+1}\). \
**Output:** A polynomial \(a \in R\). \
1 \(j := 0\); \
2 \(ctx := \mathsf{XOF}_2.\mathsf{Init}()\); \
3 \(ctx := \mathsf{XOF}_2.\mathsf{Absorb}(ctx, \rho)\); \
4 **while** \(j < n\) **do** \
5 &emsp;\((ctx, b) := \mathsf{XOF}_2.\mathsf{Squeeze}(ctx, 1)\); \
6 &emsp;\(z = \mathsf{BytesToInteger}(\mathsf{b}, 1)\); \
7 &emsp;\(z_0 := z \bmod 4\); \
8 &emsp;\(z_1 := \lfloor z/4 \rfloor \bmod 4\); \
9 &emsp;\(z_2 := \lfloor z/16 \rfloor \bmod 4\); \
10 &emsp;\(z_3 := \lfloor z/64 \rfloor\); \
11 &emsp;**for** \(i : 0 \to 3\) **do** \
12 &emsp;&emsp;**if** \(z_i \ne 3\) ***and*** \(j < n\) **then** \
13 &emsp;&emsp;&emsp;\(a[j] := 1 - z_i\); \
14 &emsp;&emsp;&emsp;\(j := j + 1\); \
15 &emsp;&emsp;**end** \
16 &emsp;**end** \
17 **end** \
18 **return** \(a\);

**Algorithm 28** \(\mathsf{ExpandS}(\rho)\)

**Input:** Byte string \(\rho \in \mathcal{B}^{\kappa_1}\). \
**Output:** Polynomials vectors \(\mathbf{s}_1 \in R_q^l, \mathbf{s}_2 \in R_q^k\). \
1 **for** \(r : 0 \to \ell - 1\) **do** \
2 &emsp;\(\mathbf{s}_1[r] := \mathsf{RejEta1}(\rho \Vert \mathsf{IntegerToBytes}(r, 1))\); \
3 **end** \
4 **if** \(\eta_2 = 1\) **then** \
5 &emsp;**for** \(r : 0 \to k - 1\) **do** \
6 &emsp;&emsp;\(\mathbf{s}_2[r] := \mathsf{RejEta1}(\rho \Vert \mathsf{IntegerToBytes}(r + \ell, 1))\); \
7 &emsp;**end** \
8 **end** \
9 **else if** \(\eta_2 = 5\) **then** \
10 &emsp;**for** \(r : 0 \to k - 1\) **do** \
11 &emsp;&emsp;\(\mathbf{s}_2[r] := \mathsf{RejEta5}(\rho \Vert \mathsf{IntegerToBytes}(r + \ell, 1))\); \
12 &emsp;**end** \
13 **end** \
14 **return** \((\mathbf{s}_1, \mathbf{s}_2)\);

### 5.5 The Aigis-Sig<sup>+</sup> Scheme

Now, we are ready to give the pseudocode of the key generation, signing and verification algorithms of Aigis-Sig<sup>+</sup>.

<!-- PDF page 32 -->

**Algorithm 29** \(\mathsf{Aigis\text{-}Sig}^{+}.\mathsf{KeyGen}()\)

**Output:** Public key \(pk \in \mathcal{B}^{\kappa_1+kn(22-d)/8}\) \
**Output:** Secret key \(sk \in \mathcal{B}^{2\kappa_1+\kappa_2+(2n\ell+kn \cdot bitlen(2\eta_2)+knd)/8}\) \
1 \(\xi \xleftarrow{\$} \mathcal{B}^{\kappa_1}\); \
2 \((rnd, \rho, K) \in \mathcal{B}^{\kappa_1} \times \mathcal{B}^{\kappa_1} \times \mathcal{B}^{\kappa_1} := \mathsf{XOF}_2(\xi, 3\kappa_1)\); \
3 \((\mathbf{s}_1, \mathbf{s}_2) \in R_q^{\ell} \times R_q^{k} := \mathsf{ExpandS}(rnd)\); \
4 \(\hat{\mathbf{A}} \in R_q^{k \times \ell} := \mathsf{ExpandA}(\rho)\); \
5 \(\hat{\mathbf{s}}_1 := \mathsf{NTT}(\mathbf{s}_1)\); \
6 \(\mathbf{t} := \mathsf{NTT}^{-1}(\hat{\mathbf{A}} \circ \hat{\mathbf{s}}_1) + \mathbf{s}_2\); &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;/\* \(\mathbf{t} := \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\) \*/ \
7 \((\mathbf{t}_1, \mathbf{t}_0) := \mathsf{Power2Round}_q(\mathbf{t}, d)\); \
8 \(pk := \mathsf{pkPack}(\rho, \mathbf{t}_1)\); \
9 \(tr \in \mathcal{B}^{\kappa_2} := \mathsf{CRH}(pk)\); \
10 \(sk := \mathsf{skPack}(\rho, K, tr, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_0)\); \
11 **return** \((pk, sk)\);

<!-- PDF page 33 -->

**Algorithm 30** \(\mathsf{Aigis\text{-}Sig}^{+}.\mathsf{Sign}(sk, M)\)

**Input:** Secret key \(sk \in \mathcal{B}^{2\kappa_1+\kappa_2+(2n\ell+kn \cdot bitlen(2\eta_2)+knd)/8}\) and Message \(M \in \mathcal{B}^{*}\). \
**Output:** Signature \(\sigma \in \mathcal{B}^{n\ell \cdot \mathsf{bitlen}(2\gamma_1)/8+\kappa_1+hlen}\) and its length \(siglen \in \mathbb{Z}\). \
1 \((\rho, K, tr, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_0) := \mathsf{skUnpack}(sk)\); \
2 \(\hat{\mathbf{A}} \in R_q^{k \times \ell} := \mathsf{ExpandA}(\rho)\); \
3 \(\mu \in \mathcal{B}^{\kappa_2} := \mathsf{CRH}(tr \Vert M)\); \
4 \(N := 0\); \
5 \((\mathbf{z}, \mathbf{h}) := \perp\); \
6 **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;/\* \(\mathtt{do}\) RejSampling \*/ \
7 &emsp;\(\mathbf{y} \in \bar{S}_{\gamma_1}^{\ell} := \mathsf{ExpandMask}(K, \mu, N)\); \
8 &emsp;\(N := N + \ell\); \
9 &emsp;\(\mathbf{w} := \mathsf{NTT}^{-1}(\hat{\mathbf{A}} \circ \mathsf{NTT}(\mathbf{y}))\); &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;/\* \(\mathbf{w} := \mathbf{A}\mathbf{y}\) \*/ \
10 &emsp;\((\mathbf{w}_1, \mathbf{w}_0) := \mathsf{Decompose}_q(\mathbf{w}, 2\gamma_2)\); \
11 &emsp;\(\tilde{c} := \mathsf{H}(\mu, \mathbf{w}_1)\); \
12 &emsp;\(c \in B_\tau := \mathsf{SampleInBall}(\tilde{c})\); \
13 &emsp;\(\mathbf{z} := \mathbf{y} + c\mathbf{s}_1\); \
14 &emsp;\(\mathbf{r}_0 := \mathbf{w}_0 - c\mathbf{s}_2\); \
15 &emsp;**if** \(\mathbf{z} \notin \bar{S}_{\gamma_1-\beta_1}^{\ell}\) **or** \(\mathbf{r}_0 \notin \bar{S}_{\gamma_2-\beta_2-\eta_1}^{k}\) **then** \
16 &emsp;&emsp;\((\mathbf{z}, \mathbf{h}) := \perp\); \
17 &emsp;**else** \
18 &emsp;&emsp;\(\mathbf{v} := \mathbf{r}_0 + c\mathbf{t}_0\); \
19 &emsp;&emsp;\(\mathbf{h} := \mathsf{MakeHint}_q(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\); \
20 &emsp;&emsp;**if** \(\mathbf{v} \notin \bar{S}_{\gamma_3}^{k}\) **or** \(\mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) **then** \
21 &emsp;&emsp;&emsp;\((\mathbf{z}, \mathbf{h}) := \perp\); \
22 &emsp;&emsp;**end** \
23 &emsp;**end** \
24 **end** \
25 \((\sigma, siglen) := \mathsf{sigPack}(\mathbf{z}, \tilde{c}, \mathbf{h})\); \
26 **return** \((\sigma, siglen)\);

<!-- PDF page 34 -->

**Algorithm 31** \(\mathsf{Aigis\text{-}Sig}^{+}.\mathsf{Verify}(pk, M, \sigma)\)

**Input:** Public key \(pk \in \mathcal{B}^{\kappa_1+kn(22-d)/8}\) and Message \(M \in \mathcal{B}^{*}\). \
**Input:** Signature \(\sigma \in \mathcal{B}^{n\ell \cdot \mathsf{bitlen}(2\gamma_1)/8+\kappa_1+hlen}\). \
**Output:** \(b \in \{0, 1\}\) \
1 \((\rho, \mathbf{t}_1) := \mathsf{pkUnpack}(pk)\); \
2 \((\mathbf{z}, \tilde{c}, \mathbf{h}) := \mathsf{sigUnpack}(\sigma)\); \
3 \(c \in B_\tau := \mathsf{SampleInBall}(\tilde{c})\); \
4 \(\hat{\mathbf{A}} \in R_q^{k \times \ell} := \mathsf{ExpandA}(\rho)\); \
5 \(\mu \in \mathcal{B}^{\kappa_2} := \mathsf{CRH}(\mathsf{CRH}(pk) \Vert M)\); \
6 \(\mathbf{u} := \mathsf{NTT}^{-1}(\hat{\mathbf{A}} \circ \mathsf{NTT}(\mathbf{z})) - c\mathbf{t}_1 \cdot 2^d\); &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;/\* \(\mathbf{u} := \mathbf{A}\mathbf{z} - c\mathbf{t}_1 2^d\) \*/ \
7 \(\mathbf{w}_1' := \mathsf{UseHints}_q(\mathbf{h}, \mathbf{u}, 2\gamma_2)\); \
8 \(\tilde{c}' := \mathsf{H}(\mu, \mathbf{w}_1')\); \
9 **if** \(\mathbf{z} \in \bar{S}_{\gamma_1-\beta_1}^{\ell}\) **and** \(\tilde{c} = \tilde{c}'\) **and** \(\mathbf{u} - \mathbf{w}_1' \cdot 2\gamma_2 \in \bar{S}_{\gamma_3}^{k}\) **and** \(\mathbf{h} \in \mathbf{B}_{r,\tau,\omega}\) **then** \
10 &emsp;\(b := 1\); &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;`/* The Signature is Valid */` \
11 **else** \
12 &emsp;\(b := 0\); &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;`/* The Signature is Invalid */` \
13 **end** \
14 **return** \(b\);

## 6 Performance and Comparison

We evaluate the performance of Aigis-Sig<sup>+</sup> and compare it with Dilithium on the following two platforms:

**x86** AMD Ryzen 9 7950X3D processor based on the Zen 4 microarchitecture. The CPU frequency was fixed at 4.20 GHz, with Core Performance Boost and Simultaneous Multithreading (SMT) disabled. The RAM is 64 GiB. All benchmarks were executed in a single-threaded configuration. The software environment consisted of Ubuntu 26.04 LTS and GCC 15.2.0. The implementations were compiled using the flags: `-O3 -fomit-frame-pointer -march=native`.

**ARM** HUAWEI Kirin 9000C Processor based on the AArch64 architecture. The CPU frequency was fixed at 2.487 GHz. The RAM is 8 GiB. The software environment consisted of Kylin Linux Desktop V10 SP1 and GCC 9.3.0. The implementations were compiled using the flags: `-O3 -fomit-frame-pointer -march=native`.

Section 6.1 reports the x86 results, while Section 6.2 reports the ARM results. The performance is measured in CPU cycles and reported as the average over 30,000 runs of each function, except that the median signing time is also reported because signing uses rejection sampling. The performance of Dilithium is profiled using the NIST round-3 submission package.

### 6.1 Performance on x86

Table 4 compares Aigis-Sig<sup>+</sup> and Dilithium under both REF and AVX2 implementations. In the REF setting, Aigis-Sig<sup>+</sup> substantially reduces the CPU cycles for

<!-- PDF page 35 -->

**Table 4:** The Performance of Aigis-Sig<sup>+</sup> (CPU cycles)

| Scheme | Parameter Set | REF / KeyGen (average) | REF / Sign (median) | REF / Sign (average) | REF / Verify (average) | AVX2 / KeyGen (average) | AVX2 / Sign (median) | AVX2 / Sign (average) | AVX2 / Verify (average) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Aigis-Sig<sup>+</sup> | **PARAMS I** | 190,197 | 700,098 | 890,700 | 172,117 | 44,824 | 169,344 | 216,463 | 45,660 |
| Aigis-Sig<sup>+</sup> | **PARAMS II** | 477,200 | 1,339,842 | 1,691,626 | 468,837 | 102,497 | 269,304 | 333,016 | 117,584 |
| Aigis-Sig<sup>+</sup> | **PARAMS III** | 1,343,786 | 3,689,133 | 4,949,919 | 1,367,985 | 315,544 | 880,488 | 1,139,947 | 400,649 |
| Dilithium | Dilithium2 | 262,797 | 951,341 | 1,252,005 | 289,759 | 70,599 | 159,305 | 195,695 | 76,773 |
| Dilithium | Dilithium3 | 476,055 | 1,530,647 | 1,918,884 | 453,735 | 121,478 | 264,683 | 323,294 | 119,440 |
| Dilithium | Dilithium5 | 724,275 | 2,046,575 | 2,496,284 | 754,167 | 189,212 | 334,319 | 383,928 | 187,429 |

key generation, signing, and verification compared with Dilithium at the 128- and 256-bit security levels. Although Aigis-Sig<sup>+</sup> does not have a parameter set directly matching Dilithium3, its PARAMS II configuration still outperforms Dilithium3 in every measured operation under both implementations.

Figure 1 presents the computational performance on x86-64, with security levels (CoreSVP, MATZOV) on the x-axis, grouped by security strength. Figure 2 shows the total costs when transmission overhead (estimated at 2000 cycles/byte) is included. Notably, while the Dilithium parameter sets fall short of 128- and 256-bit classical security levels, Aigis-Sig<sup>+</sup> not only meets or exceeds these targets but also delivers substantially faster execution and more compact public-key and signature sizes.

**Fig. 1:** Benchmarks on x86 platform

> **[Figure description]** Two side-by-side stacked bar charts, (a) REF implementations and (b) AVX2 implementations. Each has x-axis "security" with ticks (121,139), (129,139), (176,183), (252,245), (272,271), (551,521), y-axis "clock cycles" with scale factor \(\cdot 10^6\), legend: Key Generation (blue), Signature (red), Verification (beige). Light dashed horizontal grid lines and dotted vertical separators between security groups. Each bar is stacked Key Generation (bottom), Signature (middle), Verification (top), and labeled above: (121,139) Dilithium2, (129,139) Aigis-sig<sup>+</sup>-I (red label), (176,183) Dilithium3, (252,245) Dilithium5, (272,271) Aigis-sig<sup>+</sup>-II (red label), (551,521) Aigis-sig<sup>+</sup>-III (red label). No numeric values are printed on the bars.
>
> (a) REF implementations: y-axis ticks 0.0, 2.0, 4.0, 6.0, 8.0.
>
> (b) AVX2 implementations: y-axis ticks 0.0, 0.5, 1.0, 1.5, 2.0.

(a) REF implementations &emsp;&emsp;&emsp; (b) AVX2 implementations

<!-- PDF page 36 -->

> **[Figure description]** Two side-by-side stacked bar charts, (a) REF implementations and (b) AVX2 implementations. Each has x-axis "security" with ticks (121,139), (129,139), (176,183), (252,245), (272,271), (551,521), y-axis "clock cycles" with scale factor \(\cdot 10^6\), legend: Key Generation (blue), Signature (red), Verification (beige), Public Key Size (gray), Signature Size (dark purple). Light dashed horizontal grid lines and dotted vertical separators between security groups. Each bar is stacked in legend order from the bottom (Key Generation, Signature, Verification, Public Key Size, Signature Size) and labeled above: (121,139) Dilithium2, (129,139) Aigis-sig<sup>+</sup>-I (red label), (176,183) Dilithium3, (252,245) Dilithium5, (272,271) Aigis-sig<sup>+</sup>-II (red label), (551,521) Aigis-sig<sup>+</sup>-III (red label). No numeric values are printed on the bars.
>
> (a) REF implementations: y-axis ticks 0.0, 10.0, 20.0, 30.0, 40.0.
>
> (b) AVX2 implementations: y-axis ticks 0.0, 5.0, 10.0, 15.0, 20.0, 25.0, 30.0, 35.0.

(a) REF implementations &emsp;&emsp;&emsp; (b) AVX2 implementations

**Fig. 2:** Benchmarks on x86 platform with 2000 cycles/byte transmission costs

### 6.2 Performance on ARM

**Table 5:** The Performance of Aigis-Sig<sup>+</sup> on ARM (CPU cycles)

| Scheme | Parameter Set | KeyGen (average) | Sign (median) | Sign (average) | Verify (average) |
| --- | --- | --- | --- | --- | --- |
| AArch64 | AArch64 | AArch64 | AArch64 | AArch64 | AArch64 |
| Aigis-Sig<sup>+</sup> | **PARAMS I** | 139,443 | 531,903 | 674,685 | 136,676 |
| Aigis-Sig<sup>+</sup> | **PARAMS II** | 353,781 | 1,036,986 | 1,291,619 | 377,972 |
| Aigis-Sig<sup>+</sup> | **PARAMS III** | 1,007,961 | 3,017,467 | 3,994,920 | 1,167,113 |
| Dilithium | Dilithium2 | 195,001 | 662,143 | 875,570 | 213,049 |
| Dilithium | Dilithium3 | 363,340 | 1,182,398 | 1,449,427 | 340,371 |
| Dilithium | Dilithium5 | 532,358 | 1,410,880 | 1,730,766 | 552,107 |
| NEON | NEON | NEON | NEON | NEON | NEON |
| Aigis-Sig<sup>+</sup> | **PARAMS I** | 131,554 | 505,252 | 642,773 | 123,509 |
| Aigis-Sig<sup>+</sup> | **PARAMS II** | 333,158 | 848,681 | 1,049,918 | 349,715 |
| Aigis-Sig<sup>+</sup> | **PARAMS III** | 996,973 | 2,612,753 | 3,351,211 | 1,089,873 |

On the AArch64 platform, Aigis-Sig<sup>+</sup> consistently outperforms Dilithium, requiring significantly fewer CPU cycles for key generation, signing, and verification—all while providing a stronger concrete security margin. Relative to the portable AArch64 baseline, the NEON-optimized implementation further reduces cycle counts across all operations, with the most notable gains in signing and verification.

Figure 3 presents the computational performance of Aigis-Sig<sup>+</sup> and Dilithium) on the ARM platform, with security levels (CoreSVP, MATZOV) on the x-axis as in the x86 comparison. Figure 4 shows the total costs when transmission overhead

<!-- PDF page 37 -->

(estimated at 2000 cycles/byte) is included. These results confirm that Aigis-Sig<sup>+</sup> maintains its performance advantage on ARM.

> **[Figure description]** Two side-by-side stacked bar charts, (a) AArch64 implementations and (b) NEON implementations. Each has x-axis "security", y-axis "clock cycles" with scale factor \(\cdot 10^6\), legend: Key Generation (blue), Signature (red), Verification (beige). Light dashed horizontal grid lines and dotted vertical separators between security groups. Bars are stacked Key Generation (bottom), Signature (middle), Verification (top). No numeric values are printed on the bars.
>
> (a) AArch64 implementations: x-axis ticks (121,139), (129,139), (176,183), (252,245), (272,271), (551,521); y-axis ticks 0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0. Bar labels: (121,139) Dilithium2, (129,139) Aigis-sig<sup>+</sup>-I (red), (176,183) Dilithium3, (252,245) Dilithium5, (272,271) Aigis-sig<sup>+</sup>-II (red), (551,521) Aigis-sig<sup>+</sup>-III (red).
>
> (b) NEON implementations: x-axis ticks (129,139), (272,271), (551,521); y-axis ticks 0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0. Bar labels: (129,139) Aigis-sig<sup>+</sup>-I (red), (272,271) Aigis-sig<sup>+</sup>-II (red), (551,521) Aigis-sig<sup>+</sup>-III (red).

(a) AArch64 implementations &emsp;&emsp;&emsp; (b) NEON implementations

**Fig. 3:** Benchmarks on ARM platform

> **[Figure description]** Two side-by-side stacked bar charts, (a) AArch64 implementations and (b) NEON implementations. Each has x-axis "security", y-axis "clock cycles" with scale factor \(\cdot 10^6\) and ticks 0.0, 5.0, 10.0, 15.0, 20.0, 25.0, 30.0, 35.0, 40.0, legend: Key Generation (blue), Signature (red), Verification (beige), Public Key Size (gray), Signature Size (dark purple). Light dashed horizontal grid lines and dotted vertical separators between security groups. Bars are stacked in legend order from the bottom (Key Generation, Signature, Verification, Public Key Size, Signature Size). No numeric values are printed on the bars.
>
> (a) AArch64 implementations: x-axis ticks (121,139), (129,139), (176,183), (252,245), (272,271), (551,521). Bar labels: (121,139) Dilithium2, (129,139) Aigis-sig<sup>+</sup>-I (red), (176,183) Dilithium3, (252,245) Dilithium5, (272,271) Aigis-sig<sup>+</sup>-II (red), (551,521) Aigis-sig<sup>+</sup>-III (red).
>
> (b) NEON implementations: x-axis ticks (129,139), (272,271), (551,521). Bar labels: (129,139) Aigis-sig<sup>+</sup>-I (red), (272,271) Aigis-sig<sup>+</sup>-II (red), (551,521) Aigis-sig<sup>+</sup>-III (red).

(a) AArch64 implementations &emsp;&emsp;&emsp; (b) NEON implementations

**Fig. 4:** Benchmarks on ARM platform with 2000 cycles/byte transmission costs

<!-- PDF page 38 -->

## 7 Provable Security

In this section, based on the AMLWE, AMSIS, and SelfTargetAMSIS assumptions, we prove the SUF-CMA security of Aigis-Sig<sup>+</sup> in the ROM and QROM. The UF-CMA security is directly implied by the SUF-CMA security.

### 7.1 SUF-CMA Security Proof of Aigis-Sig<sup>+</sup> in the ROM

**Theorem 1.** Let \(\bar{p}\) and \(\varGamma_p\) be such that \(0 < \bar{p} < 1\) and \(p_{sk} \le \bar{p}\) for all \(sk \in \varGamma_p\), where \(p_{sk}\) is defined in Eq. (7). Let \(\mathcal{A}\) be a SUF-CMA adversary against Aigis-Sig<sup>+</sup>, making \(q_{\mathsf{S}}\) classical queries to the signning oracle and \(q_{\mathsf{H}}\) classical queries to the random oracle H. Then we can construct two adversaries \(\mathcal{B}_1\) and \(\mathcal{B}_2\) against the AMLWE assumption, an adversary \(\mathcal{C}\) against the SelfTargetAMSIS assumption, and an adversary \(\mathcal{D}\) against the AMSIS assumption such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le{}& \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}) \\
& + \mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D}) + \frac{4q_{\mathsf{S}}}{(1-\bar{p})^2} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2) \\
& + \frac{q_{\mathsf{S}}(2q_{\mathsf{H}}+q_{\mathsf{S}})}{(1-\bar{p})^2} \cdot \epsilon + \frac{3q_{\mathsf{S}}}{1-\bar{p}} \cdot \Pr[sk \notin \varGamma_p] .
\end{aligned}
\]

Here \(\mathcal{C}\) makes at most \(q_{\mathsf{H}}\) classical queries to its oracle, \(\epsilon\) is defined in Eq. (7), the probability \(\Pr[sk \notin \varGamma_p]\) is taken over \((pk, sk) \leftarrow\) Aigis.id.Gen (Fig. 10), and the running times of \(\mathcal{B}_1\), \(\mathcal{B}_2\), \(\mathcal{C}\), and \(\mathcal{D}\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* The full proof of this theorem is given in Appendix A. \(\square\)

### 7.2 SUF-CMA Security Proof of Aigis-Sig<sup>+</sup> in the QROM

**Theorem 2.** Let \(\bar{p}\) and \(\varGamma_p\) be such that \(0 < \bar{p} < 1\) and \(p_{sk} \le \bar{p}\) for all \(sk \in \varGamma_p\), where \(p_{sk}\) is defined in Eq. (7). Let \(\mathcal{A}\) be a SUF-CMA adversary against Aigis-Sig<sup>+</sup>, making \(q_{\mathsf{S}}\) classical queries to the signning oracle and \(q_{\mathsf{H}}\) quantum queries to the random oracle H. Then we can construct two adversaries \(\mathcal{B}_1\) and \(\mathcal{B}_2\) against the AMLWE assumption, an adversary \(\mathcal{C}\) against the SelfTargetAMSIS assumption, and an adversary \(\mathcal{D}\) against the AMSIS assumption such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le{}& \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}) \\
& + \mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D}) \\
& + \frac{32q_{\mathsf{S}}(q_{\mathsf{H}}+2)}{(1-\bar{p})^2} \cdot \sqrt{\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)} \\
& + \frac{2q_{\mathsf{S}}(4q_{\mathsf{H}}+q_{\mathsf{S}}+5)}{(1-\bar{p})^2} \cdot \sqrt{\epsilon} + \frac{4q_{\mathsf{S}}}{1-\bar{p}} \cdot \Pr[sk \notin \varGamma_p] .
\end{aligned}
\]

Here \(\mathcal{C}\) makes at most \(q_{\mathsf{H}}\) quantum queries to its oracle, \(\epsilon\) is defined in Eq. (7), the probability \(\Pr[sk \notin \varGamma_p]\) is taken over \((pk, sk) \leftarrow\) Aigis.id.Gen (Fig. 10), and the running times of \(\mathcal{B}_1\), \(\mathcal{B}_2\), \(\mathcal{C}\), and \(\mathcal{D}\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* The full proof of this theorem is given in Appendix B. \(\square\)

<!-- PDF page 39 -->

### 7.3 Tightness of the Security Bound

In this section, we analyze the tightness of the security bounds for Theorems 1 and 2. We first estimate the sizes of \(\bar{p}\), \(\Pr[sk \notin \varGamma_p]\), \(\epsilon\), and \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)\) under our parameter setting.

- \(\bar{p}\) and \(\Pr[sk \notin \varGamma_p]\): Note that the parameter \(\epsilon\) defined in Eq. (7) is independent of the public and secret keys. Therefore, unlike [8], we do not need to additionally rely on \(\varGamma_p\) to control the size of \(\epsilon\). This enables us to give a concise size estimation for \(\bar{p}\) and \(\Pr[sk \notin \varGamma_p]\). Specifically, we directly set \(\varGamma_p\) as the universal set so that \(\Pr[sk \notin \varGamma_p] = 0\). We then follow the heuristic from [26]—as we do in Section 3.4—to obtain an expected upper bound \(\bar{p} := 1 - e^{-n\ell\beta_1/\gamma_1} + 1 - e^{-nk(\beta_2+\eta_1)/\gamma_2}\) for all \(p_{sk}\), where \(\bar{p}\) is a reasonably sized constant under our parameter setting.
- \(\epsilon\): The parameter \(\epsilon\) defined in Eq. (7) is independent of the public and secret keys, and under our parameter setting, it can be derived that \(\epsilon \le 2^{-2641}\).
- \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)\): In our parameter setting, \(\gamma_1\) is much larger than \(\eta_1\) with \(\gamma_1 \ge 2^{14}\) and \(\eta_1 = 1\), which makes the corresponding AMLWE problem extremely hard. Therefore, we conclude that this advantage is negligible and much samller than \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1)\), \(\mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C})\), and \(\mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D})\).

Then, we consider the security loss of our security bounds related to \(\Pr[sk \notin \varGamma_p]\), \(\epsilon\), and \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)\), which can be described as follows:

\[
\begin{aligned}
\mathsf{L}_{\mathsf{ROM}} &:= q_{\mathsf{S}} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2) + q_{\mathsf{S}}q_{\mathsf{H}} \cdot \epsilon + q_{\mathsf{S}} \cdot \Pr[sk \notin \varGamma_p], \\
\mathsf{L}_{\mathsf{QROM}} &:= q_{\mathsf{S}}q_{\mathsf{H}} \cdot \sqrt{\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)} + q_{\mathsf{S}}q_{\mathsf{H}} \cdot \sqrt{\epsilon} + q_{\mathsf{S}} \cdot \Pr[sk \notin \varGamma_p] .
\end{aligned}
\]

Here \(\mathsf{L}_{\mathsf{ROM}}\) (resp. \(\mathsf{L}_{\mathsf{QROM}}\)) denotes the security loss in the ROM (resp. QROM), and we omit constant terms for simplicity. Since all terms constituting \(\mathsf{L}_{\mathsf{QROM}}\), apart form \(q_{\mathsf{S}} \cdot \Pr[sk \notin \varGamma_p]\), are significantly larger than their counterparts in \(\mathsf{L}_{\mathsf{ROM}}\), we focus on analyzing the size of \(\mathsf{L}_{\mathsf{QROM}}\) in what follows. In this document, we assume that the adversary's query times \(q_{\mathsf{S}}\) and \(q_{\mathsf{H}}\) are both at most \(2^{80}\). Under this assumption and based on the estimations given earlier, the term \(q_{\mathsf{S}}q_{\mathsf{H}} \cdot \sqrt{\epsilon} + q_{\mathsf{S}} \cdot \Pr[sk \notin \varGamma_p]\) remains negligible and at most \(2^{-1160}\). As for

\[
q_{\mathsf{S}}q_{\mathsf{H}} \cdot \sqrt{\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)},
\]

since there is a substantial gap between the sizes of \(\gamma_1\) and \(\eta_1\), we also believe that it remains much smaller than \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1)\) even in the presence of an \(q_{\mathsf{S}}q_{\mathsf{H}}\) factor and a square-root blow-up. This implies that the dominant part of our security bounds (in both the ROM and QROM) consists of the advantages \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1)\), \(\mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C})\), and \(\mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D})\), and can thus be rewritten as

\[
\begin{aligned}
\mathrm{Adv}^{\mathsf{SUF\text{-}CMA}}_{\mathsf{Aigis\text{-}Sig}^{+},\mathcal{A}} \le{}& 2 \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}) \\
& + \mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D}) + 2^{-1160} .
\end{aligned}
\]

<!-- PDF page 40 -->

## 8 Known Attacks

As shown in Sec. 7, Aigis-Sig<sup>+</sup> is provably secure under the hardness of the AMLWE and AMSIS problems in both the classical and quantum random oracle models. Essentially, the AMLWE problem is employed to guarantee the security of the public key, while the AMSIS problem is used to ensure the unforgeability of the signature. Since the best known attacks against the underlying AMLWE and AMSIS problems do not make use of the structure in the corresponding lattices, we therefore analyze the concrete security of the public keys and the signatures by considering the best known known attacks against ALWE and ASIS problems.

### 8.1 Attacks against ALWE

Solvers for ALWE mainly include primal attacks, dual attacks (against the underlying lattice problems) and direct solving algorithms such as BKW and Arora-Ge [3]. BKW and Arora-Ge attacks need sub-exponentially (or even exponentially) many samples, and thus they are not relevant to the public-key cryptography scenario where only a restricted amount of samples are available. Therefore, for analyzing and evaluating practical lattice-based crypto-systems, we typically consider primal attacks and dual attacks.

Since any bounded centrally symmetric distribution can be regarded as subgaussian for a certain parameter, for simplicity and without loss of generality, we consider the case that secret vector and error vector in \(\mathrm{ALWE}_{n,q,m,\alpha_1,\alpha_2}\) are sampled from subgaussians with parameters \(\alpha_1\) and \(\alpha_2\) respectively. Formally, the problem is to recover \(\mathbf{s}\) from samples

\[
(\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{m \times n} \times \mathbb{Z}_q^{m} \ ,
\]

where \(\mathbf{A} \xleftarrow{\$} \mathbb{Z}_q^{m \times n}\), \(\mathbf{s} \leftarrow \chi_{\alpha_1}^{n}\) and \(\mathbf{e} \leftarrow \chi_{\alpha_2}^{m}\). In the following, we first consider the primal/dual attacks adapted to the asymmetric setting in [35], and then consider a variant of the MATZOV attack in [13] also adapted to the asymmetric setting.

**8.1.1 Primal Attack.** The basic intuition behind primal attack is to convert ALWE problem to the corresponding bounded distance decoding (BDD) problem or shortest vector problem by embedding. First, define a \(m\)-dimensional lattice

\[
\varLambda = \{\mathbf{y} \in \mathbb{Z}^m \vert \mathbf{y} = \mathbf{A}\mathbf{x} \bmod q, \mathbf{x} \in \mathbb{Z}_q^n\} \ ,
\]

For \(m > n\) the \(m \times n\) matrix \(\mathbf{A}\) has full rank with high probability. Assume that the first \(n\) rows of \(\mathbf{A}\) are independent (otherwise swap the rows to make it), and denote by \(\mathbf{A}_1 \in \mathbb{Z}_q^{n \times n}\) the submatrix by keeping the first \(n\) rows of \(\mathbf{A}\), i.e., \(\mathbf{A} = \begin{pmatrix} \mathbf{A}_1 \\ \mathbf{A}_2 \end{pmatrix}\). Denote \(\mathbf{A}_1\)'s inverse by \(\mathbf{A}_1^{-1} \in \mathbb{Z}_q^{n \times n}\), and let \(\mathbf{A}' = \begin{pmatrix} \mathbf{I}_n \\ \mathbf{A}_2\mathbf{A}_1^{-1} \end{pmatrix}\). Then, we have

\[
\begin{aligned}
\varLambda &= \{\mathbf{y} \vert \mathbf{y} = \mathbf{A}\mathbf{x} \bmod q, \mathbf{x} \in \mathbb{Z}_q^n\} \\
&= \{\mathbf{y} \vert \mathbf{y} = \mathbf{A}'\mathbf{x} \bmod q, \mathbf{x} \in \mathbb{Z}_q^n\} \subset \mathbb{Z}^m \ ,
\end{aligned}
\]

<!-- PDF page 41 -->

and the columns of the following matrix

\[
\mathbf{B} = \begin{pmatrix} \mathbf{I}_n & 0 \\ \mathbf{A}_2\mathbf{A}_1^{-1} & q\mathbf{I}_{m-n} \end{pmatrix} \in \mathbb{Z}^{m \times m}
\]

constitutes a basis of \(\varLambda\). It is easy to see \(\det(\varLambda) = q^{m-n}\). We have by \(\mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e} \bmod q\) that the distance between vector \(\mathbf{b}\) and lattice \(\varLambda\) is \(\lVert \mathbf{e} \rVert\). If we could find the closest lattice point \(\mathbf{u} \in \varLambda\) to \(\mathbf{b}\), then we have \(\mathbf{e} = \mathbf{b} - \mathbf{u}\) with high probability. In other words, the problem can be reduced to bounded distance decoding (BDD) problem on \(\varLambda\), and then one applies the nearest planes algorithm [27] to solve. Furthermore, using Kannan's embedding [25,1] one can reduce BDD to unique shortest vector problem (uSVP). In detail, consider lattice \(\varLambda'\) spanned by the column vectors of the following matrix:

\[
\mathbf{B}' = \begin{pmatrix} \mathbf{I}_n & 0 & \\ \mathbf{A}_2\mathbf{A}_1^{-1} & q\mathbf{I}_{m-n} & \mathbf{b} \\ 0 & 0 & t \end{pmatrix} \in \mathbb{Z}^{(m+1)\times(m+1)},
\]

where \(t \in \mathbb{Z}\) is an ajustable parameter. Theoretically, the algorithm works best when \(t = \lVert \mathbf{e} \rVert\). However, empirical experiments suggest that best performance is achieved when \(t = 1\), which is the typical value we choose. In this case, we have that \(\mathbf{v} = (\mathbf{e}^T, 1)^T \in \mathbb{Z}^{m+1}\) is the unique shortest vector in \(\varLambda'\) with high probability. To summarize, we work on uSVP problem in \(\varLambda'\) to find out the error vector \(\mathbf{e} \in \mathbb{Z}^m\), which is in turn used to solve the system of linear congruences to recover \(\mathbf{s} \in \mathbb{Z}_q^n\), i.e, \(\mathbf{A}\mathbf{s} = \mathbf{b} - \mathbf{e}\). Besides, since every element in vector \(\mathbf{e}\) is sampled from subgaussian \(\chi_{\alpha_2}\), we have \(\lVert \mathbf{v} \rVert \approx \lVert \mathbf{e} \rVert \approx \alpha_2\sqrt{m}\), namely, \(\mathbf{v}\) is of small norm.

One can also make use of the fact that \(\mathbf{s} \xleftarrow{\$} \chi_{\alpha_1}^{n}\) has small norm in practical lattice-based cryptosystems by considering a variant of the LWE embedding [6,4]. Formally, let \(c = \alpha_2/\alpha_1\) and consider lattice

\[
\varLambda = \left\{ \mathbf{v} = \begin{pmatrix} c\mathbf{x} \\ \mathbf{y} \\ \alpha_2 z \end{pmatrix} \in \mathbb{R}^{n+m+1} \;\middle\vert\; (\mathbf{A} \Vert \mathbf{I}_m \Vert -\mathbf{b})\mathbf{u} = 0 \bmod q, \mathbf{u} = \begin{pmatrix} \mathbf{x} \\ \mathbf{y} \\ z \end{pmatrix} \in \mathbb{Z}^{n+m+1} \right\},
\]

Then the column vectors of matrix

\[
\mathbf{B} = \begin{pmatrix} c\mathbf{I}_n & 0 & 0 \\ -\mathbf{A} & q\mathbf{I}_m & \mathbf{b} \\ 0 & 0 & \alpha_2 \end{pmatrix} \in \mathbb{R}^{(n+m+1)\times(n+m+1)},
\]

constitutes a basis of \(\varLambda\). We observe that \(\varLambda\) is of dimension \(m+n+1\), \(\det(\varLambda) = \alpha_2 c^n q^m\), and that \(\mathbf{v} = (c\mathbf{s}^T, \mathbf{e}^T, \alpha_2)^T \in \mathbb{R}^{m+n+1}\) is a short vector in \(\varLambda\) (and \(\lVert \mathbf{v} \rVert \approx \alpha_2\sqrt{n+m+1}\)). Therefore, we recover \(\mathbf{s}\) by solving uSVP on lattice \(\varLambda\).

*The Cost of Primal Attack.* As shown above, the computational costs of primal attack is mainly dominated by the cost of solving uSVP problem. The best known SVP solver is the BKZ-\(b\) lattice basis reduction and its variants. Given a \(d\)-dimensional basis as input, the algorithm translates the lattice basis reduction

<!-- PDF page 42 -->

problem to the SVP problem on \(b\)-dimensional sublattice (\(b < d\)). BKZ-\(b\) repeats the SVP solving procedure \(O(d)\) times (the actual number may depend on the specific algorithm used) on different \(b\)-dimensional sublattices to reduce the norm of the basis (of the original \(d\)-dimensional basis). Therefore, the cost of BKZ-\(b\) basis reduction is mainly decided by SVP solving algorithm for \(b\)-dimensional lattice.

Assume that the reduced basis obtained from running BKZ-\(b\) on \(d\)-dimensional lattice basis \(\mathbf{B} \in \mathbb{Z}^{d \times d}\) satisfies the Geometry Series Assumption (GSA), which is the best scenario for adversary. Let \(\hat{\mathbf{B}} = (\hat{\mathbf{b}}_1, \ldots, \hat{\mathbf{b}}_d)\) be a reduced basis, then we have

\[
\lVert \hat{\mathbf{b}}_1 \rVert = \delta^d \det(\varLambda)^{1/d}, \qquad \lVert \hat{\mathbf{b}}_i^{*} \rVert = \delta^{-2d(i-1)/(d-1)} \lVert \hat{\mathbf{b}}_1 \rVert,
\]

where \(\delta = ((\pi b)^{1/b} \cdot b/2\pi e)^{\frac{1}{2(b-1)}}\) [15], \(\hat{\mathbf{B}}^{*} = (\hat{\mathbf{b}}_1^{*}, \ldots, \hat{\mathbf{b}}_d^{*})\) is the orthogonalized matrix of \(\hat{\mathbf{B}}\) (i.e., \(\hat{\mathbf{b}}_1 = \hat{\mathbf{b}}_1^{*}\)). Specifically, the literatures [4,1] show that when the norm of the projection of the unique shortest vector \(\mathbf{v}\) into the space spanned by the last \(b\) orthogonal vectors \((\hat{\mathbf{b}}_{d-b+1}^{*}, \ldots, \hat{\mathbf{b}}_d^{*})\) is less than \(\lVert \hat{\mathbf{b}}_{d-b+1}^{*} \rVert\), then the BKZ-\(b\) lattice basis reduction recovers \(\mathbf{v}\).

The norm of \(\mathbf{v}\)'s projection into the space spanned by \(b\) orthogonal vectors \((\hat{\mathbf{b}}_{d-b+1}^{*}, \ldots, \hat{\mathbf{b}}_d^{*})\) approximately equals \(\ell\sqrt{b/d}\), where \(\ell = \lVert \mathbf{v} \rVert\). That is, we assume every component of vector \(\mathbf{v}\)'s projection is of roughly the same size. In this case, the computational cost of primal attack is mainly decided by the minimal value of \(b\) that satisfies the constraint

\[
\ell\sqrt{b/d} \le \delta^{(-d^2+2db-d)/(d-1)} \det(\varLambda)^{1/d} \ . \tag{3}
\]

Following [4], our estimation of the complexity of solving uSVP on \(d\)-dimensional lattice is based on that of solving SVP on \(b\)-dimensional lattice, where \(b\) satisfy inequality (3) (namely, the Core-SVP model). Furthermore, we use \(\mathrm{cost}_b = 2^{0.292b}\) [4,12] and \(\mathrm{cost}_b = 2^{0.257b}\) [14] to estimate the complexities of classical and quantum algorithms (for solving SVP on \(b\)-dimensional lattice) respectively.

**8.1.2 Dual Attack.** Dual attack translates the LWE problem to a \(\ell_2\)-norm SIS problem, whose solution is used to solve the decisional LWE by distinguishing between subgaussians (for certain parameters) and uniform distribution over \(\mathbb{Z}_q^n\). The first dual attack was given in [31], which only cares about the error distribution of the LWE-like problem, and thus does not distinguish between LWE and ALWE. In other words, the original dual attack solves ALWE the same way as it does to LWE, and it appears more efficient when \(\alpha_1 \gg \alpha_2\). Formally, let

\[
\varLambda = \{\mathbf{x} \in \mathbb{Z}^m \vert \mathbf{A}^T\mathbf{x} = \mathbf{0} \bmod q\},
\]

be a lattice of dimension \(d = m \gg n\). Note that \(\mathbf{A}\) has full rank with high probability and we assume the submatrix \(\mathbf{A}_1 \in \mathbb{Z}_q^{n \times n}\) made up by the first \(n\) columns of \(\mathbf{A}^T\) has rank \(n\) and \(\mathbf{A}^T = (\mathbf{A}_1 \Vert \mathbf{A}_2) \in \mathbb{Z}_q^{n \times m}\). Let \(\mathbf{A}' = (\mathbf{I}_n \Vert \mathbf{A}_1^{-1}\mathbf{A}_2)\). Then, we have that

\[
\varLambda = \{\mathbf{x} \in \mathbb{Z}^m \vert \mathbf{A}^T\mathbf{x} = \mathbf{0} \bmod q\} = \{\mathbf{x} \in \mathbb{Z}^m \vert \mathbf{A}'\mathbf{x} = \mathbf{0} \bmod q\},
\]

<!-- PDF page 43 -->

and the column vectors of

\[
\mathbf{B} = \begin{pmatrix} q\mathbf{I}_n & -\mathbf{A}_1^{-1}\mathbf{A}_2 \\ 0 & \mathbf{I}_{m-n} \end{pmatrix} \in \mathbb{Z}^{m \times m}
\]

constitute a basis of lattice \(\varLambda\) and \(\det(\varLambda) = q^n\). The dual attack first solves the SIS problem by finding out a short vector \(\mathbf{v} \in \mathbb{Z}^m\) with \(\mathbf{A}^T\mathbf{v} = \mathbf{0} \bmod q\) in lattice \(\varLambda\) with basis \(\mathbf{B}\). It then computes \(u = \langle \mathbf{v}, \mathbf{b} \rangle = \langle \mathbf{v}, \mathbf{e} \rangle \bmod q\) in order to distinguish between subgaussian and uniform distributions. Specifically, if the norm \(\ell = \lVert \mathbf{v} \rVert\) is relatively small, then the value of \(\langle \mathbf{v}, \mathbf{e} \rangle\) is relatively small too and \(u\) can be seen as random variable drawn from subgaussian distribution with standard variance \(\ell\alpha_2\), which can be distinguished from uniform distribution on \(\mathbb{Z}_q\) with probability \(4\exp(-2\pi^2\tau^2)\), where \(\tau = \ell\alpha_2/q\).

Similar as for primal attacks, we can also make use of the fact that \(\mathbf{s} \xleftarrow{\$} \chi_{\alpha_1}^{n}\) has small norm [4] to optimize the dual attack. Formally, define lattice

\[
\varLambda = \{(c\mathbf{x}^T, \mathbf{y}^T)^T \in \mathbb{R}^{m+n} \mid \mathbf{A}^T\mathbf{x} = \mathbf{y} \bmod q, \mathbf{x} \in \mathbb{Z}^m, \mathbf{y} \in \mathbb{Z}^n\} \ ,
\]

where \(\varLambda\) has dimension \(d = m+n\) and \(c = \frac{\alpha_2}{\alpha_1}\). Then, the column vectors of matrix

\[
\mathbf{B} = \begin{pmatrix} c\mathbf{I}_m & 0 \\ \mathbf{A}^T & q\mathbf{I}_n \end{pmatrix} \in \mathbb{R}^{(m+m)\times(m+n)}
\]

constitutes a basis of lattice \(\varLambda\) with \(\det(\varLambda) = c^m q^n\). Likewise, we find out a short vector \(\mathbf{v} = (c\mathbf{x}^T, \mathbf{y}^T)^T \in \mathbb{R}^{m+n}\) with \(\mathbf{A}^T\mathbf{x} = \mathbf{y} \bmod q\) from \((m+n)\)-dimensional lattice \(\varLambda\) with basis \(\mathbf{B}\), and then compute

\[
u = \langle \mathbf{x}, \mathbf{b} \rangle = \langle \mathbf{y}, \mathbf{s} \rangle + \langle c\mathbf{x}, \mathbf{e}/c \rangle \bmod q,
\]

and therefore distinguish the above \(u\) from uniform. Specifically, the values of \(\langle \mathbf{y}, \mathbf{s} \rangle\) and \(\langle \mathbf{x}, \mathbf{e} \rangle\) are relatively small for small \(\ell = \lVert \mathbf{v} \rVert\). Thus, \(u = \langle \mathbf{y}, \mathbf{s} \rangle + \langle c\mathbf{x}, \mathbf{e}/c \rangle\) can be almost regarded as following subgaussian distribution with parameter \(\ell\alpha_1\). This enable efficient algorithms that distinguish the subgaussian-distributed \(u\) from uniform with probability \(4\exp(-2\pi^2\tau^2)\), where \(\tau = \ell\alpha_1/q\).

*The Cost of Dual Attack.* As shown above, the computational costs of dual attack is mainly dominated by the cost of solving SIS problem and transforming distinguishing attacks into secret recovery attacks (with success probability more than half) for the ALWE problem. We use the model of primal attack to estimate the cost of solving SIS problem. That is, applying BKZ-\(b\) to reduce the basis of \(d\)-dimensional lattice yields a short vector \(\mathbf{v}\) of norm \(\ell = \lVert \mathbf{v} \rVert = \delta^d \det(\varLambda)^{1/d}\). Substituting this into the previous analysis, we distinguish ALWE problem with advantage \(\epsilon = 4\exp(-2\pi^2\tau^2)\), where \(\tau\) is fully decided by \(\ell\) and the actual dual attack algorithm. To obtain the final secret recovery attack with probability greater than 1/2, we need \(1/\epsilon^2\) short vectors. Taking into account that each invocation of the sieving yields \(2^{0.2075b}\) short vectors, we need to repeat it \(R = 1/\max(1, 1/(2^{0.2075b}\epsilon^2))\) times.

<!-- PDF page 44 -->

Following the cost estimation framework for primal attacks, we adopt the Core-SVP model, which uses the complexity of solving SVP on a \(b\)-dimensional lattice as a (conservative) estimate for solving SVP on a \(d\)-dimensional lattice. Specifically, we set \(\mathrm{cost}_b = 2^{0.292b}\) for classical algorithms and \(\mathrm{cost}_b = 2^{0.257b}\) for quantum algorithms when solving SVP on \(b\)-dimensional lattices. Under this model, the complexity of dual attack is estimated as

\[
1/\max(1, 1/(2^{0.2075b} \cdot 16\exp(-4\pi^2\tau^2))) \cdot \mathrm{cost}_b, \tag{4}
\]

where \(\tau\) is decided by \(b\) and other parameters of the actual dual attack.

**8.1.3 Refined MATZOV Attack (MATZOV<sup>†</sup>).** The MATZOV attack given in [30] is basically a variant of the hybrid-dual attack which splits the attack into three parts: a BKZ lattice reduction stage, a guessing stage and a FFT-based distinguishing stage. Formally, given a LWE problem

\[
(\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{m \times n} \times \mathbb{Z}_q^{m} \ ,
\]

where \(\mathbf{A} \xleftarrow{\$} \mathbb{Z}_q^{m \times n}\), \(\mathbf{s} \leftarrow \chi_{\alpha_1}^{n}\) and \(\mathbf{e} \leftarrow \chi_{\alpha_2}^{m}\). Let \(n_{\mathsf{lat}}, n_{\mathsf{enu}}, n_{\mathsf{fft}}\) be integers satisfying \(n = n_{\mathsf{lat}} + n_{\mathsf{enu}} + n_{\mathsf{fft}}\). The matrix \(\mathbf{A}\) and secret \(\mathbf{s}\) can be divided accordingly:

\[
\begin{aligned}
\mathbf{A} &= [\mathbf{A}_{\mathsf{enu}}, \mathbf{A}_{\mathsf{fft}}, \mathbf{A}_{\mathsf{lat}}] \in \mathbb{Z}_q^{m \times n_{\mathsf{enu}}} \times \mathbb{Z}_q^{m \times n_{\mathsf{fft}}} \times \mathbb{Z}_q^{m \times n_{\mathsf{lat}}}, \\
\mathbf{s} &= \begin{pmatrix} \mathbf{s}_{\mathsf{enu}} \\ \mathbf{s}_{\mathsf{fft}} \\ \mathbf{s}_{\mathsf{lat}} \end{pmatrix} \in \mathbb{Z}_q^{n_{\mathsf{enu}}} \times \mathbb{Z}_q^{n_{\mathsf{fft}}} \times \mathbb{Z}_q^{n_{\mathsf{lat}}}.
\end{aligned}
\]

The attack works by first performing BKZ lattice reduction on the lattice generated by

\[
\mathbf{B}_{\mathsf{lat}} = \begin{pmatrix} \mathbf{I}_m & \mathbf{0} \\ \mathbf{A}_{\mathsf{lat}}^T & q\mathbf{I}_{n_{\mathsf{lat}}} \end{pmatrix} \in \mathbb{Z}_q^{(m+n_{\mathsf{lat}})\times(m+n_{\mathsf{lat}})}
\]

to obtain a set \(\mathcal{S}\) of \(N\) vectors \((\mathbf{x}, \mathbf{y}) \in \mathbb{Z}_q^{m+n_{\mathsf{lat}}}\) with small Euclidean norm such that \(\mathbf{y} = \mathbf{A}_{n_{\mathsf{lat}}}^T\mathbf{x}\). Then, for each vector \((\mathbf{x}, \mathbf{y}) \in \mathcal{S}\), by the equation \(\mathbf{b} = \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}} + \mathbf{A}_{\mathsf{fft}}\mathbf{s}_{\mathsf{fft}} + \mathbf{A}_{\mathsf{lat}}\mathbf{s}_{\mathsf{lat}} + \mathbf{e}\) we have that

\[
\underbrace{\langle \mathbf{x}, \mathbf{b} - \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}} \rangle}_{= \hat{b}} = \underbrace{\langle \mathbf{x}, \mathbf{A}_{\mathsf{fft}}\mathbf{s}_{\mathsf{fft}} \rangle}_{= \langle \hat{\mathbf{a}}, \mathbf{s}_{\mathsf{fft}} \rangle} + \underbrace{\langle \mathbf{x}, \mathbf{e} \rangle + \langle \mathbf{y}, \mathbf{s}_{\mathsf{lat}} \rangle}_{= \hat{e}}, \tag{5}
\]

where \(\hat{\mathbf{a}} = \mathbf{A}_{\mathsf{fft}}^T\mathbf{x}\), \(\hat{b} = \mathbf{x}^T(\mathbf{b} - \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}})\) and \(\hat{e} = \mathbf{x}^T\mathbf{e} + \mathbf{y}^T\mathbf{s}_{\mathsf{lat}}\). Clearly, if \((\mathbf{e}, \mathbf{s}_{\mathsf{lat}})\) has small Euclidean norm, then \(\hat{e}\) is small. Thus, by correctly guessing \(\mathbf{s}_{\mathsf{enu}}\), we can obtain a new LWE sample \(\hat{b} = \hat{\mathbf{a}}^T\mathbf{s}_{n_{\mathsf{fft}}} + \hat{e}\) in much smaller dimension \(n_{\mathsf{fft}} \ll n\) for each \((\mathbf{x}, \mathbf{y}) \in \mathcal{S}\). Finally, the attack ends by running a FFT-based distinguishing algorithm over \(\mathbb{Z}_q^{\mathsf{fft}}\) which can determine whether a guessed value for \(\mathbf{s}_{\mathsf{enu}}\) is correct or not. The core improvement of the MATZOV attack over previous hybrid-dual attacks such as [23] is the introduction of modulus-switching to speedup the FFT-based distinguishing stage, which greatly reduces the FFT cost from previous

<!-- PDF page 45 -->

\(O(n_{\mathsf{fft}}q^{n_{\mathsf{fft}}})\) to \(O(n_{\mathsf{fft}}p^{n_{\mathsf{fft}}})\) for some much smaller \(p \ll q\) by switching the obtained LWE samples in Equation (5) from \(\mathbb{Z}_q^{n_{\mathsf{fft}}}\) to \(\mathbb{Z}_p^{n_{\mathsf{fft}}}\). The main problem of the MAZOV attack is the requirement of some controversial assumptions in the complexity analysis [18,33].

Recently, Carrier et al. [13] replaced the modulus switching part of the MATZOV attack with a lossy source/quantizing approach, and obtained a variant that is supported by experimentally validated assumptions. Specifically, given integers \(k_{\mathsf{fft}} \ll n_{\mathsf{fft}}\) and a linear code generated by some \(\mathbf{G} \in \mathbb{Z}_q^{n_{\mathsf{fft}} \times k_{\mathsf{fft}}}\) such that for each \(\mathbf{A}_{\mathsf{fft}}^T\mathbf{x}\) there exists a vector \(\mathbf{u} \in \mathbb{Z}_q^{k_{\mathsf{fft}}}\) and a small vector \(\mathbf{e}_{\mathbf{x}} \in \mathbb{Z}_q^{n_{\mathsf{fft}}}\) satisfying \(\mathbf{A}_{\mathsf{fft}}^T\mathbf{x} = \mathbf{G}\mathbf{u} + \mathbf{e}_{\mathbf{x}}\), we can rewrite Equation (5) as follows:

\[
\underbrace{\langle \mathbf{x}, \mathbf{b} - \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}} \rangle}_{= \hat{b}} = \underbrace{\langle \mathbf{u}, \mathbf{G}^T\mathbf{s}_{\mathsf{fft}} \rangle}_{= \langle \mathbf{u}, \mathbf{s}'_{\mathsf{fft}} \rangle} + \underbrace{\langle \mathbf{x}, \mathbf{e} \rangle + \langle \mathbf{y}, \mathbf{s}_{\mathsf{lat}} \rangle + \langle \mathbf{e}_{\mathbf{x}}, \mathbf{s}_{\mathsf{fft}} \rangle}_{= \hat{e}'} \ . \tag{6}
\]

Now, the attack can be finished by running the FFT-based distinguishing algorithm over \(\mathbb{Z}_q^{k_{\mathsf{fft}}}\), and the FFT cost is reduced from previous \(O(n_{\mathsf{fft}}q^{n_{\mathsf{fft}}})\) to \(O(k_{\mathsf{fft}}q^{k_{\mathsf{fft}}})\). In [13], Carrier et al. demonstrated that their variant of the MATZOV attack is not only supported by experimental evidence but also outperforms the original MATZOV attack [30]. Thus, for more conservative concrete security estimates, one should consider the MATZOV attack in [13], as also remarked in [22].

Since Carrier et al.'s attack [13] only considers symmetric distributions (namely, \(\alpha_1 = \alpha_2\)), we slightly adapt their attack to handle asymmetric distributions. Formally, let \(c = \alpha_2/\alpha_1\), we scale the lattice used in the BKZ lattice reduction stage as follows:

\[
\mathbf{B}'_{\mathsf{lat}} = \begin{pmatrix} c\mathbf{I}_m & \mathbf{0} \\ \mathbf{A}_{\mathsf{lat}}^T & q\mathbf{I}_{n_{\mathsf{lat}}} \end{pmatrix} \in \mathbb{R}^{(m+n_{\mathsf{lat}})\times(m+n_{\mathsf{lat}})} .
\]

By doing this, we can model the distribution of \(\hat{e}'\) in Equation (6) as a Gaussian distribution with parameter \(\ell\alpha_1\), where \(\ell = \lVert (c\mathbf{x}, \mathbf{y}, \mathbf{e}_{\mathbf{x}}) \rVert_2\) for each \(\mathbf{y} = \mathbf{A}_{n_{\mathsf{lat}}}^T\mathbf{x}\). For ease of presentation, we refer to our above refined MATZOV attack as MATZOV<sup>†</sup>.

*The Cost of MATZOV<sup>†</sup> Attack.* As shown in [13], the total cost of the MATZOV<sup>†</sup> attack depends on the cost \(T_{\mathrm{sample}}\) for obtaining the set \(\mathcal{S}\) of \(N\) short vectors, \(R\) for the expected number of times to guess \(\mathbf{s}_{\mathsf{enu}}\) correctly, \(T_{\mathsf{dec}}\) for decoding \(\mathbf{e}_{\mathbf{x}}\) from \(\mathbf{A}_{\mathsf{fft}}^T\mathbf{x}\), and \(T_{\mathsf{fft}}\) for running the FFT-based distinguishing algorithm, namely,

\[
T_{cost} = T_{\mathrm{sample}} + R \cdot (N \cdot T_{\mathsf{dec}} + T_{\mathsf{fft}}),
\]

where \(T_{\mathrm{sample}} = 2^{0.292b}\) and \(N = 2^{0.2075b}\) for performing SVP sieving algorithm in \(b\)-dimensional sublattice. For quantum security estimates, in addition to considering quantum SVP sieving cost \(T'_{\mathrm{sample}} = 2^{0.257b}\), we additionally assume that the guessing-then-FFT part can achieve a quantum quadratic speedup [2], namely,

\[
T'_{cost} = T'_{\mathrm{sample}} + \sqrt{R \cdot (N \cdot T_{\mathsf{dec}} + T_{\mathsf{fft}})}.
\]

We note that this will only make our concrete estimates more conservative. Because \(T_{\mathsf{dec}}\) and \(T_{\mathsf{fft}}\) depend strongly on the modulus size, and \(R\) on the sparsity of the secret vector, the above analysis immediately imply that the MATZOV<sup>†</sup> attack may be particularly advantageous for sparse secrets and small modulus.

<!-- PDF page 46 -->

### 8.2 Attacks against ASIS

Given a uniform matrix \(\mathbf{A} \in \mathbb{Z}_q^{n \times (m_1+m_2-n)}\), the ASIS problem \(\mathrm{ASIS}^{\infty}_{n,q,m_1,m_2,\beta_1,\beta_2}\) asks to find a non-zero vector \(\mathbf{x} \in \mathbb{Z}_q^{m_1+m_2} \backslash \{\mathbf{0}\}\) such that \((\mathbf{I}_n \Vert \mathbf{A})\mathbf{x} = \mathbf{0} \bmod q\), \(\lVert \mathbf{x}_1 \rVert_\infty \le \beta_1\) and \(\lVert \mathbf{x}_2 \rVert_\infty \le \beta_2\), where \(\mathbf{x} = (\mathbf{x}_1^T, \mathbf{x}_2^T)^T \in \mathbb{Z}^{m_1+m_2}\), \(\mathbf{x}_1 \in \mathbb{Z}^{m_1}\), \(\mathbf{x}_2 \in \mathbb{Z}^{m_2}\). The general BKZ lattice basis reduction attack and its variants are more useful for solving the \(\ell_2\)-norm ASIS problem than the \(\ell_\infty\)-norm counterpart. We therefore consider the BKZ basis reduction attack specialized to \(\mathrm{ASIS}^{\infty}_{n,q,m_1,m_2,\beta_1,\beta_2}\) in [35], which are basically an adaption of the \(\ell_\infty\)-norm SIS attack in [19] to the asymmetric setting under several heuristics that are favorable to the attackers.

**8.2.1 BKZ Lattice Reduction Attack.** Define lattice

\[
\varLambda = \{\mathbf{x} \in \mathbb{Z}^{m_1+m_2} \vert (\mathbf{I}_n \Vert \mathbf{A})\mathbf{x} = 0 \bmod q\}.
\]

Then, column vectors of matrix

\[
\mathbf{B} = \begin{pmatrix} q\mathbf{I}_n & -\mathbf{A} \\ 0 & \mathbf{I}_{m_1+m_2} \end{pmatrix} \in \mathbb{Z}^{(m_1+m_2)\times(m_1+m_2)}
\]

constitute a basis of lattice \(\varLambda\) of dimension \(d = m_1+m_2\) and \(\det(\varLambda) = q^n\). Applying the BKZ-\(b\) basis reduction to \(\mathbf{B}\) yields a reduced basis \(\hat{\mathbf{B}} \in \mathbb{Z}^{d \times d}\). Let \(\hat{\mathbf{B}}^{*} = (\hat{\mathbf{b}}_1^{*}, \ldots, \mathbf{b}_d^{*})\) be the orthogonalized matrix of \(\hat{\mathbf{B}}\) by means of the Gram-Schmidt process, and \(\ell_i = \log_2(\lVert \hat{\mathbf{b}}_i^{*} \rVert)\), then there exist integers \(1 \le i \le j \le d\) such that

- For the first \(i\) vectors, we have \(\ell_1 = \cdots = \ell_i = \log_2 q\);
- For the middle \(j - i\) vectors, we have \(\ell_{j'} = \log_2 q + s \cdot (j' - i)\) for each \(j' \in \{i+1, \ldots, j\}\);
- For the last \(d - j\) vectors, we have \(\ell_{j+1} = \ell_{j+2} = \cdots = \ell_d = 0\).

where \(s = \frac{1}{b-1}\log_2(\frac{b}{2\pi e}(\pi b)^{1/b}) < 0\) and \((j-i)(i+j+1)s = -2(n-i)\log_2 q\).

The BKZ-\(b\) algorithm does not guarantee finding a valid solution to the ASIS problem. However, at the cost of solving an SVP problem on a \(b\)-dimensional lattice, one can produce \((\sqrt{4/3})^b\) vectors. For each such vector, the \(\ell_2\)-norm of its orthogonal projection onto the space spanned by the first \(i\) vectors of \(\hat{\mathbf{B}}^{*}\) is approximately \(2^{\ell_{i+1}}\). As in [19], we also assume that the \((\sqrt{4/3})^b\) vectors follow the distribution below: the coefficients for the first \(i\) dimensions follow the uniform distribution on \(\mathbb{Z}_q\), those for the \((i+1)\)-th to \(j\)-th dimension follow the Gaussian distribution with standard variance \(2^{\ell_{i+1}}/\sqrt{j-i}\), and the last \(d - j\) one are zero. Furthermore, we assume the attack succeeds in solving the \(\mathrm{ASIS}_{n,q,m_1,m_2,\beta_1,\beta_2}\) problem whenever there exists a vector \(\mathbf{x} = (\mathbf{x}_1^T, \mathbf{x}_2^T)^T \in \mathbb{Z}_q^{m_1+m_2}\) with \(\lvert \mathbf{x}_1 \rvert_\infty \le \max(\beta_1, \beta_2)\) and \(\lvert \mathbf{x}_2 \rvert_\infty \le \min(\beta_1, \beta_2)\). Here, the dimension of \(\mathbf{x}_1\) is \(m_1\) if \(\beta_1 > \beta_2\), and \(m_2\) otherwise. That is, we always assume that the target vector can be arranged in a descending order that is compatible with the BKZ basis (note that making such an assumption can only make the estimation conservative). Under the above assumptions, we finally estimate the success probability \(p\) of solving the ASIS problem as the probability that, among those \((\sqrt{4/3})^b\) vectors, there is a vector \(\mathbf{x} = (\mathbf{x}_1^T, \mathbf{x}_2^T)^T\) satisfying \(\lVert \mathbf{x}_1 \rVert_\infty \le \max(\beta_1, \beta_2)\) and \(\lVert \mathbf{x}_2 \rVert_\infty \le \min(\beta_1, \beta_2)\). The total cost is then given by \(\mathrm{cost}_b/p\), where \(\mathrm{cost}_b\) is the cost of obtaining these \((\sqrt{4/3})^b\) vectors.

<!-- PDF page 47 -->

**8.2.2 Scaling and Randomizing.** We can also optimize the above attack in [19] by balancing the components of the target vector [35]. Formally, let \(c = \beta_2/\beta_1\) and define lattice

\[
\Lambda = \left\{ \mathbf{x} = \begin{pmatrix} c\mathbf{x}_1 \\ \mathbf{x}_2 \end{pmatrix} \in \mathbb{R}^{m_1+m_2} \;\middle\vert\; (\mathbf{I}_n \Vert \mathbf{A})\mathbf{v} = 0 \bmod q, \mathbf{v} = \begin{pmatrix} \mathbf{x}_1 \\ \mathbf{x}_2 \end{pmatrix} \in \mathbb{Z}^{m_1+m_2} \right\} .
\]

Then, the column vectors of matrix

\[
\mathbf{B} = \begin{pmatrix} c\mathbf{I}_{m_1} & 0 \\ 0 & \mathbf{I}_{m_2} \end{pmatrix} \begin{pmatrix} q\mathbf{I}_n & -\mathbf{A} \\ 0 & \mathbf{I}_{m_1+m_2-n} \end{pmatrix} \in \mathbb{R}^{(m_1+m_2)\times(m_1+m_2)}
\]

constitute a basis of lattice \(\Lambda\) of dimension \(d = m_1 + m_2\) and \(\det(\Lambda) = c^{m_1} q^n\). Clearly, we can get the solution \((\mathbf{x}_1^T, \mathbf{x}_2^T)^T \in \mathbb{Z}^{m_1+m_2}\) to the ASIS problem by finding out \(\mathbf{x} = (c\mathbf{x}_1^T, \mathbf{x}_2^T)^T \in \mathbb{R}^{m_1+m_2}\) with \(\lVert\mathbf{x}\rVert_\infty \le \beta_2\) on lattice \(\Lambda\). Note that when \(c \ne 1\) and \(m_1 \ge n\), the basis \(\mathbf{B}\) does not contain the trivial vectors \(q\mathbf{e}_i\), where \(\mathbf{e}_i\) denotes the \(i\)-th unit vector. We therefore forget the possible \(q\)-vectors and randomize the matrix \(\mathbf{B}\) to get \(\mathbf{B}'\) before running BKZ-\(b\) to get a reduced basis \(\hat{\mathbf{B}} \in \mathbb{Z}^{d\times d}\) as in [19]. Let \(\hat{\mathbf{B}}^* = (\hat{\mathbf{b}}_1^*, \ldots, \mathbf{b}_d^*)\) be the Gram-Schmidt orthogonalized matrix of \(\hat{\mathbf{B}}\). Denote \(\ell_i = \log_2(\lVert\hat{\mathbf{b}}_i^*\rVert)\). We have that there exists \(j \in \{1, \cdots, d\}\) such that:

- For the first \(j\) vectors, we have \(\ell_{j'} = -s \cdot (j - j' + 1)\) for each \(j' \in \{1, \ldots, j\}\);
- For the last \(d - j\) vectors, we have \(\ell_{j+1} = \ell_{j+2} = \cdots = \ell_d = 0\),

where \(s = \frac{1}{b-1}\log_2(\frac{b}{2\pi e}(\pi b)^{1/b}) < 0\) and \(j(j+1) = -\frac{2n\log_2 q}{s}\). Similary, by paying the cost of solving SVP problem on \(b\)-dimensional lattice, we obtain from \(\hat{\mathbf{B}} \in \mathbb{Z}^{d\times d}\) a sequence of \((\sqrt{4/3})^b\) vectors with \(\ell_2\)-norm roughly equal to \(2^{\ell_1}\). Similarly, we assume that the \((\sqrt{4/3})^b\) vectors follow the distribution below [19]: the coefficients for the 1-th to \(j\)-th dimension follow the Gaussian distribution with standard variance \(2^{\ell_1}/\sqrt{j}\), and the last \(d - j\) one are zero. Under the above assumptions, we estimate the success probability \(p\) of solving the ASIS problem as the probability that, among those \((\sqrt{4/3})^b\) vectors, there is a vector \(\mathbf{x} \in \mathbb{Z}^{m_1+m_2}\) satisfying \(\lVert\mathbf{x}\rVert_\infty \le \beta_2\). Finally, the total cost is then given by \(\text{cost}_b/p\) as before, where \(\text{cost}_b\) is the cost of obtaining these \((\sqrt{4/3})^b\) vectors.

*Remark 1.* In general, the BKZ lattice reduction attack is weaker than the scaling and randomizing attack. But when \(\max(\beta_1, \beta_2)\) is close to the \(q\), keeping the \(q\)-vectors in the former attack will be more useful than intentionally forgetting them. We thus always consider the two attacks in our concrete estimates.

**8.2.3 Cost Model for Solving SVP.** As discussed above, the attacks will first perform BKZ-\(b\) basis reduction and then solve the \(b\)-dimensional SVP problem to sufficient number of candidate vectors. As the former has to invoke the latter as a sub-routine polynomial times, we consider the conservative Core-SVP model [19], which simply use the cost \(\text{cost}_b\) of a single call to the \(b\)-dimensional SVP-solver as an estimate of the cost for getting the \((\sqrt{4/3})^b\) vectors for the above attacks. As before, we take \(2^{0.292b}\) (resp. \(2^{0.257b}\)) as the time cost of the best known classical (resp. quantum) algorithm for solving the \(b\)-dimensional SVP, as reported in [10] (resp. [14]).

<!-- PDF page 48 -->

### 8.3 Concrete Security Estimates

The complexity of the attacks depends on the attack type, the number of samples \(m\), and the block size \(b \in \mathbb{Z}\) used in the BKZ-\(b\) algorithm. Therefore, to obtain a conservative overall security estimation for Aigis-Sig\(^+\) under the three recommended parameter sets, we enumerate all possible values of \(m\) and \(b\). In details, Table 6 estimate the complexities of the three parameter sets of the underlying AMLWE problem against the aforementioned attacks, where the concrete security estimates against MATZOV\(^\dagger\) are derived from a code that modifies the publicly available implementation by Carrier et al. [13], which can be found at `https://github.com/kevin-carrier/CodedDualAttack`. For comparison, we also give the figures against the original MATZOV attack [30] given by the LWE estimator [3]. As shown in 6, the MATZOV\(^\dagger\) attack almost dominates the concrete estimates of LWE hardness for all parameters. Table 7 estimate the complexities of the three parameter sets of the underlying SelfTargetAMSIS (resp., AMSIS) problem for the UF-CMA (resp., SUF-CMA) security.

**Table 6:** The Concrete Security Estimates for the underlying AMLWE problem of Aigis-Sig\(^+\) (where \(C\) and \(Q\) denotes classical and quantum security, respectively)

|  | Primal | Dual | MATZOV | MATZOV\(^\dagger\) |
| --- | --- | --- | --- | --- |
| PARAMS I | C: (921,459,134) | C: (921,456,133) | **C: (1024,447,130)** | C: (1020,454,144) |
| PARAMS I | Q: (921,459,117) | Q: (921,456,117) | **Q: (1024,449,115)** | Q: (1020,509,133) |
| PARAMS II | C: (1821, 984, 287) | C: (1751,980,286) | C: (2048,941,275) | **C: (1826,927,271)** |
| PARAMS II | Q: (1821, 984, 252) | Q: (1751,980,251) | Q: (2048,948,243) | **Q: (1728,879,228)** |
| PARAMS III | C: (2971,1924,561) | C: (2971,1916,559) | C: (3566,1821,531) | **C: (2984,1782,521)** |
| PARAMS III | Q: (2971,1924,494) | Q: (2971,1916,492) | Q: (3566,1837,472) | **Q: (2829,1674,431)** |

**Table 7:** The Concrete Security Estimates for the underlying AMSIS problem of Aigis-Sig\(^+\) (where \(C\) and \(Q\) denotes classical and quantum security, respectively)

| Parameter Set | SelfTargetAMSIS \((m, b, sec)\) / BKZ | SelfTargetAMSIS \((m, b, sec)\) / BKZ-SR | AMSIS hardness \((m, b, sec)\) / BKZ | AMSIS hardness \((m, b, sec)\) / BKZ-SR |
| --- | --- | --- | --- | --- |
| PARAMS I | C: (2370,684,200) | C: (1790,477,139) | C: (2520,596,174) | **C: (1780,442,129)** |
| PARAMS I | Q: (2370,684,175) | Q: (1790,477,122) | Q: (2520,596,153) | **Q: (1780,442,113)** |
| PARAMS II | C: (4154,1241,362) | C: (3484,976,285) | C: (3939,1061,309) | **C: (3524,939,274)** |
| PARAMS II | Q: (4154,1241,318) | Q: (3484,976,250) | Q: (3939,1061,272) | **Q: (3524,939,241)** |
| PARAMS III | C: (7587,2308,675) | C: (7157,2001,585) | C: (7502,2237,653) | **C: (7102,1891,552)** |
| PARAMS III | Q: (7587,2308,593) | Q: (7157,2001,514) | Q: (7502,2237,574) | **Q: (7102,1891,485)** |

<!-- PDF page 49 -->

### 8.4 Attacks against Symmetric Primitives

The overall security of Aigis-Sig\(^+\) relies not only on the hardness of the underlying mathematical problems, but also closely on the security of several symmetric primitives it invokes, such as collision-resistant hash functions and pseudorandom number generators. In Sec. 5.2, we instantiate these primitives with SHA3. This instantiation rests on a clear security assumption: SHA3 provides the required collision resistance, preimage resistance, and pseudorandomness at the level matching our concrete security parameter in both the classical and quantum setting.

Crucially, Aigis-Sig\(^+\) is designed and proven secure by treating these symmetric primitives as idealised black boxes throughout the security reduction. This means that the proof does not depend on the internal details or specific algebraic structure of SHA3, but only on its external input-output behaviour and the expected security metrics. Such a highly modular abstraction offers strong cryptographic agility: in the future, should any major cryptanalytic breakthrough against SHA3 emerge—for instance, collision or preimage attacks significantly more efficient than anticipated—that would undermine the prescribed security strength in either the classical or quantum setting, we would not need to redesign the core public-key framework of Aigis-Sig\(^+\) nor invalidate its existing security reduction. In practice, one would simply replace SHA3 with another well-analysed, standardised algorithm that provides an equivalent interface, and the overall scheme architecture and core logic would remain unchanged, thereby swiftly restoring and maintaining the actual security margin of the scheme.

## 9 Side-Channel Vulnerabilities and Countermeasures

To the best of our knowledge, existing design and implementation of Aigis-Sig\(^+\) follow a constant-time design paradigm, where the execution time is independent of secret-dependent values. Consequently, timing-based side-channel leakage is not expected to be exploitable in practice.

Regarding physical side channels such as power consumption and electromagnetic leakage, although there exist constructions that aim to achieve leakage resilience, they often incur prohibitive overhead and are therefore impractical for real-world deployments. Instead, we argue that having a clear and systematic understanding of the inherent side-channel vulnerabilities of the algorithm, together with targeted and efficient countermeasures, is of primary importance for achieving practical security.

### 9.1 Security Analysis

Figures 5 and 6 illustrate the Aigis-Sig\(^+\) signature procedure and its side-channel vulnerabilities. Non-sensitive components are highlighted in blue, indicating that no protection is required, while sensitive components are marked in red.

We analyze the side-channel leakage of the Aigis-Sig\(^+\) signature algorithm by identifying all sensitive variables and operations during key generation and signing.

Public values can be assumed to be fully exposed, since they are deterministically derived from the seed \(\rho\). Similarly, \(tr\) is also deterministically generated

<!-- PDF page 50 -->

**Fig. 5:** Aigis-Sig\(^+\) key-generation procedure and side-channel vulnerabilities.

> **[Figure description]**
> Key-generation flow diagram. Circles are values, rectangles are operations. Blue (non-sensitive): tr, CRH, pk, t1, t0, t, Power2round, pkPack, \(\rho\), ExpandA, A. Red (sensitive): \(\zeta\), XOF2, rnd, ExpandS, s1, s2, K, the operation boxes "○" and "+". Arrows:
>
> 1. \(\zeta \to\) XOF2.
> 2. XOF2 \(\to \rho\), XOF2 \(\to\) rnd, XOF2 \(\to\) K (three outputs from one branching line).
> 3. \(\rho \to\) ExpandA \(\to\) A.
> 4. \(\rho \to\) pkPack (upward arrow).
> 5. rnd \(\to\) ExpandS \(\to\) s1.
> 6. A \(\to\) "○" box; s1 \(\to\) "○" box.
> 7. "○" box \(\to\) "+" box; s2 \(\to\) "+" box.
> 8. "+" box \(\to\) t.
> 9. t \(\to\) Power2round.
> 10. Power2round \(\to\) t1 and Power2round \(\to\) t0.
> 11. t0 \(\to\) pkPack.
> 12. pkPack \(\to\) pk (upward arrow).
> 13. pk \(\to\) CRH \(\to\) tr.

**Fig. 6:** Aigis-Sig\(^+\) signing procedure and side-channel vulnerabilities.


> **[Figure description]**
> Signing flow diagram. Circles are values, rectangles are operations. Blue (non-sensitive): tr, M, CRH, \(\mu\), \(\rho\), ExpandA, A, H, \(\tilde{c}\), SampleInBall, c (several copies), w1, r0 (second copy), z (second copy), +, ○ (the box with c and t0), t0, v, MakeHint, h, RejectSampling, SigPack, \(\sigma\). Red (sensitive): y, w, w0, Decompose, ExpandMASK, K, s1, s2, z (first copy), r0 (first copy), the "○", "+" and "\(-\)" boxes in the red part, the two RejcetSampling boxes. Arrows:
>
> 1. tr \(\to\) CRH; M \(\to\) CRH; CRH \(\to \mu\).
> 2. \(\mu \to\) H (long line along the top); \(\mu \to\) ExpandMASK.
> 3. K \(\to\) ExpandMASK (K is also a target of the "fail" arrows).
> 4. ExpandMASK \(\to\) y.
> 5. \(\rho \to\) ExpandA \(\to\) A.
> 6. A \(\to\) "○" box (red); y \(\to\) "○" box; "○" box \(\to\) w.
> 7. w \(\to\) Decompose; Decompose \(\to\) w1 and Decompose \(\to\) w0.
> 8. w1 \(\to\) H; H \(\to \tilde{c}\); \(\tilde{c} \to\) SampleInBall; SampleInBall \(\to\) c.
> 9. c \(\to\) "○" box (red); s1 \(\to\) "○" box; "○" box \(\to\) "+" box (red); y \(\to\) "+" box; "+" box \(\to\) z (red).
> 10. z (red) \(\to\) RejcetSampling (red). RejcetSampling \(\to\) K labelled "fail"; RejcetSampling \(\to\) z (blue) labelled "success".
> 11. c \(\to\) "○" box (red); s2 \(\to\) "○" box; "○" box \(\to\) "\(-\)" box (red); w0 \(\to\) "\(-\)" box; "\(-\)" box \(\to\) r0 (red).
> 12. r0 (red) \(\to\) RejcetSampling (red, upper). RejcetSampling \(\to\) K labelled "fail"; RejcetSampling \(\to\) r0 (blue) labelled "success".
> 13. c \(\to\) "○" box (blue); t0 \(\to\) "○" box; "○" box \(\to\) "+" box (blue); r0 (blue) \(\to\) "+" box; "+" box \(\to\) v.
> 14. v \(\to\) RejectSampling (blue, right of v); RejectSampling \(\to\) K labelled "fail".
> 15. v \(\to\) MakeHint; w1 \(\to\) MakeHint; MakeHint \(\to\) h; h \(\to\) RejectSampling (blue, lower); RejectSampling \(\to\) K labelled "fail" (long line along the right side); RejectSampling \(\to\) h (circle) labelled "success".
> 16. \(\tilde{c}\), h, z (blue circles) \(\to\) SigPack; SigPack \(\to\) \(\sigma\).

<!-- PDF page 51 -->

from \(\rho\) and does not require protection. The polynomial vector \(\mathbf{t}_0\) is obtained via Power2Round from \(\mathbf{t}\), where \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Although \(\mathbf{t}\) depends on secret values \(\mathbf{s}_1\) and \(\mathbf{s}_2\), recovering them from \(\mathbf{t}\) is infeasible under the hardness of AMLWE. Therefore, \(\mathbf{t}_0\) does not require protection.

*Key Generation.* During key generation, the randomness \(\xi\) must be masked, since it serves as the seed for all subsequent values (e.g., \(K\), \(\rho\)). Similarly, the seed \(rnd\) used to generate \(\mathbf{s}_1\) and \(\mathbf{s}_2\) must be masked. All operations involving secret values must be implemented using secure masked addition and multiplication.

*Signature Generation.* During signing, secret values \(\mathbf{s}_1\) and \(\mathbf{s}_2\) must always remain masked. In addition, the polynomial vector \(\mathbf{y}\) must also be masked, since from a valid signature \(\sigma = (\tilde{c}, \mathbf{z}, \mathbf{h})\) one obtains \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\), which allows the adversary to extract information about \(\mathbf{s}_1\) from leakage on \(\mathbf{y}\) [34].

Furthermore, the Decompose procedure must be redesigned. First, since from \(\mathbf{w} = \mathbf{A}\mathbf{y}\), the adversary can recover \(\mathbf{y}\) given \(\mathbf{w}\) and \(\mathbf{A}\). Second, if \(\mathbf{w}_0\) is unprotected, then from \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1, \mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\), one obtains \(\mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d = \mathbf{w}_1 \cdot 2\gamma_2 + \mathbf{w}_0 + c(\mathbf{t}_0 - \mathbf{s}_2)\). When \((\mathbf{w}_0)_{i,j} = 0\), the value \((\mathbf{t}_0 - \mathbf{s}_2)_{i,j}\) can be directly recovered. By collecting many signatures and performing template attacks to determine whether \((\mathbf{w}_0)_{i,j} = 0\), the adversary can recover the coefficients of \(\mathbf{s}_2\) [11].

Finally, rejection sampling involving

\[
\mathbf{z} = \mathbf{y} + c\mathbf{s}_1, \quad \mathbf{r}_0 = \mathbf{w}_0 - c\mathbf{s}_2
\]

must be performed securely, and all intermediate values must remain masked before acceptance.

### 9.2 A Discussion on Masking Countermeasures

Linear operations (e.g., polynomial addition, NTT, point-wise multiplication) can be computed in a share-wise manner. We focus on nonlinear components. Aigis-Sig\(^+\) shares substantial structural and implementation-level commonalities with ML-DSA (e.g., Dilithium), especially in its lattice-based construction, polynomial arithmetic, and rejection sampling workflow. This close correspondence allows existing masking techniques and design methodologies for ML-DSA to be systematically transferred and adapted to the Aigis-Sig\(^+\) setting. In the rest of this subsection, we denote \(d\) as the masked order.

*Masked Sampling of* \(\mathbf{y}\). In the unmasked setting, sampling a coefficient \(\mathbf{y}\) is straightforward: one simply samples an integer uniformly from the interval \([-\gamma_1, \gamma_1]\). Since \(\gamma_1\) is typically a power of two, this can be efficiently implemented by generating \(\log_2(\gamma_1) + 1\) random bits and applying a simple mapping.

However, this approach does not directly extend to the masked setting. When using arithmetic masking, each coefficient is represented as the sum of \(d\) shares modulo \(q\). Even if each share is independently sampled within \([-\gamma_1, \gamma_1]\), their modular sum may fall outside the desired interval due to wrap-around effects. As a result, the distribution of the reconstructed value is no longer guaranteed to be uniform over \([-\gamma_1, \gamma_1]\).

<!-- PDF page 52 -->

It converys that, masked sampling requires additional mechanisms to ensure that the final reconstructed value lies within the correct range while preserving both correctness and security, which significantly complicates the design compared to the unmasked case. In this respect, masked sampling of \(\mathbf{y}\) consists of the following two parts:

- Masking Keccak costs \(O(td^2)\), where \(t\) is the complexity of unmaseded Keccak;
- Converting bit vectors into randomness over \(\mathbb{Z}_q\) requires a change of masking domain, i.e., a Boolean-to-arithmetic conversion. Typical construction incurs a computational complexity of \(O(d^2 \log q)\) [9].

*Masked Decompose.* The Decompose procedure splits an element \(r \in \mathbb{Z}_q\) into a high part and a low part,

\[
r = r_1 \alpha + r_0,
\]

where \(r_1\) represents the most significant bits and \(r_0\) the least significant part. This decomposition is used in both signing and verification, in particular for norm checking and hint generation. From a side-channel perspective, Decompose constitutes a major challenge. The original algorithm involves conditional operations and special-case handling (e.g., centered reduction and boundary adjustments), which introduce non-linear control flow and data-dependent branches. Typical construction (e.g., [16]) of masking such operation incurs a computational complexity of \(O(d^2(\log q + \log d))\).

*Masked Rejection Sampling.* Masked rejection sampling is particularly challenging due to the need to securely evaluate acceptance conditions on masked values. In Aigis-Sig\(^+\), the quantities involved in rejection sampling, such as \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) and \(\mathbf{r} = \mathbf{w}_0 - c\mathbf{s}_2\), are represented in arithmetic sharing. However, the rejection conditions inherently involve comparisons and threshold checks, which are not directly supported in the arithmetic masking domain.

As a result, it is necessary to convert arithmetic shares into Boolean shares via a secure arithmetic-to-Boolean (A2B) conversion, enabling bitwise comparison and conditional evaluation. This conversion constitutes the main computational bottleneck. In particular, typical A2B construction (e.g., [16]) incurs a complexity of \(O(kd^2)\), where \(k\) is the bit-length of \(\mathbf{z}\) or \(\mathbf{r}\).

## References

1. Martin R. Albrecht, Florian Göpfert, Fernando Virdia, and Thomas Wunderer. Revisiting the expected cost of solving usvp and applications to lwe. In Tsuyoshi Takagi and Thomas Peyrin, editors, *Advances in Cryptology – ASIACRYPT 2017*, pages 297–322, Cham, 2017. Springer International Publishing.
2. Martin R. Albrecht and Yixin Shen. Quantum augmented dual attack. Cryptology ePrint Archive, Paper 2022/656, 2022.
3. Matin R. Albrecht, Rachel Player, and Sam Scott. On the concrete hardness of learning with errors. In *Journal of Mathematical Cryptology*, 9:169–203, oct 2015.
4. Erdem Alkim, Léo Ducas, Thomas Pöppelmann, and Peter Schwabe. Post-quantum key exchange-a new hope. In *USENIX Security Symposium*, volume 2016, 2016.

<!-- PDF page 53 -->

5. Andris Ambainis, Mike Hamburg, and Dominique Unruh. Quantum security proofs using semi-classical oracles. In *Advances in Cryptology - CRYPTO 2019 - 39th Annual International Cryptology Conference, Santa Barbara, CA, USA, August 18-22, 2019, Proceedings, Part II*, pages 269–295. Springer, 2019.
6. Shi Bai and Steven D. Galbraith. Lattice decoding attacks on binary lwe. In Willy Susilo and Yi Mu, editors, *Information Security and Privacy*, pages 322–337, Cham, 2014. Springer International Publishing.
7. Shi Bai and StevenD. Galbraith. An improved compression technique for signatures based on learning with errors. In Josh Benaloh, editor, *Topics in Cryptology – CT-RSA 2014*, volume 8366 of *Lecture Notes in Computer Science*, pages 28–47. Springer International Publishing, 2014.
8. Manuel Barbosa, Gilles Barthe, Christian Doczkal, Jelle Don, Serge Fehr, Benjamin Grégoire, Yu-Hsuan Huang, Andreas Hülsing, Yi Lee, and Xiaodi Wu. Fixing and mechanizing the security proof of fiat-shamir with aborts and dilithium. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023*, pages 358–389, Cham, 2023. Springer Nature Switzerland.
9. Gilles Barthe, Sonia Belaïd, Thomas Espitau, Pierre-Alain Fouque, Benjamin Grégoire, Mélissa Rossi, and Mehdi Tibouchi. Masking the GLP lattice-based signature scheme at any order. In Jesper Buus Nielsen and Vincent Rijmen, editors, *Advances in Cryptology - EUROCRYPT 2018 - 37th Annual International Conference on the Theory and Applications of Cryptographic Techniques, Tel Aviv, Israel, April 29 - May 3, 2018 Proceedings, Part II*, Lecture Notes in Computer Science, pages 354–384. Springer, 2018.
10. Anja Becker, Léo Ducas, Nicolas Gama, and Thijs Laarhoven. New directions in nearest neighbor searching with applications to lattice sieving. In *Proceedings of the Twenty-Seventh Annual ACM-SIAM Symposium on Discrete Algorithms*, SODA ’16, page 10–24, USA, 2016. Society for Industrial and Applied Mathematics.
11. Alexandre Berzati, Andersson Calle Viera, Maya Chartouni, Steven Madec, Damien Vergnaud, and David Vigilant. A practical template attack on crystals-dilithium. *IACR Cryptol. ePrint Arch.*, 2023:50, 2023.
12. J. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J. M. Schanck, P. Schwabe, G. Seiler, and D. Stehle. Crystals - kyber: A cca-secure module-lattice-based kem. In *2018 IEEE European Symposium on Security and Privacy (EuroS P)*, pages 353–367, April 2018.
13. Kevin Carrier, Charles Meyer-Hilfiger, Yixin Shen, and Jean-Pierre Tillich. Assessing the impact of a variant of matzov’s dual attack on kyber. In *Annual International Cryptology Conference*, pages 444–476. Springer, 2025.
14. André Chailloux and Johanna Loyer. Lattice sieving via quantum random walks. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021*, pages 63–91, Cham, 2021. Springer International Publishing.
15. Yuanmi Chen. Lattice reduction and concrete security of fully homomorphic encryption. *Dept. Informatique, ENS, Paris, France, PhD thesis*, 2013.
16. Jean-Sebastien Coron, Francois Gerard, Simon Montoya, and Rina Zeitoun. High-order polynomial comparison and masking lattice-based encryption. *IACR Trans. Cryptogr. Hardw. Embed. Syst.*, 2023(1):153–192, 2023.
17. Julien Devevey, Pouria Fallahpour, Alain Passelègue, and Damien Stehlé. A detailed analysis of fiat-shamir with aborts. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023*, pages 327–357, Cham, 2023. Springer Nature Switzerland.
18. Léo Ducas and Ludo N. Pulles. Does the dual-sieve attack on learning with errors even work? In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023*, pages 37–69, Cham, 2023. Springer Nature Switzerland.
19. Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, Peter Schwabe, Gregor Seiler, and Damien Stehlé. Crystals-dilithium: A lattice-based digital signature scheme. *IACR Transactions on Cryptographic Hardware and Embedded Systems*, 2018(1):238–268, Feb. 2018.
20. Amos Fiat and Adi Shamir. How to prove yourself: Practical solutions to identification and signature problems. In AndrewM. Odlyzko, editor, *Advances in Cryptology – CRYPTO ’86*, volume 263 of *Lecture Notes in Computer Science*, pages 186–194. Springer Berlin Heidelberg, 1987.
21. Ronald Aylmer Fisher and Frank Yates. *Statistical Tables for Biological, Agricultural and Medical Research*. Oliver & Boyd, 1938.
22. Lewis Glabush, Patrick Longa, Michael Naehrig, Chris Peikert, Douglas Stebila, and Fernando Virdia. FrodoKEM: A CCA-secure learning with errors key encapsulation mechanism. *IACR Communications in Cryptology*, 2(3), 2025.
23. Qian Guo and Thomas Johansson. Faster dual lattice attacks for solving lwe with applications to crystals. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021*, pages 33–62, Cham, 2021. Springer International Publishing.

<!-- PDF page 54 -->

24. Kelsey A. Jackson, Carl A. Miller, and Daochen Wang. Evaluating the security of crystals-dilithium in the quantum random oracle model. In Marc Joye and Gregor Leander, editors, *Advances in Cryptology – EUROCRYPT 2024*, pages 418–446, Cham, 2024. Springer Nature Switzerland.
25. Ravi Kannan. Minkowski’s convex body theorem and integer programming. *Mathematics of Operations Research*, 12(3):415–440, 1987.
26. Eike Kiltz, Vadim Lyubashevsky, and Christian Schaffner. A concrete treatment of fiat-shamir signatures in the quantum random-oracle model. In Jesper Buus Nielsen and Vincent Rijmen, editors, *Advances in Cryptology – EUROCRYPT 2018*, volume 10822 of *LNCS*, pages 552–586. Springer International Publishing, 2018.
27. Richard Lindner and Chris Peikert. Better key sizes (and attacks) for LWE-based encryption. In Aggelos Kiayias, editor, *Topics in Cryptology – CT-RSA 2011*, volume 6558 of *Lecture Notes in Computer Science*, pages 319–339. Springer Berlin Heidelberg, 2011.
28. Vadim Lyubashevsky. Fiat-Shamir with aborts: Applications to lattice and factoring-based signatures. In Mitsuru Matsui, editor, *Advances in Cryptology – ASIACRYPT 2009*, volume 5912 of *Lecture Notes in Computer Science*, pages 598–616. Springer Berlin / Heidelberg, 2009.
29. Vadim Lyubashevsky. Lattice signatures without trapdoors. In David Pointcheval and Thomas Johansson, editors, *Advances in Cryptology – EUROCRYPT 2012*, volume 7237 of *Lecture Notes in Computer Science*, pages 738–755. Springer Berlin Heidelberg, 2012.
30. IDF MATZOV. Report on the security of lwe: improved dual lattice attack, 2022. *URL: https://zenodo. org/record/6412487*, 2022.
31. Daniele Micciancio and Oded Regev. Lattice-based cryptography. In DanielJ. Bernstein, Johannes Buchmann, and Erik Dahmen, editors, *Post-Quantum Cryptography*, pages 147–191. Springer Berlin Heidelberg, 2009.
32. NIST. FIPS PUB 202: SHA-3 Standard: Permutation-based hash and extendable-output functions. Federal Information Processing Standards Publication 202, U.S. Department of Commerce, 2015.
33. Amaury Pouly and Yixin Shen. Provable dual attacks on learning with errors. In Marc Joye and Gregor Leander, editors, *Advances in Cryptology – EUROCRYPT 2024*, pages 256–285, Cham, 2024. Springer Nature Switzerland.
34. Vincent Quentin Ulitzsch, Soundes Marzougui, Mehdi Tibouchi, and Jean-Pierre Seifert. Profiling side-channel attacks on dilithium - A small bit-fiddling leak breaks it all. In Benjamin Smith and Huapeng Wu, editors, *Selected Areas in Cryptography - 29th International Conference, SAC 2022, Windsor, ON, Canada, August 24-26, 2022, Revised Selected Papers*, Lecture Notes in Computer Science, pages 3–32. Springer, 2022.
35. Jiang Zhang, Yu Yu, Shuqin Fan, Zhenfeng Zhang, and Kang Yang. Tweaking the asymmetry of asymmetric-key cryptography on lattices: Kems and signatures of smaller sizes. In Aggelos Kiayias, Markulf Kohlweiss, Petros Wallden, and Vassilis Zikas, editors, *PKC 2020*, pages 37–65. Springer, 2020.
36. Jiang Zhang, Yu Yu, Shuqin Fan, Zhenfeng Zhang, and Kang Yang. Tweaking the asymmetry of asymmetric-key cryptography on lattices: Kems and signatures of smaller sizes. In *IACR International Conference on Public-Key Cryptography*, pages 37–65. Springer, 2020.
37. Jieyu Zheng, Feng He, Shiyu Shen, Chenxi Xue, and Yunlei Zhao. Parallel small polynomial multiplication for dilithium: A faster design and implementation. In *Annual Computer Security Applications Conference, ACSAC 2022, Austin, TX, USA, December 5-9, 2022*, pages 304–317. ACM, 2022.

<!-- PDF page 55 -->

## Appendix A Proof of Theorem 1

In this appendix, we prove Theorem 1 according to the following three steps:

1. Recall that Aigis-Sig\(^+\) is obtained by applying the Fiat-Shamir with Aborts (FSwA) transformation to a three-move identification scheme. In Appendix A.1, we frist abstract the three-move identification scheme internally used by Aigis-Sig\(^+\), which we denote by Aigis-id. Then, we define two parameters and a zero-knowledge simulator of Aigis-id needed by the subsequent proof.
2. In Appendix A.2, we prove that in the ROM the SUF-CMA security of Aigis-Sig\(^+\) can be reduced to the UF-NMA security of Aigis-Sig\(^+\) and the computational unique response property of Aigis-id.
3. In Appendix A.3, we prove the UF-NMA security of Aigis-Sig\(^+\) in the ROM and prove that Aigis-id has the computational unique response property.

Finally, in Appendix A.4, by combining the results of Appendix A.2 and A.3, we prove the SUF-CMA security of Aigis-Sig\(^+\) in the ROM, i.e., Theorem 1. Before giving the proof, we first present some necessary definitions as follows.

**Fig. 7:** A canonical identification scheme \(\mathsf{ID} := (\mathsf{IGen}, \mathsf{P}, \mathsf{ChSet}, \mathsf{V})\).

> **[Figure description]**
> Protocol box titled "Identification scheme \(\mathsf{ID} := (\mathsf{IGen}, \mathsf{P}, \mathsf{ChSet}, \mathsf{V})\)". Two columns: **Prover** \(\mathsf{P}(sk)\) on the left and **Verifier** \(\mathsf{V}(pk)\) on the right.
>
> 1. Prover computes \((w, st) \leftarrow \mathsf{P}_1(sk)\).
> 2. Prover \(\to\) Verifier: \(w\).
> 3. Verifier computes \(c \leftarrow \mathsf{ChSet}\).
> 4. Verifier \(\to\) Prover: \(c\).
> 5. Prover computes \(z \leftarrow \mathsf{P}_2(sk, w, c, st)\).
> 6. Prover \(\to\) Verifier: \(z\).
> 7. Verifier computes \(\mathsf{V}(pk, w, c, z) \in \{0, 1\}\).

**Definition 3 (Canonical Identification Scheme).** A canonical identification scheme ID is defined as a tuple of algorithms \(\mathsf{ID} := (\mathsf{IGen}, \mathsf{P}, \mathsf{ChSet}, \mathsf{V})\).

- The key generation algorithm IGen takes system parameters \(par\) as input and returns public and secret key \((pk, sk)\). We assume that \(pk\) defines ChSet (the set of challenges), WSet (the set of commitments), and ZSet (the set of responses).
- The prover algorithm \(\mathsf{P} = (\mathsf{P}_1, \mathsf{P}_2)\) is split into two algorithms. \(\mathsf{P}_1\) takes as input the secret key \(sk\) and returns a commitment \(w \in \mathsf{WSet}\) and a state \(st\); \(\mathsf{P}_2\) takes as input the secret key \(sk\), a commitment \(w\), a uniform challenge \(c\), and a state \(st\) and returns a response \(z \in \mathsf{ZSet} \cup \perp\), where \(\perp \notin \mathsf{ZSet}\) is a special symbol indicating failure.

<!-- PDF page 56 -->

- The verifier algorithm V takes the public key pk and the conversation transcript as input and outputs a deterministic decision, 1 (acceptance) or 0 (rejection).

A more concise description of ID is also given in Fig. 7. We say ID is correct if for any possible transcripts \((w, c, z)\) satisfying \(z \neq \perp\), \(\mathsf{V}(pk, w, c, z) = 1\).

**Definition 4 (Commitment-Recoverable).** We say \(\mathsf{ID} := (\mathsf{IGen}, \mathsf{P}, \mathsf{ChSet}, \mathsf{V})\) is commitment-recoverable, if for any \((pk, sk)\) generated by \(\mathsf{IGen}\), \(c \in \mathsf{ChSet}\), and \(z \in \mathsf{ZSet}\) such that there exists some \(w \in \mathsf{WSet}\) make \(\mathsf{V}(pk, w, c, z) = 1\), then this \(w\) must be uniquie and can be publicly computed using a commitment recovery algorithm as \(w := \mathsf{Rec}(pk, c, z)\).

**Definition 5 (Accepting Honest-Verifier Zero-Knowledge).** We say \(\mathsf{ID} := (\mathsf{IGen}, \mathsf{P}, \mathsf{ChSet}, \mathsf{V})\) is an accepting Honest-Verifier Zero-Knowledge (acHVZK) with simulation error \(\zeta_{sk}\) if there exists a polynomial time algorithm \(\mathsf{ZKSim}\) that, when given the public key \(pk\), outputs \((w, c, z)\) with a distribution that has statistical distance at most \(\zeta_{sk}\) from the distribution of a transcript \((w, c, z)\) produced by an honest execution of the protocol conditioned on \(z \neq \perp\).

**Definition 6 (Computational Unique Response).** We say ID has the computational unique response (CUR) property if for any polynomial time adversary \(\mathcal{A}\), the following advantage function is negligible.

\[
\mathrm{Adv}^{\mathrm{CUR}}_{\mathsf{ID}}(\mathcal{A}) := \Pr\left[\begin{array}{l} \mathsf{V}(pk, w, c, z) = 1, \\ \mathsf{V}(pk, w, c, z') = 1 \wedge z \neq z' \end{array} : \begin{array}{l} (pk, sk) \leftarrow \mathsf{IGen}, \\ (w, c, z, z') \leftarrow \mathcal{A}(pk) \end{array}\right] .
\]

**FSwA for Commitment-Recoverable Identification Scheme.** Let \(\mathsf{ID} = (\mathsf{IGen}, \mathsf{P}, \mathsf{ChSet}, \mathsf{V})\) be a commitment-recoverable identification scheme with commitment recovery algorithm Rec. Let \(\mathsf{H} : \mathsf{WSet} \times \mathcal{M} \to \mathsf{ChSet}\) be a hash function. The FSwA transformation converts ID into a signature scheme \(\mathsf{FSwA}[\mathsf{ID}, \mathsf{H}]\) (with message space \(\mathcal{M}\)) as shown in Fig. 8.

**\(\mathsf{FSwA}[\mathsf{ID}, \mathsf{H}].\mathsf{KeyGen}\)**

1: \((pk, sk) \leftarrow \mathsf{IGen}\) \
2: **return** \((pk, sk)\)

**\(\mathsf{FSwA}[\mathsf{ID}, \mathsf{H}].\mathsf{Sign}(sk, m)\)**

1: **while** \(z = \perp\) **do** \
2: &emsp;\((w, st) \leftarrow \mathsf{P}_1(sk)\) \
3: &emsp;\(c = \mathsf{H}(w, m)\) \
4: &emsp;\(z \leftarrow \mathsf{P}_2(sk, w, c, st)\) \
5: **end** \
6: **return** \((c, z)\)

**\(\mathsf{FSwA}[\mathsf{ID}, \mathsf{H}].\mathsf{V}(pk, m, (c, z))\)**

1: \(w := \mathsf{Rec}(pk, c, z)\) \
2: **return** \(\llbracket \mathsf{V}(pk, w, c, z) \rrbracket \wedge \llbracket c = \mathsf{H}(w, m) \rrbracket\)

**Fig. 8:** The constituting algorithms of \(\mathsf{FSwA}[\mathsf{ID}, \mathsf{H}]\) for commitment-recoverable ID.

### A.1 Rewrite Aigis-Sig<sup>+</sup> via the FSwA Transformation

In this section, we first recall the description of Aigis-Sig<sup>+</sup>, which is given in Fig. 9. Then, we define an identification scheme Aigis.id as shown in Fig. 10, where the

<!-- PDF page 57 -->

set of challenges \(\mathsf{ChSet}\) is defined as \(\mathsf{ChSet} = \{c \in R_q \mid \lVert c \rVert_\infty = 1 \wedge \lVert c \rVert_1 = \tau\}\), the set of commitments \(\mathsf{WSet}\) is defined as \(\mathsf{WSet} = R_q^k\)<sup>8</sup>, and \(\mathsf{ZSet} = \bar{S}^{\ell}_{\gamma_1 - \beta_1} \times \mathbf{B}_{64,15,\omega}\).

**Aigis.sig.KeyGen**

1: \(\mathbf{A} \xleftarrow{\$} R_q^{k \times \ell}\) \
2: \((\mathbf{s}_1, \mathbf{s}_2) \leftarrow S_{\eta_1}^{\ell} \times S_{\eta_2}^{k}\) \
3: \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\) \
4: \((\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}, d)\) \
5: \(pk = (\mathbf{A}, \mathbf{t}_1)\) \
6: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
7: **return** \((pk, sk)\)

**Aigis.sig.Verify\((pk, m; c, (\mathbf{z}, \mathbf{h}))\)**

1: \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\) \
2: \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\) \
3: **return** \(\llbracket \mathbf{z} \in \bar{S}^{\ell}_{\gamma_1 - \beta} \rrbracket \wedge \llbracket \mathbf{h} \in \mathbf{B}_{64,15,\omega} \rrbracket \wedge\) \
4: &emsp;&emsp;&emsp;\(\llbracket c = \mathsf{H}(\mathbf{w}_1', m) \rrbracket \wedge\) \
5: &emsp;&emsp;&emsp;\(\llbracket \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1' \cdot 2\gamma_2 \in \bar{S}^{k}_{\gamma_3} \rrbracket\)

**Aigis.sig.Sign\((sk, m \in \mathcal{M})\)**

1: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
2: **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** \
3: &emsp;\(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}\) \
4: &emsp;\(\mathbf{w} = \mathbf{A}\mathbf{y}\) \
5: &emsp;\(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
6: &emsp;\(c = \mathsf{H}(\mathbf{w}_1, m)\) \
7: &emsp;\(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1,\ \mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2\) \
8: &emsp;**if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1 - \beta_1} \vee \mathbf{r} \notin \bar{S}^{k}_{\gamma_2 - \beta_2 - \eta_1}\) \
9: &emsp;&emsp;\((\mathbf{z}, \mathbf{h}) = \perp\) \
10: &emsp;\(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
11: &emsp;**if** \(\mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) \
12: &emsp;&emsp;\((\mathbf{z}, \mathbf{h}) = \perp\) \
13: **end** \
14: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**Fig. 9:** The constituting algorithms of \(\mathsf{Aigis\text{-}Sig}^{+}\). Here \(\mathcal{M}\) denotes the message space and \(\mathsf{H}\) is a hash function with input sapce \(R_q^k \times \mathcal{M}\) and output space \(\{c \in R_q \mid \lVert c \rVert_\infty = 1 \wedge \lVert c \rVert_1 = \tau\}\).

One can observe that the correctness of Aigis.id follows from the correctness of Aigis-Sig<sup>+</sup>. In addition, for any \((pk, sk)\) generated by Aigis.id.Gen, \(c \in \mathsf{ChSet}\), and \((\mathbf{z}, \mathbf{h}) \in \mathsf{ZSet}\), if there exists some \(w \in \mathsf{WSet}\) make \(\mathsf{Aigis.id.V}(pk, w, c, (\mathbf{z}, \mathbf{h})) = 1\), such \(w\) must be unique and equal to \(\mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\). Thus, by defining

\[
\mathsf{Rec}(pk, c, (\mathbf{z}, \mathbf{h})) := \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2),
\]

the identification scheme Aigis.id is actually commitment-recoverable and Rec is the corrspeonding commitment recovery algorithm.

Based on the descriptions of Aigis-Sig<sup>+</sup> and Aigis.id given in Figs. 9 and 10, we have \(\mathsf{Aigis\text{-}Sig}^{+} = \mathsf{FSwA}[\mathsf{Aigis.id}, \mathsf{H}]\), where \(\mathsf{H}\) is a hash function with input space \(\mathsf{WSet} \times \mathcal{M}\) and output space \(\mathsf{ChSet} = \{c \in R_q \mid \lVert c \rVert_\infty = 1 \wedge \lVert c \rVert_1 = \tau\}\). That is, Aigis-Sig<sup>+</sup> is a signature scheme obtained by applying the FSwA transformation on the (Commitment-Recoverable) identification scheme Aigis.id. In the following, we define two parameters related to Aigis.id:

\[
\begin{aligned}
p_{sk} &:= \Pr\left[z = \perp : \begin{array}{l} (w, st) \leftarrow \mathsf{Aigis.id.P}_1(sk), c \leftarrow \mathsf{ChSet} \\ z \leftarrow \mathsf{Aigis.id.P}_2(sk, w, c, st) \end{array}\right], \\
\epsilon &:= \max_{\mathbf{x} \in \mathsf{WSet}} \Pr\left[\mathsf{HighBits}(\mathbf{w}, 2\gamma_2) = \mathbf{x} : \mathbf{w} \leftarrow R_q^k\right] .
\end{aligned} \tag{7}
\]

<sup>8</sup> This is reasonable since \(\mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\) for any \(\mathbf{A} \in R_q^{k \times \ell}\) and \(\mathbf{y} \in \bar{S}^{\ell}_{\gamma_1}\) must belong to the set \(R_q^k\).

<!-- PDF page 58 -->

Here \(p_{sk}\) denotes the probability that Aigis.id generates a transcript \((w, c, z)\) with \(z = \perp\), and \(\epsilon\) denotes the guessing probability of the higher bits of \(\mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\), where \(\mathbf{w}\) is uniformly sampled from \(R_q^k\). These two parameters will be used by later proofs, and we point out that \(p_{sk}\) is defined for a fixed \((pk, sk)\) pair sampled by Aigis.id.Gen while \(\epsilon\) is independent of \((pk, sk)\).

**Aigis.id.Gen**

1: \(\mathbf{A} \xleftarrow{\$} R_q^{k \times \ell}\) \
2: \((\mathbf{s}_1, \mathbf{s}_2) \leftarrow S_{\eta_1}^{\ell} \times S_{\eta_2}^{k}\) \
3: \(\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\) \
4: \((\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}, d)\) \
5: \(pk = (\mathbf{A}, \mathbf{t}_1)\) \
6: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
7: **return** \((pk, sk)\)

**Aigis.id.V\((pk, w = \mathbf{w}_1, c \in \mathsf{ChSet}, z = (\mathbf{z}, \mathbf{h}))\)**

1: \(\mathsf{pk} = (\mathbf{A}, \mathbf{t}_1)\) \
2: \(\mathbf{w}_1' = \mathsf{UseHint}(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\) \
3: **return** \(\llbracket \mathbf{z} \in \bar{S}^{\ell}_{\gamma_1 - \beta} \rrbracket \wedge \llbracket \mathbf{h} \in \mathbf{B}_{64,15,\omega} \rrbracket \wedge\) \
4: &emsp;&emsp;&emsp;\(\llbracket \mathbf{w}_1 = \mathbf{w}_1' \rrbracket \wedge\) \
5: &emsp;&emsp;&emsp;\(\llbracket \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1 \cdot 2\gamma_2 \in \bar{S}^{k}_{\gamma_3} \rrbracket\)

**Aigis.id.\(\mathsf{P}_1\)\((sk)\)**

1: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
2: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}\) \
3: \(\mathbf{w} = \mathbf{A}\mathbf{y}\) \
4: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
5: **return** \((w = \mathbf{w}_1, st = (\mathbf{A}\mathbf{y}, \mathbf{y}))\)

**Aigis.id.\(\mathsf{P}_2\)\((sk, w = \mathbf{w}_1, c \in \mathsf{ChSet}, st = (\mathbf{A}\mathbf{y}, \mathbf{y}))\)**

1: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
2: \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1,\ \mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2\) \
3: **if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1 - \beta_1} \vee \mathbf{r} \notin \bar{S}^{k}_{\gamma_2 - \beta_2 - \eta_1}\) \
4: &emsp;\(z = \perp\) \
5: \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
6: **if** \(\mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega},\ z = \perp\) \
7: **return** \(z = (\mathbf{z}, \mathbf{h})\)

**Fig. 10:** The constituting algorithms of Aigis.id.

Next, we introduce Lemma 3, which shows that Aigis.id is a perfect acHVZK. The algorithm ZKSim constructed in this lemma will also be used by later proofs.

**Lemma 3.** Aigis.id is a perfect acHVZK, i.e., the transcripts \((w, c, z)\) generated by RealTrans and ZKSim as shown in Fig. 11 have the same distribution.

*Proof.* For any \(c \in \mathsf{ChSet}\) and \(\mathbf{s}_1 \in \bar{S}^{\ell}_{\eta_1}\), since \(c \in \mathsf{ChSet}\) implies \(\lVert c \rVert_1 = \tau\), we have \(\lVert c\mathbf{s}_1 \rVert_\infty \le \lVert c \rVert_1 \cdot \lVert \mathbf{s}_1 \rVert_\infty \le \tau \cdot \eta_1 = \beta_1\), where the last equation is guaranteed by our parameter selection. Hence, for any \(\mathbf{z}' \in \bar{S}^{\ell}_{\gamma_1 - \beta_1}\), we have \(\mathbf{z}' - c\mathbf{s}_1 \in \bar{S}^{\ell}_{\gamma_1}\), and thus

\[
\Pr_{y \leftarrow \bar{S}^{\ell}_{\gamma_1}} \left[\mathbf{y} + c\mathbf{s}_1 = \mathbf{z}'\right] = \Pr_{y \leftarrow \bar{S}^{\ell}_{\gamma_1}} \left[\mathbf{y} = \mathbf{z}' - c\mathbf{s}_1\right] = 1 / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert .
\]

This means that, for any \(\mathbf{z}' \in \bar{S}^{\ell}_{\gamma_1 - \beta_1}\), there exists exactly one \(\mathbf{y}\) (i.e., \(\mathbf{y} = \mathbf{z}' - c\mathbf{s}_1\)) in the set \(\bar{S}^{\ell}_{\gamma_1}\) such that \(\mathbf{y} + c\mathbf{s}_1 = \mathbf{z}'\) holds. Thus, for the uniformly sampled \(\mathbf{y}\) from \(\bar{S}^{\ell}_{\gamma_1}\), the probability that \(\mathbf{y} + c\mathbf{s}_1\) takes each value in \(\bar{S}^{\ell}_{\gamma_1 - \beta_1}\) is identical, equal to \(1 / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert\). Furthermore, the probability that \(\mathbf{y} + c\mathbf{s}_1\) lies in \(\bar{S}^{\ell}_{\gamma_1 - \beta_1}\) is \(\lvert \bar{S}^{\ell}_{\gamma_1 - \beta_1} \rvert / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert\). Therefore, instead of repeatly sampling \(y \leftarrow \bar{S}^{\ell}_{\gamma_1}\) and \(c \leftarrow \mathsf{ChSet}\) to ensure that \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) lies in \(\bar{S}^{\ell}_{\gamma_1 - \beta_1}\), we can perform the following equivalent operation:

- With probability \(1 - \lvert \bar{S}^{\ell}_{\gamma_1 - \beta_1} \rvert / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert\), restart; with probability \(\lvert \bar{S}^{\ell}_{\gamma_1 - \beta_1} \rvert / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert\), sample \(\mathbf{z} \leftarrow \bar{S}^{\ell}_{\gamma_1 - \beta_1}\) and \(c \leftarrow \mathsf{ChSet}\), and then set \(\mathbf{y} = \mathbf{z} - c\mathbf{s}_1\).

<!-- PDF page 59 -->

**\(\mathsf{RealTrans}(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0))\)**

1: **while** \(z = \perp\) **do** \
2: &emsp;\(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}\) \
3: &emsp;\(\mathbf{w} = \mathbf{A}\mathbf{y}\) \
4: &emsp;\(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
5: &emsp;\(c \leftarrow \mathsf{ChSet}\) \
6: &emsp;\(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) \
7: &emsp;\(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2\) \
8: &emsp;**if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1 - \beta_1} \vee \mathbf{r} \notin \bar{S}^{k}_{\gamma_2 - \beta_2 - \eta_1}\) \
9: &emsp;&emsp;\(z = \perp\) \
10: &emsp;\(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
11: &emsp;**if** \(\mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) \
12: &emsp;&emsp;\(z = \perp\) \
13: **end** \
14: **return** \((w = \mathbf{w}_1, c, z = (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{ZKSim}(\mathbf{A}, \mathbf{t})\)**

1: **while** \(z = \perp\) **do** \
2: &emsp;with probability \(1 - \lvert \bar{S}^{\ell}_{\gamma_1 - \beta_1} \rvert / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert,\ z = \perp\) \
3: &emsp;with probability \(\lvert \bar{S}^{\ell}_{\gamma_1 - \beta_1} \rvert / \lvert \bar{S}^{\ell}_{\gamma_1} \rvert,\) **do** \
4: &emsp;&emsp;\((\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}, d)\) \
5: &emsp;&emsp;\(\mathbf{z} \leftarrow \bar{S}^{\ell}_{\gamma_1 - \beta_1}\) \
6: &emsp;&emsp;\(c \leftarrow \mathsf{ChSet}\) \
7: &emsp;&emsp;\(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2)\) \
8: &emsp;&emsp;\(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0\) \
9: &emsp;&emsp;**if** \(\mathbf{r} \notin \bar{S}^{k}_{\gamma_2 - \beta_2 - \eta_1} \vee \mathbf{v} \notin \bar{S}^{k}_{\gamma_3},\ z = \perp\) \
10: &emsp;&emsp;\(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2)\) \
11: &emsp;&emsp;\(\mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
12: &emsp;&emsp;**if** \(\mathbf{h} \notin \mathbf{B}_{64,15,\omega},\ z = \perp\) \
13: **end** \
14: **return** \((w = \mathbf{w}_1, c, z = (\mathbf{z}, \mathbf{h}))\)

**Fig. 11:** The two algorithms RealTrans and ZKSim. It is noted that ZKSim makes use of \((\mathbf{A}, \mathbf{t})\), instead of the public key \(pk = (\mathbf{A}, \mathbf{t}_1)\). Nevertheless, we can still state that ZKSim employs \(pk\) without loss of generality. This is because, ZKSim is actually an artificial algorithm designed to serve the reduction algorithms in the security proof, and such reduction algorithms (e.g., adversaries attacking the AMLWE problem) are able to obtain both \(\mathbf{A}\) and \(\mathbf{t}\).

<!-- PDF page 60 -->

The above operation is exactly what ZKSim performs.

In addition to checking \(\mathbf{z}\), RealTrans also needs to check the \(\mathbf{r}\), \(\mathbf{v}\), and \(\mathbf{h}\). Here we first present the following computations:

\[
\mathbf{A}\mathbf{y} - c\mathbf{s}_2 = \mathbf{A}\mathbf{z} - c\mathbf{A}\mathbf{s}_1 - c\mathbf{s}_2 = \mathbf{A}\mathbf{z} - c\mathbf{t}.
\]

Based on the above equation, we have

\[
\begin{aligned}
\mathbf{r} &= \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2 \overset{(a)}{=} \mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2) = \mathsf{LowBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2), \\
\mathbf{v} &= \mathbf{r} + c\mathbf{t}_0 = \mathsf{LowBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2) + c\mathbf{t}_0, \\
\mathbf{w}_1 &= \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) \overset{(b)}{=} \mathsf{HighBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{z} - c\mathbf{t}, 2\gamma_2).
\end{aligned}
\]

Here \((a)\) and \((b)\) hold because, under the condition that \(\lVert c\mathbf{s}_2 \rVert_\infty \le \beta_2\)<sup>9</sup> and \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2 \in \bar{S}^{k}_{\gamma_2 - \beta_2 - \eta_1} \subseteq \bar{S}^{k}_{\gamma_2 - \beta_2}\), by using Lemma 1 we can derive that \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2 = \mathsf{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2)\) and \(\mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2)\). Hence, the checks performed by Trans and ZKSim on \(\mathbf{r}\), \(\mathbf{v}\), \(\mathbf{h}(= \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2))\) are identical, and the \(\mathbf{w}_1\) generated by them are also identical. This means that the outputs \((w = \mathbf{w}_1, c, z = (\mathbf{z}, \mathbf{h}))\) of RealTrans and ZKSim have the same distribution. This completes the proof of Lemma 3. \(\square\)

### A.2 SUF-CMA-to-UF-NMA Reduction of Aigis-Sig<sup>+</sup> in the ROM

In this section, we prove the following theorem, which shows that in the ROM the SUF-CMA security of Aigis-Sig<sup>+</sup>(= \(\mathsf{FSwA}[\mathsf{Aigis.id}, \mathsf{H}]\)) can be reduced to the UF-NMA security of Aigis-Sig<sup>+</sup> and the CUR property of Aigis.id.

**Theorem 3.** Let \(\bar{p}\) and \(\varGamma_p\) be such that \(0 < \bar{p} < 1\) and \(p_{sk} \le \bar{p}\) for all \(sk \in \varGamma_p\), where \(p_{sk}\) is defined in Eq. (7). Let \(\mathcal{A}\) be a SUF-CMA adversary against Aigis-Sig<sup>+</sup>, making \(q_{\mathsf{S}}\) classical queries to the signning oracle and \(q_{\mathsf{H}}\) classical queries to the random oracle \(\mathsf{H}\). Then we can construct an adversary \(\mathcal{B}\) against the UF-NMA security of Aigis-Sig<sup>+</sup>, an adversary \(\mathcal{C}\) against the CUR property of Aigis.id, and an adversary \(\mathcal{D}\) against the AMLWE assumption such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le{} & \mathrm{Adv}^{\text{UF-NMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{B}) + \mathrm{Adv}^{\text{CUR}}_{\mathsf{Aigis.id}}(\mathcal{C}) + \frac{4q_{\mathsf{S}}}{(1 - \bar{p})^2} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{D}) \\
& + \frac{q_{\mathsf{S}} \cdot (2q_{\mathsf{H}} + q_{\mathsf{S}})}{(1 - \bar{p})^2} \cdot \epsilon + \frac{3q_{\mathsf{S}}}{1 - \bar{p}} \cdot \Pr[sk \notin \varGamma_p].
\end{aligned}
\]

Here \(\mathcal{B}\) makes at most \(q_{\mathsf{H}}\) classical queries to \(\mathsf{H}\), \(\epsilon\) is defined in Eq. (7), the probability \(\Pr[sk \notin \varGamma_p]\) is taken over \((pk, sk) \leftarrow \mathsf{Aigis.id.Gen}\), and the running times of \(\mathcal{B}\), \(\mathcal{C}\) and \(\mathcal{D}\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* We introduce a sequence of games as shown in Fig. 12 to prove this theorem.

<sup>9</sup> Similar to \(\lVert c\mathbf{s}_1 \rVert_\infty \le \beta_1\), we have \(\lVert c\mathbf{s}_2 \rVert_\infty \le \lVert c \rVert_1 \cdot \lVert \mathbf{s}_2 \rVert_\infty \le \tau \cdot \eta_2 = \beta_2\), where the last equation is guaranteed by our parameter selection.

<!-- PDF page 61 -->

**Game \(\mathbf{G_0}\):** This game is the SUF-CMA security game of Aigis-Sig<sup>+</sup> with the adversary \(\mathcal{A}\) in the ROM. Obviously, we have

\[
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) = \Pr\left[1 \leftarrow \mathbf{G_0}\right] . \tag{8}
\]

**Game \(\mathbf{G_1}\):** This game is the same as \(\mathbf{G_0}\), except that in the loop body \(\mathsf{Query}\) of the signing oracle, the \(\mathbf{w}\) is generated by \(\mathbf{A}\mathbf{y} + \mathbf{e}\), where \(\mathbf{e} \leftarrow S^{k}_{\eta_1}\).

To analyze the game hop \(\mathbf{G_0}\) to \(\mathbf{G_1}\), we introduce Lemma 4, which shows that the two signing oracles of games \(\mathbf{G_0}\) and \(\mathbf{G_1}\) are equivalent. Thus,

\[
\Pr\left[1 \leftarrow \mathbf{G_0}\right] = \Pr\left[1 \leftarrow \mathbf{G_1}\right] . \tag{9}
\]

The proof of Lemma 4 relies on Lemma 1, which guarantees that \(\mathbf{A}\mathbf{y}\) and \(\mathbf{A}\mathbf{y} + \mathbf{e}\) have the same high-order bits, provided the output \((\mathbf{z}, \mathbf{h})\) of \(\mathsf{Aigis.P}_2\) is not \(\perp\).

**Lemma 4.** The signing oracles of games \(\mathbf{G_0}\) and \(\mathbf{G_1}\) are equivalent, i.e., for any message \(m\), the signatures generated by them have the same distribution.

*Proof.* The full proof of this lemma is given in Appendix A.5.

**Game \(\mathbf{G_2}\):** This game is the same as \(\mathbf{G_1}\), except that the loop body \(\mathsf{Query}\) of the signing oracle is replaced with \(\mathsf{Prog}\). Compared with \(\mathsf{Query}\), \(\mathsf{Prog}\) no longer queries \(\mathsf{H}\) to get the challenge \(c\); instead, it dircetly samples \(c \leftarrow \mathsf{ChSet}\) and reprograms \(\mathsf{H}\) into \(\mathsf{H}[(\mathbf{w}_1, m) \to c]\) before giving its return, where \(\mathsf{H}[(\mathbf{w}_1, m) \to c]\) is a new oracle identical to \(\mathsf{H}\) but the return for \((\mathbf{w}_1, m)\) is \(c\).

We analyze the game hop \(\mathbf{G_1}\) to \(\mathbf{G_2}\) via a standard hybrid argument. Denote the signing oracle queried in game \(\mathbf{G_2}\) as \(\mathsf{Sign}_2\). Then, we define a new game for \(i \in \{0, 1, \ldots, q_{\mathsf{S}}\}\) as:

- \(\mathbf{G}^{i}_{\mathbf{2}}\): same as \(\mathbf{G_1}\) except that the first \(i\) signing queries are answered by \(\mathsf{Sign}_2\).

Thus, the game \(\mathbf{G}^{0}_{\mathbf{2}}\) (resp. \(\mathbf{G}^{q_{\mathsf{S}}}_{\mathbf{2}}\)) is exactly the game \(\mathbf{G_1}\) (resp. \(\mathbf{G_2}\)). Next, for two adjacent games \(\mathbf{G}^{i}_{\mathbf{2}}\) and \(\mathbf{G}^{i+1}_{\mathbf{2}}\), we can prove the following lemma.

**Lemma 5.** For any \(i \in \{0, 1, \ldots, q_{\mathsf{S}} - 1\}\), we can construct an AMLWE adversary \(\mathcal{A}_i\) such that \(\left\lvert \Pr[1 \leftarrow \mathbf{G}^{i}_{\mathbf{2}}] - \Pr[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{2}}] \right\rvert \le \frac{2}{(1 - \bar{p})^2} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i) + \frac{q_{\mathsf{H}} + q_{\mathsf{S}}}{(1 - \bar{p})^2} \cdot \epsilon + \frac{2}{1 - \bar{p}} \cdot \Pr[sk \notin \varGamma_p]\), and the running time of \(\mathcal{A}_i\) is roughly the same as that of \(\mathcal{A}\).

*Proof.* The full proof of this lemma is given in Appendix A.6. \(\square\)

Define \(\mathcal{D}_1\) as an AMLWE adversary that first samples \(i \leftarrow \{0, 1, \ldots, q_{\mathsf{S}} - 1\}\) and then runs the \(\mathcal{A}_i\) of Lemma 5. Obviously, we have \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{D}_1) = 1 / q_{\mathsf{S}} \cdot \sum_{i=0}^{q_{\mathsf{S}} - 1} \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i)\). Thus, by using Lemma 5, we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G_1}\right] - \Pr\left[1 \leftarrow \mathbf{G_2}\right] \right\rvert \\
\le{} & \sum_{i=0}^{q_{\mathsf{S}} - 1} \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{i}_{\mathbf{2}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{2}}\right] \right\rvert \\
\le{} & \frac{2q_{\mathsf{S}}}{(1 - \bar{p})^2} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{D}_1) + \frac{q_{\mathsf{S}} \cdot (q_{\mathsf{H}} + q_{\mathsf{S}})}{(1 - \bar{p})^2} \cdot \epsilon + \frac{2q_{\mathsf{S}}}{1 - \bar{p}} \cdot \Pr[sk \notin \varGamma_p].
\end{aligned} \tag{10}
\]

<!-- PDF page 62 -->

**GAMES \(\mathbf{G_0}\)-\(\mathbf{G_7}\)**

1: \((pk, sk) \leftarrow \mathsf{Aigis.id.Gen}\) //\(\mathbf{G_0}\)-\(\mathbf{G_7}\) \
2: \(\mathrm{Q} = \varnothing\) //\(\mathbf{G_0}\)-\(\mathbf{G_7}\) \
3: \(\mathrm{D} = \varnothing\) //\(\mathbf{G_6}\)-\(\mathbf{G_7}\) \
4: \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) \leftarrow \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk)\) //\(\mathbf{G_0}\)-\(\mathbf{G_7}\) \
5: **if** \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) \in \mathrm{Q},\) **return** \(0\) //\(\mathbf{G_0}\)-\(\mathbf{G_7}\) \
6: **if** \(\mathsf{H}(\mathbf{w}^*, m^*) \neq \mathsf{H}'(\mathbf{w}^*, m^*),\) **return** \(0\) //\(\mathbf{G_7}\) \
7: \(\mathbf{w}^* = \mathsf{UseHint}(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\) //\(\mathbf{G_0}\)-\(\mathbf{G_7}\) \
8: **return** \(\llbracket c^* = \mathsf{H}(\mathbf{w}^*, m^*) \rrbracket\) //\(\mathbf{G_0}\)-\(\mathbf{G_7}\) \
9: \(\wedge\ \llbracket \mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1 \rrbracket\)

**\(\mathsf{Sign}(sk, m)\)**

1: **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** \
2: &emsp;\((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Query}(sk, m)\) //\(\mathbf{G_0}\)-\(\mathbf{G_1}\) \
3: &emsp;\((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Prog}(sk, m)\) //\(\mathbf{G_2}\) \
4: &emsp;\((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Trans}(sk, m)\) //\(\mathbf{G_3}\)-\(\mathbf{G_4}\) \
5: **end** \
6: \(\mathrm{Q} = \mathrm{Q} \cup (m, c, (\mathbf{z}, \mathbf{h}))\) \
7: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Sign}(pk, m)\)**

1: \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{ZKSim}(pk)\) //\(\mathbf{G_5}\)-\(\mathbf{G_7}\) \
2: \(\mathsf{H} \leftarrow \mathsf{H}[(\mathbf{w}_1, m) \to c]\) //\(\mathbf{G_5}\) \
3: **if** \(\exists c'\) such that \((\mathbf{w}_1, m, c') \in \mathrm{D}\) //\(\mathbf{G_6}\)-\(\mathbf{G_7}\) \
4: &emsp;\(\mathrm{D} = \mathrm{D} \backslash (\mathbf{w}_1, m, c')\) \
5: \(\mathrm{D} = \mathrm{D} \cup (\mathbf{w}_1, m, c)\) \
6: \(\mathrm{Q} = \mathrm{Q} \cup (m, c, (\mathbf{z}, \mathbf{h}))\) \
7: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{H}(\mathbf{w}, m)\)**

1: **if** \(\exists c\) s.t. \((\mathbf{w}_1, m, c) \in \mathrm{D},\) **return** \(c\) //\(\mathbf{G_6}\)-\(\mathbf{G_7}\) \
2: **return** \(\mathsf{H}'(\mathbf{w}, m)\) //\(\mathbf{G_0}\)-\(\mathbf{G_5}\)

**\(\mathsf{Query}(sk, m)\)**

1: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}\) \
2: \(\mathbf{w} = \mathbf{A}\mathbf{y}\) //\(\mathbf{G_0}\) \
3: \(\mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) //\(\mathbf{G_1}\) \
4: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2), c = \mathsf{H}(\mathbf{w}_1, m)\) \
5: \((\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y}))\) \
6: **return** \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Prog}(sk, m)\)**

1: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}, \mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) \
2: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2), c \leftarrow \mathsf{ChSet}\) \
3: \((\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y}))\) \
4: \(\mathsf{H} \leftarrow \mathsf{H}[(\mathbf{w}_1, m) \to c]\) \
5: **return** \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Trans}(sk)\)**

1: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}\) \
2: \(\mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) //\(\mathbf{G_3}\) \
3: \(\mathbf{w} = \mathbf{A}\mathbf{y}\) //\(\mathbf{G_4}\) \
4: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\ c \leftarrow \mathsf{ChSet}\) \
5: \((\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y}))\) \
6: **if** \((\mathbf{z}, \mathbf{h}) = \perp,\) do nothing \
7: &emsp;**else** \(\mathsf{H} \leftarrow \mathsf{H}[(\mathbf{w}_1, m) \to c]\) \
8: **return** \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\)

**Fig. 12:** The games \(\mathbf{G_0}\) to \(\mathbf{G_7}\) used in the proof of Theorem 3. In these games, the random oracle \(\mathsf{H}'\) is simulated on-the-fly by using the record list \(\mathsf{L}_{\mathsf{H}}\).

The running time of \(\mathcal{D}_1\) is roughly the same as that of \(\mathcal{A}\).

**Game \(\mathbf{G_3}\):** This game is the same as \(\mathbf{G_2}\), except that the loop body \(\mathsf{Prog}\) of the signing oracle is replaced with \(\mathsf{Trans}\). Compared with \(\mathsf{Prog}\), \(\mathsf{Trans}\) no longer reprograms \(\mathsf{H}\) when \((\mathbf{z}, \mathbf{h}) = \perp\).

Similar to the game hop \(\mathbf{G_1}\) to \(\mathbf{G_2}\), we analyze the game hop \(\mathbf{G_2}\) to \(\mathbf{G_3}\) via a standard hybrid argument. Denote the signing oracle queried in game \(\mathbf{G_2}\) (resp. \(\mathbf{G_3}\)) as \(\mathsf{Sign}_2\) (resp. \(\mathsf{Sign}_3\)). Then, we define a new game for \(i \in \{0, 1, \ldots, q_{\mathsf{S}}\}\) as:

- \(\mathbf{G}^{i}_{\mathbf{3}}\): same as \(\mathbf{G_2}\) except that the first \(i\) signing queries are answered by \(\mathsf{Sign}_3\).

Thus, the game \(\mathbf{G}^{0}_{\mathbf{3}}\) (resp. \(\mathbf{G}^{q_{\mathsf{S}}}_{\mathbf{3}}\)) is exactly the game \(\mathbf{G_2}\) (resp. \(\mathbf{G_3}\)). Next, for two adjacent games \(\mathbf{G}^{i}_{\mathbf{3}}\) and \(\mathbf{G}^{i+1}_{\mathbf{3}}\), we can prove the following lemma.

<!-- PDF page 63 -->

**Lemma 6.** For any \(i \in \{0, 1, \ldots, q_{\mathsf{S}} - 1\}\), we can construct an AMLWE adversary \(\mathcal{A}_i\) such that \(\left\lvert \Pr[1 \leftarrow \mathbf{G}^{i}_{\mathbf{3}}] - \Pr[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{3}}] \right\rvert \le \frac{1}{1 - \bar{p}} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i) + \frac{q_{\mathsf{H}}}{1 - \bar{p}} \cdot \epsilon + \Pr[sk \notin \varGamma_p]\), and the running time of \(\mathcal{A}_i\) is roughly the same as that of \(\mathcal{A}\).

*Proof.* The full proof of this lemma is given in Appendix A.7. \(\square\)

Define \(\mathcal{D}_2\) as an AMLWE adversary that first samples \(i \leftarrow \{0, 1, \ldots, q_{\mathsf{S}} - 1\}\) and then runs the \(\mathcal{A}_i\) of Lemma 6. Obviously, we have \(\mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{D}_2) = 1 / q_{\mathsf{S}} \cdot \sum_{i=0}^{q_{\mathsf{S}} - 1} \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i)\). Thus, by using Lemma 6, we get

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G_2}\right] - \Pr\left[1 \leftarrow \mathbf{G_3}\right] \right\rvert \\
\le{} & \sum_{i=0}^{q_{\mathsf{S}} - 1} \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{i}_{\mathbf{3}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{3}}\right] \right\rvert \\
\le{} & \frac{q_{\mathsf{S}}}{1 - \bar{p}} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{D}_2) + \frac{q_{\mathsf{S}} \cdot q_{\mathsf{H}}}{1 - \bar{p}} \cdot \epsilon + q_{\mathsf{S}} \cdot \Pr[sk \notin \varGamma_p].
\end{aligned} \tag{11}
\]

The running time of \(\mathcal{D}_2\) is roughly the same as that of \(\mathcal{A}\).

**Game \(\mathbf{G_4}\):** This game is the same as \(\mathbf{G_3}\), except that in the loop body \(\mathsf{Trans}\) of the signing oracle, the \(\mathbf{w}\) is generated as \(\mathbf{A}\mathbf{y}\) rather than \(\mathbf{A}\mathbf{y} + \mathbf{e}\). Similar to the analysis of the game hop \(\mathbf{G_0}\) to \(\mathbf{G_1}\), we can prove that the two signing oracles of games \(\mathbf{G_3}\) and \(\mathbf{G_4}\) are equivalent. Thus,

\[
\Pr\left[1 \leftarrow \mathbf{G_3}\right] = \Pr\left[1 \leftarrow \mathbf{G_4}\right] . \tag{12}
\]

**Game \(\mathbf{G_5}\):** In this game, the \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\) used by the signing oracle is directly generated by the algorithm \(\mathsf{ZKSim}\) defined in Fig. 11, and then the \(\mathsf{H}\) is reprogrammed to \(\mathsf{H}[(\mathbf{w}_1, m) \to c]\).

Since \(\mathsf{Trans}\) only reprograms \(\mathsf{H}\) when \((\mathbf{z}, \mathbf{h}) \neq \perp\), the signing oracle in game \(\mathbf{G_4}\) is equivalent to running the \(\mathsf{RealTrans}\) defined in Fig. 11, and reprograms \(\mathsf{H}\) to \(\mathsf{H}[(\mathbf{w}_1, m) \to c]\) after obtaining the output \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\). By Lemma 3, the output of \(\mathsf{RealTrans}\) has the same distribution as the output of \(\mathsf{ZKSim}\) used in game \(\mathbf{G_5}\). Hence, game \(\mathbf{G_5}\) is an equivalent rewrite of game \(\mathbf{G_4}\). It follows that

\[
\Pr\left[1 \leftarrow \mathbf{G_4}\right] = \Pr\left[1 \leftarrow \mathbf{G_5}\right] . \tag{13}
\]

**Game \(\mathbf{G_6}\):** In this game, a new set D is introduced, which is initially empty. After the signing oracle computes \(\mathsf{ZKSim}\) and obtains \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\), the set D is updated according to \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\). Furthermore, the simulation of \(\mathsf{H}\) is modified. For an input \((\mathbf{w}, m)\), it first checks whether there exists some \(c\) such that \((\mathbf{w}, m; c) \in\) D. If such a \(c\) exists, \(\mathsf{H}\) directly returns \(c\).

Obviously, game \(\mathbf{G_6}\) only implements the reprogramming of \(\mathsf{H}\) in game \(\mathbf{G_5}\) in an equivalent manner using the set D, and thus we have

\[
\Pr\left[1 \leftarrow \mathbf{G_5}\right] = \Pr\left[1 \leftarrow \mathbf{G_6}\right] . \tag{14}
\]

<!-- PDF page 64 -->

**Game \(\mathbf{G_7}\):** This game is the same as \(\mathbf{G_6}\), except that in the final verification it also checks whether \(\mathsf{H}(\mathbf{w}^*, m^*) \neq \mathsf{H}'(\mathbf{w}^*, m^*)\), and returns 0 if the check succeeds.

Based on the definitions of games \(\mathbf{G_6}\) and \(\mathbf{G_7}\), these two games are equivalent if the following event does not occur:

\[
\begin{array}{l}
\mathsf{Bad}\text{: } \mathsf{H}(\mathbf{w}^*, m^*) \neq \mathsf{H}'(\mathbf{w}^*, m^*), \ (m^*, (c^*, (\mathbf{z}^*, \mathbf{h}^*))) \notin \mathrm{Q}, \\
\mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1, \text{ and } c^* = \mathsf{H}(\mathbf{w}^*, m^*).
\end{array}
\]

Thus, we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G_6}\right] - \Pr\left[1 \leftarrow \mathbf{G_7}\right] \right\rvert \le \Pr\left[\mathsf{Bad}\right] . \tag{15}
\]

Next, we upper bound the probability \(\Pr[\mathsf{Bad}]\). First, \(\mathsf{H}(\mathbf{w}^*, m^*) \neq \mathsf{H}'(\mathbf{w}^*, m^*)\) and \(c^* = \mathsf{H}(\mathbf{w}^*, m^*)\) imply that the adversary \(\mathcal{A}\) has previously queried the signing oracle on \(m^*\), and the tuple \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\) obtained by computing \(\mathsf{ZKSim}\) in that query satisfies \(\mathbf{w}_1 = \mathbf{w}^*\) and \(c = c^*\). By Lemma 3 and the correctness of Aigis.id, the tuple \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\) generated by \(\mathsf{ZKSim}\) must pass the verification of Aigis.id, i.e., \(\mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}, \mathbf{h})) = 1\). Furthermore, since \((m^*, (c^*, (\mathbf{z}^*, \mathbf{h}^*))) \notin \mathrm{Q}\), the tuple \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\) generated by \(\mathsf{ZKSim}\) must satisfy \((\mathbf{z}, \mathbf{h}) \neq (\mathbf{z}^*, \mathbf{h}^*)\). We thus obtain \((\mathbf{z}, \mathbf{h}) \neq (\mathbf{z}^*, \mathbf{h}^*)\) and

\[
\mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}, \mathbf{h})) = 1 \wedge \mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1.
\]

In fact, \((\mathbf{w}^*, c^*, (\mathbf{z}, \mathbf{h}))\) and \((\mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*))\) satisfying the above conditions break the CUR property of Aigis.id (Definition 6). Therefore, we can turn the adversary \(\mathcal{A}\) into an adversary \(\mathcal{C}\) (that observes \(\mathcal{A}\) and outputs the two transcripts) against the CUR property of Aigis.id. Here \(\mathcal{C}\) has roughly the same runtime as \(\mathcal{A}\) and

\[
\Pr\left[\mathsf{Bad}\right] \le \mathrm{Adv}^{\text{CUR}}_{\mathsf{Aigis.id}}(\mathcal{C}). \tag{16}
\]

As for the probability \(\Pr[1 \leftarrow \mathbf{G_7}]\), we observe that if game \(\mathbf{G_7}\) outputs 1, the forgery \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*))\) produced by \(\mathcal{A}\) must satisfy \(c^* = \mathsf{H}'(\mathbf{w}^*, m^*)\) and \(\mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1\), where \(\mathbf{w}^* = \mathsf{UseHint}(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\). In other words, \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*))\) can pass the verification even with respect to the non-reprogrammed random oracle \(\mathsf{H}'\). Therefore, \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*))\) is also a valid signature in the UF-NMA game based on the random oracle \(\mathsf{H}'\). Following this fact, we construct an UF-NMA adversary \(\mathcal{B}\) against Aigis-Sig<sup>+</sup> as follows:

- \(\mathcal{B}\) runs the adversary \(\mathcal{A}\) in game \(\mathbf{G_7}\) and outputs whatever \(\mathcal{A}\) outputs at the end. For queries to \(\mathsf{H}\), \(\mathcal{B}\) responds by querying its own \(\mathsf{H}'\) oracle.

We thus obtain

\[
\Pr\left[1 \leftarrow \mathbf{G_7}\right] \le \mathrm{Adv}^{\text{UF-NMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{B}). \tag{17}
\]

Here \(\mathcal{B}\) has roughly the same runtime as \(\mathcal{A}\) and makes \(q_{\mathsf{H}}\) queries to \(\mathsf{H}'\).

Finally, by combining Eq. (8) to Eq. (17), and folding \(\mathcal{D}_1\) and \(\mathcal{D}_2\) into one AMLWE adversary \(\mathcal{B}\), for any \(k \in \mathbb{Z}_{>0}\) we obtain

\[
\begin{aligned}
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le{} & \mathrm{Adv}^{\text{UF-NMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{B}) + \mathrm{Adv}^{\text{CUR}}_{\mathsf{Aigis.id}}(\mathcal{C}) + \frac{4q_{\mathsf{S}}}{(1 - \bar{p})^2} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{D}) \\
& + \frac{q_{\mathsf{S}} \cdot (2q_{\mathsf{H}} + q_{\mathsf{S}})}{(1 - \bar{p})^2} \cdot \epsilon + \frac{3q_{\mathsf{S}}}{1 - \bar{p}} \cdot \Pr[sk \notin \varGamma_p].
\end{aligned}
\]

This completes the proof of Theorem 3. \(\square\)

<!-- PDF page 65 -->

### A.3 Prove the UF-NMA Security and CUR Property

In this section, we first prove the UF-NMA security of Aigis-Sig<sup>+</sup> in the ROM, and then prove the CUR property of Aigis.id in the standard model.

**Theorem 4.** Let \(\mathcal{A}\) be a UF-NMA adversary against Aigis-Sig<sup>+</sup>, making \(q_{\mathsf{H}}\) classical queries to the random oracle \(\mathsf{H}\). Then we can construct an adversary \(\mathcal{B}\) against the AMLWE assumption and an adversary \(\mathcal{C}\) against the SelfTargetAMSIS assumption such that

\[
\mathrm{Adv}^{\text{UF-NMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}).
\]

Here \(\mathcal{C}\) makes at most \(q_{\mathsf{H}}\) classical queries to its oracle, and the running times of \(\mathcal{B}\) and \(\mathcal{C}\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* We introduce a sequence of games as shown in Fig. 13 to prove this theorem.

**GAMES \(\mathbf{G_0}\)-\(\mathbf{G_3}\):**

1: \(\mathbf{A} \leftarrow R_q^{k\times\ell}, \mathsf{H}, \mathsf{G} \leftarrow \Omega_{\mathsf{WSet}\times\mathcal{M}\to\mathsf{ChSet}}\) \(//\mathbf{G_0}\)-\(\mathbf{G_3}\) \
2: \((\mathbf{s}_1, \mathbf{s}_2) \leftarrow S_{\eta_1}^{\ell} \times S_{\eta_2}^{k}, \mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\) \(//\mathbf{G_0}\) \
3: \((\mathbf{s}_1, \mathbf{s}_2) \leftarrow S_{\eta_1}^{\ell} \times S_{\eta_2}^{k}, \mathbf{t} \leftarrow R_q^{k}\) \(//\mathbf{G_1}\)-\(\mathbf{G_3}\) \
4: \(pk = (\mathbf{A}, \mathbf{t}), (\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}, d)\) \(//\mathbf{G_0}\)-\(\mathbf{G_1}\) \
5: \(pk = (\mathbf{A}, \mathbf{t}' = -\mathbf{t}), (\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}', d)\) \(//\mathbf{G_2}\)-\(\mathbf{G_3}\) \
6: \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) \leftarrow \mathcal{A}^{\mathsf{H}}(pk)\) \(//\mathbf{G_0}\)-\(\mathbf{G_3}\) \
7: \(\mathbf{w}^* = \mathsf{UseHint}(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\) \(//\mathbf{G_0}\)-\(\mathbf{G_3}\) \
8: **return** \(\llbracket c^* = \mathsf{H}(\mathbf{w}^*, m^*)\rrbracket\) \(//\mathbf{G_0}\)-\(\mathbf{G_3}\) \
9: &emsp;\(\wedge\ \llbracket \mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1\rrbracket\)

**\(\mathsf{H}(\mathbf{w}, m)\):**

1: **return** \(\mathsf{H}(\mathbf{w}, m)\) \(//\mathbf{G_0}\)-\(\mathbf{G_2}\) \
2: **return** \(\mathsf{G}(\mathbf{w}\cdot 2\gamma_2, m)\) \(//\mathbf{G_3}\)

**Fig. 13:** The games \(\mathbf{G_0}\) to \(\mathbf{G_3}\) used in the proof of Theorem 4.

**Game \(\mathbf{G_0}\):** This game is the UF-NMA security game of Aigis-Sig<sup>+</sup> with the adversary \(\mathcal{A}\). Obviously, we have

\[
\mathrm{Adv}^{\text{UF-NMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) = \Pr\left[1 \leftarrow \mathbf{G_0}\right]. \tag{18}
\]

**Game \(\mathbf{G_1}\):** This game is the same as \(\mathbf{G_0}\), except that the vector \(\mathbf{t}\) is uniformly sampled from \(R_q^k\), rather than computed as \(\mathbf{A}\mathbf{s}_1 + \mathbf{s}_2\). Obviusly, we can construct an AMLWE adversary \(\mathcal{B}\) (with roughly the same runtime as \(\mathcal{A}\)) such that

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G_0}\right] - \Pr\left[1 \leftarrow \mathbf{G_1}\right]\right\rvert \le \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}). \tag{19}
\]

**Game \(\mathbf{G_2}\):** This game is the same as \(\mathbf{G_1}\), except that the vector \(\mathbf{t}\) is replaced by \(\mathbf{t}' = -\mathbf{t}\). Since \(-\mathbf{t}\) is still a uniformly random element over \(R_q^k\), this is only a conceptual change and thus

\[
\Pr\left[1 \leftarrow \mathbf{G_1}\right] = \Pr\left[1 \leftarrow \mathbf{G_2}\right]. \tag{20}
\]

<!-- PDF page 66 -->

**Game \(\mathbf{G_3}\):** This game is the same as \(\mathbf{G_2}\), except that the query \((\mathbf{w}, m)\) to \(\mathsf{H}\) is replied by \(\mathsf{G}(\mathbf{w}\cdot 2\gamma_2 \bmod q, m)\), where \(\mathsf{G}\) is the new random oracle involved in the SelfTargetAMSIS problem. Since \(\mathbf{w}_1\cdot 2\gamma_2 \bmod q \ne \mathbf{w}_2\cdot 2\gamma_2 \bmod q\) for any \(\mathbf{w}_1 \ne \mathbf{w}_2\), this is also a conceptual change and thus

\[
\Pr\left[1 \leftarrow \mathbf{G_2}\right] = \Pr\left[1 \leftarrow \mathbf{G_3}\right]. \tag{21}
\]

Next we upper bound the probability \(\Pr\left[1 \leftarrow \mathbf{G_3}\right]\). We first construct an adversary \(\mathcal{C}^{\mathsf{G}}([\mathbf{A}\vert\mathbf{t}])\) against the SelfTargetAMSIS assumption as follows:

- \(\mathcal{C}^{\mathsf{G}}([\mathbf{A}\vert\mathbf{t}])\) runs \(\mathcal{A}^{\mathsf{H}}(\mathbf{A}, \mathbf{t}' = -\mathbf{t})\) in game \(\mathbf{G_3}\) and gets its output \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*))\). For queries to \(\mathsf{G}\), \(\mathcal{C}^{\mathsf{G}}([\mathbf{A}\vert\mathbf{t}])\) answers by querying its own oracle \(\mathsf{G}\).
- \(\mathcal{C}^{\mathsf{G}}([\mathbf{A}\vert\mathbf{t}])\) computes \((\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}', d)\) and

  \[
  \mathbf{y}' = \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d - \mathsf{UseHints}_q(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2) \cdot 2\gamma_2 - c^*\mathbf{t}_0,
  \]

  and then outputs \(([-\mathbf{y}', \mathbf{z}^*, c^*]^T, m^*)\)

Here \(\mathcal{C}\) queries \(\mathsf{G}\) \(q_{\mathsf{H}}\) times and has roughly the same running time as \(\mathcal{A}\).

We now prove that if \(\mathbf{G_3}\) returns 1, i.e., the \((m^*, c^*, (\mathbf{z}^*, \mathbf{h}^*))\) generated by \(\mathcal{A}\) satisfies \(\mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1\) and \(\mathsf{H}(\mathbf{w}^*, m^*) = c^*\), where \(\mathbf{w}^* = \mathsf{UseHint}(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\), then the \(([-\mathbf{y}', \mathbf{z}^*, c^*]^T, m^*)\) outputs by \(\mathcal{C}\) must satisfy \(\lVert[-\mathbf{y}', \mathbf{z}^*, c^*]^T\rVert_\infty \le \max\{\gamma_1 - \beta_1, 2\gamma_3\}\) and \(\mathsf{G}([\mathbf{I}_k\vert\mathbf{A}\vert\mathbf{t}] \cdot [-\mathbf{y}', \mathbf{z}^*, c^*]^T, m^*) = c^*\), which means that \(\mathcal{C}\) solves the SelfTargetAMSIS problem. In fact, under the condition that \(\mathsf{Aigis.id.V}(pk, \mathbf{w}^*, c^*, (\mathbf{z}^*, \mathbf{h}^*)) = 1\) and \(\mathsf{H}(\mathbf{w}^*, m^*) = c^*\), where \(\mathbf{w}^* = \mathsf{UseHint}(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2)\), we have\(\lVert c^*\rVert_\infty = 1\), \(\mathbf{z}^* \in \bar{S}^{\ell}_{\gamma_1-\beta_1}\), and

\[
\mathbf{y}^* := \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d - \mathsf{UseHints}_q(\mathbf{h}^*, \mathbf{A}\mathbf{z}^* - c^*\mathbf{t}_1 \cdot 2^d, 2\gamma_2) \cdot 2\gamma_2 \in \bar{S}^{\ell}_{\gamma_3}.
\]

Hence we can compute

\[
\lVert -\mathbf{y}'\rVert_\infty = \lVert\mathbf{y}'\rVert_\infty = \lVert\mathbf{y}^* - c^*\mathbf{t}_0\rVert_\infty \le \lVert\mathbf{y}^*\rVert_\infty + \lVert c^*\mathbf{t}_0\rVert_\infty \le \gamma_3 + \tau\cdot 2^{d-1}.
\]

As for the value \(\mathsf{G}([\mathbf{I}_k\vert\mathbf{A}\vert\mathbf{t}] \cdot [-\mathbf{y}', \mathbf{z}^*, c^*]^T, m^*)\), we can compute

\[
\begin{aligned}
&\mathsf{G}([\mathbf{I}_k\vert\mathbf{A}\vert\mathbf{t}] \cdot [-\mathbf{y}', \mathbf{z}^*, c^*]^T, m^*) \\
={}&\mathsf{G}(\mathbf{w}^* \cdot 2\gamma_2 - \mathbf{A}\mathbf{z}^* + c^*\mathbf{t}_1 \cdot 2^d + c^*\mathbf{t}_0 + \mathbf{A}\mathbf{z}^* + c^*\mathbf{t}, m^*) \\
\overset{(a)}{=}{}&\mathsf{G}(\mathbf{w}^* \cdot 2\gamma_2 - \mathbf{A}\mathbf{z}^* + c^*\mathbf{t}' + \mathbf{A}\mathbf{z}^* + c^*\mathbf{t}, m^*) \\
={}&\mathsf{G}(\mathbf{w}^* \cdot 2\gamma_2, m^*) = \mathsf{H}(\mathbf{w}^*, m^*) = c^*.
\end{aligned}
\]

Here \((a)\) uses \(\mathbf{t}_1 \cdot 2^d + \mathbf{t}_0 = \mathbf{t}'\), which is obvious since \((\mathbf{t}_1, \mathbf{t}_0) = \mathsf{Power2Round}(\mathbf{t}', d)\). That is to say, we have

\[
\Pr\left[1 \leftarrow \mathbf{G_3}\right] \le \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}). \tag{22}
\]

Finally, by combining Eq. (18) to Eq. (22), we obtain

\[
\mathrm{Adv}^{\text{UF-NMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C})
\]

This completes the proof of Theorem 4. \(\square\)

<!-- PDF page 67 -->

**Theorem 5.** Let \(\mathcal{A}\) be an adversary against the CUR property of Aigis.id. Then we can construct an adversary \(\mathcal{B}\) against the AMSIS assumption such that

\[
\mathrm{Adv}^{\text{CUR}}_{\mathsf{Aigis.id}}(\mathcal{A}) \le \mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{B}).
\]

The running time of \(\mathcal{B}\) is roughly the same as those of \(\mathcal{A}\).

*Proof.* Here we prove that if the \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}), (\mathbf{z}', \mathbf{h}'))\) generated by \(\mathcal{A}\) satisfies \((\mathbf{z}, \mathbf{h}) \ne (\mathbf{z}', \mathbf{h}')\) and

\[
\mathsf{Aigis.id.V}(pk, \mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) = 1 \wedge \mathsf{Aigis.id.V}(pk, \mathbf{w}_1, c, (\mathbf{z}', \mathbf{h}')) = 1, \tag{23}
\]

that is, \(\mathcal{A}\) breaks the CUR property of Aigis.id, then we can construct an adversary \(\mathcal{B}\) solving the AMSIS problem.

Based on Eq. (23) and the definition of \(\mathsf{Aigis.id.V}\) given in Fig. 10, we have the following equation:

\[
\mathsf{UseHint}_q(\mathbf{h}, \mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2) = \mathsf{UseHint}_q(\mathbf{h}', \mathbf{A}\mathbf{z}' - c\mathbf{t}_1 \cdot 2^d, 2\gamma_2).
\]

If \(\mathbf{z} = \mathbf{z}'\), then by Lemma 2 we must have \(\mathbf{h} = \mathbf{h}'\), which is in contradiction with that \((\mathbf{z}, \mathbf{h}) \ne (\mathbf{z}', \mathbf{h}')\). Thus, we must have that \(\mathbf{z} \ne \mathbf{z}'\). By the definition of \(\mathsf{Aigis.id.V}\) again, we have the following relations:

\[
\begin{aligned}
\lVert\mathbf{A}\mathbf{z} - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1 \cdot 2\gamma_2\rVert_\infty &\le \gamma_3, \\
\lVert\mathbf{A}\mathbf{z}' - c\mathbf{t}_1 \cdot 2^d - \mathbf{w}_1 \cdot 2\gamma_2\rVert_\infty &\le \gamma_3.
\end{aligned}
\]

By the triangular inequality, this implies that

\[
\lVert\mathbf{A}(\mathbf{z} - \mathbf{z}')\rVert_\infty \le 2\gamma_3.
\]

Denote \(\mathbf{u}_1 = \mathbf{z}' - \mathbf{z} \in R_q^{\ell}\) and \(\mathbf{u}_2 = \mathbf{A}(\mathbf{z} - \mathbf{z}') \in R_q^{k}\). Now we have

\[
\lVert\mathbf{u}_1\rVert_\infty \le \lVert\mathbf{z}\rVert_\infty + \lVert\mathbf{z}'\rVert_\infty \le 2\gamma_1 - 2\beta_1 \le 2\gamma_1,
\]

\(\lVert\mathbf{u}_2\rVert_\infty \le 2\gamma_3\), and \(\mathbf{A}\mathbf{u}_1 + \mathbf{u}_2 = \mathbf{0}\), where \(\mathbf{u}_1 = \mathbf{z}' - \mathbf{z} \ne \mathbf{0}\). This means that \((\mathbf{u}_1, \mathbf{u}_2)\) is a solution to the AMSIS problem. Therefore, we can turn the adversary \(\mathcal{A}\) into an adversary \(\mathcal{B}\) (that observes \(\mathcal{A}\) and outputs \((\mathbf{u}_1, \mathbf{u}_2)\)) against the AMSIS assumption. Here \(\mathcal{B}\) has roughly the same runtime as \(\mathcal{A}\) and

\[
\mathrm{Adv}^{\text{CUR}}_{\mathsf{Aigis.id}}(\mathcal{A}) \le \mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{B}).
\]

This completes the proof of Theorem 5. \(\square\)

### A.4 Putting Everything Together

By combining Theorem 3, Theorem 4, and Theorem 5, we can prove Theorem 1, which we restate below.

<!-- PDF page 68 -->

**Theorem 1.** Let \(\bar{p}\) and \(\Gamma_p\) be such that \(0 < \bar{p} < 1\) and \(p_{sk} \le \bar{p}\) for all \(sk \in \Gamma_p\), where \(p_{sk}\) is defined in Eq. (7). Let \(\mathcal{A}\) be a SUF-CMA adversary against Aigis-Sig<sup>+</sup>, making \(q_{\mathsf{S}}\) classical queries to the signning oracle and \(q_{\mathsf{H}}\) classical queries to the random oracle \(\mathsf{H}\). Then we can construct two adversaries \(\mathcal{B}_1\) and \(\mathcal{B}_2\) against the AMLWE assumption, an adversary \(\mathcal{C}\) against the SelfTargetAMSIS assumption, and an adversary \(\mathcal{D}\) against the AMSIS assumption such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le{}& \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}) \\
&+ \mathrm{Adv}^{\text{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D}) + \frac{4q_{\mathsf{S}}}{(1-\bar{p})^2} \cdot \mathrm{Adv}^{\text{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2) \\
&+ \frac{q_{\mathsf{S}} \cdot (2q_{\mathsf{H}} + q_{\mathsf{S}})}{(1-\bar{p})^2} \cdot \epsilon + \frac{3q_{\mathsf{S}}}{1-\bar{p}} \cdot \Pr[sk \notin \Gamma_p].
\end{aligned}
\]

Here \(\mathcal{C}\) makes at most \(q_{\mathsf{H}}\) classical queries to \(\mathsf{H}\), \(\epsilon\) is defined in Eq. (7), the probability \(\Pr[sk \notin \Gamma_p]\) is taken over \((pk, sk) \leftarrow \mathsf{Aigis.id.Gen}\), and the running times of \(\mathcal{B}_1\), \(\mathcal{B}_2\), \(\mathcal{C}\), and \(\mathcal{D}\) are roughly the same as those of \(\mathcal{A}\).

<!-- PDF page 69 -->

### A.5 Proof of Lemma 4

*Proof.* Denote the signing oracle queried in game \(\mathbf{G_1}\) as \(\mathsf{Sign}_1\), then we give the detailed computational process of \(\mathsf{Sign}\) and \(\mathsf{Sign}_1\) as shown in Fig. 14.

**\(\mathsf{Sign}(sk, m)\)**

1: **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** \
2: &emsp;\(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}\) \
3: &emsp;\(\mathbf{w} = \mathbf{A}\mathbf{y}\) \
4: &emsp;\(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
5: &emsp;\(c = \mathsf{H}(\mathbf{w}_1, m)\) \
6: &emsp;\(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) \
7: &emsp;\(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2\) \
8: &emsp;**if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1-\beta_1} \vee \mathbf{r} \notin \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\) \
9: &emsp;&emsp;\((\mathbf{z}, \mathbf{h}) = \perp\) \
10: &emsp;**else** \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
11: &emsp;&emsp;**if** \(\mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) \
12: &emsp;&emsp;&emsp;\((\mathbf{z}, \mathbf{h}) = \perp\) \
13: &emsp;**end** \
14: **end** \
15: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Sign}_1(sk, m)\)**

1: **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** \
2: &emsp;\(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}\) \
3: &emsp;\(\mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) \
4: &emsp;\(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
5: &emsp;\(c = \mathsf{H}(\mathbf{w}_1, m)\) \
6: &emsp;\(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) \
7: &emsp;\(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2\) \
8: &emsp;**if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1-\beta_1} \vee \mathbf{r} \notin \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\) \
9: &emsp;&emsp;\((\mathbf{z}, \mathbf{h}) = \perp\) \
10: &emsp;**else** \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
11: &emsp;&emsp;**if** \(\mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) \
12: &emsp;&emsp;&emsp;\((\mathbf{z}, \mathbf{h}) = \perp\) \
13: &emsp;**end** \
14: **end** \
15: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{NSign}(sk, m)\)**

1: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}\) \
2: \(\mathbf{w} = \mathbf{A}\mathbf{y}\) \
3: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
4: \(c = \mathsf{H}(\mathbf{w}_1, m)\) \
5: **if** \(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2 \notin \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\) \
6: &emsp;restart from step 1 \
7: \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) \
8: \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
9: **if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1-\beta_1} \vee \mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) \
10: &emsp;restart from step 1 \
11: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{NSign}_1(sk, m)\)**

1: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}\) \
2: \(\mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) \
3: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
4: \(c = \mathsf{H}(\mathbf{w}_1, m)\) \
5: **if** \(\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2 \notin \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\) \
6: &emsp;restart from step 1 \
7: \(\mathbf{z} = \mathbf{y} + c\mathbf{s}_1\) \
8: \(\mathbf{v} = \mathbf{r} + c\mathbf{t}_0, \mathbf{h} = \mathsf{MakeHint}(\mathbf{v}, \mathbf{w}_1, 2\gamma_2)\) \
9: **if** \(\mathbf{z} \notin \bar{S}^{\ell}_{\gamma_1-\beta_1} \vee \mathbf{v} \notin \bar{S}^{k}_{\gamma_3} \vee \mathbf{h} \notin \mathbf{B}_{64,15,\omega}\) \
10: &emsp;restart from step 1 \
11: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**Fig. 14:** Four signing oracles \(\mathsf{Sign}\), \(\mathsf{Sign}_1\), \(\mathsf{NSign}\), and \(\mathsf{NSign}_1\) used in the proof of Lemma 4. In this figure, we omit the operation "Q = Q \(\cup\) \((m, c, (\mathbf{z}, \mathbf{h}))\)" for simplicity.

In Fig. 14, we also present two intermediate oracles NSign and \(\mathsf{NSign}_1\). Next, Based on NSign and \(\mathsf{NSign}_1\), we explain the equivalence between Sign and \(\mathsf{Sign}_1\).

- Sign **and** NSign **are equivalent.** It can be observed that NSign is an equivalent rewrite of Sign, which no longer uses a while loop; instead, it restarts directly from the first step whenever the corresponding check holds, and moves the check for \(\mathbf{r} \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\) to the very beginning.

<!-- PDF page 70 -->

- NSign **and** \(\mathsf{NSign}_1\) **are equivalent.** The only difference between NSign and \(\mathsf{NSign}_1\) is that \(\mathbf{w}_1\) in \(\mathsf{NSign}_1\) is the high-order bits of \(\mathbf{A}\mathbf{y} + \mathbf{e}\), whereas \(\mathbf{w}_1\) in NSign is the high-order bits of \(\mathbf{A}\mathbf{y}\). Nevertheless, once we prove the following property, NSign and \(\mathsf{NSign}_1\) essentially perform the same rejection sampling on \(\mathbf{r}\), which implies that NSign and \(\mathsf{NSign}_1\) are equivalent.

  For any \(\mathbf{A}, \mathsf{H}, \mathbf{s}_2, m, \mathbf{y}\), and \(\mathbf{e}\), \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c_{\mathbf{y}} \cdot \mathbf{s}_2 \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\) if and only if \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c_{\mathbf{y},\mathbf{e}} \cdot \mathbf{s}_2 \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\), where \(c_{\mathbf{y}} := \mathsf{H}(\mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2), m)\) and \(c_{\mathbf{y},\mathbf{e}} := \mathsf{H}(\mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2), m)\).

  We first prove the forward direction. If \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c_{\mathbf{y}} \cdot \mathbf{s}_2 \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\), by Lemma 1 we have \(\mathsf{HighBits}(\mathbf{A}\mathbf{y} - c_{\mathbf{y}} \cdot \mathbf{s}_2, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\) and \(\mathsf{LowBits}(\mathbf{A}\mathbf{y} - c_{\mathbf{y}} \cdot \mathbf{s}_2, 2\gamma_2) \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\). Since the later implies

  \[
  \mathsf{LowBits}(\mathbf{A}\mathbf{y} + \mathbf{e} - c_{\mathbf{y}} \cdot \mathbf{s}_2 - \mathbf{e}, 2\gamma_2) \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1},
  \]

  applying Lemma 1 again with the above fact yields<sup>10</sup> \(\mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} - c_{\mathbf{y}} \cdot \mathbf{s}_2, 2\gamma_2)\). Combining this equality with \(\mathsf{HighBits}(\mathbf{A}\mathbf{y} - c_{\mathbf{y}} \cdot \mathbf{s}_2, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\) gives \(\mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\), which further implies \(c_{\mathbf{y}} = c_{\mathbf{y},\mathbf{e}}\) and thus \(\mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c_{\mathbf{y},\mathbf{e}} \cdot \mathbf{s}_2 \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\). For the reverse direction, the proof is analogous and can be completed by applying Lemma 1 twice. This establishes the equivalence of NSign and \(\mathsf{NSign}_1\).
- \(\mathsf{NSign}_1\) **and** \(\mathsf{Sign}_1\) **are equivalent.** It can be observed that \(\mathsf{Sign}_1\) is an equivalent reformulation of \(\mathsf{NSign}_1\) that uses a while loop.

Combining the above three equivalences, we prove that Sign and \(\mathsf{Sign}_1\) are equivalent, and thus the signatures generated by them have the same distribution. This completes the proof of Lemma 4. \(\square\)

<sup>10</sup> In this application, we use the property \(\lVert -c_{\mathbf{y}} \cdot \mathbf{s}_2 - \mathbf{e}\rVert_\infty \le \beta_2 + \eta_1\), which is satisfied in our setting.

<!-- PDF page 71 -->

### A.6 Proof of Lemma 5

*Proof.* In this proof, we first consider a fixed \((pk, sk)\), and we use \(\Pr[1 \leftarrow \mathbf{G} : (pk, sk)]\) to denote the probability that game \(\mathbf{G}\) returns 1 under a fixed \((pk, sk)\). By the definitions of games \(\mathbf{G_2}^{i}\) and \(\mathbf{G_2}^{i+1}\), the only difference between these two games lies in the \((i+1)\)-th signing query: in \(\mathbf{G_2}^{i}\) the adversary queries \(\mathsf{Sign}\), whereas in \(\mathbf{G_2}^{i+1}\) it queries \(\mathsf{Sign}_2\). The structures of \(\mathsf{Sign}\) and \(\mathsf{Sign}_2\) are shown in Fig. 15, and these two oracles use different loop bodies.

**\(\mathsf{Sign}(sk, m \in \mathcal{M})\)**

1: **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** \
2: &emsp;\((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Query}(sk, m)\) \
3: **end** \
4: \(\mathrm{Q} = \mathrm{Q} \cup (m, c, (\mathbf{z}, \mathbf{h}))\) \
5: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Sign}_2(sk, m \in \mathcal{M})\)**

1: **while** \((\mathbf{z}, \mathbf{h}) = \perp\) **do** \
2: &emsp;\((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Prog}(sk, m)\) \
3: **end** \
4: \(\mathrm{Q} = \mathrm{Q} \cup (m, c, (\mathbf{z}, \mathbf{h}))\) \
5: **return** \((c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Query}(sk, m \in \mathcal{M})\)**

1: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
2: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}\) \
3: \(\mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) \
4: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
5: \(c = \mathsf{H}(\mathbf{w}_1, m)\) \
6: \((\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y}))\) \
7: **return** \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\)

**\(\mathsf{Prog}(sk, m \in \mathcal{M})\)**

1: \(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0)\) \
2: \(\mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}\) \
3: \(\mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e}\) \
4: \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2)\) \
5: \(c \leftarrow \mathsf{ChSet}\) \
6: \((\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y}))\) \
7: \(\mathsf{H} \leftarrow \mathsf{H}[(\mathbf{w}_1, m) \to c]\) \
8: **return** \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}))\)

**Fig. 15:** The oracles \(\mathsf{Sign}\) and \(\mathsf{Sign}_2\) used in the proof of Lemma 5.

We use the hybrid argument with respect to the loop bodies \(\mathsf{Query}\) and \(\mathsf{Prog}\) to analyze the game hop \(\mathbf{G_2}^{i}\) to \(\mathbf{G_2}^{i+1}\). First, we define a new game for \(j \in \mathbb{Z}_{\ge 0}\) as:

\(\mathbf{NewG}_j\): A game identical to \(\mathbf{G_2}^{i}\), except that the first \(j\) loop bodies during the simulation of \((i+1)\)-th signing query (answered by \(\mathsf{Sign}\)) are all set as \(\mathsf{Prog}\).

The above definition indicates that game \(\mathbf{NewG}_0\) (resp. \(\mathbf{NewG}_\infty\)) is exactly the game \(\mathbf{G_2}^{i}\) (resp. \(\mathbf{G_2}^{i+1}\)). Next, for any \(k \in \mathbb{Z}_{>0}\), we can compute

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G_2}^{i} : (pk, sk)\right] - \Pr\left[1 \leftarrow \mathbf{G_2}^{i+1} : (pk, sk)\right]\right\rvert \\
={}&\left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_0\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_\infty\right]\right\rvert \\
\le{}&\sum_{j=0}^{k-1} \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right]\right\rvert \\
&+ \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_k\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_\infty\right]\right\rvert \\
\overset{(a)}{\le}{}&\sum_{j=0}^{k-1} \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right]\right\rvert + \left(p'_{sk}\right)^{k},
\end{aligned}
\tag{24}
\]

<!-- PDF page 72 -->

where

\[
p'_{sk} = \Pr\left[(\mathbf{z}, \mathbf{h}) = \perp : \begin{array}{l} \mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) \\ c \leftarrow \mathsf{ChSet}, (\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, \mathbf{A}\mathbf{y}, \mathbf{y}) \end{array}\right].
\]

The derivation of \((a)\) is as follows. By the definitions of \(\mathbf{NewG}_k\) and \(\mathbf{NewG}_\infty\), this two games have exactly the same computation process as long as not all of the first \(k\) loops of \(\mathsf{Prog}\) in the \((i+1)\)-th signing query result in \((\mathbf{z}, \mathbf{h}) = \perp\). Note that the probability that \(k\) loops of \(\mathsf{Prog}\) all result in \((\mathbf{z}, \mathbf{h}) = \perp\) is exactly \((p'_{sk})^k\), thus we have \(\lvert\Pr[1 \leftarrow \mathbf{NewG}_k] - \Pr[1 \leftarrow \mathbf{NewG}_\infty]\rvert \le (p'_{sk})^k\).

Here we prove that \(p'_{sk} = p_{sk}\), where \(p_{sk}\) (defined in Eq. (7)) does not sample \(\mathbf{e}\) and sets \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\). First, by the definition of \(\mathsf{Aigis.id.P}_2\) given in Fig. 10, whether its output is \(\perp\) depends on the checks on \(\mathbf{z}\), \(\mathbf{r}\), \(\mathbf{v}\), and \(\mathbf{h}\), among which the check on \(\mathbf{r}\) is

\[
\mathbf{r} = \mathsf{LowBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) - c\mathbf{s}_2 \notin \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}.
\]

If \(\mathbf{y}\) makes \(\mathbf{r} \notin \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\), then clearly \(\mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, \mathbf{A}\mathbf{y}, \mathbf{y})\) returns \(\perp\) for both \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\) and \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2)\). If \(\mathbf{y}\) makes \(\mathbf{r} \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\), by a similar argument to the "NSign and \(\mathsf{NSign}_1\) are equivalent" in the proof Lemma 4, we have \(\mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\) for any \(\mathbf{e} \in S^{k}_{\eta_1}\). This implies that if \(\mathbf{y}\) makes \(\mathbf{r} \in \bar{S}^{k}_{\gamma_2-\beta_2-\eta_1}\), then \(\mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, \mathbf{A}\mathbf{y}, \mathbf{y})\) has the same output for both \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2)\) and \(\mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2)\). Therefore, we have

\[
\begin{aligned}
p'_{sk} &= \Pr\left[(\mathbf{z}, \mathbf{h}) = \perp : \begin{array}{l} \mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) \\ c \leftarrow \mathsf{ChSet}, (\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, \mathbf{A}\mathbf{y}, \mathbf{y}) \end{array}\right] \\
&= \Pr\left[(\mathbf{z}, \mathbf{h}) = \perp : \begin{array}{l} \mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{w}_1 = \mathsf{HighBits}(\mathbf{A}\mathbf{y}, 2\gamma_2) \\ c \leftarrow \mathsf{ChSet}, (\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, \mathbf{A}\mathbf{y}, \mathbf{y}) \end{array}\right] \\
&= p_{sk}.
\end{aligned}
\tag{25}
\]

It can be observed that \(\mathbf{NewG}_j\) and \(\mathbf{NewG}_{j+1}\) differ only in the \((j+1)\)-th loop body of the \((i+1)\)-th signing query, in which \(\mathbf{NewG}_j\) uses \(\mathsf{Query}\), while \(\mathbf{NewG}_{j+1}\) uses \(\mathsf{Prog}\). Here we perform a conceptual change on games \(\mathbf{NewG}_j\) and \(\mathbf{NewG}_{j+1}\): for the \((i+1)\)-th signing query, we assume that the randomness used in the first \(j\) \(\mathsf{Prog}\) loops (denoted by \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\)) and the randomness used in the \((j+1)\)-th \(\mathsf{Query}\) or \(\mathsf{Prog}\) loop (denoted by \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1})\)) are sampled at the very beginning of the game<sup>11</sup>, even if they are not all necessarily used<sup>12</sup>. Then, to compute \(\lvert\Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert\), we introduce four classical events as follows:

- \(\mathsf{Bad}_j\): The randomness \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) causes the first \(j\) \(\mathsf{Prog}\) loops all produce \((\mathbf{z}, \mathbf{h}) = \perp\).
- \(\mathsf{Bad}_{j+1}\): The \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) and \(\mathbf{w}_{j+1} := \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\) ensure that \(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{w}_l, 2\gamma_2)\) for some \(l \in \{1, \ldots, j\}\).

<sup>11</sup> The \(\mathbf{y}_1, \ldots, \mathbf{y}_{j+1}\) are uniformly sampled from \(\bar{S}^{\ell}_{\gamma_1}\), \(\mathbf{e}_1, \ldots, \mathbf{e}_{j+1}\) are uniformly sampled from \(S^{k}_{\eta_1}\), and \(c_1, \ldots, c_j\) are uniformly sampled from ChSet.

<sup>12</sup> For example, if a \((\mathbf{z}, \mathbf{h}) \ne \perp\) is produced in the \(t\)-th Prog loop for a \(t < j\), the signing oracle aborts right after that, and the randomness \((\mathbf{y}_{t+1}, \mathbf{e}_{t+1}, c_{t+1}), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) and \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1})\) are never used.

<!-- PDF page 73 -->

- \(\mathsf{Bad}^{\mathsf{H}}_{j+1}\): Before performing the \((i+1)\)-th signing query, the adversary \(\mathcal{A}\) has ever queried \(\mathsf{H}\) on an input \((\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *)\). Here \(\mathbf{w}_{j+1} := \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\).
- \(\mathsf{Bad}^{\mathsf{S}}_{j+1}\): Before performing the \((i+1)\)-th signing query, the \(\mathsf{H}\) has ever been reprogrammed<sup>13</sup> on \((\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *)\), where \(\mathbf{w}_{j+1} := \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\).

Since the samplings of \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) and \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1})\) are independent, events \(\mathsf{Bad}_j\) and \(\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1}\) are independent. Conditioned on \(\mathsf{Bad}_j \wedge (\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1})\) not occurring, the simulation of the \((i+1)\)-th signing query in \(\mathbf{NewG}_{j+1}\) either does not execute the \((j+1)\)-th loop body \(\mathsf{Prog}\), or executes it but from \(\mathcal{A}\)'s view, the reprogramming performed in Steps 5 and 7 of \(\mathsf{Prog}\) (Fig. 15) is equivalent to directly querying \(\mathsf{H}(\mathbf{w}_1, m)\). In other words, \(\mathbf{NewG}_j\) and \(\mathbf{NewG}_{j+1}\) are equivalent when \(\mathsf{Bad}_j \wedge (\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1})\) does not occur. Thus,

\[
\begin{aligned}
&\left\lvert\Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right]\right\rvert \\
\le{}&\Pr\left[\mathsf{Bad}_j \wedge (\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1})\right] \\
\le{}&\Pr\left[\mathsf{Bad}_j \wedge (\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1})\right] + \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\right] \\
={}&\Pr\left[\mathsf{Bad}_j\right] \cdot \Pr\left[\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1}\right] + \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\right] \\
={}&(p'_{sk})^j \cdot \Pr\left[\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1}\right] + \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\right] \\
\overset{(a)}{=}{}&(p_{sk})^j \cdot \Pr\left[\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1}\right] + \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\right] \\
={}&(p_{sk})^j \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_0\right] + \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\right].
\end{aligned}
\tag{26}
\]

Here \((a)\) follwos from Eq. (25). \(\mathbf{BadG}_0\) is a new game defined in Fig. 16, where \(\mathbf{BadG}_0\) finally returns 1 if and only if \(\mathsf{Bad}^{\mathsf{H}}_{j+1} \vee \mathsf{Bad}^{\mathsf{S}}_{j+1}\) occurs.

**\(\mathbf{BadG}_0\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \varnothing\) \
2: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\) \
3: run \(\mathcal{A}^{\mathsf{H},\mathsf{Sign}_2}(pk)\) and abort just before the \((i+1)\)-th signing query \
4: if \(\mathcal{A}\) ever queried \(\mathsf{H}\) on \((\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *)\) or \(\mathsf{H}\) was ever reprogrammed \
5: at \((\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *)\), return 1, else return 0

**\(\mathbf{BadG}'_0\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathbf{y} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e} \leftarrow S^{k}_{\eta_1}, c \leftarrow \mathsf{ChSet}\) \
2: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\) \
3: if \(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2)\), return 1, else return 0

**Fig. 16:** Games \(\mathbf{BadG}_0\) and \(\mathbf{BadG}'_0\) used in the proof of Lemma 5. Here \(\mathsf{H}\) is simulated on-the-fly.

As for the probability \(\Pr[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}]\), denote \(\mathsf{Bad}^{k}_{j}\) \((k \in \{1, \ldots, j\})\) as the event that \((\mathbf{y}_k, \mathbf{e}_k, c_k)\) causes the \(\mathsf{Prog}\) loop produce \((\mathbf{z}, \mathbf{h}) = \perp\), and denote \(\mathsf{Bad}^{l}_{j+1}\)

<sup>13</sup> These reprogrammings occur during the simulation of the first \(i\) \(\mathsf{Sign}_2\) queries.

<!-- PDF page 74 -->

(\( l \in \{1, \ldots, j\} \)) as the event that \( \mathsf{HighBits}(\mathbf{w}_l, 2\gamma_2) = \mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2) \), where \( \mathbf{w}_l := \mathbf{A}\mathbf{y}_l + \mathbf{e}_l \) and \( \mathbf{w}_{j+1} := \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1} \). Now we have \( \mathsf{Bad}_j = \wedge_{k=1}^{j} \mathsf{Bad}_j^k \) and \( \mathsf{Bad}_{j+1} = \vee_{l=1}^{j} \mathsf{Bad}_{j+1}^l \), and we can compute

\[
\begin{aligned}
\Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\right] &\le \sum_{l=1}^{j} \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}^l\right] \\
&= \sum_{l=1}^{j} \Pr\left[(\wedge_{k=1}^{j} \mathsf{Bad}_j^k) \wedge \mathsf{Bad}_{j+1}^l\right] \\
&\overset{(a)}{=} \sum_{l=1}^{j} (p'_{sk})^{j-1} \Pr\left[\mathsf{Bad}_j^l \wedge \mathsf{Bad}_{j+1}^l\right] \\
&\overset{(b)}{\le} \sum_{l=1}^{j} (p'_{sk})^{j-1} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}'_0\right] \\
&= j(p'_{sk})^{j-1} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}'_0\right] \\
&\overset{(c)}{=} j(p_{sk})^{j-1} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}'_0\right] .
\end{aligned}
\tag{27}
\]

Here \( (a) \) uses the fact that \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) and \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}) \) are independently sampled, and \( (b) \) follows the definition of \( \mathbf{BadG}'_0 \) given in Fig. 16, which is a new game s.t. \( \Pr[1 \leftarrow \mathbf{BadG}'_0] = \Pr[\mathsf{Bad}_{j+1}^l] \) for any \( l \in \{1, \ldots, j\} \). \( (c) \) follwos from Eq. (25).

We point out that although \( \mathbf{BadG}_0 \) and \( \mathbf{BadG}'_0 \) use \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, \mathbf{w}_{j+1}) \) with subscript \( j + 1 \), this is merely a notation inherited from the previous proof, and \( \mathbf{BadG}_0 \) is in fact independent of \( j \). Hence, by combining Eq. (24) to Eq. (27), for any \( k \in \mathbb{Z}_{>0} \),

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i} : (pk, sk)\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i+1} : (pk, sk)\right] \right\rvert \\
&\le \sum_{j=0}^{k-1} (p_{sk})^{j} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_0\right] + \sum_{j=0}^{k-1} j(p_{sk})^{j-1} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}'_0\right] + (p_{sk})^{k}
\end{aligned}
\]

By letting \( k \to \infty \), the \( (p_{sk})^k \) term vanishes and thus we obtain

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i} : (pk, sk)\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i+1} : (pk, sk)\right] \right\rvert \\
&\le \frac{1}{1 - p_{sk}} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_0\right] + \frac{1}{(1 - p_{sk})^2} \Pr\left[1 \leftarrow \mathbf{BadG}'_0\right] .
\end{aligned}
\]

Then, by using the \( (\bar{p}, \Gamma_p) \) defined in Theorem 3, we have

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i+1}\right] \right\rvert \\
&\le \frac{\mathbb{E}\left[\Pr\left[1 \leftarrow \mathbf{BadG}_0\right]\right]}{1 - \bar{p}} + \frac{\mathbb{E}\left[\Pr\left[1 \leftarrow \mathbf{BadG}'_0\right]\right]}{(1 - \bar{p})^2} + \Pr[sk \notin \Gamma_p] \\
&\overset{(a)}{=} \frac{1}{1 - \bar{p}} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_1\right] + \frac{1}{(1 - \bar{p})^2} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}'_1\right] + \Pr[sk \notin \Gamma_p].
\end{aligned}
\tag{28}
\]

<!-- PDF page 75 -->

Here the expectation and the probability \( \Pr[sk \notin \Gamma_p] \) are both taken over \( (pk, sk) \leftarrow \) \( \mathsf{Aigis.id.Gen} \). \( (a) \) follows from the definitions of \( \mathbf{BadG}_1 \) and \( \mathbf{BadG}'_1 \) given in Fig. 17, where \( \mathbf{BadG}_1 \) (resp. \( \mathbf{BadG}'_1 \)) is the same as \( \mathbf{BadG}_0 \) (resp. \( \mathbf{BadG}'_0 \)) except that the \( (pk, sk) \) is sampled by \( \mathsf{Aigis.id.Gen} \).

**\(\mathbf{BadG}_1\)**

1: \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen}, pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
2: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1} \) \
3: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}_2}(pk) \) and abort just before the \( (i + 1) \)-th signing query \
4: if \( \mathcal{A} \) ever queried \( \mathsf{H} \) on \( (\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *) \) or \( \mathsf{H} \) was ever reprogrammed \
5: at \( (\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *) \), return 1, else return 0

**\(\mathbf{BadG}'_1\)**

1: \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen} \) \
2: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathbf{y} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e} \leftarrow S_{\eta_1}^{k}, c \leftarrow \mathsf{ChSet} \) \
3: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1} \) \
4: if \( \mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) \), return 1, else return 0

**Fig. 17:** Games \( \mathbf{BadG}_1 \) and \( \mathbf{BadG}'_1 \) used in the proof of Lemma 5. Here \( \mathsf{H} \) is simulated on-the-fly.

In Fig. 18 we also define game \( \mathbf{BadG}_2 \) (resp. \( \mathbf{BadG}'_2 \)), which is the same as \( \mathbf{BadG}_1 \) (resp. \( \mathbf{BadG}'_1 \)) except that the \( \mathbf{w}_{j+1} \) is uniformly sampled from \( R_q^k \). Then, we construct AMLWE adversaries \( \mathcal{B} \), \( \mathcal{B}' \) as follows:

- \( \mathcal{B} \) runs \( \mathbf{BadG}_1 \), replaces the \( (\mathbf{A}, \mathbf{w}_{j+1}) \) by its AMLWE challenge \( (\mathbf{A}, \mathbf{w}) \), and outputs the final return of \( \mathbf{BadG}_1 \).
- \( \mathcal{B}_j \) runs \( \mathbf{BadG}'_1 \), replaces the \( (\mathbf{A}, \mathbf{w}_{j+1}) \) by its AMLWE challenge \( (\mathbf{A}, \mathbf{w}) \), and outputs the final return of \( \mathbf{BadG}'_1 \).

Notice that the \( \mathbf{w} \) of the AMLWE challenge \( (\mathbf{A}, \mathbf{w}) \) either equals to \( \mathbf{A}\mathbf{y} + \mathbf{e} \) with \( \mathbf{y} \leftarrow \bar{S}_{\gamma_1}^{\ell} \) and \( \mathbf{e} \leftarrow S_{\eta_1}^{k} \), or is uniformly sampled from \( R_q^k \). At this point, the running time of \( \mathcal{B} \) and \( \mathcal{B}' \) are roughly the same as those of \( \mathcal{A} \) and we can conclude that

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{BadG}_1\right] - \Pr\left[1 \leftarrow \mathbf{BadG}_2\right] \right\rvert &= \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}), \\
\left\lvert \Pr\left[1 \leftarrow \mathbf{BadG}'_1\right] - \Pr\left[1 \leftarrow \mathbf{BadG}'_2\right] \right\rvert &= \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}').
\end{aligned}
\tag{29}
\]

As for the probability \( \Pr\left[1 \leftarrow \mathbf{BadG}_2\right] \), by using the parameter \( \epsilon \) defined in Eq. (7) and the fact that \( \mathcal{A} \) queries \( \mathsf{H} \) at most \( q_{\mathsf{H}} \) times, we have

\[
\begin{aligned}
\Pr\left[1 \leftarrow \mathbf{BadG}_2\right] &\le \Pr\left[1 \leftarrow \mathbf{BadG}_2 : sk \in \Gamma_p\right] + \Pr[sk \notin \Gamma_p] \\
&\le \left(q_{\mathsf{H}} + \frac{i}{1 - \bar{p}}\right) \cdot \epsilon + \Pr[sk \notin \Gamma_p].
\end{aligned}
\tag{30}
\]

Here \( i/(1 - \bar{p}) \) denotes the upper bound of the expected number of reprogramming times during the simulation of the first \( i \) \( \mathsf{Sign}_2 \) queries. Similarly, we have

\[
\Pr\left[1 \leftarrow \mathbf{BadG}'_2\right] \le \epsilon.
\tag{31}
\]

<!-- PDF page 76 -->

**\(\mathbf{BadG}_2\)**

1: \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen}, pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
2: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} \leftarrow R_q^{k} \) \
3: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}_2}(pk) \) and abort just before the \( (i + 1) \)-th signing query \
4: if \( \mathcal{A} \) ever queried \( \mathsf{H} \) on \( (\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *) \) or \( \mathsf{H} \) was ever reprogrammed \
5: at \( (\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *) \), return 1, else return 0

**\(\mathbf{BadG}'_2\)**

1: \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen} \) \
2: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathbf{y} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e} \leftarrow S_{\eta_1}^{k}, c \leftarrow \mathsf{ChSet} \) \
3: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} \leftarrow R_q^{k} \) \
4: if \( \mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{A}\mathbf{y} + \mathbf{e}, 2\gamma_2) \), return 1, else return 0

**Fig. 18:** Games \( \mathbf{BadG}_2 \) and \( \mathbf{BadG}'_2 \) used in the proof of Lemma 5. Here \( \mathsf{H} \) is simulated on-the-fly.

Define \( \mathcal{A}_i \) as an AMLWE adversary that runs a uniformly sampled adversary from \( \{\mathcal{B}, \mathcal{B}'\} \). Obviously, we have

\[
2 \cdot \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i) = \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}) + \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}').
\tag{32}
\]

Finally, by combining Eq. (28) to Eq. (32) with the fact \( i < q_{\mathsf{S}} \), for any \( k \in \mathbb{Z}_{>0} \)

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{i+1}\right] \right\rvert &\le \frac{2}{(1 - \bar{p})^2} \cdot \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i) + \frac{q_{\mathsf{H}} + q_{\mathsf{S}}}{(1 - \bar{p})^2} \cdot \epsilon \\
&\quad + \frac{2}{1 - \bar{p}} \cdot \Pr[sk \notin \Gamma_p].
\end{aligned}
\]

This completes the proof of Lemma 5. \(\square\)

<!-- PDF page 77 -->

### A.7 Proof of Lemma 6

*Proof.* The proof idea of this lemma is similar to that of Lemma 5; namely, we first consider a fixed \( (pk, sk) \), and then analyze the difference between \( \mathbf{G}_{\mathbf{3}}^{i} \) and \( \mathbf{G}_{\mathbf{3}}^{i+1} \) using a hybrid argument based on the loop bodies \( \mathsf{Prog} \) and \( \mathsf{Trans} \).

**\(\mathsf{Sign}_2(sk, m \in \mathcal{M})\)**

1: **while** \( (\mathbf{z}, \mathbf{h}) = \perp \) **do** \
2: &emsp;\( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Prog}(sk) \) \
3: **end** \
4: \( \mathrm{Q} = \mathrm{Q} \cup (m, c, (\mathbf{z}, \mathbf{h})) \) \
5: **return** \( (c, (\mathbf{z}, \mathbf{h})) \)

**\(\mathsf{Prog}(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), m \in \mathcal{M})\)**

1: \( \mathbf{y} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e} \leftarrow S_{\eta_1}^{k}, \mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e} \) \
2: \( \mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2), c \leftarrow \mathsf{ChSet} \) \
3: \( (\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y})) \) \
4: \( \mathsf{H} \leftarrow \mathsf{H}[(\mathbf{w}_1, m) \to c] \) \
5: **return** \( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \)

**\(\mathsf{Sign}_3(sk, m \in \mathcal{M})\)**

1: **while** \( (\mathbf{z}, \mathbf{h}) = \perp \) **do** \
2: &emsp;\( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \leftarrow \mathsf{Trans}(sk) \) \
3: **end** \
4: \( \mathrm{Q} = \mathrm{Q} \cup (m, c, (\mathbf{z}, \mathbf{h})) \) \
5: **return** \( (c, (\mathbf{z}, \mathbf{h})) \)

**\(\mathsf{Trans}(sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), m \in \mathcal{M})\)**

1: \( \mathbf{y} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e} \leftarrow S_{\eta_1}^{k}, \mathbf{w} = \mathbf{A}\mathbf{y} + \mathbf{e} \) \
2: \( \mathbf{w}_1 = \mathsf{HighBits}(\mathbf{w}, 2\gamma_2), c \leftarrow \mathsf{ChSet} \) \
3: \( (\mathbf{z}, \mathbf{h}) \leftarrow \mathsf{Aigis.id.P}_2(sk, \mathbf{w}_1, c, (\mathbf{A}\mathbf{y}, \mathbf{y})) \) \
4: **if** \( (\mathbf{z}, \mathbf{h}) = \perp \), do nothing \
5: &emsp;**else** \( \mathsf{H} \leftarrow \mathsf{H}[(\mathbf{w}_1, m) \to c] \) \
6: **return** \( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \)

**Fig. 19:** The oracles \( \mathsf{Sign}_2 \) and \( \mathsf{Sign}_3 \) used in the proof of Lemma 6.

By the definitions of games \( \mathbf{G}_{\mathbf{3}}^{i} \) and \( \mathbf{G}_{\mathbf{3}}^{i+1} \), the only difference between these two games lies in the \( (i + 1) \)-th signing query: in \( \mathbf{G}_{\mathbf{3}}^{i} \) the adversary queries \( \mathsf{Sign}_2 \), whereas in \( \mathbf{G}_{\mathbf{3}}^{i+1} \) it queries \( \mathsf{Sign}_3 \). The structures of \( \mathsf{Sign}_2 \) and \( \mathsf{Sign}_3 \) are shown in Fig. 19, and these two oracles use different loop bodies \( \mathsf{Prog} \) and \( \mathsf{Trans} \). In the following, we use the hybrid argument with respect to \( \mathsf{Prog} \) and \( \mathsf{Trans} \) to analyze the game hop \( \mathbf{G}_{\mathbf{3}}^{i} \) to \( \mathbf{G}_{\mathbf{3}}^{i+1} \). First, we define a new game for \( j \in \mathbb{Z}_{\ge 0} \) as:

**\(\mathbf{NewG}_j\):** A game identical to \( \mathbf{G}_{\mathbf{3}}^{i} \), except that the first \( j \) loop bodies during the simulation of \( (i + 1) \)-th signing query (answered by \( \mathsf{Sign}_2 \)) are all set as \( \mathsf{Trans} \).

The above definition indicates that game \( \mathbf{NewG}_0 \) (resp. \( \mathbf{NewG}_\infty \)) is exactly the game \( \mathbf{G}_{\mathbf{3}}^{i} \) (resp. \( \mathbf{G}_{\mathbf{3}}^{i+1} \)). Next, for any \( k \in \mathbb{Z}_{>0} \), we can compute

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i} : (pk, sk)\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i+1} : (pk, sk)\right] \right\rvert \\
&= \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_0\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_\infty\right] \right\rvert \\
&\le \sum_{j=0}^{k-1} \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right] \right\rvert \\
&\quad + \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_k\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_\infty\right] \right\rvert \\
&\overset{(a)}{\le} \sum_{j=0}^{k-1} \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right] \right\rvert + (p'_{sk})^{k} \\
&\overset{(b)}{=} \sum_{j=0}^{k-1} \left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right] \right\rvert + (p_{sk})^{k} .
\end{aligned}
\tag{33}
\]

<!-- PDF page 78 -->

The derivation of \( (a) \) is similar to that in Eq. (24), and \( (b) \) follows from Eq. (25).

It can be observed that \( \mathbf{NewG}_j \) and \( \mathbf{NewG}_{j+1} \) differ only in the \( (j+1) \)-th loop body of the \( (i + 1) \)-th signing query, in which \( \mathbf{NewG}_j \) uses \( \mathsf{Prog} \), while \( \mathbf{NewG}_{j+1} \) uses \( \mathsf{Trans} \). Here we perform a conceptual change on games \( \mathbf{NewG}_j \) and \( \mathbf{NewG}_{j+1} \): for the \( (i + 1) \)-th signing query, we assume that the randomness used in the first \( j \) \( \mathsf{Trans} \) loops (denoted by \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \)) and the randomness used in the \( (j + 1) \)-th \( \mathsf{Prog} \) or \( \mathsf{Trans} \) loop (denoted by \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \)) are sampled at the very beginning of the game<sup>14</sup>, even if they are not all necessarily used<sup>15</sup>. Then, to compute \( \lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}] \rvert \), we introduce three classical events as follows:

- \( \mathsf{Bad}_j \): The randomness \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) causes the first \( j \) \( \mathsf{Trans} \) loops all produce \( (\mathbf{z}, \mathbf{h}) = \perp \).
- \( \mathsf{Bad}_{j+1} \): The randomness \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causes the \( (j+1) \)-th \( \mathsf{Prog} \)/\( \mathsf{Trans} \) loop produces \( (\mathbf{z}, \mathbf{h}) = \perp \).
- \( \mathsf{Bad}_{j+1}^{\mathsf{H},*} \): During the execution, the adversary \( \mathcal{A} \) has ever queried \( \mathsf{H} \) on an input \( (\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *) \), where \( \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1} \).

We stress that the event \( \mathsf{Bad}_{j+1}^{\mathsf{H},*} \) concerns all queries to \( \mathsf{H} \) made by \( \mathcal{A} \), rather than only those queries made before the \( (i+1) \)-th signing query as in the proof of Lemma 5. Hence, we cannot directly say that events \( \mathsf{Bad}_j \) and \( \mathsf{Bad}_{j+1}^{\mathsf{H},*} \) are independent.

Conditioned on \( \mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*} \) not occurring, the simulation of the \( (i + 1) \)-th signing query either does not execute the \( (j + 1) \)-th loop, or executes it with the reprogramming performed in \( \mathsf{Prog} \) and \( \mathsf{Trans} \) being identical, or executes it with the reprogramming in \( \mathsf{Prog} \) being unnoticed by \( \mathcal{A} \), and thus \( \mathsf{Prog} \) is equivalent to \( \mathsf{Trans} \). In other words, \( \mathbf{NewG}_j \) and \( \mathbf{NewG}_{j+1} \) are equivalent when \( \mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*} \) does not occur. We therefore have

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{NewG}_j\right] - \Pr\left[1 \leftarrow \mathbf{NewG}_{j+1}\right] \right\rvert \\
&\le \Pr\left[\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*}\right] \\
&= \Pr\left[\mathsf{Bad}_j\right] \cdot \Pr\left[\mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*} \middle\vert \mathsf{Bad}_j\right] \\
&= (p'_{sk})^{j} \cdot \Pr\left[\mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*} \middle\vert \mathsf{Bad}_j\right] \\
&\overset{(a)}{=} (p_{sk})^{j} \cdot \Pr\left[\mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*} \middle\vert \mathsf{Bad}_j\right] \\
&= (p_{sk})^{j} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_0\right] .
\end{aligned}
\tag{34}
\]

Here \( (a) \) follows from Eq. (25). \( \mathbf{BadG}_0 \) is a new game defined in Fig. 20, which returns 1 if and only if \( \mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}^{\mathsf{H},*} \) occurs under the condition that \( \mathsf{Bad}_j \) occurs.

We point out that since \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) cause the event \( \mathsf{Bad}_j \) to occur, the \( (i + 1) \)-th signing query in game \( \mathbf{BadG}_0 \) is guaranteed to proceed to the \( (j + 1) \)-th \( \mathsf{Trans} \) loop. Next, to compute \( \Pr[1 \leftarrow \mathbf{BadG}_0] \), we introduce a sequence of new games as follows based on \( \mathbf{BadG}_0 \).

<sup>14</sup> The \( \mathbf{y}_1, \ldots, \mathbf{y}_{j+1} \) are uniformly sampled from \( \bar{S}_{\gamma_1}^{\ell} \), \( \mathbf{e}_1, \ldots, \mathbf{e}_{j+1} \) are uniformly sampled from \( S_{\eta_1}^{k} \), and \( c_1, \ldots, c_{j+1} \) are uniformly sampled from \( \mathsf{ChSet} \).

<sup>15</sup> For example, if a \( (\mathbf{z}, \mathbf{h}) \neq \perp \) is produced in the \( t \)-th \( \mathsf{Trans} \) loop for a \( t < j \), the signing oracle aborts right after that, and the randomness \( (\mathbf{y}_{t+1}, \mathbf{e}_{t+1}, c_{t+1}), \ldots, (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) are never used.

<!-- PDF page 79 -->

**\(\mathbf{BadG}_0\)**

1: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
2: sample \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) causes \( \mathsf{Bad}_j \) occurs \
3: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet} \) \
4: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk) \), for the first \( i \) signing queries, answered by \( \mathsf{Sign}_3 \) \
5: for the simulation of the \( (i + 1) \)-th signing query, the first \( j \) loop bodies are \( \mathsf{Trans} \), using \
6: \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) as the randomness \
7: the \( (j + 1) \)-th loop bodies is \( \mathsf{Trans} \), using \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) as the randomness, and all \
8: subsequent loop bodies are \( \mathsf{Prog} \) \
9: for the \( (i + 2) \)-th and all subsequent signing queries, respond with \( \mathsf{Sign}_2 \) \
10: if the \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causes the \( \mathsf{Prog} \)/\( \mathsf{Trans} \) loop produces \( (\mathbf{z}, \mathbf{h}) = \perp \) \
11: and there \( \exists x \) s.t. \( \mathsf{L}_{\mathsf{H}}(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) \neq \perp \) \
12: return 1, else 0

**Fig. 20:** The game \( \mathbf{BadG}_0 \) used in the proof of Lemma 6. In this game, the second step can be done via reject sampling, and the random oracle \( \mathsf{H} \) is simulated on-the-fly based on the record list \( \mathsf{L}_{\mathsf{H}} \).

**Game \(\mathbf{BadG}_1\):** This game is the same as \( \mathbf{BadG}_0 \), except that in the \( (j + 1) \)-th \( \mathsf{Trans} \) loop of the \( (i+1) \)-th signing query, it no longer computes \( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) \) using \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \), but directly outputs \( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) = (\perp, \perp, \perp) \).

**\(\mathbf{BadG}_1\)**

1: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
2: sample \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) causes \( \mathsf{Bad}_j \) occurs \
3: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet} \) \
4: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk) \), for the first \( i \) signing queries, answered by \( \mathsf{Sign}_3 \) \
5: for the simulation of the \( (i + 1) \)-th signing query, the first \( j \) loop bodies are \( \mathsf{Trans} \), using \
6: \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) as the randomness \
7: the \( (j + 1) \)-th loop bodies is \( \mathsf{Trans} \) but directly outputs \( (\perp, \perp, \perp) \), and all \
8: subsequent loop bodies are \( \mathsf{Prog} \) \
9: for the \( (i + 2) \)-th and all subsequent signing queries, respond with \( \mathsf{Sign}_2 \) \
10: if the \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causes the \( \mathsf{Prog} \)/\( \mathsf{Trans} \) loop produces \( (\mathbf{z}, \mathbf{h}) = \perp \) \
11: and there \( \exists x \) s.t. \( \mathsf{L}_{\mathsf{H}}(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) \neq \perp \) \
12: return 1, else 0

**Fig. 21:** The game \( \mathbf{BadG}_1 \) used in the proof of Lemma 6.

Note that game \( \mathbf{BadG}_0 \) outputting 1 implies that \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causes the \( (j + 1) \)-th \( \mathsf{Trans} \) loop to produce \( (\mathbf{z}, \mathbf{h}) = \perp \). By the definition of \( \mathsf{Trans} \) in Fig 19, it does nothing when \( (\mathbf{z}, \mathbf{h}) = \perp \), and directly outputs \( (\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h}) = \perp) \), which causes the \( (i + 1) \)-th signing query to proceed to the next loop. Therefore, conditioned on \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causing the \( (j+1) \)-th \( \mathsf{Trans} \) loop to produce \( (\mathbf{z}, \mathbf{h}) = \perp \),

<!-- PDF page 80 -->

we can equivalently output \( (\perp, \perp, \perp) \) in the \( (j+1) \)-th \( \mathsf{Trans} \) loop, which also causes the \( (i + 1) \)-th signing query to proceed to the next loop but without executing the concrete computation of \( \mathsf{Trans} \). This implies that

\[
\Pr\left[1 \leftarrow \mathbf{BadG}_0\right] = \Pr\left[1 \leftarrow \mathbf{BadG}_1\right] .
\tag{35}
\]

**Game \(\mathbf{BadG}_2\):** This game is the same as \( \mathbf{BadG}_1 \), except that it no longer samples \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \), and directly answers the the \( (i + 1) \)-th and all subsequent signing queries of \( \mathcal{A} \) by \( \mathsf{Sign}_2 \).

**\(\mathbf{BadG}_2\)**

1: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
2: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet} \) \
3: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk) \), the first \( i \) signing query are answered by \( \mathsf{Sign}_3 \) \
4: and the remaining signing query are replied by \( \mathsf{Sign}_2 \) \
5: if the \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causes the \( \mathsf{Prog} \)/\( \mathsf{Trans} \) loop produces \( (\mathbf{z}, \mathbf{h}) = \perp \) \
6: and there \( \exists x \) s.t. \( \mathsf{L}_{\mathsf{H}}(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) \neq \perp \) \
7: return 1, else 0

**Fig. 22:** The game \( \mathbf{BadG}_2 \) used in the proof of Lemma 6.

In game \( \mathbf{BadG}_1 \), the randomness \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \) causes \( \mathsf{Bad}_j \) to occur, and the \( (j + 1) \)-th \( \mathsf{Trans} \) loop of the \( (i + 1) \)-th signing query directly outputs \( (\perp, \perp, \perp) \). Thus, the first \( j + 1 \) \( \mathsf{Trans} \) loops of the \( (i + 1) \)-th signing query must all yield \( (\mathbf{z}, \mathbf{h}) = \perp \) and produce no signature. Since the \( \mathsf{Trans} \) loop does nothing when \( (\mathbf{z}, \mathbf{h}) = \perp \) (unlike \( \mathsf{Prog} \), which requires reprogramming \( \mathsf{H} \)), we can directly omit these \( j + 1 \) \( \mathsf{Trans} \) loops and instead expect the subsequent \( \mathsf{Prog} \) loops to successfully generate a signature. In this case, there is no need to sample \( (\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j) \), and the \( (i + 1) \)-th signing query is in fact answered by \( \mathsf{Sign}_2 \) (whose loop bodies are all \( \mathsf{Prog} \)), which is exactly our game \( \mathbf{BadG}_2 \). Hence, \( \mathbf{BadG}_2 \) is an equivalent rewrite of \( \mathbf{BadG}_1 \) and

\[
\Pr\left[1 \leftarrow \mathbf{BadG}_1\right] = \Pr\left[1 \leftarrow \mathbf{BadG}_2\right] .
\tag{36}
\]

**Game \(\mathbf{BadG}_3\):** This game is the same as \( \mathbf{BadG}_2 \), except that it no longer checks whether the \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1}) \) causes the \( \mathsf{Trans} \) loop produces \( (\mathbf{z}, \mathbf{h}) = \perp \). Obviously, we have

\[
\Pr\left[1 \leftarrow \mathbf{BadG}_2\right] \le \Pr\left[1 \leftarrow \mathbf{BadG}_3\right] .
\tag{37}
\]

We stress that although \( \mathbf{BadG}_3 \) uses \( (\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, \mathbf{w}_{j+1}, c_{j+1}) \) with subscript \( j + 1 \), this is merely a notation inherited from the previous proof, and \( \mathbf{BadG}_3 \) is in fact independent of \( j \). At this point, by combining Eq. (33) to Eq. (37), for any

<!-- PDF page 81 -->

**\(\mathbf{BadG}_3\)**

1: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
2: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet} \) \
3: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk) \), the first \( i \) signing query are replied by \( \mathsf{Sign}_3 \) \
4: and the remaining signing query are replied by \( \mathsf{Sign}_2 \) \
5: if \( \exists x \) s.t. \( \mathsf{L}_{\mathsf{H}}(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) \neq \perp \) \
6: return 1, else 0

**Fig. 23:** The game \( \mathbf{BadG}_3 \) used in the proof of Lemma 6.

\( k \in \mathbb{Z}_{>0} \), we get

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i} : (pk, sk)\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i+1} : (pk, sk)\right] \right\rvert \\
&\le \sum_{j=0}^{k-1} (p_{sk})^{j} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_3\right] + (p_{sk})^{k} .
\end{aligned}
\]

By letting \( k \to \infty \), we get

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i} : (pk, sk)\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i+1} : (pk, sk)\right] \right\rvert \le \frac{1}{1 - p_{sk}} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_3\right] .
\]

Then, by averaging over \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen} \) and using the \( (\bar{p}, \Gamma_p) \) defined in Theorem 3, we can compute

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i+1}\right] \right\rvert \\
&\le \frac{1}{1 - \bar{p}} \cdot \underset{(pk,sk)}{\mathbb{E}}\left[\Pr\left[1 \leftarrow \mathbf{BadG}_3\right]\right] + \underset{(pk,sk)}{\Pr}\left[sk \notin \Gamma_p\right] \\
&\overset{(a)}{=} \frac{1}{1 - \bar{p}} \cdot \Pr\left[1 \leftarrow \mathbf{BadG}_4\right] + \underset{(pk,sk)}{\Pr}\left[sk \notin \Gamma_p\right].
\end{aligned}
\tag{38}
\]

Here \( (a) \) follows from the definition of \( \mathbf{BadG}_4 \) given in Fig. 24, which is a game the same as \( \mathbf{BadG}_3 \), except that the \( (pk, sk) \) is sampled by \( \mathsf{Aigis.id.Gen} \).

In Fig. 24 we also define a new game \( \mathbf{BadG}_5 \), which is the same as \( \mathbf{BadG}_4 \), except that the \( \mathbf{w}_{j+1} \) is uniformly sampled from \( R_q^k \). Then, based on game \( \mathbf{BadG}_4 \), we construct an AMLWE adversary \( \mathcal{A}_i \) as follows:

- \( \mathcal{A}_i \) runs \( \mathbf{BadG}_4 \), repalces the \( (\mathbf{A}, \mathbf{w}_{j+1}) \) by its AMLWE challenge \( (\mathbf{A}, \mathbf{w}) \), and outputs the final return of \( \mathbf{BadG}_4 \). Here \( \mathbf{w} \) either equals to \( \mathbf{A}\mathbf{y} + \mathbf{e} \) with \( \mathbf{y} \leftarrow \bar{S}_{\gamma_1}^{\ell} \) and \( \mathbf{e} \leftarrow S_{\eta_1}^{k} \), or is uniformly sampled from \( R_q^k \).

At this point, the running time of \( \mathcal{A}_i \) is roughly the same as that of \( \mathcal{A} \) and we can conclude that

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{BadG}_4\right] - \Pr\left[1 \leftarrow \mathbf{BadG}_5\right] \right\rvert = \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i).
\tag{39}
\]

As for the probability \( \Pr\left[1 \leftarrow \mathbf{BadG}_5\right] \), by using the parameter \( \epsilon \) defined in Eq. (7) and the fact that \( \mathcal{A} \) queries \( \mathsf{H} \) at most \( q_{\mathsf{H}} \) times, we have

\[
\Pr\left[1 \leftarrow \mathbf{BadG}_5\right] \le q_{\mathsf{H}} \cdot \epsilon.
\tag{40}
\]

<!-- PDF page 82 -->

**\(\mathbf{BadG}_4\)**

1: \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen} \) \
2: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
3: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet} \) \
4: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk) \), the first \( i \) signing query are replied by \( \mathsf{Sign}_3 \) \
5: and the remaining signing query are replied by \( \mathsf{Sign}_2 \) \
6: if \( \exists x \) s.t. \( \mathsf{L}_{\mathsf{H}}(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) \neq \perp \) \
7: return 1, else 0

**\(\mathbf{BadG}_5\)**

1: \( (pk, sk) \leftarrow \mathsf{Aigis.id.Gen} \) \
2: \( pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \emptyset \) \
3: \( \mathbf{y}_{j+1} \leftarrow \bar{S}_{\gamma_1}^{\ell}, \mathbf{e}_{j+1} \leftarrow S_{\eta_1}^{k}, \mathbf{w}_{j+1} \leftarrow R_q^{k}, c_{j+1} \leftarrow \mathsf{ChSet} \) \
4: run \( \mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk) \), the first \( i \) signing query are replied by \( \mathsf{Sign}_3 \) \
5: and the remaining signing query are replied by \( \mathsf{Sign}_2 \) \
6: if \( \exists x \) s.t. \( \mathsf{L}_{\mathsf{H}}(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) \neq \perp \) \
7: return 1, else 0

**Fig. 24:** The games \( \mathbf{BadG}_4 \) and \( \mathbf{BadG}_5 \) used in the proof of Lemma 6.

Finally, by combining Eq. (38) to Eq. (40), we obtain

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{i+1}\right] \right\rvert &\le \frac{1}{1 - \bar{p}} \cdot \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i) + \frac{q_{\mathsf{H}}}{1 - \bar{p}} \cdot \epsilon \\
&\quad + \underset{(pk,sk)}{\Pr}\left[sk \notin \Gamma_p\right].
\end{aligned}
\]

This completes the proof of Lemma 6. \(\square\)

<!-- PDF page 83 -->

## Appendix B Proof of Theorem 2

The QROM proof of Aigis-Sig<sup>+</sup> has a similar idea with its ROM proof. However, since the adversary can make quantum queries to the random oracle in the QROM, the ROM proof of Aigis-Sig<sup>+</sup> cannot be directly transferred to the QROM, and it is exactly the following two parts of proof prevent such transfer.

1. The upper bound on \(\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert\) in the proof of Lemma 5 (i.e., Eq. (26)) relies on the classical event \(\mathsf{Bad}^{\mathsf{H}}_{j+1}\), which is no longer well-defined when \(\mathsf{H}\) is quantum-accessible.
2. The upper bound on \(\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert\) in the proof of Lemma 6 (i.e., Eq. (34)) relies on the classical event \(\mathsf{Bad}^{\mathsf{H},*}_{j+1}\), which is likewise no longer well-defined when \(\mathsf{H}\) is quantum-accessible.

In Appendix B.1, we present new proofs of Eq. (26) and Lemma 5 in the QROM. In Appendix B.2, we present new proofs of Eq. (34) and Lemma 6 in the QROM. Combining these proofs with the remaining parts of the ROM proof of Aigis-Sig<sup>+</sup>, we establish Theorem 2 in Appendix B.3, proving the SUF-CMA security of Aigis-Sig<sup>+</sup> in the QROM.

*Remark 2.* Notice that although Theorem 4 is proven in the ROM, its proof can be directly transferred to the QROM. The key reason is that the random oracle \(\mathsf{H}\) simulated in the proof of Theorem 4 is stateless: the proof does not record queries to \(\mathsf{H}\) and their corresponding responses. Thus, if we allow the SelfTargetAMSIS adversary \(\mathcal{C}\) to make quantum queries its oracle \(\mathsf{G}\), the proof of Theorem 4 transfers directly to the QROM.

Before giving the proof, we first introduce the semi-classical oracle and some related lemmas.

**Definition 7 (Semi-Classical Oracle [5]).** For a subset \(S \subseteq \mathcal{X}\), the indicator function \(f_S\) from \(\mathcal{X}\) to \(\{0,1\}\) equals 1 iff its input \(x \in S\). The semi-classical oracle, \(\mathcal{O}^{SC}_S\), is a quantum accessible oracle that performs the following two operations on its query state \(\sum_{x\in\mathcal{X}} \alpha_x \vert x\rangle\):

1. Initialize a single qubit register \(\mathsf{L}\) with the state \(\vert 0\rangle_{\mathsf{L}}\).
2. Transform \(\sum_{x\in\mathcal{X}} \alpha_x \vert x\rangle\vert 0\rangle_{\mathsf{L}}\) into \(\sum_{x\in\mathcal{X}} \alpha_x \vert x\rangle\vert f_S(x)\rangle_{\mathsf{L}}\) and then measure \(\mathsf{L}\).

During the execution of a quantum oracle algorithm \(\mathcal{A}^{\mathcal{O}^{SC}_S}\), let \(\mathsf{Find}\) be the classical event that the measurement of \(\mathcal{O}^{SC}_S\) (on \(\mathsf{L}\)) ever has outcome 1.

**Lemma 7.** Let \(S \subseteq \mathcal{X}\) be random. Let \(z\) be a random bitstring. (\(S, z\) may have arbitrary joint distribution \(\mathfrak{D}\).) Let \(\mathcal{A}\) be a quantum oracle algorithm with at most \(q\) queries (not necessarily unitary). Let

\[
\begin{aligned}
P_{\mathrm{left}} &:= \Pr[b = 1 : b \leftarrow \mathcal{A}^{\varnothing}(z), (S, z) \leftarrow \mathfrak{D}], \\
P_{\mathrm{right}} &:= \Pr[b = 1 \wedge \neg\mathsf{Find} : b \leftarrow \mathcal{A}^{\mathcal{O}^{SC}_S}(z), (S, z) \leftarrow \mathfrak{D}].
\end{aligned}
\]

Here \(\varnothing\) denotes an oracle that does noting on the query state. Let \(P_{\mathrm{find}} := \Pr[\mathsf{Find} : \mathcal{A}^{\mathcal{O}^{SC}_S}(z), (S, z) \leftarrow \mathfrak{D}]\). Then

\[
\lvert P_{\mathrm{left}} - P_{\mathrm{right}} \rvert \le \sqrt{(q+1) \cdot P_{\mathrm{find}}} \quad\text{and}\quad \left\lvert \sqrt{P_{\mathrm{left}}} - \sqrt{P_{\mathrm{right}}} \right\rvert \le \sqrt{(q+1) \cdot P_{\mathrm{find}}} .
\]

<!-- PDF page 84 -->

*Proof.* This is a direct corollary of [5, Theorem 1] by setting the function \(\mathsf{H}\) used by it as a constant zero function.

**Lemma 8 (Search in Semi-Classical Oracle [5, Theorem 2]).** Let \(S \subseteq \mathcal{X}\) be random and \(z\) be a random bitstring. \((S, z)\) may have an arbitrary joint distribution \(\mathfrak{D}\). Let \(\mathcal{A}\) be any quantum oracle algorithm making at most \(q\) queries to a semi-classical oracle with domain \(\mathcal{X}\). Let \(\mathcal{B}\) be an algorithm that on input \(z\), chooses \(i \leftarrow_{\$} [q]\); runs \(\mathcal{A}^{\mathcal{O}^{SC}_{\varnothing}}(z)\) until (just before) the \(i\)-th query, measures the input register and outputs the measurement outcome \(x\). Then

\[
\Pr[\mathsf{Find} : \mathcal{A}^{\mathcal{O}^{SC}_S}(z), (S, z) \leftarrow \mathfrak{D}] \le 4q \cdot \Pr[x \in S : x \leftarrow \mathcal{B}(z), (S, z) \leftarrow \mathfrak{D}] .
\]

### B.1 New Proof of Eq. (26) and Lemma 5 in the QROM

In this section, we compute the upper bound on \(\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert\) in the QROM. Similar to its ROM bound computed in Eq. (26), we also need to use the following three classical events:

- \(\mathsf{Bad}_j\): The randomness \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) causes the first \(j\) \(\mathsf{Prog}\) loops all produce \((\mathbf{z}, \mathbf{h}) = \perp\).
- \(\mathsf{Bad}_{j+1}\): The \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) and \(\mathbf{w}_{j+1} := \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\) ensure that \(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2) = \mathsf{HighBits}(\mathbf{w}_l, 2\gamma_2)\) for some \(l \in \{1, \ldots, j\}\).
- \(\mathsf{Bad}^{\mathsf{S}}_{j+1}\): Before performing the \((i+1)\)-th signing query, the \(\mathsf{H}\) has ever been reprogrammed<sup>16</sup> on \((\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *)\), where \(\mathbf{w}_{j+1} := \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\).

If \(\mathsf{Bad}_j\) does not occur, the \((i+1)\)-th signing query does not run the \((j+1)\)-th loop, and thus games \(\mathbf{NewG}_j\) and \(\mathbf{NewG}_{j+1}\) are equivalent. Therefore, we have

\[
\begin{aligned}
&\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert \\
={}&\lvert \Pr[1 \leftarrow \mathbf{NewG}_j \wedge \mathsf{Bad}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \wedge \mathsf{Bad}_j]\rvert \\
={}&\Pr[\mathsf{Bad}_j] \cdot \lvert \Pr[1 \leftarrow \mathbf{NewG}_j \vert \mathsf{Bad}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \vert \mathsf{Bad}_j]\rvert \\
={}&(p'_{sk})^j \cdot \lvert \Pr[1 \leftarrow \mathbf{NewG}_j \vert \mathsf{Bad}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \vert \mathsf{Bad}_j]\rvert \\
\overset{(a)}{=}{}&(p_{sk})^j \cdot \lvert \Pr[1 \leftarrow \mathbf{NewG}_j \vert \mathsf{Bad}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \vert \mathsf{Bad}_j]\rvert \\
\overset{(b)}{=}{}&(p_{sk})^j \cdot \lvert \Pr[1 \leftarrow \mathbf{NewGB}_j] - \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}]\rvert .
\end{aligned}
\tag{41}
\]

Here \((a)\) uses Eq. (25), and \((b)\) follows from the definition of games \(\mathbf{NewGB}_j\) and \(\mathbf{NewGB}_{j+1}\) given in Fig. 25, i.e., \(\mathbf{NewGB}_j\) (resp. \(\mathbf{NewGB}_{j+1}\)) returns 1 if and only if \(\mathbf{NewG}_j\) (resp. \(\mathbf{NewG}_{j+1}\)) returns 1 under the condition that \(\mathsf{Bad}_j\) occurs. Next, based on \(\mathbf{NewGB}_j\), we introduce a sequence of games to compute the upper bound on \(\lvert \Pr[1 \leftarrow \mathbf{NewGB}_j] - \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}]\rvert\):

**Game \(\mathbf{NewGB}^a_j\):** This game is the same as \(\mathbf{NewGB}_j\), except that it finally checks whether the event \(\mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1}\) occurs, and returns 0 if so. Obviously, we have

\[
\lvert \Pr[1 \leftarrow \mathbf{NewGB}_j] - \Pr[1 \leftarrow \mathbf{NewGB}^a_j]\rvert \le \Pr[\mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] . \tag{42}
\]

<sup>16</sup> These reprogrammings occur during the simulation of the first \(i\) \(\mathsf{Sign}_2\) queries of \(\mathbf{NewG}_j / \mathbf{NewG}_{j+1}\). Since the signing oracle can be only classically accessed, these reprogramming points are all classical, and thus \(\mathsf{Bad}^{\mathsf{S}}_{j+1}\) is a well-defined classical event.

<!-- PDF page 85 -->

**\(\mathbf{NewGB}_j\) and \(\mathbf{NewGB}_{j+1}\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \varnothing\) \
2: sample \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) causes \(\mathsf{Bad}_j\) occurs \
3: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}\) \
4: run \(\mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk)\), for the first \(i\) signing queries, answered by \(\mathsf{Sign}_2\) \
5: for the simulation of the \((i+1)\)-th signing query, the first \(j\) loop bodies are \(\mathsf{Prog}\) \
6: using \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) as the randomness \
7: the \((j+1)\)-th loop bodies is \(\mathsf{Query}\), using \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1})\) as the randomness //\(\mathbf{NewGB}_j\) \
8: the \((j+1)\)-th loop bodies is \(\mathsf{Prog}\), using \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1})\) and a freshly sampled \(c_{j+1}\) //\(\mathbf{NewGB}_{j+1}\) \
9: as the randomness //\(\mathbf{NewGB}_{j+1}\) \
10: and all subsequent loop bodies are \(\mathsf{Query}\) \
11: for the \((i+2)\)-th and all subsequent signing queries, respond with \(\mathsf{Sign}\) \
12: if the forgery of \(\mathcal{A}\) passes the verification of the SUF-CMA game of Aigis-Sig<sup>+</sup> \
13: return 1, else 0

**Fig. 25:** Games \(\mathbf{NewGB}_j\) and \(\mathbf{NewGB}_{j+1}\) used in Appendix B.1. Here, the second step can be done via reject sampling, and the random oracle \(\mathsf{H}\) is simulated by using a \(2q_{\mathsf{H}}\)-wise independent function.

The conditioning on \(\mathsf{Bad}_j\) in the probability on the right-hand side arises because Step 2 of \(\mathbf{NewGB}_j\) (Fig. 25) requires that \(\mathsf{Bad}_j\) occurs.

**Game \(\mathbf{NewGB}^b_j\):** Compared with \(\mathbf{NewGB}^a_j\), this new game has two changes:

1. Before the \((i+1)\)-th signing query, the \(\mathsf{H}\) is replaced with \(\mathsf{H} \circ \mathcal{O}^{SC}_S\), which behaves the same as \(\mathsf{H}\), only with \(\mathcal{O}^{SC}_S\) first queried on the input register. Here \(S := \{(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) : x \in \mathcal{M}\}\).
2. \(\mathbf{NewGB}^b_j\) finally checks whether the event \(\mathsf{Find}\) occurs, and returns 0 if so.

By using Lemma 7, we have

\[
\lvert \Pr[\leftarrow \mathbf{NewGB}^a_j] - \Pr[1 \leftarrow \mathbf{NewGB}^b_j]\rvert \le \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr[\mathsf{Find} : \mathbf{NewGB}^b_j]} . \tag{43}
\]

**Game \(\mathbf{NewGB}^c_j\):** This game is the same as \(\mathbf{NewGB}^b_j\), except that the \((j+1)\)-th loop of the \((i+1)\)-th signing query is changed to \(\mathsf{Prog}\), and this loop uses \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1})\) and a freshly sampled \(c_{j+1} \leftarrow \mathsf{ChSet}\) as the randomness.

Since \(\mathbf{NewGB}^b_j\) returning 1 implies that neither \(\mathsf{Find}\) nor \(\mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1}\) occurs, from the adversary \(\mathcal{A}\)'s view, querying \(\mathsf{H}(\mathbf{w}_1, m)\) is equivalent to the reprogramming performed in Steps 5 and 7 of \(\mathsf{Prog}\) (Fig. 15). Thus, \(\mathbf{NewGB}^c_j\) is a conceptual change of \(\mathbf{NewGB}^b_j\).

\[
\Pr[\leftarrow \mathbf{NewGB}^b_j] = \Pr[1 \leftarrow \mathbf{NewGB}^c_j] . \tag{44}
\]

**Game \(\mathbf{NewGB}^d_j\):** This game is the same as \(\mathbf{NewGB}^c_j\), except that the \(\mathsf{H} \circ \mathcal{O}^{SC}_S\) queried before the \((i+1)\)-th signing query is changed back to \(\mathsf{H}\), and this game no

<!-- PDF page 86 -->

longer checks whether the event \(\mathsf{Find}\) occurs. By using Lemma 7 again, we have

\[
\begin{aligned}
\lvert \Pr[\leftarrow \mathbf{NewGB}^c_j] - \Pr[1 \leftarrow \mathbf{NewGB}^d_j]\rvert &\le \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr[\mathsf{Find} : \mathbf{NewGB}^c_j]} \\
&\overset{(a)}{=} \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr[\mathsf{Find} : \mathbf{NewGB}^b_j]} .
\end{aligned}
\tag{45}
\]

Here \((a)\) follows from the fact that the running process of \(\mathbf{NewGB}^c_j\) is the same as that of \(\mathbf{NewGB}^b_j\) before the \((i+1)\)-th signing query.

Then, by using Lemma 8, the game \(\mathbf{BadG}^{\mathsf{H}}_0\) defined in Fig. 26 satisfies

\[
\Pr[\mathsf{Find} : \mathbf{NewGB}^b_j] \le 4q_{\mathsf{H}} \cdot \Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{H}}_0] . \tag{46}
\]

The parameter \(q\) used in game \(\mathbf{BadG}^{\mathsf{H}}_0\) denotes the number of queries to \(\mathsf{H}\) before the \((i+1)\)-th signing query, and satisfies \(q \le q_{\mathsf{H}}\).

**\(\mathbf{BadG}^{\mathsf{H}}_0\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \varnothing\) \
2: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\) \
3: \(l \leftarrow \{1, \ldots, q\}\), run \(\mathcal{A}^{\mathsf{H},\mathsf{Sign}_2}(pk)\) and abort just before the \(l\)-th \(\mathsf{H}\) query \
4: measure the input register and denote the outcome as \(x\) \
5: if \(x \in \{(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) : x \in \mathcal{M}\}\), return 1, else return 0

**\(\mathbf{BadG}^{\mathsf{S}}_0\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \varnothing\) \
2: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}\) \
3: run \(\mathcal{A}^{\mathsf{H},\mathsf{Sign}_2}(pk)\) and abort just before the \((i+1)\)-th signing query \
4: if \(\mathsf{H}\) was ever reprogrammed at \((\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), *)\), return 1, else return 0

**Fig. 26:** Games \(\mathbf{BadG}^{\mathsf{H}}_0\) and \(\mathbf{BadG}^{\mathsf{S}}_0\) used in Appendix B.1. Here, the random oracle \(\mathsf{H}\) is simulated by using a \(2q_{\mathsf{H}}\)-wise independent function.

As for the \(\Pr[1 \leftarrow \mathbf{NewGB}^d_j]\), it is not hard to see that \(\mathbf{NewGB}^d_j\) is identical to \(\mathbf{NewGB}_{j+1}\), except that \(\mathbf{NewGB}^d_j\) additionally checks whether event \(\mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1}\) occurs at the end. Hence, similar to Eq. (42), we have

\[
\lvert \Pr[\leftarrow \mathbf{NewGB}^d_j] - \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}]\rvert \le \Pr[\mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \tag{47}
\]

and we can compute

\[
\begin{aligned}
\Pr[\mathsf{Bad}^{\mathsf{S}}_{j+1} \vee \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] &\le \Pr[\mathsf{Bad}^{\mathsf{S}}_{j+1} \vert \mathsf{Bad}_j] + \Pr[\mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \\
&\overset{(a)}{=} \Pr[\mathsf{Bad}^{\mathsf{S}}_{j+1}] + \Pr[\mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \\
&\overset{(b)}{=} \Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{S}}_0] + \Pr[\mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] .
\end{aligned}
\tag{48}
\]

<!-- PDF page 87 -->

Here \((a)\) uses the fact that \(\mathsf{Bad}^{\mathsf{S}}_{j+1}\) and \(\mathsf{Bad}_j\) are independent, and \((b)\) follows from the definition of games \(\mathbf{BadG}^{\mathsf{S}}_0\) given in Fig. 26, i.e., \(\mathbf{BadG}^{\mathsf{S}}_0\) returns 1 if and only if \(\mathsf{Bad}^{\mathsf{S}}_{j+1}\) returns 1. Finally, by combining Eq. (41) to Eq. (48), we obtain

\[
\begin{aligned}
&\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert \\
={}&(p_{sk})^j \cdot \lvert \Pr[1 \leftarrow \mathbf{NewGB}_j] - \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}]\rvert \\
\le{}&(p_{sk})^j \cdot \left( 4(q_{\mathsf{H}} + 1) \cdot \sqrt{\Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{H}}_0]} + 2\Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{S}}_0] \right) \\
&+ 2(p_{sk})^j \cdot \Pr[\mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \\
={}&(p_{sk})^j \cdot \left( 4(q_{\mathsf{H}} + 1) \cdot \sqrt{\Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{H}}_0]} + 2\Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{S}}_0] \right) \\
&+ 2 \cdot \Pr[\mathsf{Bad}_{j+1} \wedge \mathsf{Bad}_j] .
\end{aligned}
\tag{49}
\]

In fact, Eq. (49) is exactly the QROM counterpart of Eq. (26). Roughly speaking, to handle the adversary's quantum queries to \(\mathsf{H}\), our proof above splits the game \(\mathbf{BadG}_0\) used in Eq. (26) into two games \(\mathbf{BadG}^{\mathsf{H}}_0\) and \(\mathbf{BadG}^{\mathsf{S}}_0\), which are used to handle the quantum queries to \(\mathsf{H}\) and the reprogramming of \(\mathsf{H}\) before the \((i+1)\)-th signing query, respectively. Since \(\mathbf{BadG}^{\mathsf{H}}_0\) is derived using the semi-classical oracle technique, the probability \(\Pr[1 \leftarrow \mathbf{BadG}^{\mathsf{H}}_0]\) at the end of Eq. (49) requires a square-root factor, which incurs a larger security loss compared to Eq. (26), where no square root is needed. At this point, by using Eq. (49) in place of Eq. (26) and following the proof strategy of Lemma 5 after Eq. (26), we can construct an AMLWE adversary \(\mathcal{A}_i\) such that

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^i_{\mathbf{2}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{2}}\right] \right\rvert \le{}& \frac{(12q_{\mathsf{H}} + 24)}{(1 - \bar{p})^2} \cdot \sqrt{\mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i)} \\
&+ \frac{4q_{\mathsf{H}} + 2q_{\mathsf{S}} + 6}{(1 - \bar{p})^2} \cdot \sqrt{\epsilon} + \frac{3}{1 - \bar{p}} \cdot \Pr[sk \notin \mathit{\Gamma}_p] .
\end{aligned}
\]

Here \(\mathcal{A}_i\) has roughly the same running time as \(\mathcal{A}\). Based on the above formula, the QROM counterpart of Lemma 5 can be restated as follows:

**Lemma 5.** For any \(i \in \{0, 1, \ldots, q_{\mathsf{S}} - 1\}\), we can construct an AMLWE adversary \(\mathcal{A}_i\) such that \(\lvert \Pr[1 \leftarrow \mathbf{G}^i_{\mathbf{2}}] - \Pr[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{2}}]\rvert \le \frac{(12q_{\mathsf{H}} + 24)}{(1 - \bar{p})^2} \cdot \sqrt{\mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i)} + \frac{4q_{\mathsf{H}} + 2q_{\mathsf{S}} + 6}{(1 - \bar{p})^2} \cdot \sqrt{\epsilon} + \frac{3}{1 - \bar{p}} \cdot \Pr[sk \notin \mathit{\Gamma}_p]\), and the running time of \(\mathcal{A}_i\) is roughly the same as that of \(\mathcal{A}\).

### B.2 New Proof of Eq. (34) and Lemma 6 in the QROM

In this section, we compute the upper bound on \(\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert\) in the QROM. Similar to its ROM bound computed in Eq. (34), we also need to use the following two classical events:

- \(\mathsf{Bad}_j\): The randomness \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) causes the first \(j\) \(\mathsf{Prog}\) loops all produce \((\mathbf{z}, \mathbf{h}) = \perp\).

<!-- PDF page 88 -->

- \(\mathsf{Bad}_{j+1}\): The randomness \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1})\) causes the \((j+1)\)-th \(\mathsf{Prog}\)/\(\mathsf{Trans}\) loop produces \((\mathbf{z}, \mathbf{h}) = \perp\).

Conditioned on \(\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\) not occurring, the simulation of the \((i+1)\)-th signing query either does not execute the \((j+1)\)-th loop, or executes it with the reprogramming performed in \(\mathsf{Prog}\) and \(\mathsf{Trans}\) being identical. Thus, \(\mathbf{NewG}_j\) and \(\mathbf{NewG}_{j+1}\) are equivalent when \(\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\) does not occur. We hence have

\[
\begin{aligned}
&\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert \\
={}&\lvert \Pr[1 \leftarrow \mathbf{NewG}_j \wedge \mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \wedge \mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}]\rvert \\
={}&\Pr[\mathsf{Bad}_j] \cdot \left\lvert \begin{aligned} &\Pr[1 \leftarrow \mathbf{NewG}_j \wedge \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \\ &- \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \wedge \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \end{aligned} \right\rvert \\
={}&(p'_{sk})^j \cdot \left\lvert \begin{aligned} &\Pr[1 \leftarrow \mathbf{NewG}_j \wedge \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \\ &- \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \wedge \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \end{aligned} \right\rvert \\
\overset{(a)}{=}{}&(p_{sk})^j \cdot \left\lvert \begin{aligned} &\Pr[1 \leftarrow \mathbf{NewG}_j \wedge \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \\ &- \Pr[1 \leftarrow \mathbf{NewG}_{j+1} \wedge \mathsf{Bad}_{j+1} \vert \mathsf{Bad}_j] \end{aligned} \right\rvert \\
\overset{(b)}{=}{}&(p_{sk})^j \cdot \lvert \Pr[1 \leftarrow \mathbf{NewGB}_j] - \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}]\rvert .
\end{aligned}
\tag{50}
\]

Here \((a)\) uses Eq. (25), and \((b)\) follows from the definition of games \(\mathbf{NewGB}_j\) and \(\mathbf{NewGB}_{j+1}\) given in Fig. 27, i.e., \(\mathbf{NewGB}_j\) (resp. \(\mathbf{NewGB}_{j+1}\)) returns 1 if and only if \(\mathbf{NewG}_j\) (resp. \(\mathbf{NewG}_{j+1}\)) returns 1 and \(\mathsf{Bad}_{j+1}\) occurs under the condition that \(\mathsf{Bad}_j \wedge \mathsf{Bad}_{j+1}\) occurs. Next, based on \(\mathbf{NewGB}_j\), we introduce a sequence of games to compute the upper bound on \(\lvert \Pr[1 \leftarrow \mathbf{NewGB}_j] - \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}]\rvert\):

**\(\mathbf{NewGB}_j\) and \(\mathbf{NewGB}_{j+1}\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \varnothing\) \
2: sample \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) causes \(\mathsf{Bad}_j\) occurs \
3: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet}\) \
4: run \(\mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk)\), for the first \(i\) signing queries, answered by \(\mathsf{Sign}_3\) \
5: for the simulation of the \((i+1)\)-th signing query, the first \(j\) loop bodies are \
6: \(\mathsf{Trans}\), using \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) as the randomness \
7: the \((j+1)\)-th loop bodies is \(\mathsf{Prog}\), using \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1})\) as the randomness //\(\mathbf{NewGB}_j\) \
8: the \((j+1)\)-th loop bodies is \(\mathsf{Trans}\), using \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1})\) as the randomness //\(\mathbf{NewGB}_{j+1}\) \
9: and all subsequent loop bodies are \(\mathsf{Prog}\) \
10: for the \((i+2)\)-th and all subsequent signing queries, respond with \(\mathsf{Sign}_2\) \
11: if the \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1})\) causes the \(\mathsf{Prog}\)/\(\mathsf{Trans}\) loop produces \((\mathbf{z}, \mathbf{h}) = \perp\) \
12: (i.e., \(\mathsf{Bad}_{j+1}\) occurs) and the forgery of \(\mathcal{A}\) passes the \
13: verification of the SUF-CMA game of Aigis-Sig<sup>+</sup>, return 1, else 0

**Fig. 27:** Games \(\mathbf{NewGB}_j\) and \(\mathbf{NewGB}_{j+1}\) used in Appendix B.2. Here, the second step can be done via reject sampling, and the random oracle \(\mathsf{H}\) is simulated by using a \(2q_{\mathsf{H}}\)-wise independent function.

<!-- PDF page 89 -->

**Game \(\mathbf{NewGB}^a_j\):** This game is the same as \(\mathbf{NewGB}_j\), except that in the \((j+1)\)-th \(\mathsf{Prog}\) loop of the \((i+1)\)-th signing query, it first reprograms \(\mathsf{H}\) to

\[
\mathsf{H}[(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), m) \to c_{j+1}]
\]

and then directly sets \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) = (\perp, \perp, \perp)\), where \(m\) denotes the \((i+1)\)-th signing query of \(\mathcal{A}\).

For game \(\mathbf{NewGB}_j\), by the definition of \(\mathsf{Prog}\) given in Fig. 15, if \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1})\) causes event \(\mathsf{Bad}_{j+1}\) to occur, then the operations performed in the \((j+1)\)-th \(\mathsf{Prog}\) loop of the \((i+1)\)-th signing query are equivalent to those in game \(\mathbf{NewGB}^a_j\). Notice that \(\mathbf{NewGB}_j\) returning 1 implies that \(\mathsf{Bad}_{j+1}\) occurs, and hence games \(\mathbf{NewGB}^a_j\) and \(\mathbf{NewGB}_j\) are equivalent.

\[
\Pr[\leftarrow \mathbf{NewGB}^a_j] = \Pr[1 \leftarrow \mathbf{NewGB}_j] . \tag{51}
\]

**Game \(\mathbf{NewGB}^b_j\):** In this game, before the \((i+1)\)-th signing query, the \(\mathsf{H}\) is repalce by \(\mathsf{H} \circ \mathcal{O}^{SC}_S\), which is the same as \(\mathsf{H}\) except that the \(\mathcal{O}^{SC}_S\) is first queried on the input registers. Here \(S := \{(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) : x \in \mathcal{M}\}\). In addition, \(\mathbf{NewGB}^b_j\) finally checks whether the event \(\mathsf{Find}\) occurs, and returns 0 if so.

By using Lemma 7, we have

\[
\lvert \Pr[\leftarrow \mathbf{NewGB}^b_j] - \Pr[1 \leftarrow \mathbf{NewGB}^a_j]\rvert \le \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr[\mathsf{Find} : \mathbf{NewGB}^b_j]} . \tag{52}
\]

**Game \(\mathbf{NewGB}^c_j\):** This game is the same as \(\mathbf{NewGB}^b_j\), except that in the \((j+1)\)-th \(\mathsf{Prog}\) loop of the \((i+1)\)-th signing query, it no longer reprograms \(\mathsf{H}\) and only sets \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) = (\perp, \perp, \perp)\).

Since \(\mathbf{NewGB}^b_j\) returning 1 implies that \(\mathsf{Find}\) does not occur, the reprogramming of \(\mathsf{H}\) performed in the \((j+1)\)-th loop of \(\mathsf{Prog}\) cannot be noticed by \(\mathcal{A}\). Thus, \(\mathbf{NewGB}^c_j\) is a conceptual change of \(\mathbf{NewGB}^b_j\).

\[
\begin{aligned}
\Pr[\leftarrow \mathbf{NewGB}^c_j] &= \Pr[1 \leftarrow \mathbf{NewGB}^b_j], \\
\Pr[\mathsf{Find} : \mathbf{NewGB}^c_j] &= \Pr[\mathsf{Find} : \mathbf{NewGB}^b_j] .
\end{aligned}
\tag{53}
\]

**Game \(\mathbf{NewGB}^d_j\):** This game is the same as \(\mathbf{NewGB}^c_j\), except that the \(\mathsf{H} \circ \mathcal{O}^{SC}_S\) queried before the \((i+1)\)-th signing query is changed back to \(\mathsf{H}\), and this game no longer checks whether the event \(\mathsf{Find}\) occurs.

By using Lemma 7 again, we have

\[
\lvert \Pr[\leftarrow \mathbf{NewGB}^c_j] - \Pr[1 \leftarrow \mathbf{NewGB}^d_j]\rvert \le \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr[\mathsf{Find} : \mathbf{NewGB}^c_j]} . \tag{54}
\]

Then, by using Lemma 8, the game \(\mathbf{BadG}_0\) defined in Fig. 26 satisfies

\[
\Pr[\mathsf{Find} : \mathbf{NewGB}^c_j] \le 4q_{\mathsf{H}} \cdot \Pr[1 \leftarrow \mathbf{BadG}_0] . \tag{55}
\]

<!-- PDF page 90 -->

As for game \(\mathbf{NewGB}^d_j\), by an analysis similar to Eq. (51) but with the perspective switched from \(\mathsf{Prog}\) to \(\mathsf{Trans}\), \(\mathbf{NewGB}^d_j\) is equivalent to \(\mathbf{NewGB}_{j+1}\) as defined in Fig. 27. Thus

\[
\Pr[1 \leftarrow \mathbf{NewGB}^d_j] = \Pr[1 \leftarrow \mathbf{NewGB}_{j+1}] . \tag{56}
\]

**\(\mathbf{BadG}_0\)**

1: \(pk = (\mathbf{A}, \mathbf{t}_1), sk = (\mathbf{A}, \mathbf{s}_1, \mathbf{s}_2, \mathbf{t}_1, \mathbf{t}_0), \mathrm{Q} = \varnothing\) \
2: \(\mathbf{y}_{j+1} \leftarrow \bar{S}^{\ell}_{\gamma_1}, \mathbf{e}_{j+1} \leftarrow S^{k}_{\eta_1}, \mathbf{w}_{j+1} = \mathbf{A}\mathbf{y}_{j+1} + \mathbf{e}_{j+1}, c_{j+1} \leftarrow \mathsf{ChSet}\) \
3: \(l \leftarrow \{1, \ldots, q_{\mathsf{H}}\}\), run \(\mathcal{A}^{\mathsf{H},\mathsf{Sign}}(pk)\), the first \(i\) signing query are replied by \(\mathsf{Sign}_3\) \
4: and the remaining signing query are replied by \(\mathsf{Sign}_2\) \
5: abort just before the \(l\)-th \(\mathsf{H}\) query, measure the input register and denote the outcome as \(x\) \
6: if \(x \in \{(\mathsf{HighBits}(\mathbf{w}_{j+1}, 2\gamma_2), x) : x \in \mathcal{M}\}\), return 1, else return 0

**Fig. 28:** Game \(\mathbf{BadG}_0\) used in Appendix B.2. Here, the random oracle \(\mathsf{H}\) is simulated by using a \(2q_{\mathsf{H}}\)-wise independent function.

In game \(\mathbf{BadG}_0\), unlike game \(\mathbf{NewGB}^c_j\), \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) are no longer sampled, and the \((i+1)\)-th signing query is directly answered by \(\mathsf{Sign}_2\), without employing distinct loop bodies across different loops. This is an equivalent modification, for the following reason:

- Since the \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\) sampled in \(\mathbf{NewGB}^c_j\) ensures that \(\mathsf{Bad}_j\) occurs and the \((j+1)\)-th \(\mathsf{Prog}\) loop only sets \((\mathbf{w}_1, c, (\mathbf{z}, \mathbf{h})) = (\perp, \perp, \perp)\), the first \(j\) \(\mathsf{Trans}\) loops and the \((j+1)\)-th \(\mathsf{Prog}\) of the \((i+1)\)-th signing query must all yield \((\mathbf{z}, \mathbf{h}) = \perp\) and produce no signature. Since the \(\mathsf{Trans}\) loop does nothing when \((\mathbf{z}, \mathbf{h}) = \perp\) (unlike \(\mathsf{Prog}\), which requires reprogramming \(\mathsf{H}\)), we can directly omit these \(j+1\) loops and instead expect the subsequent \(\mathsf{Prog}\) loops to successfully generate a signature. In this case, there is no need to sample \((\mathbf{y}_1, \mathbf{e}_1, c_1), \ldots, (\mathbf{y}_j, \mathbf{e}_j, c_j)\), and the \((i+1)\)-th signing query is in fact answered by \(\mathsf{Sign}_2\) (whose loop bodies are all \(\mathsf{Prog}\)).

In addition, note that unlike \(\mathbf{NewGB}^c_j\), \(\mathbf{BadG}_0\) does not check at the end whether \((\mathbf{y}_{j+1}, \mathbf{e}_{j+1}, c_{j+1})\) causes \(\mathsf{Bad}_{j+1}\) to occur. This is reasonable because there is no need to consider whether \(\mathsf{Bad}_{j+1}\) occurs when computing the probability of \(\mathsf{Find}\).

Finally, by combining Eq. (50) to Eq. (56), we have

\[
\begin{aligned}
&\lvert \Pr[1 \leftarrow \mathbf{NewG}_j] - \Pr[1 \leftarrow \mathbf{NewG}_{j+1}]\rvert \\
\le{}&(p_{sk})^j \cdot 4(q_{\mathsf{H}} + 1) \cdot \sqrt{\Pr[\Pr[1 \leftarrow \mathbf{BadG}_0]]} .
\end{aligned}
\tag{57}
\]

In fact, Eq. (57) is exactly the QROM counterpart of Eq. (34). Now, by using Eq. (57) in place of Eq. (34) and following the proof strategy of Lemma 6 after Eq. (37), we can construct an AMLWE adversary \(\mathcal{A}_i\) such that

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^i_{\mathbf{3}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{3}}\right] \right\rvert \le{}& \frac{4q_{\mathsf{H}} + 4}{1 - \bar{p}} \cdot \sqrt{\mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i)} + \frac{4q_{\mathsf{H}} + 4}{1 - \bar{p}} \cdot \sqrt{\epsilon} \\
&+ \Pr[sk \notin \mathit{\Gamma}_p] .
\end{aligned}
\]

<!-- PDF page 91 -->

Here \(\mathcal{A}_i\) has roughly the same running time as \(\mathcal{A}\). Based on the above formula, the QROM counterpart of Lemma 6 can be restated as follows:

**Lemma 6.** For any \(i \in \{0, 1, \ldots, q_{\mathsf{S}} - 1\}\), we can construct an AMLWE adversary \(\mathcal{A}_i\) such that \(\lvert \Pr[1 \leftarrow \mathbf{G}^i_{\mathbf{3}}] - \Pr[1 \leftarrow \mathbf{G}^{i+1}_{\mathbf{3}}]\rvert \le \frac{4q_{\mathsf{H}} + 4}{1 - \bar{p}} \cdot \sqrt{\mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{A}_i)} + \frac{4q_{\mathsf{H}} + 4}{1 - \bar{p}} \cdot \sqrt{\epsilon} + \Pr[sk \notin \mathit{\Gamma}_p]\), and the running time of \(\mathcal{A}_i\) is roughly the same as that of \(\mathcal{A}\).

### B.3 Putting Everything Together

By replacing Lemma 5 and Lemma 6 used in Appendix A with those reproved in Appendix B.1 and Appendix B.2, respectively, we can prove Theorem 2, which we restate below.

**Theorem 2.** Let \(\bar{p}\) and \(\mathit{\Gamma}_p\) be such that \(0 < \bar{p} < 1\) and \(p_{sk} \le \bar{p}\) for all \(sk \in \mathit{\Gamma}_p\), where \(p_{sk}\) is defined in Eq. (7). Let \(\mathcal{A}\) be a SUF-CMA adversary against \(\mathsf{Aigis\text{-}Sig}^{+}\), making \(q_{\mathsf{S}}\) classical queries to the signning oracle and \(q_{\mathsf{H}}\) quantum queries to the random oracle \(\mathsf{H}\). Then we can construct two adversaries \(\mathcal{B}_1\) and \(\mathcal{B}_2\) against the AMLWE assumption, an adversary \(\mathcal{C}\) against the SelfTargetAMSIS assumption, and an adversary \(\mathcal{D}\) against the AMSIS assumption such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{SUF-CMA}}_{\mathsf{Aigis\text{-}Sig}^{+}}(\mathcal{A}) \le{}& \mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\eta_1,\eta_2}(\mathcal{B}_1) + \mathrm{Adv}^{\text{SelfTargetAMSIS}}_{n,q,k,k,\ell,\gamma_3+\tau\cdot 2^{d-1},\gamma_1-\beta_1}(\mathcal{C}) \\
&+ \mathrm{Adv}^{\mathrm{AMSIS}}_{n,q,k,k,\ell,2\gamma_3,2\gamma_1}(\mathcal{D}) \\
&+ \frac{32q_{\mathsf{S}}(q_{\mathsf{H}} + 2)}{(1 - \bar{p})^2} \cdot \sqrt{\mathrm{Adv}^{\mathrm{AMLWE}}_{n,q,k,\ell,\gamma_1,\eta_1}(\mathcal{B}_2)} \\
&+ \frac{2q_{\mathsf{S}}(4q_{\mathsf{H}} + q_{\mathsf{S}} + 5)}{(1 - \bar{p})^2} \cdot \sqrt{\epsilon} + \frac{4q_{\mathsf{S}}}{1 - \bar{p}} \cdot \Pr[sk \notin \mathit{\Gamma}_p] .
\end{aligned}
\]

Here \(\mathcal{C}\) makes at most \(q_{\mathsf{H}}\) quantum queries to its oracle, \(\epsilon\) is defined in Eq. (7), the probability \(\Pr[sk \notin \mathit{\Gamma}_p]\) is taken over \((pk, sk) \leftarrow\) Aigis.id.Gen (Fig. 10), and the running times of \(\mathcal{B}_1\), \(\mathcal{B}_2\), \(\mathcal{C}\), and \(\mathcal{D}\) are roughly the same as those of \(\mathcal{A}\).
