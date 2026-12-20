<!-- PDF page 1 -->

# BRA

Xinyi Huang, Yongcheng Song<sup>∗</sup>, Rongmao Chen, Jiang Zhang, Debiao He, Xiaofeng Chen, Junzuo Lai, Yi Wang, Chao Lin, Jiang Tan, Kang Lin

June 30, 2026

BRA is a code-based KEM running for standardization to ICCS’s NGCC competition in the category “public-key cryptographic algorithms”. Parameters sets are given for the three categories: 128, 256, and 512-bit security. The main features are:

- IND-CCA2 KEM
- Small public key size and ciphertext size
- Precise decryption failure rate
- Efficient implementations based on classical decoding algorithms
- Clean, clear, and flexible structure

**Table 1:** Sizes, DFR, classical/quantum security strength, and space complexity

| Instance | sks | pks | cts | total | \(\lvert K\rvert\) | DFR | Classical Security Strength | Quantum Security Strength | Space Complexity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **BRA-128** | 98 | 1078 | 2092 | 3170 | 64 | \(2^{-130}\) | \(2^{189}\) | \(2^{94}\) | \(2^{189}\) |
| **BRA-256** | 106 | 1735 | 3406 | 5141 | 64 | \(2^{-262}\) | \(2^{304}\) | \(2^{152}\) | \(2^{114}\) |
| **BRA-512** | 144 | 3573 | 7082 | 10655 | 64 | \(2^{-523}\) | \(2^{556}\) | \(2^{278}\) | \(2^{141}\) |

sks: the private key size. pks: the public key size. cts: the ciphertext size. total = pks + cts. \(\lvert K\rvert\): the shared key size. All sizes are in bytes. DFR: decapsulation failure rate. The classical security strengths are determined by the MM attack (see Table 6). The quantum security strengths are the square root of the classical security strengths. The space complexity corresponds to the classical security strength.

<sup>∗</sup>Contact: Yongcheng Song (yongchengsong@outlook.com)

<!-- PDF page 2 -->

## Contents

1 Design Rationale and Changes 3

2 Notations and Preliminaries 4

- 2.1 Notations 4
- 2.2 Linear Codes with Rank Metric 5
- 2.3 Blockwise Rank Decoding Problem 5
- 2.4 Ideal Codes and Ideal BRSD Problem 7
- 2.5 Public Key Encryption 8

3 Specifications 9

- 3.1 Objects and Hash Functions 9
- 3.2 Augmented Gabidulin Codes and Decoding Algorithms 10
- 3.3 Public Key Encryption (BRA.PKE) 13
- 3.4 Key Encapsulation Mechanism (BRA.KEM) 15

4 Parameters 16

5 Performance 17

- 5.1 Reference Implementation 17
- 5.2 Optimized Implementation 17

6 Security Proof 18

7 Known Attacks on the BRSD Problem 20

- 7.1 Combinatorial Attacks 21
- 7.2 Algebraic Attacks 26
- 7.3 Resistance to Quantum Attacks 28
- 7.4 Estimated Security Strength 29

8 Side-Channel Attacks 30

9 Advantages and Limitations 31

References 32

<!-- PDF page 3 -->

## 1 Design Rationale and Changes

Our BRA (Blockwise RQC with the AG Codes) is an improvement over RQC. The details of both algorithms and the changes made are as follows.

**RQC:** RQC (Rank Quasi-Cyclic) is a code-based cryptosystem based on rank-metric codes and designed as an IND-CCA2-secure KEM submitted to the NIST PQC standardization process in 2017. However, dedicated algebraic attacks [9–11], in particular the Maximal Minors (MM) attack, reduce its concrete security, and consequently RQC was not selected for the third round of the NIST PQC competition. To address this issue, new parameter sets [34] were proposed to provide sufficient resistance against algebraic attacks while maintaining competitive key sizes. Its main advantage is that its security relies entirely on the hardness of the random rank decoding problem and is independent of the structure of specific codes.

RQC mainly relies on the following two techniques, both of which tend to result in large parameter sizes:

- **Gabidulin codes.** They are used to encode the plaintext and decode the ciphertext. Their null decoding failure rate ensures that RQC achieves a negligible decryption failure rate. However, Gabidulin codes must operate over large extension fields, where the extension degree is at least the code length. Such large finite fields, in turn, favor algebraic attacks such as the MM attack and also bring large parameters.
- **(Non-)homogeneous errors.** These are introduced to ensure the hardness of the decoding problem and enhance the performance of RQC. However, their structure can lead to a rapid increase in the error weight during decryption, requiring the use of Gabidulin codes with large parameters for successful decoding.

**BRA:** We introduce several modifications to RQC to obtain the BRA scheme, leading to significantly reduced parameter sizes:

- **Augmented Gabidulin (AG) codes.** We adopt AG codes [12, 16, 41]. Unlike classical Gabidulin codes, AG codes can operate over smaller extension fields, where the extension degree can be much smaller than the code length. This mitigates the impact of algebraic attacks such as the MM attack. Although AG codes do not achieve a null Decoding Failure Rate (DFR), they can attain an arbitrarily low DFR while preserving comparable decoding efficiency and error-correction capability.
- **WBL decoding algorithm.** We employ the Welch-Berlekamp like (WBL) algorithm to decode AG codes. In [41], we showed that AG codes can be efficiently decoded using the WBL algorithm [8,31], achieving an arbitrarily low DFR and an efficient implementation.
- **Blockwise errors.** We introduce blockwise error in [42, 43]. This structure slows the growth of the error weight during decryption, enabling the use of error-correcting codes with smaller parameters. Compared to homogeneous errors, blockwise errors reduce the complexity of the decoding problem (by approximately a factor equal to the number of blocks in the exponent). Nevertheless, the gain in decoding capability outweighs the loss in complexity, resulting in an overall improvement in the parameters.

Our changes are also different in theory:

- **The AG codes.** The use of AG codes demonstrates that a linearly independent generator is not strictly necessary to construct decodable codes from \(q\)-polynomials. Since 1985, it has been widely believed that only linearly independent generators allow the design of

<!-- PDF page 4 -->

decodable \(q\)-polynomial codes. More importantly, the work [41] demonstrates that the AG codes admit an efficient decoding via solving the Linear Reconstruction (LR) problem with an arbitrarily low DFR. Consequently, any efficient algorithm solving the LR problem, such as the WBL algorithm, can be used to decode the AG codes.

- **Blockwise errors and sum-rank errors.** The introduction of blockwise errors [43] brings the theory of sum-rank metric codes into code-based post-quantum cryptography. Blockwise errors are closely related to sum-rank metric errors [19,30,39], in which the error vector is partitioned into blocks and the sum-rank weight is defined as the sum of the rank weights of each block. We here require that all blocks have direct-sum supports, specific weights, and general block length. The sum-rank metric forms a family of metrics encompassing both Hamming and rank metrics as special cases, and was originally introduced as the “extended rank metric” for multi-shot network coding in 2010 [35]. Sum-rank metric codes currently have independent interest. In particular, the work [19] established several fundamental results for sum-rank-metric matrix codes, including bounds, MacWilliams identities, and new code constructions. A key distinction between homogeneous rank errors and blockwise (sum-rank) errors is that the complexity of the associated decoding problems differs significantly, even when the total weight and code length are evenly divided [39, 43].

## 2 Notations and Preliminaries

In this section, we define some notations, and recall \(\mathbb{F}_{q^m}\)-linear codes, the rank decoding problem, the ideal codes, and the ideal rank decoding problem.

### 2.1 Notations

- We denote by \(\mathbb{N}\) the set of non-negative integer numbers, \(q\) prime or prime power, and \(\mathbb{F}_{q^m}\) an extension of degree \(m\) of the finite field \(\mathbb{F}_q\). We view \(\mathbb{F}_{q^m}\) as an \(m\)-dimensional vector space over \(\mathbb{F}_q\). Let \(\alpha \in \mathbb{F}_{q^m}\) be a primitive element such that \(\boldsymbol{\alpha} = (1, \alpha, , \ldots, \alpha^{m-1}) \in \mathbb{F}_{q^m}^m\) is a basis of \(\mathbb{F}_{q^m}\) over \(\mathbb{F}_q\).
- Vectors (resp. matrices) are denoted by lower-case (resp. upper-case) bold letters.
- We use the notation \([N] := \{1, 2, \ldots, N\}\) for the first \(N\) natural numbers. For two positive integers \(N_1\) and \(N_2\) (\(N_1 \le N_2\)), the notation \(\{N_1..N_2\}\) represents positive integers from \(N_1\) to \(N_2\).
- The term \(\mathsf{negl}(\lambda)\) denotes a negligible function in a security parameter \(\lambda\).
- Let \(\mathcal{S}\) be a finite set or a distribution. \(s \xleftarrow{\$} \mathcal{S}\) denotes that \(s\) is sampled from \(\mathcal{S}\) by uniform and random way.
- Let \(\mathcal{A}\) be an algorithm. We say that \(\mathcal{A}\) is a PPT algorithm if it is a probabilistic polynomial-time algorithm.
- Let \(\mathbf{G}\) be a game. \(\mathbf{G} \Rightarrow b\) means that \(\mathbf{G}\) outputs \(b\).

<!-- PDF page 5 -->

### 2.2 Linear Codes with Rank Metric

**Definition 2.1 (Rank Metric).** For \(\boldsymbol{x} = (x_1, x_2, \ldots, x_n) \in \mathbb{F}_{q^m}^n\), each coordinate \(x_i\) is associated to a vector of \(\mathbb{F}_q^m\) w.r.t. the basis \(\boldsymbol{\alpha}\). Then \(\boldsymbol{x}\) is associated to an \(m \times n\) matrix given by \(\mathbf{Mat}(\boldsymbol{x}) = (x_{ij})_{i\in[m],j\in[n]}\): \(\boldsymbol{x} = \boldsymbol{\alpha}\mathbf{Mat}(\boldsymbol{x})\). The rank weight \(\lVert\boldsymbol{x}\rVert_{\mathrm{R}}\) of \(\boldsymbol{x}\) is defined as the rank of \(\mathbf{Mat}(\boldsymbol{x})\). The rank distance \(d_{\mathrm{R}}(\boldsymbol{x}, \boldsymbol{y})\) between \(\boldsymbol{x}\) and \(\boldsymbol{y}\) in \(\mathbb{F}_{q^m}^n\) is defined by \(d_{\mathrm{R}}(\boldsymbol{x}, \boldsymbol{y}) := \lVert\boldsymbol{x}-\boldsymbol{y}\rVert_{\mathrm{R}}\).

Let \(\langle x_1, x_2, \ldots, x_n\rangle_{\mathbb{F}_q}\) be the \(\mathbb{F}_q\)-linear subspace of \(\mathbb{F}_{q^m}\) generated by linear combinations over \(\mathbb{F}_q\) of coordinates of \(\boldsymbol{x}\). The support \(\mathrm{Supp}(\boldsymbol{x})\) of \(\boldsymbol{x}\) is defined as the \(\mathbb{F}_q\)-linear subspace \(\langle x_1, x_2, \ldots, x_n\rangle_{\mathbb{F}_q}\), i.e., \(\mathrm{Supp}(\boldsymbol{x}) = \langle x_1, x_2, \ldots, x_n\rangle_{\mathbb{F}_q}\). It follows from definition that \(\lVert\boldsymbol{x}\rVert_{\mathrm{R}} = \dim(\mathrm{Supp}(\boldsymbol{x}))\). The set of such errors of weight \(r\) and length \(n\) is denoted by \(\mathcal{S}_r^n\).

**Support and Coefficient Matrices of the Error.** For an error \(\boldsymbol{e} \in \mathcal{S}_r^n\), let \(\boldsymbol{\varepsilon} = (\varepsilon_1, \varepsilon_2, \ldots, \varepsilon_r) \in \mathbb{F}_{q^m}^r\) be a basis of \(\mathrm{Supp}(\boldsymbol{e})\), then there exists a matrix \(\boldsymbol{C} \in \mathbb{F}_q^{r\times n}\) of rank \(r\) such that \(\boldsymbol{e} = \boldsymbol{\varepsilon}\boldsymbol{C}\). Under the basis \(\boldsymbol{\alpha}\), there exists a matrix \(\boldsymbol{S} \in \mathbb{F}_q^{m\times r}\) of rank \(r\) such that \(\boldsymbol{\varepsilon} = \boldsymbol{\alpha}\boldsymbol{S}\). Then \(\boldsymbol{e} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C}\). We call \(\boldsymbol{S}\) and \(\boldsymbol{C}\) respectively support matrix and coefficient matrix.

**Definition 2.2 (\(\mathbb{F}_{q^m}\)-Linear Codes with Rank Metric).** An \(\mathbb{F}_{q^m}\)-linear code embedded with rank metric of length \(n\) and dimension \(k\) is a subspace of dimension \(k\) of \(\mathbb{F}_{q^m}^n\). Such \(\mathbb{F}_{q^m}\)-linear codes are denoted by \([n, k]_{q^m}\).

For an \([n, k]_{q^m}\)-linear code \(\mathcal{C}\), a matrix \(\boldsymbol{G} \in \mathbb{F}_{q^m}^{k\times n}\) is called *generator matrix* iff \(\mathcal{C} = \left\{\boldsymbol{m}\boldsymbol{G} \;:\; \boldsymbol{m} \in \mathbb{F}_{q^m}^k\right\}\) and a matrix \(\boldsymbol{H} \in \mathbb{F}_{q^m}^{(n-k)\times n}\) is called *parity-check matrix* iff \(\mathcal{C} = \{\boldsymbol{c} \in \mathbb{F}_{q^m}^n \;:\; \boldsymbol{H}\boldsymbol{c}^\top = \mathbf{0}\}\). The systematic forms of \(\boldsymbol{G}\) and \(\boldsymbol{H}\) are respectively defined as \([\boldsymbol{I}_k\ \boldsymbol{P}]\) and \(\left[-\boldsymbol{P}^\top\ \boldsymbol{I}_{n-k}\right]\) where \(\boldsymbol{P} \in \mathbb{F}_{q^m}^{k\times(n-k)}\).

### 2.3 Blockwise Rank Decoding Problem

The security of code-based cryptosystems is based on the hardness of decoding assumptions. The decoding assumptions can be expressed by the generator and parity-check matrices, respectively. In the rank metric setting, we call the Rank Decoding (RD) problem and the Rank Syndrome Decoding (RSD) problem, respectively. Their computational versions are as follows.

**Rank Decoding (RD) Problem**: Let \(\boldsymbol{G}\) be a generator matrix of a random \([n, k]_{q^m}\)-linear code \(\mathcal{C}\), \(\boldsymbol{y} \in \mathbb{F}_{q^m}^n\), and \(r \in \mathbb{N}\). The problem is to find \(\boldsymbol{x} \in \mathbb{F}_{q^m}^k\) and \(\boldsymbol{e} \in \mathcal{S}_r^n\) such that \(\boldsymbol{y} = \boldsymbol{x}\boldsymbol{G} + \boldsymbol{e}\).
**Rank Syndrome Decoding (RSD) Problem**: Let \(\boldsymbol{H}\) be a parity-check matrix of a random \([n, k]_{q^m}\)-linear code \(\mathcal{C}\), \(\boldsymbol{s} \in \mathbb{F}_{q^m}^{n-k}\), and \(r \in \mathbb{N}\). The problem is to find \(\boldsymbol{e} \in \mathcal{S}_r^n\) such that \(\boldsymbol{s} = \boldsymbol{H}\boldsymbol{e}^\top\).

The hardness of two problems is equivalent. Even if the RD problem is not known to be NP-complete, there is a randomized reduction [25] from the RD problem to an NP-complete problem, namely to decoding in the Hamming metric [14]. An RD instance can also be viewed as a structured MinRank instance; more precisely, there exists a general reduction [22] from any RD instance to the MinRank instance. The MinRank problem was proven to be NP-complete in [18].

The Blockwise Rank Decoding (BRD) problem [43] is a variant of the RD problem and is proposed to improve cryptosystems. The difference mainly consists in the definition of the error \(\boldsymbol{e}\). In the BRD problem, one finds a blockwise error.

Let \(\ell \in \mathbb{N}\). Let \(\boldsymbol{n} = (n_1, n_2, \ldots, n_\ell) \in \mathbb{N}^\ell\) and \(\boldsymbol{r} = (r_1, r_2, \ldots, r_\ell) \in \mathbb{N}^\ell\). Let \(n = \sum_{i=1}^{\ell} n_i\) and \(r = \sum_{i=1}^{\ell} r_i\).

<!-- PDF page 6 -->

**Definition 2.3 (Blockwise Errors [43]).** Let \(\boldsymbol{e}_i \in \mathbb{F}_{q^m}^{n_i}\) be a vector of weight \(r_i\) for \(i \in [\ell]\). An error \(\boldsymbol{e} = (\boldsymbol{e}_1, \boldsymbol{e}_2, \ldots, \boldsymbol{e}_\ell) \in \mathbb{F}_{q^m}^n\) is called a blockwise error if the supports of sub-vectors \(\boldsymbol{e}_i\)’s are in direct sum.

Let \(\mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\) denote by the set of such blockwise errors. Since \(\boldsymbol{e}_i\)’s supports are in direct sum iff \(\mathsf{dim}\left(\sum_{i=1}^{\ell} \mathrm{Supp}(\boldsymbol{e}_i)\right) = \sum_{i=1}^{\ell} \mathsf{dim}\left(\mathrm{Supp}(\boldsymbol{e}_i)\right)\), we have

\[
\mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}} = \left\{ \boldsymbol{e} = (\boldsymbol{e}_1, \boldsymbol{e}_2, \ldots, \boldsymbol{e}_\ell) \;:\; \boldsymbol{e}_i \in \mathcal{S}_{r_i}^{n_i},\ \mathsf{dim}\left(\sum_{i=1}^{\ell} \mathrm{Supp}(\boldsymbol{e}_i)\right) = \sum_{i=1}^{\ell} \mathsf{dim}\left(\mathrm{Supp}(\boldsymbol{e}_i)\right) \right\} .
\]

\[
\lVert\boldsymbol{e}\rVert_{\mathrm{R}} = \mathsf{dim}\left(\mathrm{Supp}(\boldsymbol{e})\right) = \mathsf{dim}\left(\sum_{i=1}^{\ell} \mathrm{Supp}(\boldsymbol{e}_i)\right) = \sum_{i=1}^{\ell} \mathsf{dim}\left(\mathrm{Supp}(\boldsymbol{e}_i)\right) = \sum_{i=1}^{\ell} r_i = r.
\]

**Remark 2.1.** We note that the work [42] introduced the notion of blockwise errors. The supports of \(\boldsymbol{e}_i\)’s are required to be mutually disjoint. This condition gives rise to two drawbacks:

First, this condition is not sufficient to guarantee that the rank weight equals \(r\). The rank weight of \(\boldsymbol{e}\) only satisfies

\[
\lVert\boldsymbol{e}\rVert_{\mathrm{R}} = \operatorname{dim}\bigl(\mathrm{Supp}(\boldsymbol{e})\bigr) = \operatorname{dim}\left(\sum_{i=1}^{\ell} \mathrm{Supp}(\boldsymbol{e}_i)\right) \le \sum_{i=1}^{\ell} \operatorname{dim}\bigl(\mathrm{Supp}(\boldsymbol{e}_i)\bigr) = \sum_{i=1}^{\ell} r_i = r.
\]

Second, this condition in fact will render both the support/coefficient matrices of the error highly ambiguous and inherently complex, thereby hindering a rigorous complexity analysis of the underlying decoding problem.

In [43], the authors updated the condition and required that the supports of \(\boldsymbol{e}_i\)’s form a direct sum. Under this stronger condition, the rank weight of \(\boldsymbol{e}\) is guaranteed to be equal to \(r\), and the support/coefficient matrices are also clear, which facilitates a rigorous complexity analysis on the BRD problem.

Nevertheless, this refinement does not diminish the relevance of “mutually disjoint” for optimizing cryptosystems. For the purpose of optimizing cryptosystems, “mutually disjoint” condition is already sufficient in practice.

**Definition 2.4 (Blockwise RD (BRD) Problem [43]).** Let \(\boldsymbol{G}\) be a generator matrix of a random \([n, k]_{q^m}\)-linear code \(\mathcal{C}\) and \(\boldsymbol{y} \in \mathbb{F}_{q^m}^n\). The problem is to find a \(\boldsymbol{x} \in \mathbb{F}_{q^m}^k\) and a blockwise error \(\boldsymbol{e} \in \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\) such that \(\boldsymbol{y} = \boldsymbol{x}\boldsymbol{G} + \boldsymbol{e}\).

**Definition 2.5 (Blockwise RSD (BRSD) Problem [43]).** Let \(\boldsymbol{H}\) be a parity-check matrix of a random \([n, k]_{q^m}\)-linear code \(\mathcal{C}\) and \(\boldsymbol{s} \in \mathbb{F}_{q^m}^{n-k}\). The problem is to find \(\boldsymbol{e} \in \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\) such that \(\boldsymbol{s} = \boldsymbol{H}\boldsymbol{e}^\top\).

The variants are exactly the RSD and RD problems when \(\ell = 1\). We denote them by \(\mathsf{BRD}_{q,m,n,k,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}\) and \(\mathsf{BRD}_{q,m,n,k,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}\), respectively. The randomized reduction from the BRD problem to the NP-complete Hamming metric decoding problem [14] can refer to [39]. Any BRD instance can also be easily reduced to the MinRank instance by adapting the idea of [22]. We use the decisional BRSD problem for the security proof of cryptosystems.

**Definition 2.6 (Decisional BRSD (DBRSD) Problem).** Let \(\boldsymbol{H} \in \mathbb{F}_{q^m}^{(n-k)\times n}\) be a parity-check matrix of a random \([n, k]_{q^m}\)-linear code. The DBRSD problem is hard, if for any PPT adversary \(\mathcal{B}\), the following advantage is negligible:

\[
\mathsf{Adv}_{\mathcal{B}}^{\mathsf{DBRSD}_{q,m,n,k,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}}(\lambda) := \left\lvert \Pr\left[\mathcal{B}\left(\boldsymbol{H}, \boldsymbol{s}\right) = 1 \;:\; \boldsymbol{s} \xleftarrow{\$} \mathbb{F}_{q^m}^{n-k}\right] - \Pr\left[\mathcal{B}\left(\boldsymbol{H}, \boldsymbol{H}\boldsymbol{e}^\top\right) = 1 \;:\; \boldsymbol{e} \leftarrow \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\right] \right\rvert .
\]

The best attacks on the decisional version remain the direct attacks on the computational version.

<!-- PDF page 7 -->

### 2.4 Ideal Codes and Ideal BRSD Problem

In this section, we first recall the definitions of ideal codes, then give the ideal variants of the BRSD problem. Let \(P(X)\) be a polynomial of degree \(n\) in \(\mathbb{F}_q[X]\) and \(\mathcal{R} = \mathbb{F}_{q^m}[X]/\langle P(X)\rangle\). By the map \(\psi : \mathbb{F}_{q^m}^n \to \mathcal{R}\), \(\mathbb{F}_{q^m}^n\) is isomorphic to \(\mathcal{R}\). Let \(\boldsymbol{u}(X) = \sum_{i=0}^{n-1} u_i X^i \in \mathcal{R}\) be the polynomial associated the vector \(\boldsymbol{u} = (u_0, u_1, \ldots, u_{n-1}) \in \mathbb{F}_{q^m}^n\). The vector \((0, 0, \ldots, 0) \in \mathbb{F}_{q^m}^n\) corresponds to the zero \(\mathbf{0}\) of \(\mathcal{R}\). The vector \((1, 0, \ldots, 0) \in \mathbb{F}_{q^m}^n\) corresponds to the identity \(\mathbf{1}\) of \(\mathcal{R}\). For \(\boldsymbol{u} \in \mathbb{F}_{q^m}^n\) and \(\boldsymbol{v} \in \mathbb{F}_{q^m}^n\), the product \(\boldsymbol{u} \cdot \boldsymbol{v}\) is defined as the vector of coefficients of \(\boldsymbol{u}(X)\boldsymbol{v}(X)\) mod \(P(X)\), i.e., \(\psi^{-1}\bigl(\boldsymbol{u}(X)\boldsymbol{v}(X) \;\bmod\; P(X)\bigr)\).

**Definition 2.7 (Ideal Matrix).** The ideal matrix generated by \(\boldsymbol{v} \in \mathbb{F}_{q^m}^n\) is defined as an \(n \times n\) matrix:

\[
\mathcal{IM}(\boldsymbol{v}) = \begin{bmatrix} \psi^{-1}\bigl(\boldsymbol{v}(X)\bigr) \\ \psi^{-1}\bigl(X\boldsymbol{v}(X) \;\bmod\; P(X)\bigr) \\ \vdots \\ \psi^{-1}\bigl(X^{n-1}\boldsymbol{v}(X) \;\bmod\; P(X)\bigr) \end{bmatrix} .
\]

With the ideal matrix, the product \(\boldsymbol{u} \cdot \boldsymbol{v}\) is equivalent to the vector-matrix product

\[
\begin{aligned}
\boldsymbol{u} \cdot \boldsymbol{v} &= \psi^{-1}\bigl(\boldsymbol{u}(X)\boldsymbol{v}(X) \;\bmod\; P(X)\bigr) = \psi^{-1}\left(\sum_{i=0}^{n-1} u_i X^i \boldsymbol{v}(X) \;\bmod\; P(X)\right) \\
&= \psi^{-1}\left(\sum_{i=0}^{n-1} u_i \left(X^i \boldsymbol{v}(X) \;\bmod\; P(X)\right)\right) = (u_0, \ldots, u_{n-1})\mathcal{IM}(\boldsymbol{v}) = \boldsymbol{u}\mathcal{IM}(\boldsymbol{v}).
\end{aligned}
\]

Thus, \(\boldsymbol{u} \cdot \boldsymbol{v} = \boldsymbol{u}\mathcal{IM}(\boldsymbol{v}) = \boldsymbol{v}\mathcal{IM}(\boldsymbol{u}) = \boldsymbol{v} \cdot \boldsymbol{u}\). It is clear that, for any \(\boldsymbol{h}_1\), \(\boldsymbol{h}_2\), \(\boldsymbol{e}_1\), and \(\boldsymbol{e}_2 \in \mathbb{F}_{q^m}^n\),

\[
\boldsymbol{h}_1 \cdot \boldsymbol{e}_1 + \boldsymbol{h}_2 \cdot \boldsymbol{e}_2 = \boldsymbol{s} \iff \begin{bmatrix} \boldsymbol{h}_1 & \boldsymbol{h}_2 \end{bmatrix} \cdot \begin{bmatrix} \boldsymbol{e}_1 \\ \boldsymbol{e}_2 \end{bmatrix} = \boldsymbol{s} \iff \begin{bmatrix} \mathcal{IM}(\boldsymbol{h}_1)^\top & \mathcal{IM}(\boldsymbol{h}_2)^\top \end{bmatrix} \begin{bmatrix} \boldsymbol{e}_1^\top \\ \boldsymbol{e}_2^\top \end{bmatrix} = \boldsymbol{s}^\top
\]

To reduce the size of rank-based cryptosystems, the family of ideal codes is introduced in rank-based cryptography. The ideal codes are codes with a systematic generator matrix consisting of blocks of ideal matrices.

**Definition 2.8 (Ideal Codes [4, 6]).** Let \(P(X)\) be a polynomial of degree \(n\) in \(\mathbb{F}_q[X]\). An \([n\ell, nt]_{q^m}\) code \(\mathcal{C}\) is an \((\ell, t)\)-ideal code if its generator matrix under the systematic form is of the form

\[
\boldsymbol{G} = \begin{bmatrix} & \mathcal{IM}\left(\boldsymbol{g}_{1,1}\right) & \ldots & \mathcal{IM}\left(\boldsymbol{g}_{1,\ell-t}\right) \\ \boldsymbol{I}_{tn} & \vdots & \ddots & \vdots \\ & \mathcal{IM}\left(\boldsymbol{g}_{t,1}\right) & \ldots & \mathcal{IM}\left(\boldsymbol{g}_{t,\ell-t}\right) \end{bmatrix}
\]

where \((\boldsymbol{g}_{i,j})_{i\in[t],j\in[\ell-t]}\) are vectors of \(\mathbb{F}_{q^m}^n\).

We only consider \(t = 1\) and \([\ell n, n]_{q^m}\)-ideal codes. An \([\ell n, n]_{q^m}\)-ideal code has the systematic parity-check matrix in the form of

\[
\boldsymbol{H} = \begin{bmatrix} & \mathcal{IM}\left(\boldsymbol{h}_1\right)^\top \\ \boldsymbol{I}_{(\ell-1)n} & \vdots \\ & \mathcal{IM}\left(\boldsymbol{h}_{\ell-1}\right)^\top \end{bmatrix} \in \mathbb{F}_{q^m}^{(\ell-1)n\times \ell n} \text{ or } \begin{bmatrix} \mathbf{1} & \cdots & \mathbf{0} & \boldsymbol{h}_1 \\ \mathbf{1} & \cdots & \mathbf{0} & \boldsymbol{h}_2 \\ \vdots & \ddots & \vdots & \vdots \\ \mathbf{0} & \cdots & \mathbf{1} & \boldsymbol{h}_{\ell-1} \end{bmatrix} \in \mathcal{R}^{(\ell-1)\times\ell} .
\]

<!-- PDF page 8 -->

**Definition 2.9 (Ideal BRSD (IBRSD) Problem).** Let \(\boldsymbol{H}\) be a systematic parity-check matrix of a random \([\ell n, n]_{q^m}\)-ideal code and \(\boldsymbol{s} \in \mathbb{F}_{q^m}^{(\ell-1)n}\). The problem is to find a blockwise error \(\boldsymbol{e} \in \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\) such that \(\boldsymbol{s} = \boldsymbol{H}\boldsymbol{e}^\top\).

This is called the computational IBRSD problem. We base the security of cryptosystems on its decisional version.

**Definition 2.10 (Decisional IBRSD (DIBRSD) Problem).** Let \(\boldsymbol{H}\) be a systematic parity-check matrix of a random \([\ell n, n]_{q^m}\)-ideal code. The DIBRSD problem is hard, if for any PPT adversary \(\mathcal{B}\), the following advantage is negligible:

\[
\mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,\ell n,n,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}}(\lambda) := \left\lvert \Pr\left[\mathcal{B}\left(\boldsymbol{H}, \boldsymbol{s}\right) = 1 : \boldsymbol{s} \xleftarrow{\$} \mathbb{F}_{q^m}^{(\ell-1)n}\right] - \Pr\left[\mathcal{B}\left(\boldsymbol{H}, \boldsymbol{H}\boldsymbol{e}^\top\right) = 1 : \boldsymbol{e} \xleftarrow{\$} \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\right] \right\rvert .
\]

As hardness assumptions [4, 33] of the ideal versions of the RSD problem, we have

- The IBRSD problem is as hard as the BRSD problem, and there is no known significant improvement by exploiting the ideal structure, typically choosing a \(P(X)\) with many small factors to resist the folding attack [29], and in our case, \(P(X)\) is set as an irreducible polynomial.
- The attacks on the DIBRSD problem remain the direct attacks on the IBRSD problem, thus DIBRSD and IBRSD have an equivalent complexity.

### 2.5 Public Key Encryption

**Definition 2.11 (Public Key Encryption).** A Public Key Encryption (PKE) scheme \(\mathsf{PKE} = (\mathsf{Setup}, \mathsf{KGen}, \mathsf{Enc}, \mathsf{Dec})\) consists of four polynomial-time algorithms:

- \(\mathsf{Setup}(1^\lambda) \to \mathsf{par}\): The setup algorithm takes the security parameter \(1^\lambda\) as input and outputs global system parameters \(\mathsf{par}\). We assume that \(\mathsf{par}\) implicitly defines a plaintext space \(\mathcal{M} = \mathcal{M}_{\mathsf{par}}\).
- \(\mathsf{KGen}(\mathsf{par}) \to (\mathsf{pk}, \mathsf{sk})\): The key generation algorithm that takes \(\mathsf{par}\) as input and outputs a public key \(\mathsf{pk}\) and a private key \(\mathsf{sk}\).
- \(\mathsf{Enc}(\mathsf{pk}, \mathsf{m}; \theta) \to \mathsf{ct}\): The encryption algorithm that takes \(\mathsf{pk}\), a plaintext \(\mathsf{m} \in \mathcal{M}\), and randomness \(\theta\) as inputs and outputs a ciphertext \(\mathsf{ct}\).
- \(\mathsf{Dec}(\mathsf{sk}, \mathsf{ct}) \to \mathsf{m}/\perp\): The decryption algorithm that takes \(\mathsf{sk}\) and \(\mathsf{ct}\) as inputs and outputs \(\mathsf{m} \in \mathcal{M}\) or a rejection symbol \(\perp\).

**Correctness.** The \(\mathsf{PKE}\) is \((1 - \delta)\)-correct, if for any \(\mathsf{par} \leftarrow \mathsf{Setup}\left(1^\lambda\right)\) and any \(\mathsf{m} \in \mathcal{M}\), the following probability holds:

\[
\Pr\left[\mathsf{m} = \mathsf{m}' \;:\; (\mathsf{pk}, \mathsf{sk}) \leftarrow \mathsf{KGen}(\mathsf{par}), \mathsf{ct} \leftarrow \mathsf{Enc}(\mathsf{pk}, \mathsf{m}; \theta), \mathsf{m}' \leftarrow \mathsf{Dec}(\mathsf{sk}, \mathsf{ct})\right] \ge 1 - \delta,
\]

where the probability depends on the randomness of \(\mathsf{KGen}\) and \(\mathsf{Enc}\), and \(\delta\) is called the decryption failure rate.

**Security Model.** The basic security requirement for PKE is IND-CPA, Indistinguishability under Chosen Plaintext Attacks. An IND-CPA secure PKE is defined by the game \(\text{IND-CPA}_{\mathsf{PKE}}^{\mathcal{A}}(\lambda)\) between a challenger and a PPT adversary \(\mathcal{A}\):

<!-- PDF page 9 -->

**Game** \(\text{IND-CPA}_{\mathsf{PKE}}^{\mathcal{A}}(\lambda)\)

01 \(\mathsf{par} \leftarrow \mathsf{Setup}(1^\lambda)\) \
02 \((\mathsf{pk}, \mathsf{sk}) \leftarrow \mathsf{KGen}(\mathsf{par})\) \
03 \((\mathsf{m}_0, \mathsf{m}_1) \xleftarrow{\$} \mathcal{A}\left(\mathsf{par}, \mathsf{pk}\right)\) \
04 \(b \xleftarrow{\$} \{0, 1\}\) \
05 \(\mathsf{ct} \leftarrow \mathsf{Enc}(\mathsf{pk}, \mathsf{m}_b; \theta)\) \
06 \(b' \leftarrow \mathcal{A}\left(\mathsf{par}, \mathsf{pk}, \mathsf{ct}\right)\) \
07 \(b' \ne b\) : **return** 0 \
08 **return** 1

**Figure 1:** The IND-CPA security game for PKE \(\mathsf{PKE} = (\mathsf{Setup}, \mathsf{KGen}, \mathsf{Enc}, \mathsf{Dec})\)

**Definition 2.12 (IND-CPA Security).** A PKE scheme \(\mathsf{PKE} = (\mathsf{Setup}, \mathsf{KGen}, \mathsf{Enc}, \mathsf{Dec})\) is IND-CPA secure if for any PPT adversary \(\mathcal{A}\), its advantage is bounded by a negligible function \(\mathsf{negl}(\lambda)\):

\[
\mathsf{Adv}_{\mathsf{PKE},\mathcal{A}}^{\text{IND-CPA}}(\lambda) = \left\lvert \Pr\left[\text{IND-CPA}_{\mathsf{PKE}}^{\mathcal{A}}(\lambda) \Rightarrow 1\right] - \frac{1}{2} \right\rvert \le \mathsf{negl}(\lambda).
\]

## 3 Specifications

In this section, we describe our scheme: BRA. We begin with the PKE version (BRA.PKE), then exploit the salted Fujisaki–Okamoto (FO) transformation [28] to obtain an IND-CCA2 KEM (BRA.KEM).

### 3.1 Objects and Hash Functions

**Field elements.** Elements of \(\mathbb{F}_{q^m}\) are represented as vectors of size \(m\) over \(\mathbb{F}_q\). In our setting, \(q\) is set to 2. Thus, any \(e \in \mathbb{F}_{q^m}\) can be represented as \((e_0, e_1, \ldots, e_{m-1}) \in \mathbb{F}_q^m\).

**Vectors.** Elements of \(\mathbb{F}_{q^m}^n\) are represented as \(n\)-dimensional arrays over \(\mathbb{F}_{q^m}\).

**Polynomials.** When \(\boldsymbol{e}\) is viewed as a polynomial in \(\mathcal{R}\), its first coordinate corresponds to the constant coefficient of \(\boldsymbol{e}\).

**Randomness.** Application randomness is drawn from the deterministic random bit generator provided by the NGCC API, which is instantiated with SM3 and maintains a 55-byte internal state.

**Seeds.** The considered `seedexpander` has been provided by the NGCC. It is initialized with a byte string of length 64 and used to deterministically derive the key pair and the encryption randomness from a master seed.

**Salts.** A fresh salt is drawn in every `Encaps` call as a bit string of length 512, and its length is denoted by len. The salt is bound to the ciphertext to prevent multi-target attacks.

<!-- PDF page 10 -->

**Hash Functions.** The hash functions G and H are instantiated using the pseudohash construction provided by the NGCC API (built from SM3 and HMAC-SM3) with a 64-byte output. The output of G is used as a seed, and the output of H is the encapsulated key.

### 3.2 Augmented Gabidulin Codes and Decoding Algorithms

Gabidulin codes are rank metric codes and were proposed by Gabidulin [23]. A Gabidulin code is the evaluation of \(q\)-polynomials [36]. Among variants of Gabidulin codes [13, 16, 32], Augmented Gabidulin (AG) codes [16] are particularly promising. The AG codes can actually be traced back to the work [13] for its general equivalent form. The AG codes are still the evaluation of \(q\)-polynomials, but with a wide parameters region.

The \(q\)-polynomial is essentially the polynomial of the Frobenius automorphism over \(\mathbb{F}_{q^m}\). We here recall the Frobenius automorphism from \(\mathbb{F}_{q^m}\) to \(\mathbb{F}_{q^m}\) for facilitating the understanding of the essence of \(q\)-polynomials. We denote it as:

\[
\begin{aligned}
\theta :\quad \mathbb{F}_{q^m} &\longrightarrow \mathbb{F}_{q^m} \\
x &\longmapsto \theta(x) := x^q .
\end{aligned}
\]

The Frobenius automorphism \(\theta\) is an \(\mathbb{F}_q\)-automorphism of \(\mathbb{F}_{q^m}\). We use its following properties:

- \(\forall\, x_1, x_2 \in \mathbb{F}_{q^m},\ \beta_1, \beta_2 \in \mathbb{F}_q\): \(\theta(x_1 x_2) = \theta(x_1)\theta(x_2),\ \ \theta(\beta_1 x_1 + \beta_2 x_2) = \beta_1 \theta(x_1) + \beta_2 \theta(x_2)\) (linearity over \(\mathbb{F}_q\)),

- \(\forall\, i \in \mathbb{N},\ \theta^i(x) = \theta^{i-1}(\theta(x)) = \theta^{i-1}(x^q) = \cdots = \theta\left(x^{q^{i-1}}\right) = x^{q^i},\)

- \(\forall\, i \in \mathbb{N}\), \(\theta^i\) is also a Frobenius automorphism. This is because the set of all Frobenius automorphisms is a cyclic group of order \(m\) (The identity is \(\theta^0\)).

Let \(\boldsymbol{x} = (x_1, x_2, \ldots, x_n) \in \mathbb{F}_{q^m}^n\). The Frobenius automorphism \(\theta\) can be applied to \(\boldsymbol{x}\) coordinate-wise: \(\theta(\boldsymbol{x}) = (\theta(x_1), \theta(x_2), \ldots, \theta(x_n)) = (x_1^q, x_2^q, \ldots, x_n^q)\). Further, for any \(i \in \mathbb{N}\), \(\theta^i(\boldsymbol{x}) = \left(\theta^i(x_1), \theta^i(x_2), \ldots, \theta^i(x_n)\right) = \left(x_1^{q^i}, x_2^{q^i}, \ldots, x_n^{q^i}\right)\).

**Definition 3.1 (\(q\)-Polynomials [36]).** A \(q\)-polynomial of \(q\)-degree \(n\) over \(\mathbb{F}_{q^m}\) is a polynomial of the form \(f(x) = \sum_{i=0}^{n} \theta^i(x) = \sum_{i=0}^{n} f_i x^{q^i}\) for \(f_i \in \mathbb{F}_{q^m},\ f_n \neq 0\).

A \(q\)-polynomial in a variable \(x\) is essentially a polynomial of \(\theta\) acting on \(x\). The addition (resp. symbolic product "\(\circ\)") of two \(q\)-polynomials corresponds to the addition (resp. composition "\(\bullet\)") of two polynomials of \(\theta\). Let \(a(x) = \sum_i a_i x^{q^i}\) and \(b(x) = \sum_i b_i x^{q^i} \in \mathcal{L}[x]\). Let \(a(\theta) = \sum_i a_i \theta^i\) and \(b(\theta) = \sum_i b_i \theta^i\).

- \(a(\theta)(x) = \left(\sum_i a_i \theta^i\right)(x) = \sum_i a_i \theta^i(x) = \sum_i a_i x^{q^i} = a(x),\)

- \((a(\theta) + b(\theta))\,(x) = \left(\sum_i (a_i + b_i)\,\theta^i\right)(x) = \sum_i (a_i + b_i)\,x^{q^i} = a(x) + b(x),\)

- \((a(\theta) \bullet b(\theta))\,(x) = a(b(\theta))(x) = a(b(x)) = a(x) \circ b(x).\)

We denote the \(q\)-degree of a \(q\)-polynomial \(f(x)\) by \(\mathsf{deg}_q f(x)\). Let \(\mathcal{L}[x]\) be the set of \(q\)-polynomials and \(\mathcal{L}_{\le r}[x]\) be the set of \(q\)-polynomials of \(q\)-degree \(\le r\). Let \(a(x) = \sum_i a_i x^{q^i}\) and \(b(x) = \sum_i b_i x^{q^i} \in \mathcal{L}[x]\):

- The addition " + " of \(a(x)\) and \(b(x)\): \(a(x) + b(x) = \sum_i (a_i + b_i)\,x^{q^i},\)

<!-- PDF page 11 -->

- The symbolic product "\(\circ\)" of \(a(x)\) and \(b(x)\): \(a(x) \circ b(x) = a(b(x))\).

It is clear that the set of \(q\)-polynomials together with addition and symbolic product forms a noncommutative ring. In such a ring, the symbolic product is associative and distributive w.r.t. both right and left product. The identity element is \(\theta^0(x) = x^{q^0} = x\) and there are no divisors of zero, i.e., \(a(x) \circ b(x) = 0\) implies \(a(x) = 0\) or \(b(x) = 0\). A \(q\)-polynomial \(c(x)\) is said to be symbolically right divisible by \(b(x)\) if \(c(x) = a(x) \circ b(x)\). When \(c(x) = a(x) \circ b(x)\), we say that \(c(x)\) is symbolically left divisible by \(a(x)\), which is denoted by \(b(x) = a(x) \setminus c(x)\).

A \(q\)-polynomial \(f \in \mathcal{L}[x]\) satisfies:

- \(\forall\, x_1, x_2 \in \mathbb{F}_{q^m},\ \beta_1, \beta_2 \in \mathbb{F}_q,\ f(\beta_1 x_1 + \beta_2 x_2) = \beta_1 f(x_1) + \beta_2 f(x_2)\),

- If \(x_1\) and \(x_2\) are any two roots of \(f\), then \(f(x_1) = f(x_2) = f(x_1 + x_2) = 0\).

These two properties imply that all roots of a \(q\)-polynomial span an \(\mathbb{F}_q\)-subspace of \(\mathbb{F}_{q^m}\). Proposition 3.1 shows that the \(q\)-degree of a \(q\)-polynomial is lower bounded by the dimension of its root space. Definition 3.2 shows that given an \(\mathbb{F}_q\)-subspace of \(\mathbb{F}_{q^m}\), there exists a unique monic \(q\)-polynomial vanishing on such an \(\mathbb{F}_q\)-subspace.

**Proposition 3.1.** Let \(f(x) \in \mathcal{L}[x]\) be a \(q\)-polynomial. Assume that \(e_1, e_2, \ldots, e_n \in \mathbb{F}_{q^m}\) span an \(\mathbb{F}_q\)-subspace of \(\mathbb{F}_{q^m}\) of dimension \(r\). If \(f(e_i) = 0\) for all \(i \in \{1..n\}\), then either \(f(x) = 0\), or \(\mathsf{deg}_q f(x) \geqslant r\).

**Definition 3.2 (Annihilator Polynomial [36]).** For any \(\mathbb{F}_q\)-subspace \(E\) of \(\mathbb{F}_{q^m}\) of dimension \(r\), there exists a unique monic \(q\)-polynomial \(\mathcal{A}_E(x)\) of \(q\)-degree \(r\) that vanishes on \(E\), i.e., \(\mathcal{A}_E(x) = 0\) for any \(x \in E\). Such a monic \(q\)-polynomial is called the annihilator polynomial of \(E\).

Since the coordinates of any error of weight \(r\) uniquely span a \(r\)-dimensional \(\mathbb{F}_q\)-subspace of \(\mathbb{F}_{q^m}\), i.e., its \(r\)-dimensional support, we have Definition 3.3.

**Definition 3.3 (Annihilator Polynomial of Vector).** For any \(\boldsymbol{e} = (e_1, e_2, \ldots, e_n) \in \mathcal{S}_r^n\), let \(\mathcal{A}_{\boldsymbol{e}}(x)\) be the annihilator polynomial of the support of \(\boldsymbol{e}\). We call \(\mathcal{A}_{\boldsymbol{e}}(x)\) the annihilator polynomial of \(\boldsymbol{e}\). \(\mathcal{A}_{\boldsymbol{e}}(x)\) is unique, has \(q\)-degree \(r\), and vanishes on \(\boldsymbol{e}\), i.e., \(\mathcal{A}_{\boldsymbol{e}}(e_i) = 0\) for all \(i \in \{1..n\}\).

Proposition 3.2 shows that the dimension of \(\mathbb{F}_q\)-subspace spanned by some roots of a \(q\)-polynomial is upper bounded by its \(q\)-degree.

**Proposition 3.2.** Let \(f(x)\) be a \(q\)-polynomial of \(q\)-degree \(r\). Let \(\{e_i : f(e_i) = 0, i \in \{1..n\}\}\) be a set consisting of any \(n\) roots of \(f(x)\). Then the dimension of the \(\mathbb{F}_q\)-subspace spanned by such a set is at most \(r\). In other words, if \(\boldsymbol{e} = (e_1, e_2, \ldots, e_n)\), then \(\lVert \boldsymbol{e} \rVert_{\mathrm{R}} \le r\).

**Definition 3.4 (Augmented Gabidulin (AG) Codes [12, 16, 41]).** Let \(q, m, n, k, t\) be integers and \(k \le t \le \min\{n, m\}\). Let \(\boldsymbol{g} = (g_1, g_2, \ldots, g_n) \in \mathbb{F}_{q^m}^n\) be the generator of weight \(t\). An Augmented Gabidulin code of dimension \(k\) and length \(n\) generated by \(\boldsymbol{g}\) is defined as

\[
\mathrm{AG}_{k,t}^{\boldsymbol{g}} = \left\{ f(\boldsymbol{g}) = (f(g_1), f(g_2), \ldots, f(g_n)) \ :\ f(x) \in \mathcal{L}_{\le k-1}[x] \right\}.
\]

The concept of AG codes was introduced in [16], where Gabidulin codes are augmented by appending zero entries to their generators. An equivalent formulation [13] can be traced back to [12], in which the generator is linearly dependent, rather than containing zero entries.

<!-- PDF page 12 -->

We adopt this equivalent form, which enabled [41] to develop efficient decodings and derive a concise DFR. The generator matrix of \(\mathrm{AG}_{k,t}^{\boldsymbol{g}}\) is

\[
\boldsymbol{G} = \begin{bmatrix}
g_1 & g_2 & \cdots & g_n \\
g_1^q & g_2^q & \cdots & g_n^q \\
\vdots & \vdots & \ddots & \vdots \\
g_1^{q^{k-1}} & g_2^{q^{k-1}} & \cdots & g_n^{q^{k-1}}
\end{bmatrix}.
\]

The \(\mathrm{AG}_{k,t}^{\boldsymbol{g}}\) codes in Definition 3.4 can decode errors of weight up to \(\min\left\{t - k, \left\lfloor \frac{n-k}{2} \right\rfloor\right\}\).

**Decoding AG Codes.** There currently are three ways to decode AG codes: Support Erasure (SE) technique [16], Welch-Berlekamp Like (WBL) algorithm [41], and Gaussian eliminations [41]. The last two are essentially designed to solve the Linear Reconstruction (LR) problem arising from decoding AG codes. For our cryptographic parameters, the practical one is the WBL algorithm.

Given the AG codes in Definition 3.4, we assume that the message \(q\)-polynomial is \(f(x) \in \mathcal{L}_{\le k-1}[x]\), the error occurring at the channel is \(\boldsymbol{e}\) and \(\lVert \boldsymbol{e} \rVert_{\mathrm{R}} \le r\), the received word is \(\boldsymbol{y} = f(\boldsymbol{g}) + \boldsymbol{e}\). The aim of decoding AG codes is to recover \(\boldsymbol{e}\) and \(f(x)\) from \(\boldsymbol{y}\). The decoding AG codes problem is as follows.

**Definition 3.5 (Decoding AG Code Problem \(\mathsf{DecAGCode}(\boldsymbol{g}, \boldsymbol{y})\)).** \
**Input :** \(\boldsymbol{g} = (g_1, g_2, \ldots, g_n) \in \mathbb{F}_{q^m}^n\) and \(\lVert \boldsymbol{g} \rVert_{\mathrm{R}} = t;\ \ \boldsymbol{y} = (y_1, y_2, \ldots, y_n) \in \mathbb{F}_{q^m}^n\). \
**Output :** \(f(x) \in \mathcal{L}[x]\) and \(\boldsymbol{e} \in \mathbb{F}_{q^m}^n\) such that: 1. \(\mathsf{deg}_q f(x) \le k - 1;\) 2. \(\boldsymbol{e} \neq \mathbf{0}_n\) and \(\lVert \boldsymbol{e} \rVert_{\mathrm{R}} \le r;\) 3. \(\boldsymbol{y} = f(\boldsymbol{g}) + \boldsymbol{e}\).

From Definition 3.3, we know that for any \(\boldsymbol{e} \in \mathcal{S}_r^n\), there exists a unique annihilator polynomial \(\mathcal{A}_{\boldsymbol{e}}(x)\) of \(q\)-degree \(r\) that vanishes on \(\boldsymbol{e}\), i.e., \(\mathcal{A}_{\boldsymbol{e}}(e_i) = 0\) for all \(i \in \{1..n\}\). Thus, it is natural to transform the \(\mathsf{DecAGCode}(\boldsymbol{g}, \boldsymbol{y})\) problem into the Non Linear Reconstruction (NLR) problem (Definition 3.6).

**Definition 3.6 (Non Linear Reconstruction Problem \(\mathsf{NLR}(\boldsymbol{g}, \boldsymbol{y})\)).** \
**Input :** \(\boldsymbol{g} = (g_1, g_2, \ldots, g_n) \in \mathbb{F}_{q^m}^n\) and \(\lVert \boldsymbol{g} \rVert_{\mathrm{R}} = t;\ \ \boldsymbol{y} = (y_1, y_2, \ldots, y_n) \in \mathbb{F}_{q^m}^n\). \
**Output :** \(f(x), v(x) \in \mathcal{L}[x]\) such that: 1. \(\mathsf{deg}_q f(x) \le k - 1;\) 2. \(v(x) \neq 0\) and \(\mathsf{deg}_q v(x) \le r;\) 3. \(v\,(\boldsymbol{y}) = (v \circ f)\,(\boldsymbol{g})\).

Solving the NLR problem can be reduced to solving the LR problem in Definition 3.7.

**Definition 3.7 (Linear Reconstruction Problem \(\mathsf{LR}(\boldsymbol{g}, \boldsymbol{y})\)).** \
**Input :** \(\boldsymbol{g} = (g_1, g_2, \ldots, g_n) \in \mathbb{F}_{q^m}^n\) and \(\lVert \boldsymbol{g} \rVert_{\mathrm{R}} = t;\ \ \boldsymbol{y} = (y_1, y_2, \ldots, y_n) \in \mathbb{F}_{q^m}^n\). \
**Output :** \(v(x), u(x) \in \mathcal{L}[x]\) such that: 1. \(v(x) \neq 0\) and \(\mathsf{deg}_q v(x) \le r;\) 2. \(\mathsf{deg}_q u(x) \le k + r - 1;\) 3. \(v\,(\boldsymbol{y}) = u\,(\boldsymbol{g})\).

In [41], the \(\mathsf{NLR}(\boldsymbol{g}, \boldsymbol{y})\) and \(\mathsf{LR}(\boldsymbol{g}, \boldsymbol{y})\) problems are shown to be equivalent.

The WBL algorithm consists in solving the \(\mathsf{LR}(\boldsymbol{g}, \boldsymbol{y})\) problem, decomposed into two steps:

1. **Initialization step:** Two pairs of \(q\)-polynomials \((u_0, v_0)\) and \((u_1, v_1)\) satisfying

   \[
   v_0(y_i) = u_0(g_i) \quad \text{and} \quad v_1(y_i) = u_1(g_i)
   \]

   for \(1 \le i \le k\) are computed. \(u_0\) is set as the annihilator polynomial on \(g_1, \ldots, g_k\), \(u_1\) is set as the \(q\)-polynomial interpolating \(y_1, \ldots, y_k\) on \(g_1, \ldots, g_k\), and

   \[
   v_0(x) = 0 \quad \text{and} \quad v_1(x) = x.
   \]

<!-- PDF page 13 -->

2. **Interpolation step:** Iteratively, the \(q\)-degrees of \((u_0, v_0)\) and \((u_1, v_1)\) are increased using a recurrence relation ensuring that if the interpolation conditions

   \[
   v(y_i) = u(g_i) \quad \text{for } 1 \le i \le j
   \]

   are satisfied at step \(j\), then they are also satisfied at step \(j + 1\). Besides, this construction ensures that at least one of the pairs satisfies the final degree conditions

   \[
   \deg_q v(x) \le r \quad \text{and} \quad \mathsf{deg}_q u(x) \le k + r - 1
   \]

   when the \(q\)-polynomials are initialized according to the aforementioned Initialization step.

The correctness of the WBL algorithm is proved in [8]. Once the \(\mathsf{LR}(\boldsymbol{g}, \boldsymbol{y})\) problem is solved, one can solve \(\mathsf{DecAGCode}(\boldsymbol{g}, \boldsymbol{y})\) for AG codes as Algorithm 1. The DFR decoding errors of weight \(r\) is analyzed in [41].

**Algorithm 1** Decoding errors of weight \(\le r\) by the WBL algorithm \
**Input:** \(q, m, n, k, r \in \mathbb{N},\ \ \boldsymbol{g} \in \mathbb{F}_{q^m}^n\) and \(\lVert \boldsymbol{g} \rVert_{\mathrm{R}} = t,\ \ \boldsymbol{y} \in \mathbb{F}_{q^m}^n\). \
**Output:** \(f(x) \in \mathcal{L}_{\le k-1}[x]\); \(\boldsymbol{e} \in \mathbb{F}_{q^m}^n\) and \(\lVert \boldsymbol{e} \rVert_{\mathrm{R}} \le r\) \
1: Call the WBL algorithm from [8] (Algorithm 5) \
2: Return \((N_1, W_1)\) \
3: Set \(u(x) = N_1\) and \(v(x) = W_1\) \
4: Compute \(f(x) = v(x) \setminus u(x)\) \
5: &emsp;**if** \(\mathsf{deg}_q f(x) \le k - 1\) and \(\lVert \boldsymbol{y} - f(\boldsymbol{g}) \rVert_{\mathrm{R}} \le r\): \
6: &emsp;&emsp;**return** \(f(x)\) and \(\boldsymbol{e} := \boldsymbol{y} - f(\boldsymbol{g})\) \
7: &emsp;**else**: \
8: &emsp;&emsp;**return** \(\bot\)

**Theorem 3.1 (DFR for AG codes [41]).** Let \(\boldsymbol{e} \in \mathbb{F}_{q^m}^n\) be any uniform error of weight \(r\). The DFR that the AG codes decode \(\boldsymbol{e}\) is less than or equal to \(\gamma_q \cdot q^{a(t+r-a-n)}\), where \(a = t-k-r+1\), and \(\gamma_q = \prod_{j=1}^{\infty} \frac{1}{1-q^{-j}}\) is always greater than 1 and is monotonically decreasing in \(q\), e.g., \(\gamma_2 \approx 3.463\), \(\gamma_3 \approx 1.785\), and \(\gamma_4 \approx 1.452\).

### 3.3 Public Key Encryption (BRA.PKE)

Our BRA uses three codes:

- A public \([n, k]_{q^m}\)-AG code with generator matrix \(\boldsymbol{G} \in \mathbb{F}_{q^m}^{k \times n}\) generated by \(\boldsymbol{g} \in \mathbb{F}_{q^m}^n\) of weight \(t\). This AG code can correct up to weight \(\min\left\{\left\lfloor \frac{n-k}{2} \right\rfloor, t - k\right\}\) by a probabilistic decoding algorithm. We denote its decoding algorithm by \(\mathsf{AG.Decode}\).

- A random \([2n, n]_{q^m}\)-ideal code with parity-check matrix \(\begin{bmatrix} \mathbf{1} & \boldsymbol{h} \end{bmatrix}\).

- A random \([3n, n]_{q^m}\)-ideal code with parity-check matrix \(\begin{bmatrix} \mathbf{1} & \mathbf{0} & \boldsymbol{h} \\ \mathbf{0} & \mathbf{1} & \boldsymbol{s} \end{bmatrix}\).

The AG code is used for encryption and decryption steps. Two random ideal codes are used to ensure the security of the scheme. BRA.PKE is described in Algorithms 2–5.

**Correctness.** In the decryption step, \(\boldsymbol{v} - \boldsymbol{u} \cdot \boldsymbol{y} = \boldsymbol{mG} + \boldsymbol{x} \cdot \boldsymbol{r}_2 + \boldsymbol{e} - \boldsymbol{r}_1 \cdot \boldsymbol{y}\). The term \(\boldsymbol{x} \cdot \boldsymbol{r}_2 + \boldsymbol{e} - \boldsymbol{r}_1 \cdot \boldsymbol{y}\) is viewed as an error and \(\lVert \boldsymbol{x} \cdot \boldsymbol{r}_2 + \boldsymbol{e} - \boldsymbol{r}_1 \cdot \boldsymbol{y} \rVert_{\mathrm{R}} \le w_{\boldsymbol{x}} w_{\boldsymbol{r}_2} + w_{\boldsymbol{y}} w_{\boldsymbol{r}_1} + w_{\boldsymbol{e}}\). Let \(r = w_{\boldsymbol{x}} w_{\boldsymbol{r}_2} + w_{\boldsymbol{y}} w_{\boldsymbol{r}_1} + w_{\boldsymbol{e}}\). To obtain \(\boldsymbol{m}\), one applies \(\mathsf{AG.Decode}\) to \(\boldsymbol{v} - \boldsymbol{u} \cdot \boldsymbol{y}\). Thus, one must

<!-- PDF page 14 -->

ensure that the weight \(r \le \min\left\{\left\lfloor \frac{n-k}{2} \right\rfloor, t - k\right\}\) and \(\boldsymbol{m}\) can be decoded by \(\mathsf{AG.Decode}\). Moreover, one also ensures that the decoding failure rate (DFR) (see Theorem 3.1) is small enough for correctness. This DFR determines the decryption failure rate \(\delta\) of BRA.PKE. Let \(\delta\) be equal to DFR, then BRA.PKE is \((1 - \mathrm{DFR})\)-correct. To avoid abuse of notation, we use DFR to denote decryption (or decoding) failure rate.

**Security.** In Section 6, we show that BRA.PKE is tightly IND-CPA secure under the IBRSD hardness assumption. This security is independent of DFR. The DFR solely guarantees the correctness of decryption. In other words, the DFR does not affect IND-CPA security; it only influences the probability that a honestly generated ciphertext decrypts correctly. However, there is an inherent trade-off: for an fixed security strength, achieving a smaller DFR comes at the cost of larger parameters.

**Algorithm 2** \(\mathsf{BRA.PKE.Setup}(\lambda)\) \
**Input:** the security level parameter \(\lambda\) \
**Output:** the global system parameters \(\mathsf{par}\) \
1: Set the security parameters \((q, m, n, k, t, w_{\boldsymbol{x}}, w_{\boldsymbol{y}}, w_{\boldsymbol{r}_1}, w_{\boldsymbol{r}_2}, w_{\boldsymbol{e}})\) \
2: Sample \(P(X) \in \mathbb{F}_q[X]\) (an irreducible polynomial of degree \(n\)) and build the polynomial ring \(\mathcal{R} = \mathbb{F}_{q^m}[X]/\langle P(X) \rangle\) \
3: Set the global system parameters \(\mathsf{par} = (q, m, n, k, t, w_{\boldsymbol{x}}, w_{\boldsymbol{y}}, w_{\boldsymbol{r}_1}, w_{\boldsymbol{r}_2}, w_{\boldsymbol{e}}, P(X))\)

**Algorithm 3** \(\mathsf{BRA.PKE.KGen}(\mathsf{par})\) \
**Input:** the global system parameters \(\mathsf{par}\) \
**Output:** a public key \(\mathsf{pk} := (\boldsymbol{g}, \boldsymbol{h}, \boldsymbol{s})\) and a private key \(\mathsf{sk} := (\boldsymbol{x}, \boldsymbol{y})\) \
1: Sample \(\boldsymbol{g} \xleftarrow{\theta_1} \mathcal{S}_t^n\) from a seed \(\theta_1\) \
2: Sample \(\boldsymbol{h} \xleftarrow{\theta_1} \mathbb{F}_{q^m}^n\) from a seed \(\theta_1\) \
3: Sample \((\boldsymbol{x}, \boldsymbol{y}) \xleftarrow{\theta_2} \mathcal{S}_{(w_{\boldsymbol{x}}, w_{\boldsymbol{y}})}^{(n,n)}\) from a seed \(\theta_2\) \
4: Compute \(\boldsymbol{s} = \boldsymbol{x} + \boldsymbol{h} \cdot \boldsymbol{y}\)

**Algorithm 4** \(\mathsf{BRA.PKE.Enc}(\mathsf{pk}, \boldsymbol{m}; \theta)\) \
**Input:** the public key \(\mathsf{pk}\), a plaintext \(\boldsymbol{m} \in \mathbb{F}_{q^m}^k\), and a seed \(\theta\) \
**Output:** a ciphertext \(\mathsf{ct} := (\boldsymbol{u}, \boldsymbol{v})\) \
1: Compute the generator matrix \(\boldsymbol{G} \in \mathbb{F}_{q^m}^{k \times n}\) of \([n, k]_{q^m}\)-AG code defined by \(\boldsymbol{g}\) \
2: Sample \((\boldsymbol{r}_1, \boldsymbol{e}, \boldsymbol{r}_2) \xleftarrow{\theta} \mathcal{S}_{(w_{\boldsymbol{r}_1}, w_{\boldsymbol{e}}, w_{\boldsymbol{r}_2})}^{(n,n,n)}\) \
3: Compute \(\boldsymbol{u} = \boldsymbol{r}_1 + \boldsymbol{h} \cdot \boldsymbol{r}_2\) and \(\boldsymbol{v} = \boldsymbol{mG} + \boldsymbol{s} \cdot \boldsymbol{r}_2 + \boldsymbol{e}\)

**Algorithm 5** \(\mathsf{BRA.PKE.Dec}(\mathsf{sk}, \mathsf{ct})\) \
**Input:** the private key \(\mathsf{sk}\) and the ciphertext \(\mathsf{ct}\) \
**Output:** the plaintext \(\boldsymbol{m}\) \
1: Compute \(\boldsymbol{v} - \boldsymbol{u} \cdot \boldsymbol{y} = \boldsymbol{mG} + \boldsymbol{x} \cdot \boldsymbol{r}_2 + \boldsymbol{e} - \boldsymbol{r}_1 \cdot \boldsymbol{y}\) \
2: Recover the plaintext \(\boldsymbol{m} = \mathsf{Gab.Decode}(\boldsymbol{v} - \boldsymbol{y} \cdot \boldsymbol{u})\)

<!-- PDF page 15 -->

### 3.4 Key Encapsulation Mechanism (BRA.KEM)

In this section, we consider the KEM version of BRA (BRA.KEM), an IND-CCA2 secure KEM, from BRA.PKE described in Algorithms 2–5 by the salted FO transformation [28]. The resulting BRA.KEM is described in Algorithms 6–9.

**Correctness.** The correctness follows BRA.PKE. Assume that BRA.PKE is \((1 - \delta)\)-correct. As BRA.KEM only includes one BRA.PKE ciphertext, BRA.KEM is also \((1 - \delta)\)-correct, i.e., the decapsulation failure rate is \(\delta\). Moreover, one ensures that \(\delta\) is small enough for correctness.

**Security.** BRA.KEM is IND-CCA2 secure. In Section 6 (Theorem 6.2), this security is tight with respect to the hardness of the IBRSD assumption and is related to \(\delta\). Unlike CPA security of BRA.PKE, CCA security is sensitive to \(\delta\): a lower DFR directly enhances the tightness and reliability of the CCA reduction. Thus, the DFR of PKE must be set to be small enough for CCA security of KEM. We set \(\mathrm{DFR} \le 2^{-\lambda}\) for the target security level parameter \(\lambda\).

**Algorithm 6** \(\mathsf{BRA.KEM.Setup}(\lambda)\) \
**Input:** the security level parameter \(\lambda\) \
**Output:** the global system parameters \(\mathsf{par}\) \
1: Set the global system parameters \(\mathsf{par} \leftarrow \mathsf{BRA.PKE.Setup}(\lambda)\)

**Algorithm 7** \(\mathsf{BRA.KEM.KGen}(\mathsf{par})\) \
**Input:** the global system parameters \(\mathsf{par}\) \
**Output:** a public key \(\mathsf{pk}\) and a private key \(\mathsf{sk}\) \
1: \((\mathsf{pk}', \mathsf{sk}') \leftarrow \mathsf{BRA.PKE.KGen}(\mathsf{par})\) \
2: Sample \(\sigma \xleftarrow{\$} \mathbb{F}_{q^m}^k\) \
3: Set the public key \(\mathsf{pk} := \mathsf{pk}'\) and the private key \(\mathsf{sk} := (\mathsf{sk}', \sigma)\)

**Algorithm 8** \(\mathsf{BRA.KEM.Encaps}(\mathsf{pk})\) \
**Input:** the public key \(\mathsf{pk}\) \
**Output:** a ciphertext and key pair \((\mathsf{ct}, K)\) \
1: Sample \(\boldsymbol{m} \xleftarrow{\$} \mathbb{F}_{q^m}^k\) and \(\mathsf{salt} \xleftarrow{\$} \{0, 1\}^{\mathsf{len}}\) \
2: Compute \(\theta = \mathsf{G}(\mathsf{pk}, \boldsymbol{m}, \mathsf{salt})\) \
3: \(\mathsf{ct}' \leftarrow \mathsf{BRA.PKE.Enc}(\mathsf{pk}, \boldsymbol{m}; \theta)\) \
4: \(\mathsf{ct} := (\mathsf{ct}', \mathsf{salt})\) \
5: Compute \(K = \mathsf{H}(\mathsf{pk}, \boldsymbol{m}, \mathsf{ct}', \mathsf{salt})\)

**Algorithm 9** \(\mathsf{BRA.KEM.Decaps}(\mathsf{sk}, \mathsf{ct})\) \
**Input:** the private key \(\mathsf{sk}\) and the ciphertext \(\mathsf{ct}\) \
**Output:** the key \(K\) \
1: Parse \(\mathsf{sk} := (\mathsf{sk}', \sigma)\) and \(\mathsf{ct} := (\mathsf{ct}', \mathsf{salt})\) \
2: \(\overline{\boldsymbol{m}} \leftarrow \mathsf{BRA.PKE.Dec}(\mathsf{sk}', \mathsf{ct}')\) and compute \(\overline{\theta} = \mathsf{G}(\mathsf{pk}, \overline{\boldsymbol{m}}, \mathsf{salt})\) \
3: \(\overline{\mathsf{ct}} \leftarrow \mathsf{BRA.PKE.Enc}(\mathsf{pk}, \overline{\boldsymbol{m}}; \overline{\theta})\) \
4: If \(\overline{\mathsf{ct}} \neq \mathsf{ct}'\), set \(K := \mathsf{H}(\mathsf{pk}, \sigma, \overline{\mathsf{ct}}, \mathsf{salt})\); else, set \(K := \mathsf{H}(\mathsf{pk}, \overline{\boldsymbol{m}}, \overline{\mathsf{ct}}, \mathsf{salt})\)

<!-- PDF page 16 -->

## 4 Parameters

In this section, we give concrete parameter sets. The proposed parameter sets cover three classical security levels: **128**-, **256**-, and **512**-bit security.

Each parameter set is chosen according to four principles.

- From Theorems 6.1 and 6.2, the security of schemes is tightly reduced to the hardness of two IBRSD assumptions. Thus, the minimal complexity of known attacks against two assumptions at least reaches \(2^\lambda\) for the classical security level parameter \(\lambda\): 128, 256, and 512. The main attacks against the BRD problem are recalled in Section 7.

- The decoding capacity of the AG codes is ensured to satisfy the decryption correctness condition, namely decoding weight up to \(r\).

- We require that the DFR correcting errors of weight up to \(r\) (Theorem 3.1 for DFR) is less than or equal to \(2^{-\lambda}\) for the target security level parameter \(\lambda\).

- We set a sufficiently large plaintext space (i.e., \(\mathbb{F}_{q^m}^k\)). We assume that the number of queries to the hash oracles is \(q^{64}\). In the classical model, by Theorem 6.2, we require that the size of the plaintext space (i.e., \(\mathsf{pts}\) in Table 3, \(q^{mk}\)) at least satisfies: \(\lvert \mathbb{F}_{q^m}^k \rvert / 2^{64} \ge 2^\lambda\). Considering underlying quantum attacks, we set \(\sqrt{\lvert \mathbb{F}_{q^m}^k \rvert / 2^{64}} \ge 2^\eta\) where \(\eta\) is the required quantum security levels: 80, 128, and 256.

In Table 2, we select the security parameters for three security levels. In Table 3, we present sizes and DFR, and estimate classical/quantum security strength and space complexity.

**Table 2:** Parameter sets

| Instance | \(q\) | \(m\) | \(n\) | \(t\) | \(k\) | \(w_{\boldsymbol{x}}\) | \(w_{\boldsymbol{y}}\) | \(w_{\boldsymbol{r}_1}\) | \(w_{\boldsymbol{r}_2}\) | \(w_{\boldsymbol{e}}\) | \(r\) | \(P(X)\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **BRA-128** | 2 | 67 | 121 | 67 | 4 | 4 | 5 | 5 | 5 | 8 | 53 | \(X^{121} + X^{18} + 1\) |
| **BRA-256** | 2 | 83 | 161 | 83 | 4 | 5 | 5 | 6 | 6 | 8 | 68 | \(X^{161} + X^{18} + 1\) |
| **BRA-512** | 2 | 127 | 221 | 127 | 5 | 6 | 6 | 7 | 8 | 8 | 98 | \(X^{221} + X^8 + X^6 + X^2 + 1\) |

We set the weight \(t\) of generator \(\boldsymbol{g}\) as \(m\). \(P(X)\) is a polynomial of degree \(n\) in \(\mathbb{F}_q[X]\), and is used to build the ring \(\mathcal{R} = \mathbb{F}_{q^m}[X]/\langle P(X) \rangle\) and construct the ideal codes (see Section 2.4). \(P(X)\) is set to be an irreducible polynomial for resisting the folding attack [29]. Moreover, to decrease the computational costs, \(P(X)\) is suggested to be sparse. We choose such \(P(X)\) with the SageMath 9.5 software.

**Table 3:** Sizes, DFR, classical/quantum security strength, and space complexity

| Instance | \(\mathsf{pts}\) | \(\mathsf{sks}\) | \(\mathsf{pks}\) | \(\mathsf{cts}\) | \(\mathsf{total}\) | \(\lvert K \rvert\) | DFR | Classical Security Strength | Quantum Security Strength | Space Complexity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **BRA-128** | 268 | 98 | 1078 | 2092 | 3170 | 64 | \(2^{-130}\) | \(2^{189}\) | \(2^{94}\) | \(2^{189}\) |
| **BRA-256** | 332 | 106 | 1735 | 3406 | 5141 | 64 | \(2^{-262}\) | \(2^{304}\) | \(2^{152}\) | \(2^{114}\) |
| **BRA-512** | 635 | 144 | 3573 | 7082 | 10655 | 64 | \(2^{-523}\) | \(2^{556}\) | \(2^{278}\) | \(2^{141}\) |

\(\mathsf{pts}\): the plaintext size, \(mk\) bits. \(\mathsf{sks}\): the private key size, \(\left\lceil \frac{mk}{8} \right\rceil + 64\) bytes. \(\mathsf{pks}\): the public key size, \(\left\lceil \frac{mn}{8} \right\rceil + 64\) bytes. \(\mathsf{cts}\): the ciphertext size, \(2 \left\lceil \frac{mn}{8} \right\rceil + 64\) bytes. \(\mathsf{total} = \mathsf{pks} + \mathsf{cts}\). \(\lvert K \rvert\): the shared key size. DFR: decapsulation failure rate. The DFR is computed by Theorem 3.1 with \(\gamma_q = 4\). The classical security strength is described by the classical time complexity of the MM algebraic attack (see Table 6). The quantum security strength is the square root of the classical security strength. The space complexity corresponds to the classical security strength.

<!-- PDF page 17 -->

## 5 Performance

This section provides performance measures of our BRA.KEM implementations.

**Benchmark platform.** All benchmarks were conducted inside a WSL 2 environment running Ubuntu 26.04 LTS on a Windows laptop equipped with an Intel® Core™ Ultra 9 275HX processor (8 performance cores, base frequency 2.70 GHz, with turbo frequencies up to 5.40 GHz, 16 efficient cores, 24 total threads) and 64 GB of memory. The software implementation environment is configured with support for the following instruction sets: MMX, SSE (including SSE, SSE2, SSE3, SSSE3, SSE4.1, SSE4.2), EM64T (Intel 64), AES, AVX, AVX2, AVX-VNNI, FMA3, and SHA. To avoid performance fluctuations caused by migration across the heterogeneous core types, each benchmark process was pinned to a single performance core (CPU 0, a P-core) via `sched_setaffinity`. The implementation was compiled with `gcc` version 15.2.0 and relies on the RBC library (version 1.3) [3]. For each parameter set, the reported value is the mean over 50 random key instances; each optimized instance is timed over 100 inner iterations and each reference instance over 10 inner iterations. Since WSL 2 does not expose CPU frequency-scaling controls, Turbo Boost remains active and introduces rare slow samples that inflate the arithmetic mean of short-running operations. For the optimized implementation, we therefore report the median which is robust to such residual frequency jitter. The reference implementation runs long enough per sample that its distribution is unimodal, and its mean is reported directly.

**Constant time.** The provided implementations are conducted in a constant time way, so that their running time does not leak any information with respect to sensitive data such as the secret key, the weight of the error to be decoded by the AG code, or the validity of the received ciphertext. In particular, the Fujisaki–Okamoto re-encryption check in Decaps compares \((\boldsymbol{u}, \boldsymbol{v})\) and \((\boldsymbol{u}', \boldsymbol{v}')\) byte-by-byte with an OR-accumulator, and selects between the decoded message \(m\) and the implicit-rejection value \(\sigma\) using a constant-time bitmask instead of a branch.

### 5.1 Reference Implementation

The performance of our reference implementation on the aforementioned benchmark platform is presented in Table 4. The reference implementation was compiled with `-std=c99 -Wpedantic -Wall -Wextra -O2`. Values are mean CPU cycles in kiloCycles.

**Table 4:** Performance of BRA reference implementation (in kiloCycles)

| Instance | KGen | Encaps | Decaps |
| --- | --- | --- | --- |
| **BRA-128** | 1 223.8 | 2 674.1 | 30 899.3 |
| **BRA-256** | 2 621.7 | 5 548.2 | 61 866.1 |
| **BRA-512** | 5 033.1 | 10 908.9 | 158 110.4 |

### 5.2 Optimized Implementation

An x86 performance-optimized implementation is provided. Its performances on the aforementioned benchmark platform are presented in Table 5. The optimized implementation was compiled with `-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -mpclmul -msse4.2 -maes -std=c99 -Wpedantic -Wall -Wextra -DSHAKE_TIMES4`. Values are median CPU cycles in kiloCycles.

<!-- PDF page 18 -->

**Table 5:** Performance of BRA optimized implementation (in kiloCycles)

| Instance | KGen | Encaps | Decaps |
| --- | --- | --- | --- |
| **BRA-128** | 212.8 | 310.7 | 1 203.0 |
| **BRA-256** | 366.8 | 540.3 | 2 025.9 |
| **BRA-512** | 616.1 | 886.7 | 3 394.2 |

## 6 Security Proof

In this section, we first prove that BRA.PKE is a tight IND-CPA secure PKE under the IBRSD hardness assumption, then obtain BRA.KEM is a tight IND-CCA2 secure KEM under the same hardness assumption due to the FO transformation.

**Theorem 6.1.** Under the \(\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}\) and \(\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}\) problems, our BRA.PKE in Algorithms 2–5 is IND-CPA secure. Concretely, for any PPT algorithm \(\mathcal{A}\), there exists a PPT algorithm \(\mathcal{B}\) such that the advantage that \(\mathcal{A}\) wins the game \(\text{IND-CPA}_{\mathsf{BRA.PKE}}^{\mathcal{A}}(\lambda)\) defined by our BRA.PKE is bounded as

\[
\mathsf{Adv}_{\mathsf{BRA.PKE},\mathcal{A}}^{\text{IND-CPA}}(\lambda) \le \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}}(\lambda) + \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}}(\lambda).
\]

*Proof.* Let \(\mathsf{PKE} = \mathsf{BRA.PKE}\). We prove the theorem using a sequence of games \(\mathbf{G}_i\) for \(i \in \{0, 1, 2\}\). We define

\[
\mathsf{Adv}_i := \Pr\left[\mathbf{G}_i \Rightarrow 1\right], \quad \text{for } i \in \{0, 1, 2\}.
\]

Let \(\mathbf{G}_0\) be the real IND-CPA game (see Figure 1) and define \(\mathbf{G}_0 := \text{IND-CPA}_{\mathsf{PKE}}^{\mathcal{A}}(\lambda)\). We introduce changes to \(\mathbf{G}_0\), and end up at \(\mathbf{G}_2\). We argue that \(\mathbf{G}_2\) outputs 1 with a probability 1/2. The games are presented in Figure 2.

<u>**Game \(\mathbf{G}_0\)**</u>: \(\mathbf{G}_0\) is the real IND-CPA game and works as follows. First, it samples \(\mathsf{par} \leftarrow \mathsf{Setup}(1^\lambda)\). Then, it computes the public key and the private key: sampling \(\boldsymbol{g} \xleftarrow{\theta_1} \mathcal{S}_t^n\) and \(\boldsymbol{h} \xleftarrow{\theta_1} \mathbb{F}_{q^m}^n\), sampling \((\boldsymbol{x}, \boldsymbol{y}) \xleftarrow{\theta_2} \mathcal{S}_{(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}^{(n,n)}\), and computing \(\boldsymbol{s} = \boldsymbol{x} + \boldsymbol{h} \cdot \boldsymbol{y}\). The public key \(\mathsf{pk} := (\boldsymbol{g}, \boldsymbol{h}, \boldsymbol{s})\) and the private key \(\mathsf{sk} := (\boldsymbol{x}, \boldsymbol{y})\). Next, \(\mathcal{A}\) is given \(\mathsf{pk}\) and \(\mathsf{par}\) and samples two plaintexts \(\boldsymbol{m}_0, \boldsymbol{m}_1\) with the equal length. The game samples \(b \xleftarrow{\$} \{0, 1\}\), runs the encryption algorithm \(\mathsf{PKE.Enc}\), and computes the ciphertext \(\mathsf{ct} \leftarrow \mathsf{PKE.Enc}(\mathsf{pk}, \boldsymbol{m}_b, \theta)\) (see Line 08 in Figure 2). Finally, \(\mathcal{A}\) outputs \(b' \in \{0, 1\}\) with \(\mathsf{ct}\). The game outputs 1, if \(b' = b\). By definition, we have

\[
\mathsf{Adv}_0 = \Pr\left[\text{IND-CPA}_{\mathsf{PKE}}^{\mathcal{A}}(\lambda) \Rightarrow 1\right].
\]

<u>**Game \(\mathbf{G}_1\)**</u>: We change \(\mathbf{G}_0\) into \(\mathbf{G}_1\). Recall that \(\boldsymbol{s} = \begin{bmatrix} \mathbf{1} & \boldsymbol{h} \end{bmatrix} \cdot \begin{bmatrix} \boldsymbol{x} \\ \boldsymbol{y} \end{bmatrix}\). In this game, we sample \(\boldsymbol{s} \xleftarrow{\$} \mathbb{F}_{q^m}^n\). We argue that two games are computationally close by the \(\mathsf{DIBRSD}\) assumption. We have

\[
\lvert \mathsf{Adv}_0 - \mathsf{Adv}_1 \rvert \le \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}}(\lambda).
\]

<u>**Game \(\mathbf{G}_2\)**</u>: We change \(\mathbf{G}_1\) into \(\mathbf{G}_2\). Recall that \(\begin{bmatrix} \boldsymbol{u} \\ \boldsymbol{v} \end{bmatrix} = \begin{bmatrix} \mathbf{1} & \mathbf{0} & \boldsymbol{h} \\ \mathbf{0} & \mathbf{1} & \boldsymbol{s} \end{bmatrix} \cdot \begin{bmatrix} \boldsymbol{r}_1 \\ \boldsymbol{e} \\ \boldsymbol{r}_2 \end{bmatrix} + \begin{bmatrix} \mathbf{0} \\ \boldsymbol{m}_b \boldsymbol{G} \end{bmatrix}\). In this game, we sample \((\boldsymbol{u}, \boldsymbol{v}) \xleftarrow{\$} \mathbb{F}_{q^m}^n \times \mathbb{F}_{q^m}^n\) and replace \(\begin{bmatrix} \mathbf{1} & \mathbf{0} & \boldsymbol{h} \\ \mathbf{0} & \mathbf{1} & \boldsymbol{s} \end{bmatrix} \cdot \begin{bmatrix} \boldsymbol{r}_1 \\ \boldsymbol{e} \\ \boldsymbol{r}_2 \end{bmatrix}\) by \(\begin{bmatrix} \boldsymbol{u} \\ \boldsymbol{v} - \boldsymbol{m}_b \boldsymbol{G} \end{bmatrix}\). We can

<!-- PDF page 19 -->

**Game \(\mathbf{G}_0\)-\(\mathbf{G}_2\)**

01 \(\mathsf{par} \leftarrow \mathsf{Setup}(1^{\lambda})\) \
02 \(\boldsymbol{g} \xleftarrow{\theta_1} \mathcal{S}_t^n,\ \boldsymbol{h} \xleftarrow{\theta_1} \mathbb{F}_{q^m}^n\) \
03 \((\boldsymbol{x}, \boldsymbol{y}) \xleftarrow{\theta_2} \mathcal{S}_{(w_{\boldsymbol{x}}, w_{\boldsymbol{y}})}^{(n,n)},\ \boldsymbol{s} = \begin{bmatrix} \mathbf{1} & \boldsymbol{h} \end{bmatrix} \cdot \begin{bmatrix} \boldsymbol{x} \\ \boldsymbol{y} \end{bmatrix}\) \
04 \(\boldsymbol{s} \xleftarrow{\$} \mathbb{F}_{q^m}^n\) \(\quad\) \(\textcolor{red}{// \ \mathbf{G}_1}\) \
05 \(\mathsf{pk} := (\boldsymbol{g}, \boldsymbol{h}, \boldsymbol{s}),\ \mathsf{sk} := (\boldsymbol{x}, \boldsymbol{y})\) \
06 \((\boldsymbol{m}_0, \boldsymbol{m}_1) \xleftarrow{\$} \mathbb{F}_{q^m}^k \times \mathbb{F}_{q^m}^k\) \
07 \(b \xleftarrow{\$} \{0, 1\}\) \
08 \((\boldsymbol{r}_1, \boldsymbol{e}, \boldsymbol{r}_2) \xleftarrow{\theta} \mathcal{S}_{(w_{\boldsymbol{r}_1}, w_{\boldsymbol{e}}, w_{\boldsymbol{r}_2})}^{(n,n,n)},\ \begin{bmatrix} \boldsymbol{u} \\ \boldsymbol{v} \end{bmatrix} = \begin{bmatrix} \mathbf{1} & \mathbf{0} & \boldsymbol{h} \\ \mathbf{0} & \mathbf{1} & \boldsymbol{s} \end{bmatrix} \cdot \begin{bmatrix} \boldsymbol{r}_1 \\ \boldsymbol{e} \\ \boldsymbol{r}_2 \end{bmatrix} + \begin{bmatrix} \mathbf{0} \\ \boldsymbol{m}_b \boldsymbol{G} \end{bmatrix}\) \
09 \((\boldsymbol{u}, \boldsymbol{v}) \xleftarrow{\$} \mathbb{F}_{q^m}^n \times \mathbb{F}_{q^m}^n,\ \begin{bmatrix} \boldsymbol{u} \\ \boldsymbol{v} \end{bmatrix} = \begin{bmatrix} \boldsymbol{u} \\ \boldsymbol{v} - \boldsymbol{m}_b \boldsymbol{G} \end{bmatrix} + \begin{bmatrix} \mathbf{0} \\ \boldsymbol{m}_b \boldsymbol{G} \end{bmatrix}\) \(\quad\) \(\textcolor{red}{// \ \mathbf{G}_2}\) \
10 \(\mathsf{ct} = (\boldsymbol{u}, \boldsymbol{v})\) \
11 \(b' \leftarrow \mathcal{A}(\mathsf{par}, \mathsf{pk}, \mathsf{ct})\) \
12 \(b' \neq b :\) **return** \(0\) \
13 **return** \(1\)

Figure 2: The games \(\mathbf{G}_0\)-\(\mathbf{G}_2\) in the proof of Theorem 6.1. Annotated lines using "\(\textcolor{red}{//}\)" are only executed in the corresponding games.

observe that \(\boldsymbol{v} - \boldsymbol{m}_b \boldsymbol{G}\) is uniformly random due to the uniform randomness of \(\boldsymbol{v}\). We argue that two games are computationally close by the DIBRSD assumption. We have

\[
\lvert \mathsf{Adv}_1 - \mathsf{Adv}_2 \rvert \le \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}}(\lambda).
\]

At this point, in the game \(\mathbf{G}_2\), all information \((\mathsf{par}, \mathsf{pk}, \mathsf{ct})\) given to \(\mathcal{A}\) is uniformly random and independent of the private key and the randomness. Thus,

\[
\mathsf{Adv}_2 = \Pr\left[\mathbf{G}_2 \Rightarrow 1\right] = \frac{1}{2}.
\]

Combining equations obtained in games \(\mathbf{G}_0\) - \(\mathbf{G}_2\), we have

\[
\lvert \mathsf{Adv}_0 - \mathsf{Adv}_2 \rvert \le \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}}(\lambda) + \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}}(\lambda).
\]

\[
\Longleftrightarrow
\]

\[
\left\lvert \Pr\left[\text{IND-CPA}_{\mathsf{PKE}}^{\mathcal{A}}(\lambda) \Rightarrow 1\right] - \frac{1}{2} \right\rvert \le \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}}(\lambda) + \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}}(\lambda).
\]

\[
\Longleftrightarrow
\]

<!-- PDF page 20 -->

\[
\mathsf{Adv}_{\mathsf{PKE},\mathcal{A}}^{\text{IND-CPA}}(\lambda) \le \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}}(\lambda) + \mathsf{Adv}_{\mathcal{B}}^{\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}}(\lambda).
\]

\(\square\)

BRA.KEM **Security.** BRA.KEM is obtained by applying the salted FO transformation [28] to BRA.PKE. Following the salted FO transformation, an IND-CPA secure PKE tightly implies an IND-CCA2 secure KEM, our BRA.KEM is an IND-CCA2 secure KEM. When the hash functions \(\mathsf{G}\) and \(\mathsf{H}\) are modeled as random oracles, by combining the generic bounds (Theorems 1 and 3 in [28]), we have Theorem 6.2.

**Theorem 6.2.** Let \(\mathcal{M}\) be the plaintext space of BRA.PKE with a DFR \(\delta\). Assume that \(\mathsf{G}\) and \(\mathsf{H}\) are random oracles. For any classical adversary \(\mathcal{A}'\) that makes at most \(q_{\mathsf{G}}\) queries to \(\mathsf{G}\), \(q_{\mathsf{H}}\) queries to \(\mathsf{H}\), and \(q_{\mathsf{D}}\) queries to the decapsulation oracle, there exists an adversary \(\mathcal{A}\) of roughly the same running time as that of \(\mathcal{A}'\) such that

\[
\mathsf{Adv}_{\mathsf{BRA.KEM},\mathcal{A}'}^{\text{IND-CCA2}}(\lambda) \le 2\mathsf{Adv}_{\mathsf{BRA.PKE},\mathcal{A}}^{\text{IND-CPA}}(\lambda) + \frac{1}{\lvert \mathcal{M} \rvert \cdot 2^{\mathsf{len}}} + \frac{2q_{\mathsf{H}} + q_{\mathsf{G}}}{\lvert \mathcal{M} \rvert} + (q_{\mathsf{H}} + q_{\mathsf{D}})\delta.
\]

Combining Theorems 6.1 and 6.2, we have that the IND-CCA2 security of BRA.KEM is tight with respect to the hardness of the \(\mathsf{DIBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}\) and \(\mathsf{DIBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}\) assumptions.

## 7 Known Attacks on the BRSD Problem

The BRSD problem and the BRD problem are equivalent. Currently, the powerful combinatorial and algebraic attacks start with the BRD problem. From the BRD problem, launching these attacks needs the following Theorem 7.1.

**Theorem 7.1.** Solving the BRD problem defined by an \([n, k]_{q^m}\) linear code \(\mathcal{C}\) and instantiated by \((\boldsymbol{G}, \boldsymbol{y}, \boldsymbol{e})\) is equivalent to finding a codeword belonging to \(\mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\) in the \([n, k+1]_{q^m}\) extended code \(\mathcal{C}_{\boldsymbol{y}}\) of \(\mathcal{C}\).

*Proof.* Once obtaining word \(\boldsymbol{y}\), one adds \(\boldsymbol{y}\) to \(\mathcal{C}\) and obtains an \([n, k+1]_{q^m}\) extended code \(\mathcal{C}_{\boldsymbol{y}} = \mathcal{C} + \langle \boldsymbol{y} \rangle\) with a generator matrix \(\begin{bmatrix} \boldsymbol{y} \\ \boldsymbol{G} \end{bmatrix}\). In this way, \(\boldsymbol{e} = (1 - \boldsymbol{m}) \begin{bmatrix} \boldsymbol{y} \\ \boldsymbol{G} \end{bmatrix}\) is exactly a codeword of \(\mathcal{C}_{\boldsymbol{y}}\). Let \(\boldsymbol{G}_{\boldsymbol{y}} \in \mathbb{F}_{q^m}^{(k+1)\times n}\) be a generator matrix of \(\mathcal{C}_{\boldsymbol{y}}\) and \(\boldsymbol{H}_{\boldsymbol{y}} \in \mathbb{F}_{q^m}^{(n-k-1)\times n}\) be a parity-check matrix of \(\mathcal{C}_{\boldsymbol{y}}\). Then solving the BRD problem is equivalent to finding an \(\boldsymbol{u} \in \mathbb{F}_{q^m}^{k+1}\) such that

\[
\boldsymbol{u}\boldsymbol{G}_{\boldsymbol{y}} = \boldsymbol{e}, \tag{1}
\]

or finding an error \(\boldsymbol{e} \in \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\) such that

\[
\boldsymbol{e}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}_{n-k-1}. \tag{2}
\]

\(\square\)

<!-- PDF page 21 -->

**The Structure of Standard Errors.** Recalled that any random standard error \(\boldsymbol{e} \in \mathcal{S}_r^n\) can be expressed as \(\boldsymbol{e} = \boldsymbol{\varepsilon}\boldsymbol{C} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C}\) where \(\boldsymbol{\varepsilon} \in \mathbb{F}_{q^m}^r\) is \(\boldsymbol{e}\)'s basis, \(\boldsymbol{S} \in \mathbb{F}_q^{m\times r}\) is \(\boldsymbol{e}\)'s support matrix, and \(\boldsymbol{C} \in \mathbb{F}_q^{r\times n}\) is \(\boldsymbol{e}\)'s coefficient matrix. \(\boldsymbol{S}\) (*or* \(\boldsymbol{C}\)) can be reduced to a systematic form, namely the first \(r\) rows (or the first \(r\) columns) form an identity matrix \(\boldsymbol{I}_r\).

**The Structure of Blockwise Errors.** For any random blockwise error \(\boldsymbol{e} = (\boldsymbol{e}_1, \boldsymbol{e}_2, \ldots, \boldsymbol{e}_\ell) \in \mathcal{S}_{\boldsymbol{r}}^{\boldsymbol{n}}\), there are a basis \(\boldsymbol{\varepsilon}\) and a coefficient matrix \(\boldsymbol{C}\) to determine \(\boldsymbol{e}\):

\[
\boldsymbol{e} = \boldsymbol{\varepsilon}\boldsymbol{C} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C} \tag{3}
\]

\[
\boldsymbol{\varepsilon} = (\boldsymbol{\varepsilon}_1, \boldsymbol{\varepsilon}_2, \ldots, \boldsymbol{\varepsilon}_\ell) \in \mathbb{F}_{q^m}^r,\quad \boldsymbol{S} = (\boldsymbol{S}_1, \boldsymbol{S}_2, \ldots, \boldsymbol{S}_\ell) \in \mathbb{F}_q^{m\times r},\quad \boldsymbol{C} = \mathbf{Diag}(\boldsymbol{C}_1, \boldsymbol{C}_2, \ldots, \boldsymbol{C}_\ell) \in \mathbb{F}_q^{r\times n},
\]

where \(\boldsymbol{\varepsilon}_i \in \mathbb{F}_{q^m}^{r_i}\) is \(\boldsymbol{e}_i\)'s basis, \(\boldsymbol{S}_i \in \mathbb{F}_q^{m\times r_i}\) is \(\boldsymbol{e}_i\)'s support matrix, and \(\boldsymbol{C}_i \in \mathbb{F}_q^{r_i\times n_i}\) is \(\boldsymbol{e}_i\)'s coefficient matrix. \(\boldsymbol{S}_i\) (*or* \(\boldsymbol{C}_i\)) can be reduced as systematic form, namely the first \(r_i\) rows (or the first \(r_i\) columns) form an identity matrix \(\boldsymbol{I}_{r_i}\).

### 7.1 Combinatorial Attacks

The typical combinatorial attacks on the BRD problem have been considered in [5, 42, 43]. The powerful attacks are the AGHT attack, the PRR attack, and the OJ attack.

**The AGHT Attack.** The AGHT attack [7] is proposed by Aragon, Gaborit, Hauteville, and Tillich for solving the RD problem and is an improvement of GRS combinatorial attack [24]. When the AGHT attack is adapted into the BRD problem, the solver views the blockwise error of weight \(\boldsymbol{r}\) as a standard error of weight \(r\) and performs the AGHT attack. The attack is divided into two strategies. Here we call **AGHT-S** and **AGHT-C**, respectively. They guess a subspace that respectively contains the column space of \(\boldsymbol{S}\) and the row space of \(\boldsymbol{C}\), and check if the guess is correct by solving the linear system obtained from the parity-check equations. The former is the case of cryptographic parameters in this submission. \
**AGHT-S:** The solver guesses a subspace that contains the column space of \(\boldsymbol{S}\).

- Let \(E\) be the \(r\)-dimensional support of \(\boldsymbol{e}\). It guesses a \(t\)-dimensional \(\mathbb{F}_q\)-subspace \(F\) such that \(F\) contains \(E\). Equivalently, it guesses randomly a \(t\)-dimensional subspace \(T\) of \(\mathbb{F}_q^m\) such that \(T\) contains the \(r\)-dimensional column space of \(\boldsymbol{S}\). Let \(\boldsymbol{T} \in \mathbb{F}_q^{m\times t}\) be the basis matrix of \(T\). Let \(\boldsymbol{f} = \boldsymbol{\alpha}\boldsymbol{T} \in \mathbb{F}_{q^m}^t\). In this way, the \(\mathbb{F}_q\)-subspace spanned by \(\boldsymbol{f}\) is \(t\)-dimensional and contains \(E\). We denote such a \(t\)-dimensional \(\mathbb{F}_q\)-subspace as \(F\), whose basis is \(\boldsymbol{f}\). Due to \(F \supset E\), \(\boldsymbol{e}\) can be expressed by the basis \(\boldsymbol{f}\) of \(F\). Then there exists a matrix \(\boldsymbol{F} \in \mathbb{F}_q^{t\times n}\) such that \(\boldsymbol{e} = \boldsymbol{f}\boldsymbol{F}\).
- Express the blockwise error \(\boldsymbol{e}\) as \(\boldsymbol{e} = \boldsymbol{f}\boldsymbol{F} \in \mathbb{F}_{q^m}^n\).
- From the parity-check Equation (2): \(\boldsymbol{e}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\), construct a linear system \(\boldsymbol{f}\boldsymbol{F}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\) and unfold it over \(\mathbb{F}_q\) to obtain a linear system with \(\sum_{i=1}^{\ell} n_i t_i\) unknowns in the entries of \(\boldsymbol{F}\) and \(m(n-k-1)\) equations over \(\mathbb{F}_q\). (see [43] for the details of the unfolding operation.)
- Solve the obtained linear system for a single solution as long as \(nt \le m(n-k-1)\). (If the system could be solved, then the guess is correct.)
- Compute \(\boldsymbol{f}\boldsymbol{F}\) as \(\boldsymbol{e}\) if the entries of \(\boldsymbol{F}\) are solved.

The most costly part of the attack consists in successfully finding \(F\) containing \(E\). This probability is estimated as \(q^{r(m-t)}\).

<!-- PDF page 22 -->

Then one uses \(\mathbb{F}_{q^m}\)-linearity to improve the success probability and reduce the cost. Since, for almost any \(\beta \in \mathbb{F}_{q^m}^*\), \(\lVert \beta\boldsymbol{e} \rVert_{\mathrm{R}} = r\), \(\mathrm{Supp}(\beta\boldsymbol{e}) = \beta\mathrm{Supp}(\boldsymbol{e}) = \beta E\), and all multiples \(\beta\boldsymbol{e}\) are solutions of Equation (2): \(\boldsymbol{e}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\), one can find the solution of form \(\beta\boldsymbol{e}\). Then one can guess \(T\) such that the \(t\)-dimensional \(\mathbb{F}_q\)-subspace \(F\) spanned by \(\boldsymbol{f}\) contains the \(r\)-dimensional support of the form \(\beta E\). For the fixed \(E\), the number of \(\beta E\) is at most \(\frac{q^m-1}{q-1}\). The probability of \(F \supset \beta E\) is estimated as \(\frac{q^m-1}{q-1}q^{-r(m-t)} \approx q^{-r(m-t)+m}\). As a result, this strategy has a complexity of \(\mathcal{O}\left((m(n-k-1))^{\omega} q^{r(m-t)-m}\right)\) over \(\mathbb{F}_q\).

**AGHT-C:** The solver guesses a subspace that contains the row space of \(\boldsymbol{C}\).

- Guess randomly \(t\)-dimensional subspace \(F'\) of \(\mathbb{F}_q^n\) such that \(F'\) contains the \(r\)-dimensional row space \(C\) of \(\boldsymbol{C}\). Let the matrix \(\boldsymbol{F}' \in \mathbb{F}_q^{t'\times n}\) be a basis matrix of \(F'\). Then there exists \(\boldsymbol{f}' \in \mathbb{F}_{q^m}^{t'}\) such that \(\boldsymbol{e} = \boldsymbol{f}'\boldsymbol{F}'\).
- Express the blockwise error \(\boldsymbol{e}\) as \(\boldsymbol{e} = \boldsymbol{f}'\boldsymbol{F}' \in \mathbb{F}_{q^m}^n\).
- From the parity-check equation: \(\boldsymbol{e}\boldsymbol{H}^{\top} = \boldsymbol{s}\), construct a linear system \(\boldsymbol{f}'\boldsymbol{F}'\boldsymbol{H}^{\top} = \boldsymbol{s}\) with \(t'\) unknowns in the entries of \(\boldsymbol{f}'\) and \(n-k\) equations over \(\mathbb{F}_{q^m}\).
- Solve the obtained linear system for single solution \(\boldsymbol{f}'\) as long as \(t' \le n-k\). (If the system could be solved, then the guess is correct.)
- Compute \(\boldsymbol{f}'\boldsymbol{F}'\) as \(\boldsymbol{e}\) if \(\boldsymbol{f}'\) is solved.

The most costly part of the attack consists in successfully finding \(F'\) containing \(C\). This probability is estimated as \(q^{-r(n-t')}\). The fourth step costs \(\mathcal{O}\left((n-k)^{\omega}m^2\right)\) operations over \(\mathbb{F}_q\). As a result, this strategy has a complexity of \(\mathcal{O}\left((n-k)^{\omega}m^2\ q^{rk}\right)\) over \(\mathbb{F}_q\).

**Theorem 7.2.** The time complexity of solving the BRD problem by the AGHT attack is estimated as

\[
\min\left( ((n-k-1)m)^{\omega} q^{r\left\lceil \frac{(k+1)m}{n} \right\rceil - m},\ (n-k)^{\omega} m^2\ q^{rk} \right)
\]

over \(\mathbb{F}_q\) where \(\omega\) is the matrix multiplication exponent (or linear algebra constant), \(2 \le \omega \le 3\).

**The PRR Attack.** The PRR attack is proposed by Puchinger, Renner, and Rosenkilde in [39], where the authors adapted the GRS attack [24] to the sum-rank decoding problem with equal block length. In [43], the authors generalized the block length, adapted the ideas of the AGHT attack [7] to the BRD problem, and obtained the gain of \(m\) bits by \(\mathbb{F}_{q^m}\)-linearity. The attack is divided into two strategies. Here we call **PRR-S** and **PRR-C**, respectively. They guess a subspace that contains the column space of all \(\boldsymbol{S}_i\) or the row space of all \(\boldsymbol{C}_i\), and check if the guess is correct by solving the linear system obtained from the parity-check equations. \
**PRR-S:** The solver guesses subspaces that contain the column space of \(\boldsymbol{S}_i\).

- For \(i \in \{1..\ell\}\), let the \(E_i\) be \(r_i\)-dimensional support of \(\boldsymbol{e}_i\). It guesses a \(t_i\)-dimensional \(\mathbb{F}_q\)-subspace \(F_i\) such that \(F_i\) contains \(E_i\). Equivalently, it guesses randomly a \(t_i\)-dimensional subspace \(T_i\) of \(\mathbb{F}_q^m\) such that \(T_i\) contains the \(r_i\)-dimensional column space of \(\boldsymbol{S}_i\). Let \(\boldsymbol{T}_i \in \mathbb{F}_q^{m\times t_i}\) be the basis matrix of \(T_i\). Let \(\boldsymbol{f}_i = \boldsymbol{\alpha}\boldsymbol{T}_i \in \mathbb{F}_{q^m}^{t_i}\). In this way, the \(\mathbb{F}_q\)-subspace spanned by \(\boldsymbol{f}_i\) is \(t_i\)-dimensional and contains \(E_i\). We denote such a \(t_i\)-dimensional \(\mathbb{F}_q\)-subspace as \(F_i\), whose basis is \(\boldsymbol{f}_i\). Due to \(F_i \supset E_i\), \(\boldsymbol{e}_i\) can be expressed by the basis \(\boldsymbol{f}_i\) of \(F_i\). Then there exists a matrix \(\boldsymbol{F}_i \in \mathbb{F}_q^{t_i\times n_i}\) such that \(\boldsymbol{e}_i = \boldsymbol{f}_i\boldsymbol{F}_i\). At this point, \(\sum_{i=1}^{\ell} F_i \supset \sum_{i=1}^{\ell} E_i\) where \(\sum_{i=1}^{\ell} E_i\) is the support of \(\boldsymbol{e}\), and a basis of \(\sum_{i=1}^{\ell} F_i\) is \((\boldsymbol{f}_1, \boldsymbol{f}_2, ..., \boldsymbol{f}_\ell)\).

<!-- PDF page 23 -->

- Express the blockwise error \(\boldsymbol{e}\) as

\[
\boldsymbol{e} = \underbrace{(\boldsymbol{f}_1, \boldsymbol{f}_2, ..., \boldsymbol{f}_\ell)}_{:=\boldsymbol{f}\in\mathbb{F}_{q^m}^{\sum_{i=1}^{\ell} t_i}} \underbrace{\mathbf{Diag}(\boldsymbol{F}_1, \boldsymbol{F}_2, \ldots, \boldsymbol{F}_\ell)}_{:=\boldsymbol{F}\in\mathbb{F}_q^{\sum_{i=1}^{\ell} t_i\times n}} := \boldsymbol{f}\boldsymbol{F} \in \mathbb{F}_{q^m}^n.
\]

- From the parity-check Equation (2): \(\boldsymbol{e}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\), construct a linear system \(\boldsymbol{f}\boldsymbol{F}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\) and unfold it over \(\mathbb{F}_q\) to obtain a linear system with \(\sum_{i=1}^{\ell} n_i t_i\) unknowns in the entries of \(\boldsymbol{F}\) and \(m(n-k-1)\) equations over \(\mathbb{F}_q\). (The unfolding operation is similar to the third step of the AGHT-S attack.)
- Solve the obtained linear system for a single solution as long as \(\sum_{i=1}^{\ell} n_i t_i \le m(n-k-1)\). (If the system could be solved, then the guess is correct.)
- Compute \(\boldsymbol{f}\boldsymbol{F}\) as \(\boldsymbol{e}\) if the entries of \(\boldsymbol{F}\) are solved.

The most costly part of the attack consists in successfully finding \(F_i\) containing \(E_i\) for \(i \in \{1..\ell\}\). This probability is estimated as \(q^{-\sum_{i=1}^{\ell} r_i(m-t_i)}\) because the probability of \(F_i \supset E_i\) is \(q^{-r_i(m-t_i)}\).

Then one uses \(\mathbb{F}_{q^m}\)-linearity to improve the success probability and reduce the cost. Since, for almost any \(\beta \in \mathbb{F}_{q^m}^*\), \(\lVert \beta\boldsymbol{e} \rVert_{\mathrm{R}} = r\), \(\mathrm{Supp}(\beta\boldsymbol{e}) = \beta\mathrm{Supp}(\boldsymbol{e}) = \beta\sum_{i=1}^{\ell} E_i = \sum_{i=1}^{\ell} \beta E_i\), and all multiples \(\beta\boldsymbol{e}\) are solutions of Equation (2): \(\boldsymbol{e}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\), one can find the solution of form \(\beta\boldsymbol{e}\). Then one can guess \(T_i\) such that the \(t_i\)-dimensional \(\mathbb{F}_q\)-subspace \(F_i\) spanned by \(\boldsymbol{f}_i\) contains the \(r_i\)-dimensional support of the form \(\beta E_i\). In this way, \(\sum_{i=1}^{\ell} F_i \supset \sum_{i=1}^{\ell} \beta E_i = \beta\sum_{i=1}^{\ell} E_i\). For the fixed \(E_i\)'s, the number of \(\beta\sum_{i=1}^{\ell} E_i\) is at most \(\frac{q^m-1}{q-1}\). The probability of \(\sum_{i=1}^{\ell} F_i \supset \sum_{i=1}^{\ell} \beta E_i\) is estimated as \(\frac{q^m-1}{q-1}q^{-\sum_{i=1}^{\ell} r_i(m-t_i)} \approx q^{-\sum_{i=1}^{\ell} r_i(m-t_i)+m}\). As a result, this strategy has a complexity of \(\mathcal{O}\left((m(n-k-1))^{\omega} q^{\sum_{i=1}^{\ell} r_i(m-t_i)-m}\right)\) over \(\mathbb{F}_q\).

**PRR-C:** The solver guesses subspaces that contain the row space of \(\boldsymbol{C}_i\).

- For \(i \in \{1..\ell\}\), guess randomly \(t_i'\)-dimensional subspace \(F_i'\) of \(\mathbb{F}_q^{n_i}\) such that \(F_i'\) contains the \(r_i\)-dimensional row space \(C_i\) of \(\boldsymbol{C}_i\). Let the matrix \(\boldsymbol{F}_i' \in \mathbb{F}_q^{t_i'\times n_i}\) be a basis matrix of \(F_i'\). Then there exists \(\boldsymbol{f}_i' \in \mathbb{F}_{q^m}^{t_i'}\) such that \(\boldsymbol{e}_i = \boldsymbol{f}_i'\boldsymbol{F}_i'\).
- Express the blockwise error \(\boldsymbol{e}\) as

\[
\boldsymbol{e} = \underbrace{(\boldsymbol{f}_1', \boldsymbol{f}_2', ..., \boldsymbol{f}_\ell')}_{:=\boldsymbol{f}'\in\mathbb{F}_{q^m}^{\sum_{i=1}^{\ell} t_i'}} \underbrace{\mathbf{Diag}(\boldsymbol{F}_1', \boldsymbol{F}_2', \ldots, \boldsymbol{F}_\ell')}_{:=\boldsymbol{F}'\in\mathbb{F}_q^{\sum_{i=1}^{\ell} t_i'\times n}} := \boldsymbol{f}'\boldsymbol{F}' \in \mathbb{F}_{q^m}^n.
\]

- From the parity-check equation: \(\boldsymbol{e}\boldsymbol{H}^{\top} = \boldsymbol{s}\), construct a linear system \(\boldsymbol{f}'\boldsymbol{F}'\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}\) with \(\sum_{i=1}^{\ell} t_i'\) unknowns in the entries of \(\boldsymbol{f}'\) and \(n-k\) equations over \(\mathbb{F}_{q^m}\).
- Solve the obtained linear system for single solution \(\boldsymbol{f}'\) as long as \(\sum_{i=1}^{\ell} t_i' \le n-k\). (If the system could be solved, then the guess is correct.)
- Compute \(\boldsymbol{f}'\boldsymbol{F}'\) as \(\boldsymbol{e}\) if \(\boldsymbol{f}'\) is solved.

The most costly part of the attack consists in successfully finding \(F_i'\) containing \(C_i\) for \(i \in \{1..\ell\}\). This probability is estimated as \(q^{-\sum_{i=1}^{\ell} r_i(n_i-t_i')}\) because the probability of \(C_i \subset F_i'\) is \(q^{-r_i(n_i-t_i')}\). The fourth step costs \(\mathcal{O}\left((n-k)^{\omega}m^2\right)\) operations over \(\mathbb{F}_q\). As a result, this strategy has a complexity of \(\mathcal{O}\left((n-k)^{\omega}m^2\ q^{\sum_{i=1}^{\ell} r_i(n_i-t_i')}\right)\) over \(\mathbb{F}_q\).

<!-- PDF page 24 -->

**Theorem 7.3.** The time complexity of solving the BRD problem by the PRR attack is estimated as

\[
\min\left( (m(n-k-1))^{\omega} q^{\sum_{i=1}^{\ell} r_i(m-t_i)-m},\ (n-k)^{\omega} m^2\ q^{\sum_{i=1}^{\ell} r_i(n_i-t_i')} \right)
\]

over \(\mathbb{F}_q\) where \(\omega\) is the matrix multiplication exponent (or linear algebra constant), \(2 \le \omega \le 3\), \(t_i\) is chosen to minimize \(\sum_{i=1}^{\ell} r_i(m-t_i) - m\) under the constraints

\[
\begin{cases}
r_i \le t_i \le m, \quad \text{for } i \in \{1..\ell\}; \\
\sum_{i=1}^{\ell} t_i \le m; \\
\sum_{i=1}^{\ell} n_i t_i \le m(n-k-1),
\end{cases}
\]

\(t_i'\) is chosen to minimize \(\sum_{i=1}^{\ell} r_i(n_i-t_i')\) under the constraints

\[
\begin{cases}
r_i \le t_i' \le n_i, \quad \text{for } i \in \{1..\ell\}; \\
\sum_{i=1}^{\ell} t_i' \le n-k.
\end{cases}
\]

**The OJ Attack.** The OJ attack [37] is proposed by Ourivski and Johansson for the RD problem. In [42, 43], the OJ attack is adapted to the BRD problem. Recently, this adaptation is proven to be overly optimistic, and a practical OJ attack is refined in [40]. The general idea of the OJ attack is that the solver constructs a quadratic multivariate system about the entries of matrices \(\boldsymbol{S}\) and \(\boldsymbol{C}\) from Equation (1): \(\boldsymbol{u}\boldsymbol{G}_{\boldsymbol{y}} = \boldsymbol{e}\), then guesses the entries of \(\boldsymbol{S}\) (resp. \(\boldsymbol{C}\)) to transform the quadratic multivariate system into a linear system about the entries of \(\boldsymbol{C}\) (resp. \(\boldsymbol{S}\)). The cost depends on the probability of successfully guessing the entries of the matrices.

We start with Theorem 7.1. Let \(\boldsymbol{G}_{\boldsymbol{y}} = [\boldsymbol{I}_{k+1}\ \ \boldsymbol{R}] \in \mathbb{F}_{q^m}^{(k+1)\times n}\) be a systematic generator matrix of \(\mathcal{C}_{\boldsymbol{y}}\) where \(\boldsymbol{R} \in \mathbb{F}_{q^m}^{(k+1)\times(n-k-1)}\). Let \(\overline{\boldsymbol{e}}_1\) and \(\overline{\boldsymbol{e}}_2\) be the first \(k+1\) and the last \(n-k-1\) coordinates of \(\boldsymbol{e}\), respectively. Let \(\boldsymbol{A}_1\) and \(\boldsymbol{A}_2\) be the first \(k+1\) columns and the last \(n-k-1\) columns of \(\boldsymbol{C}\), respectively. Then

\[
\boldsymbol{e} = (\overline{\boldsymbol{e}}_1, \overline{\boldsymbol{e}}_2) = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C} = \boldsymbol{\alpha}\boldsymbol{S}[\boldsymbol{A}_1, \boldsymbol{A}_2] = (\boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_1, \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_2)
\]

\[
\Longleftrightarrow
\]

\[
\overline{\boldsymbol{e}}_1 = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_1,\quad \overline{\boldsymbol{e}}_2 = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_2. \tag{4}
\]

From Equation (1), we have

\[
\boldsymbol{u}\boldsymbol{G}_{\boldsymbol{y}} = \boldsymbol{e} \iff (\boldsymbol{u}\ \ \boldsymbol{u}\boldsymbol{R}) = (\overline{\boldsymbol{e}}_1, \overline{\boldsymbol{e}}_2) \iff \overline{\boldsymbol{e}}_1\boldsymbol{R} = \overline{\boldsymbol{e}}_2. \tag{5}
\]

Combining Equation (4) and Equation (5), we have

\[
\boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_1\boldsymbol{R} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_2. \tag{6}
\]

By Equation (6), for \(j \in \{1..n-k-1\}\), let \(\boldsymbol{r}_j\) and \(\boldsymbol{a}_j\) be the \(j\)-th column of \(\boldsymbol{R}\) and \(\boldsymbol{A}_2\), respectively, then

\[
\boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{A}_1\boldsymbol{r}_j = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{a}_j \iff \boldsymbol{\alpha}\boldsymbol{S}\begin{bmatrix} \boldsymbol{A}_1 & \boldsymbol{a}_j \end{bmatrix}\begin{bmatrix} \boldsymbol{r}_j \\ -1 \end{bmatrix} = 0. \tag{7}
\]

Let \(J\) be a fixed and random subset of \(\{1..n-k-1\}\) and \(\#J = N\). The OJ modeling is:

\[
\left\{ P_j = \boldsymbol{\alpha}\boldsymbol{S}\begin{bmatrix} \boldsymbol{A}_1 & \boldsymbol{a}_j \end{bmatrix}\begin{bmatrix} \boldsymbol{r}_j \\ -1 \end{bmatrix} \ :\ j \in J \right\} \tag{8}
\]

<!-- PDF page 25 -->

**Unknowns:** \(mr + (k+1+N)r\) entries of \(\boldsymbol{S}\), \(\boldsymbol{A}_1\), and \(\boldsymbol{a}_j\) over \(\mathbb{F}_q\), \
**Equations:** \(N\) quadratic multivariate equations \(P_j = 0\) over \(\mathbb{F}_{q^m}\).

These equations are define over \(\mathbb{F}_{q^m}\), but the unknowns are in the basis field \(\mathbb{F}_q\). Since \(mr + (k+1+N)r \gg N\), the modeling is underdetermined and has many solutions. However, one wants more equations such that the modeling is overdetermined for a unique solution. To obtain more equations, one unfolds the coefficients of \(P_j\) over \(\mathbb{F}_q\). The resulting modeling includes: \
**Unknowns:** \(mr + (k+1+N)r\) entries of \(\boldsymbol{S}\), \(\boldsymbol{A}_1\), and \(\boldsymbol{a}_j\) over \(\mathbb{F}_q\), \
**Equations:** \(mN\) quadratic multivariate equations over \(\mathbb{F}_q\).

Once the OJ modeling is solved, one can obtain the entries of \(\boldsymbol{S}\). Then from Equation (2): \(\boldsymbol{e}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}_{n-k-1}\), one can obtain \(\boldsymbol{C}\). Finally, one determines \(\boldsymbol{e}\) by computing \(\boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C}\).

The idea of solving the OJ modeling is that the solver transforms the quadratic multivariate system into a linear system with \(mN\) equations. The transformation includes the basis enumeration and the coordinate enumeration. The former guesses the entries of \(\boldsymbol{S}\) to solve a linear system in the entries of \([\boldsymbol{A}_1\ \boldsymbol{a}_j]\) to obtain \(\boldsymbol{S}\). The latter guesses the entries of \([\boldsymbol{A}_1\ \boldsymbol{a}_j]\) to solve a linear system in the entries of \(\boldsymbol{S}\) to obtain \(\boldsymbol{S}\). Thus, we here call **OJ-S** and **OJ-C**, respectively. For the coordinate enumeration, to obtain the whole \(\boldsymbol{S}\), we must carefully choose \(\boldsymbol{a}_j\) to construct a linear system whose unknowns include *all* entries of \(\boldsymbol{S}\). The guess cost dominates the complexity of the OJ attack. A smaller number of entries in \(\boldsymbol{S}\) (resp. \([\boldsymbol{A}_1\ \boldsymbol{a}_j]\)) leads to a more powerful basis enumeration (resp. coordinate enumeration). To obtain the best complexity, we must reduce support matrix \(\boldsymbol{S}\) and coefficient matrix \(\boldsymbol{C}\).

**Reduced Support/Coefficient Matrices for Blockwise Errors** We here recall that the reduction of the blockwise errors in [42, 43]. The reduction uses two assumptions:

- The first coordinate of \(\boldsymbol{e}\) be 1. Then one can set the first column of \(\boldsymbol{C}\) to \((1\ 0\ \cdots\ 0)^{\top}\) and the first column of \(\boldsymbol{S}\) to \((1\ 0\ \cdots\ 0)^{\top}\).
- The first \(r_i\) coordinates of \(\boldsymbol{e}_i\) are independent over \(\mathbb{F}_q\).

With these two assumptions, \(\boldsymbol{S}\) and \(\boldsymbol{C}\) can be further reduced to two forms with fewer entries.

- \(\boldsymbol{S}_{\{1..r\},*} = \boldsymbol{I}_r\). By Gaussian elimination on columns of \(\boldsymbol{S}\), there exists a matrix \(\boldsymbol{P} \in \mathrm{GL}_r(\mathbb{F}_q)\) such that \(\boldsymbol{S}\boldsymbol{P} = \left[\begin{array}{c} \boldsymbol{I}_r \\ \hline \begin{array}{c|c} \mathbf{0}_{(m-r)\times 1} & \boldsymbol{S}' \end{array} \end{array}\right]\) and \(\boldsymbol{P}^{-1}\boldsymbol{C} = \left[\begin{array}{c|c} \begin{array}{c} 1 \\ \hline \mathbf{0}_{(r-1)\times 1} \end{array} & \boldsymbol{C}' \end{array}\right]\) where \(\boldsymbol{S}' \in \mathbb{F}_q^{(m-r)\times(r-1)}\) and \(\boldsymbol{C}' \in \mathbb{F}_q^{r\times(n-1)}\). Then

  \[
  \boldsymbol{e} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{C} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{P}\boldsymbol{P}^{-1}\boldsymbol{C} = \boldsymbol{\alpha}\left[\begin{array}{c} \boldsymbol{I}_r \\ \hline \begin{array}{c|c} \mathbf{0}_{(m-r)\times 1} & \boldsymbol{S}' \end{array} \end{array}\right]\left[\begin{array}{c|c} \begin{array}{c} 1 \\ \hline \mathbf{0}_{(r-1)\times 1} \end{array} & \boldsymbol{C}' \end{array}\right]. \tag{9}
  \]

  The reduced support matrix is \(\boldsymbol{S} := \boldsymbol{S}\boldsymbol{P}\) and the reduced coefficient matrix is \(\boldsymbol{C} := \boldsymbol{P}^{-1}\boldsymbol{C}\).
- \(\boldsymbol{C}_i\) is systematic form. By Gaussian elimination on row of \(\boldsymbol{C}\), there exists a matrix \(\boldsymbol{Q} \in \mathrm{GL}_r(\mathbb{F}_q)\) such that \(\boldsymbol{S}\boldsymbol{Q}^{-1} = \left[\begin{array}{c|c} \begin{array}{c} 1 \\ \hline \mathbf{0}_{(m-r)\times 1} \end{array} & \boldsymbol{S}' \end{array}\right]\) and \(\boldsymbol{Q}_i\boldsymbol{C}_i = [\boldsymbol{I}_{r_i}\ \boldsymbol{C}_i']\) where \(\boldsymbol{S}' \in \mathbb{F}_q^{m\times(r-1)}\)

<!-- PDF page 26 -->

and \(\boldsymbol{C}_i' \in \mathbb{F}_q^{r_i\times(n_i-r_i)}\). Then

\[
\boldsymbol{e} = \boldsymbol{\alpha}\boldsymbol{S}\boldsymbol{Q}^{-1}\boldsymbol{Q}\boldsymbol{C} = \boldsymbol{\alpha}\left[\begin{array}{c|c} \begin{array}{c} 1 \\ \hline \mathbf{0}_{(m-r)\times 1} \end{array} & \boldsymbol{S}' \end{array}\right]\begin{bmatrix} [\boldsymbol{I}_{r_1}\ \boldsymbol{C}_1'] & \mathbf{0} & \cdots & \mathbf{0} \\ \mathbf{0} & [\boldsymbol{I}_{r_2}\ \boldsymbol{C}_2'] & \cdots & \mathbf{0} \\ \vdots & \vdots & \ddots & \vdots \\ \mathbf{0} & \mathbf{0} & \cdots & [\boldsymbol{I}_{r_\ell}\ \boldsymbol{C}_\ell'] \end{bmatrix}. \tag{10}
\]

The reduced support matrix is \(\boldsymbol{S} := \boldsymbol{S}\boldsymbol{Q}^{-1}\) and the reduced coefficient matrix is \(\boldsymbol{C} := \boldsymbol{Q}\boldsymbol{C}\).

**Theorem 7.4.** For general \(\ell\), when \(\boldsymbol{S}\) and \(\boldsymbol{C}\) are reduced as in Equation (9), the OJ attack with the basis enumeration (OJ-S) solves the BRD problems with complexity \(\mathcal{O}\left((mN)^{\omega} q^{(m-r)(r-1)}\right)\) over \(\mathbb{F}_q\) where \(N = \left\lceil \frac{kr}{m-r} \right\rceil\) and \(N \le n-k-1\).

**Theorem 7.5.** For general \(\ell\), when \(\boldsymbol{S}\) and \(\boldsymbol{C}\) are reduced as in Equation (10), the OJ attack with the coordinate enumeration (OJ-C) solves the BRD problem with complexity over \(\mathbb{F}_q\)

\[
\left\{
\begin{array}{ll}
\mathcal{O}\left((mN)^{\omega} q^{(N-\sum_{i=1}^{\ell} r_i+k+1)\gamma}\right), & \text{if } 0 < k+1 \le r_1; \\[1ex]
\mathcal{O}\left((mN)^{\omega} q^{(r_1-1)(k+1-r_1)+(N-\sum_{i=2}^{\ell} r_i)\gamma}\right), & \text{if } r_1 < k+1 \le n_1; \\[1ex]
\mathcal{O}\left((mN)^{\omega} q^{\sum_{i=1}^{j} r_i(n_i-r_i)-(n_1-r_1)+(N-\sum_{i=1}^{j} n_i-\sum_{i=j+1}^{\ell} r_i+k+1)\gamma}\right), & \\
 & \text{if } \sum_{i=1}^{j} n_i < k+1 \le \sum_{i=1}^{j} n_i + r_{j+1}; \\[1ex]
\mathcal{O}\left((mN)^{\omega} q^{\sum_{i=1}^{j} r_i(n_i-r_i)-(n_1-r_1)+\left(k+1-\sum_{i=1}^{j} n_i-r_{j+1}\right)r_{j+1}+(N-\sum_{i=j+2}^{\ell} r_i)\gamma}\right), & \\
 & \text{if } \sum_{i=1}^{j} n_i + r_{j+1} < k+1 \le \sum_{i=1}^{j+1} n_i,
\end{array}
\right.
\]

where \(\gamma = \min\left\{r_i : i \in \{1..\ell\}\right\}\), \(j \in \{1..\ell-1\}\), and \(N = \left\lceil \frac{m(r-1)+n_1-r_1}{m} \right\rceil\). We denote \(\sum_{i=j+2}^{\ell} r_i = 0\) if \(j+2 > \ell\).

### 7.2 Algebraic Attacks

The typical algebraic attacks on the BRD problem have been considered in [5, 42, 43]. The most powerful one is the Maximal Minors (MM) attack. From Table 6, the challenge of mounting this attack stems not just from its high time complexity, but from the fact that the required storage—at least a massive \(2^{50} \times 2^{50}\) binary matrix—is astronomically large and infeasible to realize.

**The MM Attack.** By Equations (2) and (3), we have the equation \(\boldsymbol{\varepsilon}\boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}_{n-k-1}\). This equation implies that \(\boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} \in \mathbb{F}_{q^m}^{r\times(n-k-1)}\) is not of row full rank because a non-zero vector \(\boldsymbol{\varepsilon}\) belongs to its left kernel. Then all maximal minors \(\left\lvert \boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} \right\rvert_{*,J}\) of \(\boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top}\) are equal to 0 for \(J \subset \{1..n-k-1\}\) and \(\#J = r\). By the Cauchy-Binet formula, each \(\left\lvert \boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} \right\rvert_{*,J}\) can be viewed as a non-zero linear combination about all non-zero maximal minors \(c_T = \lvert \boldsymbol{C} \rvert_{*,T}\) for \(T \subset \{1..n\}\) and \(\#T = r\). The number of non-zero maximal minors \(c_T\)'s is \(\prod_{i=1}^{\ell} \binom{n_i}{r_i}\) and the number of non-zero linear combinations is at most \(\binom{n-k-1}{r}\). One views non-zero \(c_T\)'s as unknowns and linear combinations as equations, and builds a linear system with \(\prod_{i=1}^{\ell} \binom{n_i}{r_i}\) unknowns and at most \(\binom{n-k-1}{r}\) equations over \(\mathbb{F}_{q^m}\). This builds the MM modeling over \(\mathbb{F}_{q^m}\):

\[
\left\{ \left\lvert \boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} \right\rvert_{*,J} = \sum_{T\subset\{1..n\},\#T=r} c_T \left\lvert \boldsymbol{H}_{\boldsymbol{y}}^{\top} \right\rvert_{T,J} = 0 \ :\ J \subset \{1..n-k-1\},\ \#J = r \right\}. \tag{11}
\]

<!-- PDF page 27 -->

One wants to solve \(c_T\)'s from this linear system to determine \(\boldsymbol{C}\). However, the system would have many solutions due to \(\binom{n-k-1}{r} < \prod_{i=1}^{\ell} \binom{n_i}{r_i}\) whereas one wants more equations than unknowns for a unique solution. As \(c_T \in \mathbb{F}_q\), to obtain more equations, one then unfolds the coefficients, namely \(\lvert \boldsymbol{H}_{\boldsymbol{y}}^{\top} \rvert_{T,J}\), over \(\mathbb{F}_q\) and obtains at most \(m\binom{n-k-1}{r}\) equations. In \(\mathbb{F}_q\), the MM modeling includes: \
**Unknowns:** \(\prod_{i=1}^{\ell} \binom{n_i}{r_i}\) non-zero maximal minors \(c_T \in \mathbb{F}_q\), \
**Equations:** at most \(m\binom{n-k-1}{r}\) equations over \(\mathbb{F}_q\) in all non-zero \(c_T\)'s.

Once all non-zero \(c_T\)'s are solved from the MM modeling, one can determine the entries of \(\boldsymbol{C}\). This point is associated with the Plücker coordinates in Grassmannian manifold (see Section 3 in [10] for a tailored description). Finally, one solves \(\boldsymbol{\varepsilon}\) from the equation \(\boldsymbol{\varepsilon}\boldsymbol{C}\boldsymbol{H}_{\boldsymbol{y}}^{\top} = \mathbf{0}_{n-k-1}\) and determines \(\boldsymbol{e} = \boldsymbol{\varepsilon}\boldsymbol{C}\).

The MM attack amounts to solving a linear system, whose unknowns and linearly independent equations determine the complexity of the attack. The \(m\binom{n-k-1}{r}\) equations include many linearly dependent equations. The difficulty of analyzing the MM modeling for the BRD problem is how to estimate precisely the number of independent equations. In work [41], we derived a tight upper bound of independent equations in the MM modeling for general blocks. This bound is denoted by \(\overline{E}(m, n, k, r, \ell, \boldsymbol{n}, \boldsymbol{r})\) and is given in Theorem 7.6.

**Theorem 7.6.** For the blockwise errors with general \(\ell\), the number of linearly independent equations in the MM modeling over \(\mathbb{F}_q\) is upper bounded by \(\overline{E}(m, n, k, r, \ell, \boldsymbol{n}, \boldsymbol{r})\):

\[
\left\{
\begin{array}{l}
m \displaystyle\sum_{\sum_{i=\ell-j+1}^{\ell}\nu_i=\sum_{i=0}^{\ell-j} r_i-z_{\ell-j}} \binom{z_{\ell-j+1}}{r_{\ell-j+1}+z_{\ell-j}+\nu_{\ell-j+1}} \displaystyle\prod_{i=\ell-j+2}^{\ell} \binom{n_i}{r_i+\nu_i}, \\
\hspace{14em} \text{if } \sum_{i=0}^{\ell-j} n_i < k+1 \le \sum_{i=0}^{\ell-j} n_i + r_{\ell-j+1}; \\[2ex]
m \displaystyle\sum_{\sum_{i=\ell-j+1}^{\ell}\nu_i=\sum_{i=0}^{\ell-j+1} r_i} \binom{z_{\ell-j+1}}{\nu_{\ell-j+1}} \displaystyle\prod_{i=\ell-j+2}^{\ell} \binom{n_i}{r_i+\nu_i}, \\
\hspace{14em} \text{if } \sum_{i=0}^{\ell-j} n_i + r_{\ell-j+1} < k+1 \le \sum_{i=0}^{\ell-j+1} n_i,
\end{array}
\right.
\]

where \(j \in \{1..\ell\}\), \(z_\iota = \sum_{i=0}^{\iota} n_i - (k+1)\) for \(\iota \in \{0..\ell\}\), \(r_0 = 0\), and \(n_0 = 0\). We denote \(\prod_{i=\ell-j+2}^{\ell} \binom{n_i}{r_i+\nu_i} = 1\) if \(\ell-j+2 > \ell\).

One ensures \(\overline{E}(m, n, k, r, \ell, \boldsymbol{n}, \boldsymbol{r}) \ge \prod_{i=1}^{\ell} \binom{n_i}{r_i} - 1\) such that the MM modeling has the rank \(\prod_{i=1}^{\ell} \binom{n_i}{r_i} - 1\) for a unique solution.

For reducing the \(\mathsf{BRD}_{q,m,n,k,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}\) problem and obtaining the best complexity, the works [41, 43] proposed Blockwise Puncturing (BP), Blockwise Hybrid (BH), and Blockwise Subsupport Guessing (BSG) techniques. The BP technique reduces code length, while BH and BSG come at the cost of an expensive guessing step. Combinatorial attacks derive no benefit from these techniques, as they are either unaffected by code length or favor longer codes. In contrast, the MM attack is significantly improved by them. Let \(\boldsymbol{p} = (p_1, p_2, \ldots, p_\ell)\), \(\boldsymbol{a} = (a_1, a_2, \ldots, a_\ell)\), and \(\boldsymbol{h} = (h_1, h_2, \ldots, h_\ell)\) be three integers vectors. Let \(p = \sum_{i=1}^{\ell} p_i\), \(a = \sum_{i=1}^{\ell} a_i\), and \(h = \sum_{i=1}^{\ell} h_i\). Combining the BP, BH, and BSG techniques, solving \(\mathsf{BRD}_{q,m,n,k,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}\) is eventually equivalent to solving \(\mathsf{BRD}_{q,m,n-p-a-h,k-a,r-h}^{\ell,\boldsymbol{n}-\boldsymbol{p}-\boldsymbol{a}-\boldsymbol{h},\boldsymbol{r}-\boldsymbol{h}}\) with a guessing cost \(q^{\sum_{i=1}^{\ell} a_i(r_i-h_i)+h_i(n_i-h_i)}\), the overall complexity can be summarized as a nonlinear programming:

**Theorem 7.7.** Let \(\boldsymbol{p} = (p_1, p_2, \ldots, p_\ell)\), \(\boldsymbol{a} = (a_1, a_2, \ldots, a_\ell)\), and \(\boldsymbol{h} = (h_1, h_2, \ldots, h_\ell)\) be three integers vectors. Let \(p = \sum_{i=1}^{\ell} p_i\), \(a = \sum_{i=1}^{\ell} a_i\), and \(h = \sum_{i=1}^{\ell} h_i\). With the BP, BH, and BSG

<!-- PDF page 28 -->

techniques, the MM modeling solves \(\mathsf{BRD}_{q,m,n,k,r}^{\ell,\boldsymbol{n},\boldsymbol{r}}\) with a time complexity

\[
\mathcal{O}\left(q^{\sum_{i=1}^{\ell} a_i(r_i-h_i)+h_i(n_i-h_i)} \overline{E} \left(\prod_{i=1}^{\ell} \binom{n_i-p_i-a_i-h_i}{r_i-h_i}\right)^{\omega-1}\right),
\]

where \(\overline{E} = \overline{E}(m, n-p-a-h, k-a, r, \ell, \boldsymbol{n}-\boldsymbol{p}-\boldsymbol{a}-\boldsymbol{h}, \boldsymbol{r}-\boldsymbol{h})\); \(\boldsymbol{p}\), \(\boldsymbol{a}\), and \(\boldsymbol{h}\) such that \(\overline{E} \ge \prod_{i=1}^{\ell} \binom{n_i-a_i-p_i-h_i}{r_i-h_i} - 1\) holds and the complexity is minimal; \(\omega\) is the matrix multiplication exponent (or linear algebra constant), \(2 \le \omega \le 3\).

This complexity is conservatively low because \(\overline{E}\) is an upper bound of independent equations. A more precise complexity requires a tighter upper bound on independent equations. Nevertheless, the complexity difference should be very limited because our upper bound is tight.

### 7.3 Resistance to Quantum Attacks

**Combinatorial Attacks.** The overall complexity can be decomposed into a polynomial component and an exponential component. The polynomial part is dominated by solving a linear system, while the exponential part arises from guessing special subspaces of the ambient vector space or the support/coefficient matrix. In NIST PQC submissions RQC [34], it is commonly assumed that the guessing phase can be accelerated by a quadratic speedup using Grover's algorithm. This corresponds to keeping the polynomial component unchanged while reducing the exponential component by a square-root factor. In this work, we adopt a more optimistic assumption that the polynomial component may also benefit from a quadratic speedup. Under this assumption, we estimate the quantum time complexity as the square root of the overall classical complexity.

**Algebraic Attacks.** The best algebraic attack is the MM attack, whose complexity primarily depends on solving a huge linear system and guessing certain entries of the coefficient matrix. The guessing phase can, in principle, be accelerated by a quadratic speedup using Grover's algorithm. The resulting linear system is typically very large and exhibits approximately moderate density over finite fields. When the MM modeling is overdetermined, the overall complexity is dominated by the cost of solving this linear system, which is far from negligible. Moreover, unlike the regular structure of guessing operations, the irregular nature of linear system solving may prevent achieving a straightforward quadratic speedup. As noted in the NIST PQC submissions RYDE [2] and Mirath [1], such a square-root acceleration cannot be directly applied. To date, no specialized quantum algorithm is known for efficiently solving linear systems over finite fields.

- One candidate quantum approach is the Harrow–Hassidim–Lloyd (HHL) algorithm. However, HHL is designed for sparse systems over real or complex fields. Its complexity is given by \(\mathcal{O}\left(\log N \cdot \frac{\tau^2\kappa^2}{\varepsilon}\right)\), where \(N\) is the size of matrix, \(\tau\) is sparsity, \(\kappa\) is condition number, and \(\varepsilon\) the precision of solutions (\(0 \le \varepsilon \le 1\), where smaller values of \(\varepsilon\) correspond to higher precision). When attempting to apply this framework to finite fields, fundamental issues arise: the condition number \(\kappa\) is not well-defined, and exact solutions require \(\varepsilon = 0\), which falls outside the algorithm's assumptions.

Unlike Grover's algorithm, which has been well established for accelerating guessing procedures, there is currently no concrete evidence supporting similar speedups for solving huge linear systems of approximately moderate density over finite fields. Nevertheless, given the

<!-- PDF page 29 -->

current uncertainty surrounding quantum algorithms and hardware, we adopt an optimistic assumption that solving such linear systems may also benefit from a quadratic speedup. Under this assumption, we estimate the quantum time complexity as the square root of the overall classical complexity, in line with standard heuristics used for combinatorial attacks.

### 7.4 Estimated Security Strength

In this section, by combinatorial and algebraic attacks recalled in Sections 7.1 and 7.2, we estimate security strength for the parameter sets proposed in Table 2.

We first want to say that **our estimations are conservative.**

1. **The linear algebra constant \(\omega\) is conservative and is set as 2.** All attacks against the RD problem involve solving a linear system. Typically, the most powerful MM algebraic attack, the complexity is completely determined by solving a linear system when the MM modeling is overdetermined. Solving a linear system amounts to finding a vector belonging to the right kernel of its matrix. Recall that for a \(\mu \times \nu\) matrix of rank \(\rho\) over \(\mathbb{F}_q\), the cost to find a vector in its right kernel is \(\mathcal{O}(\rho^{\omega-2}\mu\nu)\) operations in \(\mathbb{F}_q\) [17, 27, 44], where \(\omega\) is the matrix multiplication exponent (or linear algebra constant), \(2 \le \omega \le 3\). The cost is determined by the linear algebra constant \(\omega\). The value \(\omega\) usually is considered to be 3. Precisely, \(\omega\) depends on the specific matrices and algorithms.

    - The Strassen algorithm [46]. It is a *practical* algorithm for any matrix. If the matrix contains more than a few hundred rows and columns, a practical \(\omega\) is 2.807.
    - The Coppersmith-Winograd algorithm [20] and its improvements [26, 45, 48]. This type of algorithms is based on the laser method introduced by Strassen [47]. In [26], \(\omega\) is optimized to about 2.373, which is currently the best known value. However, they are considered to be only *theoretical* and *impractical* due to at least an extremely large constant factor.
    - The Wiedemann algorithm [49]. It is a *practical* algorithm for a *sparse* matrix. If the matrix only has \(\tau\) non-zero terms per row, then the cost is given by \(\mathcal{O}(\tau\mu\nu)\). If \(\tau = \mathcal{O}(1)\), the cost is the same as one using \(\omega = 2\).

    Overall, it is widely held that the practical \(\omega\) is about 2.807 and the theoretical lower bound approaches 2. However, the development of a practical algorithm that achieves the lower bound 2 while maintaining a tractable constant factor is a very *long-term* challenge in computational theory. At least, for a huge size or moderately dense matrix, a practical \(\omega\) should still be 2.807. For the most powerful MM attack, the induced linear systems usually have a huge size and (approximately) moderate density. Nevertheless, for security parameters in Table 2, we conservatively set \(\omega = 2\). This setting also takes into account any algorithm that could take advantage of the structure of the matrices.

2. **The classical time complexity of the MM attack against the BRD problem is conservative.** The used complexity formula [41] is given by a tight upper bound of independent equations. Generally, the more independent equations are, the lower the complexity is.

3. **The classical time complexity redundancy is conservative.** We reserve the complexity redundancy of at least 44 bits. We refer to Table 3, Table 6, and Table 7.

<!-- PDF page 30 -->

4. **The quantum time complexity is conservative.** As described in Section 7.3, we make more optimistic assumptions than the NIST PQC submissions [1, 2, 34] for the estimation of the quantum time complexity. We estimate the quantum time complexity as the square root of the classical time complexity (including solving a linear system).

5. **The space complexity is conservative.** While the MM attack leads to the lowest time complexity, the induced linear system is very huge, which is difficult to devise such an attack. It requires a very massive memory, about \(2^{189}\) memory for the time complexity of \(2^{189}\). We only consider the space complexity as the memory required to store a linear system. We refer to Table 6.

In Tables 6 and 7, we compute the complexity of the best attacks on the BRD problems. In Table 6, we compute the (time and space) complexity of the MM algebraic attack with the BP approach [41], which is the best classical attack and one can verify the complexity by the optimal \(\boldsymbol{a}\), \(\boldsymbol{p}\), and \(\boldsymbol{h}\). In Table 7, we compute the classical time complexity of the combinatorial attacks such as the AGHT, PRR, and OJ attacks. "Attack-2\(n\)" represents attacking the \(\mathsf{IBRSD}_{q,m,2n,n,w_{\boldsymbol{x}}+w_{\boldsymbol{y}}}^{2,(n,n),(w_{\boldsymbol{x}},w_{\boldsymbol{y}})}\) problem. "Attack-3\(n\)" represents attacking the \(\mathsf{IBRSD}_{q,m,3n,n,w_{\boldsymbol{r}_1}+w_{\boldsymbol{e}}+w_{\boldsymbol{r}_2}}^{3,(n,n,n),(w_{\boldsymbol{r}_1},w_{\boldsymbol{e}},w_{\boldsymbol{r}_2})}\) problem. The complexity of these attacks is recalled in Section 7.

**Table 6:** Classical complexity of the **MM** algebraic attack

| Instance | Attack-\(2n\) / \((\xi, a_1, a_2, \boldsymbol{p}, \xi', \mathbb{TC}, \mathbb{SC})\) | Attack-\(3n\) / \((\xi, a_1, a_2, a_3, p_1, p_2, p_3, \xi', \mathbb{TC}, \mathbb{SC})\) | Minimal \(\mathbb{TC}\) |
| --- | --- | --- | --- |
| **BRA-128** | \((0.41, 0, 24, \mathbf{0}, 1.01, 2^{194}, 2^{98})\) | \((1.14, 0, 0, 0, 1, 1, 2, 1.01, 2^{189}, 2^{189})\) | \(2^{189}\) |
| **BRA-256** | \((0.26, 0, 38, \mathbf{0}, 1.02, 2^{304}, 2^{114})\) | \((0.54, 5, 5, 5, 0, 0, 0, 1.00, 2^{321}, 2^{221})\) | \(2^{304}\) |
| **BRA-512** | \((0.11, 0, 69, \mathbf{0}, 1.03, 2^{556}, 2^{141})\) | \((0.25, 0, 0, 43, 0, 0, 0, 1.00, 2^{567}, 2^{267})\) | \(2^{556}\) |

"\(\xi\)" (resp. "\(\xi'\)") represents the (resp. updated) rate of equations and unknowns. "\(\mathbb{TC}\)" represents the time complexity of the MM attack. "\(\mathbb{SC}\)" represents the space complexity of the MM attack, which is computed as the memory required to store a linear system. We conservatively estimate "\(\mathbb{SC}\)" as the size of a linear system. The optimal \(\boldsymbol{h} = \mathbf{0}\).

**Table 7:** Classical time complexity of the **AGHT**, **PRR**, **OJ** combinatorial attacks

| Instance | Attack-\(2n\) / (AGHT, PRR, OJ) | Attack-\(3n\) / (AGHT, PRR, OJ) | Minimal \(\mathbb{TC}\) |
| --- | --- | --- | --- |
| **BRA-128** | \((2^{264}, 2^{235}, 2^{393})\) | \((2^{374}, 2^{632}, 2^{519})\) | \(2^{235}\) |
| **BRA-256** | \((2^{364}, 2^{364}, 2^{678})\) | \((2^{506}, 2^{966}, 2^{844})\) | \(2^{364}\) |
| **BRA-512** | \((2^{670}, 2^{670}, 2^{1144})\) | \((2^{893}, 2^{1585}, 2^{1370})\) | \(2^{670}\) |

We only compute the time complexity (\(\mathbb{TC}\)). The space complexity is about the memory required to store a linear system, namely the polynomial part of the complexity formula. The space complexity is negligible to the MM attack.

## 8 Side-Channel Attacks

Currently, no tailored side-channel attack exists against BRA. The side-channel attacks on RQC and the RD problem can be adapted to BRA.

The resistance of RQC to timing attacks, as studied in [15], can be adapted to BRA. These timing attacks exploit a correlation between the weight of the error to be decoded and the running time of the decoding algorithm. While of theoretical interest, such attacks are quite impractical in real-world scenarios as they require a huge number of queries to a timing oracle.

<!-- PDF page 31 -->

Moreover, the reference and optimized implementations are designed to avoid leaking the error weight, thus preventing these timing attacks.

The works [21, 38] analyzed side-channel attacks on the RD problem, showing that partial leakage of information about the solution can weaken the problem's hardness. This analysis can be adapted to the BRD problem. However, the critical premise lies in how such information about the solution can be obtained. In line with the timing attacks discussed above, our implementations are designed to avoid the leakage of information about the solution.

## 9 Advantages and Limitations

**Advantages.** The main advantages are:

- The security is only reduced to a well-understood problem in coding theory: the syndrome decoding problem.

- The security immunity against attacks recovering the hidden structure of a specific code.

- It features a small public key size and ciphertext size.

- It features a precise estimation of the decryption failure rate.

- It features a clean, clear, and flexible structure.

- It features more attractive parameters than most of the schemes using the Hamming metric codes.

**Limitations.** The main limitations are:

- The rank metric for cryptosystems may still not be old (1991). Although this might be viewed as a limitation, there also exist further activities on understanding the inherent computational complexity of the related problems. Nevertheless, the combinatorial attacks have been very well understood, and the recent works [5, 41, 43] allow a clear view on the complexity of algebraic attacks, giving conservative estimations of complexity. Moreover, we have selected very conservative parameters for potential attacks.

- The decoding and properties of the AG codes are recently developed [16, 41], while its concept can be traced back to 2009 [12]. Its special structure should be further analyzed for the security of cryptosystems.

- Unlike lattice-based schemes and the Ring Learning with Errors problem, the IBRD problem does not yet admit a known search-to-decision reduction.

<!-- PDF page 32 -->

## References

[1] Aragon, G.A., Aragon, N., Barbero, S., et al.: Mirath. Second round submission to the NIST post-quantum cryptography call: additional digital signature schemes (2025), `https://pqc-mirath.org/` 28, 30

[2] Aragon, N., Bardet, M., Bidoux, L., et al.: RYDE. Second round submission to the NIST post-quantum cryptography call: additional digital signature schemes (2025), `https://pqc-ryde.org/` 28, 30

[3] Aragon, N., Bettaieb, S., Bidoux, L., Connan, Y., Coulaud, J., Gaborit, P., Kominiarz, A.: The rank-based cryptography library. In: International Workshop on Code-Based Cryptography (CBCrypto). vol. 13150, pp. 22–41. Springer (2021) 17

[4] Aragon, N., Blazy, O., Deneuville, J., Gaborit, P., Zémor, G.: Ouroboros: An efficient and provably secure KEM family. IEEE Transactions on Information Theory **68**(9), 6233–6244 (2022) 7, 8

[5] Aragon, N., Briaud, P., Dyseryn, V., Gaborit, P., Vinçotte, A.: The blockwise rank syndrome learning problem and its applications to cryptography. In: Post-Quantum Cryptography (PQCrypto). vol. 14771, pp. 75–106. Springer (2024) 21, 26, 31

[6] Aragon, N., Gaborit, P., Hauteville, A., Ruatta, O., Zémor, G.: Low rank parity check codes: New decoding algorithms and applications to cryptography. IEEE Transactions on Information Theory **65**(12), 7697–7717 (2019) 7

[7] Aragon, N., Gaborit, P., Hauteville, A., Tillich, J.: A new algorithm for solving the rank syndrome decoding problem. In: International Symposium on Information Theory (ISIT). pp. 2421–2425. IEEE (2018) 21, 22

[8] Augot, D., Loidreau, P., Robert, G.: Generalized Gabidulin codes over fields of any characteristic. Designs, Codes and Cryptography **86**(8), 1807–1848 (2018) 3, 13

[9] Bardet, M., Briaud, P., Bros, M., Gaborit, P., Neiger, V., Ruatta, O., Tillich, J.: An algebraic attack on rank metric code-based cryptosystems. In: Advances in Cryptology - EUROCRYPT. vol. 12107, pp. 64–93. Springer (2020) 3

[10] Bardet, M., Briaud, P., Bros, M., Gaborit, P., Tillich, J.: Revisiting algebraic attacks on MinRank and on the rank decoding problem. Designs, Codes and Cryptography **91**(11), 3671–3707 (2023) 3, 27

[11] Bardet, M., Bros, M., Cabarcas, D., Gaborit, P., Perlner, R.A., Smith-Tone, D., Tillich, J., Verbel, J.A.: Improvements of algebraic attacks for solving the rank decoding and MinRank problems. In: Advances in Cryptology - ASIACRYPT. vol. 12491, pp. 507–536. Springer (2020) 3

[12] Berger, T.P., Ourivski, A.: Construction of new MDS codes from Gabidulin codes. In: Proceedings of ACCT. pp. 40–47 (2009) 3, 11, 31

[13] Berger, T.P., Ourivski, A.: Construction of new MDS codes from Gabidulin codes. In: Proceedings of ACCT. pp. 40–47 (2009) 10, 11

[14] Berlekamp, E.R., McEliece, R.J., van Tilborg, H.C.A.: On the inherent intractability of certain coding problems (corresp.). IEEE Transactions on Information Theory **24**(3), 384–386 (1978) 5, 6

<!-- PDF page 33 -->

[15] Bettaieb, S., Bidoux, L., Gaborit, P., Marcatel, E.: Preventing timing attacks against RQC using constant time decoding of gabidulin codes. In: International Conference on Post-Quantum Cryptography (PQCrypto). vol. 11505, pp. 371–386. Springer (2019) 30

[16] Bidoux, L., Briaud, P., Bros, M., Gaborit, P.: RQC revisited and more cryptanalysis for rank-based cryptography. IEEE Transactions on Information Theory **70**(3), 2271–2286 (2024) 3, 10, 11, 12, 31

[17] Bunch, J.R., Hopcroft, J.E.: Triangular factorization and inversion by fast matrix multiplication. Mathematics of Computation **28**(125), 231–236 (1974) 29

[18] Buss, J.F., Frandsen, G.S., Shallit, J.O.: The computational complexity of some problems of linear algebra. Journal of Computer and System Sciences **58**(3), 572–596 (1999) 5

[19] Byrne, E., Gluesing-Luerssen, H., Ravagnani, A.: Fundamental properties of sum-rank-metric codes. IEEE Transactions on Information Theory **67**(10), 6456–6475 (2021) 4

[20] Coppersmith, D., Winograd, S.: Matrix multiplication via arithmetic progressions. In: Symposium on Theory of Computing (STOC). pp. 1–6. ACM (1987) 29

[21] D’Alconzo, G., Esser, A., Gangemi, A., Sanna, C.: Sneaking up the ranks: Partial key exposure attacks on rank-based schemes. Design, Codes and Cryptography **94**(1), 15 (2026) 31

[22] Faugère, J., Levy-dit-Vehel, F., Perret, L.: Cryptanalysis of MinRank. In: Advances in Cryptology - CRYPTO. vol. 5157, pp. 280–296. Springer (2008) 5, 6

[23] Gabidulin, E.M.: Theory of codes with maximum rank distance. Problemy peredachi informatsii **21**(1), 3–16 (1985) 10

[24] Gaborit, P., Ruatta, O., Schrek, J.: On the complexity of the rank syndrome decoding problem. IEEE Transactions on Information Theory **62**(2), 1006–1019 (2016) 21, 22

[25] Gaborit, P., Zémor, G.: On the hardness of the decoding and the minimum distance problems for rank codes. IEEE Transactions on Information Theory **62**(12), 7245–7252 (2016) 5

[26] Gall, F.L.: Powers of tensors and fast matrix multiplication. In: International Symposium on Symbolic and Algebraic Computation (ISSAC). pp. 296–303. ACM (2014) 29

[27] von zur Gathen, J., Gerhard, J.: Modern Computer Algebra. Cambridge University Press (2013) 29

[28] Glabush, L., Hövelmanns, K., Stebila, D.: On the multi-target security of post-quantum key encapsulation mechanisms. IACR Communications in Cryptology **3**(1), 20 (2026) 9, 15, 20

[29] Hauteville, A., Tillich, J.: New algorithms for decoding in the rank metric and an attack on the LRPC cryptosystem. In: IEEE International Symposium on Information Theory (ISIT). pp. 2747–2751. IEEE (2015) 8, 16

[30] Jerkovits, T., Bartz, H., Wachter-Zeh, A.: Support-guessing decoding algorithms in the sum-rank metric. arXiv preprint (2024), `https://arxiv.org/abs/2410.15806` 4

<!-- PDF page 34 -->

[31] Loidreau, P.: A Welch-Berlekamp like algorithm for decoding Gabidulin codes. In: International Workshop on Coding and Cryptography (WCC). vol. 3969, pp. 36–45. Springer (2005) 3

[32] Loidreau, P.: Decoding rank errors beyond the error-correcting capability. In: International Workshop on Algebraic and Combinatorial Coding Theory (ACCT). pp. 168–190 (2006) 10

[33] Melchor, C.A., Aragon, N., Bardet, M., et al.: ROLLO. Second round submission to the NIST post-quantum cryptography call (2020), `https://pqc-rollo.org/` 8

[34] Melchor, C.A., Aragon, N., Bettaieb, S., et al.: RQC. Second round submission to the NIST post-quantum cryptography call (2020), `http://pqc-rqc.org/` 3, 28, 30

[35] da Nóbrega, R.W., Filho, B.F.U.: Multishot codes for network coding using rank-metric codes. In: IEEE International Workshop on Wireless Network Coding (2010) 4

[36] Ore, O.: On a special class of polynomials. Transactions of the American Mathematical Society **35**(3), 559–584 (1933) 10, 11

[37] Ourivski, A.V., Johansson, T.: New technique for decoding codes in the rank metric and its cryptography applications. Problems of Information Transmission **38**(3), 237–246 (2002) 24

[38] Porwal, A., Banda, H., Brinkmann, J., Baumeister, A., Krämer, J., Wachter-Zeh, A.: Subspace guessing and rank-metric solvers with hints. IACR Cryptology ePrint Archive p. 132 (2026), `https://eprint.iacr.org/2026/132` 31

[39] Puchinger, S., Renner, J., Rosenkilde, J.: Generic decoding in the sum-rank metric. IEEE Transactions on Information Theory **68**(8), 5075–5097 (2022) 4, 6, 22

[40] Song, Y., Chen, R., Huang, X., Zhang, J., Lin, C.: Refined OJ attacks: Tight complexity for rank decoding problems and their cryptographic implications. Cryptology ePrint Archive, Paper 2026/1291 (2026), `https://eprint.iacr.org/2026/1291` 24

[41] Song, Y., Chen, R., Zhang, F., Huang, X., Weng, J., Wang, H.: (Interleaved) extended Gabidulin codes, more analysis on blockwise rank decoding problem, and their applications to cryptosystems. Cryptology ePrint Archive, Paper 2025/668 (2025), `https://eprint.iacr.org/2025/668` 3, 4, 11, 12, 13, 27, 29, 30, 31

[42] Song, Y., Zhang, J., Huang, X., Wu, W.: Blockwise rank decoding problem and LRPC codes: Cryptosystems with smaller sizes. In: Advances in Cryptology - ASIACRYPT. vol. 14444, pp. 284–316. Springer (2023) 3, 6, 21, 24, 25, 26

[43] Song, Y., Zhang, J., Huang, X., Wu, W.: Blockwise rank decoding problem and LRPC codes: Cryptosystems with smaller sizes. IEEE Transactions on Information Theory **71**(6), 4806–4838 (2025) 3, 4, 5, 6, 21, 22, 24, 25, 26, 27, 31

[44] Storjohann, A.: Algorithms for matrix canonical forms. Ph.D. thesis, ETH Zurich (2000) 29

[45] Stothers, A.J.: On the complexity of matrix multiplication. Ph.D. thesis, The University of Edinburgh (2010) 29

<!-- PDF page 35 -->

[46] Strassen, V.: Gaussian elimination is not optimal. Numerische Mathematik **13**(4), 354–356 (1969) 29

[47] Strassen, V.: The asymptotic spectrum of tensors and the exponent of matrix multiplication. In: Annual Symposium on Foundations of Computer Science (FOCS). pp. 49–54. IEEE Computer Society (1986) 29

[48] Vassilevska Williams, V.: Multiplying matrices faster than Coppersmith-Winograd. In: Symposium on Theory of Computing Conference (STOC). pp. 887–898. ACM (2012) 29

[49] Wiedemann, D.H.: Solving sparse linear equations over finite fields. IEEE Transactions on Information Theory **32**(1), 54–62 (1986) 29
