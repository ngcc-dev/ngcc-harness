<!-- PDF page 1 -->

Algorithm Specification for the NGCC Standardization

# YuanYang.KEM

Key Encapsulation Mechanism

Daniel De Almeida Braga
Thomas Espitau
Pierre-Alain Fouque
Huiwen Jia
Paul Kirchner
Bachir Lachguel
Alexandre Wallet
Yang Yu
Shiduo Zhang

> **[Figure description]** Photograph of Mandarin ducks on a pond beside rocks.

June 2026

The name YuanYang refers to Mandarin ducks, a symbol of paired constructions; YuanYang.KEM is designed alongside YuanYang.DSA.

<!-- PDF page 2 -->

**Abstract.** This document specifies YuanYang.KEM, a lattice-based key encapsulation mechanism following the NTRU encryption paradigm. YuanYang.KEM offers competitive performance. Its public key and ciphertext sizes are comparable to, or smaller than, those of Kyber, while key generation, encapsulation and decapsulation are simple and fast. At the same time, YuanYang.KEM attains its target security levels under the conservative Core-SVP model and drives the estimated decryption-failure probability below the corresponding target bound, providing strong end-to-end security guarantees.

As its name indicates, YuanYang.KEM is the KEM companion of the lattice-based signature scheme YuanYang.DSA: a single YuanYang.DSA key pair can be used unchanged for encapsulation and decapsulation, without altering algorithms or parameters. This shared-key feature makes the pair YuanYang.KEM/YuanYang.DSA particularly attractive for real-world applications such as payment cards and end-to-end-encrypted messaging, and constrained environments where key management is at a premium.

**Keywords:** Key encapsulation mechanisms · Lattice-based cryptography · NTRU lattices

<!-- PDF page 3 -->

## Table of Contents

- 1 Introduction 1
- 2 Preliminaries 1
- 3 Design Rationale 2
- 3.1 Classical NTRU Encryption 3
- 3.2 Designs of YuanYang.KEM 3
- 3.3 Criterion for Parameter Selection 3
- 3.4 Decryption Failures 4
- 3.5 Differences with Comparable Schemes 4
- 3.6 Joint Security with YuanYang.DSA 4
- 4 Algorithm Description 4
- 4.1 Parameters 4
- 4.2 Approximate Gaussian sampling 5
- 4.3 Underlying Public-Key Encryption 6
- 4.4 KEM Construction 8
- 5 Security Statements and Analyses 9
- 5.1 Hardness Assumptions 9
- 5.2 PKE Security 10
- 5.3 KEM Security 12
- 5.4 Concrete Security 12
- 5.4.1 Model for lattice reduction. 12
- 5.4.2 NTRU attack. 13
- 5.4.3 RLWE attack. 13
- 5.4.4 Concrete security estimates. 14
- 5.4.5 Other attacks. 14
- 5.5 Decryption Failure Analysis 14
- 5.6 Joint Security 15
- 6 Performance Evaluation 17
- 7 Conclusion 17

<!-- PDF page 4 -->

## 1 Introduction

Lattice-based KEMs offer one of the most attractive trade-offs between size and speed among post-quantum candidates: they are typically faster than RSA and ECC while keeping public key and ciphertext sizes broadly comparable to those of RSA. Concrete instantiations build on LWE, NTRU, or their structured variants, and the same families of hard problems also yield practical signatures.

In current deployments, however, the post-quantum KEM and the signature live entirely separate lives. The two NIST standards CRYSTALS-Kyber [SAB<sup>+</sup>20] and CRYSTALS-Dilithium [LDK<sup>+</sup>20] use different parameters even at matching security levels, so their key pairs cannot be reused across primitives. This contrasts sharply with the RSA and ECC world, where a single key pair routinely supports both encryption and signing. Recovering this property in the post-quantum setting is more than an aesthetic concern: it directly affects scenarios such as payment cards [DLP<sup>+</sup>12] and secure group communication [TSPP21, FGPZ25], and the resulting savings in key distribution and storage are especially valuable in constrained environments.

Motivated by this gap, we design YuanYang, a suite of NTRU-based KEM and signature schemes built so that a single key pair serves both. The signature YuanYang.DSA relies on a high-quality NTRU trapdoor; the KEM YuanYang.KEM only needs a single short vector to decrypt, exactly as in classical NTRU encryption. As a consequence, the two algorithms can share keys without compromise: YuanYang.KEM reuses any YuanYang.DSA key pair as is, and when used standalone its key generation simplifies considerably.

Beyond key reuse, YuanYang.KEM is competitive as a standalone lattice-based KEM. It offers better compactness than Kyber, together with simple and fast operations. In addition, YuanYang.KEM is engineered for conservative security. In contrast with current NTRU-based KEM schemes [CDH<sup>+</sup>20, LS19, ZFY23, LZL<sup>+</sup>25], YuanYang.KEM adopts dense secret and randomness coefficients to defeat small-secret attacks [How07, ETWY22, KKNM25]. To this end, it uses the small polynomial \(p = 1 + X^{d/2}\), of coefficient norm \(\sqrt{2}\), as the NTRU masking modulus and adds a lightweight overflow-correction step in decryption, reducing the decryption-failure probability. With these design choices, the three parameter sets target 128, 256, and 512 bits of classical security under the Core-SVP model, with decryption-failure probabilities below the corresponding target bounds.

**Fig. 1:** Main components of YuanYang.KEM.

> **[Figure description]** Diagram: a box "YuanYang.KEM" on the left connected by a horizontal line to a vertical branch, which fans out by three lines (upper diagonal, straight horizontal, lower diagonal) to three boxes on the right, from top to bottom: "NTRU encryption paradigm"; "Small masking modulus" with second line \(p = 1 + X^{d/2}\); "Overflow error correction".

## 2 Preliminaries

Vectors are denoted by bold lower-case letters and are always considered as column vectors; matrices use bold upper case. We say that a matrix is a basis of a space when its columns form a basis. For a vector \(\mathbf{x} = (x_1, \ldots, x_d)\), \(\lVert \mathbf{x} \rVert = \left(\sum_i \lvert x_i \rvert^2\right)^{1/2}\) is its Euclidean norm and \(\lVert \mathbf{x} \rVert_\infty = \max_i \lvert x_i \rvert\) its infinity norm.

**Lattices.** A lattice is a discrete subgroup of \(\mathbb{R}^n\) or, equivalently, the set of *integer* linear combinations of a basis \(\mathbf{B}\) of \(\mathbb{R}^n\). Its volume is \(\det \mathbf{B}\) and is independent of the chosen basis.

<!-- PDF page 5 -->

**Power-of-two cyclotomic rings.** For \(d = 2^n\), write \(K = \mathbb{Q}[X]/(X^d + 1)\) for the \(2d\)-th cyclotomic field. We work mostly in the integer subring \(\mathscr{R} = \mathbb{Z}[X]/(X^d + 1)\), and occasionally in the real overring \(K_{\mathbb{R}} = \mathbb{R}[X]/(X^d + 1)\). Let \(\zeta_j = \exp(i(2j-1)\pi/d)\) for \(1 \le j \le d\) denote the roots of \(X^d + 1\), equivalently the primitive \(2d\)-th roots of unity, and set \(\varphi_j(f) = f(\zeta_j)\) for \(f \in K_{\mathbb{R}}\).

Elements of \(K_{\mathbb{R}}\) admit several useful representations:

- the *coefficient embedding* \(f = \sum_i f_i X^i \mapsto \mathbf{f} = (f_0, \ldots, f_{d-1})\);
- the *canonical embedding* \(f \mapsto \varphi(f) = (\varphi_1(f), \ldots, \varphi_d(f))\), also known as the Discrete Fourier Transform (DFT), which sends polynomial multiplication in \(K_{\mathbb{R}}\) to coordinate-wise multiplication;
- the *multiplication matrix*

\[
f \mapsto [f] := \begin{bmatrix} f_0 & -f_{d-1} & \ldots & -f_1 \\ f_1 & f_0 & \ldots & -f_2 \\ \vdots & & \ddots & \vdots \\ f_{d-1} & f_{d-2} & \ldots & f_0 \end{bmatrix} .
\]

When needed, \(K_{\mathbb{R}}^{++}\) denotes the cone of self-adjoint elements \(f\) whose canonical coordinates \(\varphi_i(f)\) are positive real numbers. We have \(\lVert \varphi(f) \rVert = \sqrt{d}\, \lVert \mathbf{f} \rVert\). The complex conjugate of \(f\) is

\[
f^* = f_0 - f_{d-1}X - \ldots - f_1 X^{d-1}, \qquad \varphi(f^*) = \left(\overline{\varphi_i(f)}\right)_i ,
\]

and one checks that \([f^*] = [f]^t\).

**NTRU lattices.** Let \(q\) be a positive integer and let \(f \in \mathscr{R}\) be invertible modulo \(q\) (equivalently, \(\det[f]\) is coprime to \(q\)). For some short \(g \in \mathscr{R}\), set \(h = g/f \bmod q\) and define the NTRU module associated to \(h\),

\[
\mathscr{M}_{\mathrm{NTRU}} = \{(u, v) \in \mathscr{R}^2 : hu - v \equiv 0 \pmod{q}\},
\]

together with its lattice avatar

\[
\mathscr{L}_{\mathrm{NTRU}} = \{(\mathbf{u}, \mathbf{v}) \in \mathbb{Z}^{2d} : [h]\mathbf{u} - \mathbf{v} \equiv 0 \pmod{q}\}.
\]

This lattice has volume \(q^d\). Over \(\mathscr{R}\) it is generated by \((f, g)\) together with any pair \((F, G)\) satisfying \(fG - gF = q\), so \(\mathscr{L}_{\mathrm{NTRU}}\) admits the coefficient basis

\[
\mathbf{B}_{f,g} = \begin{bmatrix} [f] & [F] \\ [g] & [G] \end{bmatrix} .
\]

A direct computation gives \(([h], -\mathrm{Id}_d) \cdot \mathbf{B}_{f,g} \equiv 0 \pmod{q}\), so \(h\) plays the role of the public verification element.

The NTRU problem comes in two standard flavors. The *search* version asks, given \(h = g/f \bmod q\), to recover any rotated pair \((X^i f, X^i g)\). The *decisional* version asks to distinguish such an \(h\) from a uniformly random element of \(\mathscr{R}_q := (\mathbb{Z}/q\mathbb{Z})[X]/(X^d + 1)\). Both are conjectured intractable for \(d\) large enough, and their hardness underpins the security of YuanYang.KEM.

## 3 Design Rationale

YuanYang.KEM is designed as the KEM paired with the YuanYang.DSA signature scheme: the two schemes share the same parameters and support secure key reuse. This simplifies joint deployment and opens the door to efficient, versatile protocols in settings such as payment cards [DLP<sup>+</sup>12] and secure group communication [TSPP21, FGPZ25]. Nevertheless, when employed independently as a KEM, YuanYang.KEM offers **competitive performance** and **strong security** — and this has remained our leading design principle throughout.

To attain high efficiency both in terms of bandwidth and speed, YuanYang.DSA instantiates the GPV hash-and-sign scheme [GPV08] over NTRU lattices. This gives two options for the design paradigm of the companion KEM: classical NTRU encryption [HPS98] and BAT-style encryption [FKPY22]. The latter uses the full NTRU basis to decrypt, which is able to recover larger encryption errors and thus yields smaller size and higher security. On the downside, its key generation that requires to compute a full NTRU basis is expensive to a standalone KEM especially when perfect forward secrecy is taken into account. YuanYang.KEM therefore follows the classical NTRU paradigm, trading some bandwidth for simpler and faster standalone key generation.

<!-- PDF page 6 -->

### 3.1 Classical NTRU Encryption

The first NTRU encryption scheme was invented by Hoffstein, Pipher and Silverman in 1996 [HPS98]. Since then, a number of variants [SS11, BBC<sup>+</sup>20, DHK<sup>+</sup>23, ZFY23, LZL<sup>+</sup>25] have been proposed for improved security and efficiency. For a typical NTRU encryption scheme, the secret key is a pair of short polynomials \((f, g)\) in the ring \(\mathscr{R} = \mathbb{Z}[X]/(\phi(X))\), and the public key is \(h = g/f \bmod q\). The masking modulus \(p\) is a small polynomial, for example \(p = 2\) or \(p = 3\), and the message space is \(\mathscr{R}/p\mathscr{R}\).

The basic idea of the encryption procedure is to mask the message \(m\) (scaled by \(p\)) with a pseudo-random polynomial \(hs + e\) with small \((s, e)\). Sometimes, the term \(e\) is omitted and \(m\) assumes the same role. The ciphertext is

\[
c = hs + e + m/p \bmod q.
\]

The decryption first computes an intermediate polynomial \(\bar{c} = (pfc \bmod q)\), then

\[
\bar{c} = p(gs + fe) + fm \bmod q.
\]

Correct decryption requires all coefficients of \(p(gs + fe) + fm\) to lie in \((-q/2, q/2)\), so that \(\bar{c} = p(gs + fe) + fm\) after centered lifting. It then suffices to remove \(p(gs + fe)\) by reducing modulo \(p\) and to recover \(m\) by multiplying by the inverse of \(f\) modulo \(p\).

### 3.2 Designs of YuanYang.KEM

YuanYang.KEM uses the power-of-two cyclotomic ring \(\mathscr{R} = \mathbb{Z}[X]/(X^d + 1)\) and a modulus \(q\) supporting partial NTTs over \(\mathscr{R}_q\).

For fixed ring \(\mathscr{R}\) and the modulus \(q\), larger \((f, g)\) and \((s, e)\) provide higher security against key recovery and message recovery respectively, but are more likely to cause decryption failures. Achieving the target security level while maintaining a sufficiently low decryption-failure probability is the central design problem for NTRU encryption. To address it, YuanYang.KEM uses two main techniques.

**1. Small masking modulus.** YuanYang.KEM chooses a small polynomial \(p = 1 + X^{d/2}\) as the masking modulus, inspired by the NEV algorithm [ZFY23]. In the working ring \(\mathscr{R} = \mathbb{Z}[X]/(X^d + 1)\) the monomial \(X^{d/2}\) satisfies \((X^{d/2})^2 = X^d = -1\), so it behaves exactly like the imaginary unit, and \(p = 1 + X^{d/2}\) is the ring-theoretic counterpart of the Gaussian integer \(1 + i\). The familiar identity \((1 + i)(1 - i) = 2\) in \(\mathbb{Z}[i]\) then translates into \(\mathscr{R}\) as

\[
(1 + X^{d/2})\,(1 - X^{d/2}) \;=\; 1 - X^d \;=\; 2,
\]

so \(p\) is a genuine factor of 2, with coefficient norm \(\sqrt{2}\). Using \(p\) rather than the rational integer 2 as the masking modulus is therefore akin to working with a "half" of 2: the quotient by \((p)\) has size \(2^{d/2}\), halfway between the trivial quotient and the quotient by (2) on a logarithmic scale. This buys back a corresponding margin on the ciphertext modulus and keeps the encoding tighter than in classical NTRU, without leaving the cyclotomic ring.

**2. Overflow error correction.** Error correction has been used to lower decryption-failure rates in many lattice-based KEMs, most notably LWE-based schemes [SCH<sup>+</sup>19, GZB<sup>+</sup>19]. Some NTRU-based schemes [LFZZ24] also use error correction, but impose a strong constraint on \(f\). YuanYang.KEM instead uses an overflow-correction routine that recovers from at most one coefficient overflow in \(p(gs + fe) + fm\). The core of the routine is a fast search technique that is folklore in algebraic lattice sieving but has not previously been used in a lattice-based KEM. Correcting one overflow is roughly equivalent to shrinking the effective error size by a factor of \(\sqrt{2}\), which is enough to push the estimated decryption-failure probability below the target bound.

### 3.3 Criterion for Parameter Selection

YuanYang.KEM adopts a conservative criterion for parameter selection.

**1. Solid theoretical security.** YuanYang.KEM admits a formal security proof based on the well-studied NTRU and Ring-LWE assumptions. At every security level \(\lambda\), the estimated decryption-failure probability is pushed below \(2^{-\lambda}\), which removes observed failures as a practical attack avenue and supplies the correctness parameter used in the FO analysis.

<!-- PDF page 7 -->

**2. Conservative security estimate.** The concrete security of YuanYang.KEM is estimated from the Core-SVP hardness of the best known attacks. Under this conservative model, the three parameter sets of YuanYang.KEM target 128-, 256-, and 512-bit classical security, respectively; the corresponding quantum Core-SVP estimates are reported in Table 3. In addition, all secret-key and encryption-randomness coefficients have standard deviation at least 1, neutralizing attacks that exploit secret sparsity [How07, ETWY22, KKNM25].

### 3.4 Decryption Failures

Like most practical lattice-based KEM schemes, YuanYang.KEM is subject to a very small probability of decryption failures. There is currently no universal criterion for the decryption-failure rate required at a given security level \(\lambda\): Kyber's decryption-failure estimates are above \(2^{-\lambda}\) for \(\lambda = 192\) and 256, whereas HQC gives rigorous bounds below \(2^{-\lambda}\). However, several failure-based attacks [DRV20, BS20, DB22] accelerate the search for decryption failures and enable theoretical attacks against lattice-based KEMs. To avoid this risk, YuanYang.KEM selects concrete parameters whose estimated decryption-failure probability is below the target security bound. We provide a detailed decryption failure analysis in Section 5.5.

### 3.5 Differences with Comparable Schemes

YuanYang.KEM follows the 30-year-old classical NTRU paradigm, and some algorithmic details are inspired by recent advances [DHK<sup>+</sup>23, ZFY23, LZL<sup>+</sup>25]. Nevertheless, YuanYang.KEM has its own distinctive features.

The defining feature of YuanYang.KEM is that it can be used together with YuanYang.DSA signatures under the same key pair. This makes YuanYang of special interest to certain real-world applications. To the best of our knowledge, YuanYang is the first practical paired post-quantum KEM and signature cryptosystem of this kind. In addition, the use of dense parameters and the lightweight overflow error correction also distinguish YuanYang.KEM from other NTRU-based KEM schemes.

### 3.6 Joint Security with YuanYang.DSA

The main motivation for using YuanYang.KEM together with YuanYang.DSA is to reduce the cost of joint deployment. In many applications, a device needs both key establishment and authentication. Using two unrelated post-quantum key pairs increases the public-key distribution, certificate size and secret-key storage. This is especially relevant to constrained platforms, payment cards and secure group communication, where key management can be as important as the cost of encryption and signing.

However, reusing one key pair for two primitives is not automatically secure. A signing oracle and a decapsulation oracle give the adversary two different views of the same secret material. Thus, the security of YuanYang.KEM and YuanYang.DSA as standalone schemes does not by itself imply security in the key reuse setting. For this reason, YuanYang treats the same-key use of the two schemes as an explicit security property, rather than as an implementation shortcut.

The compatibility comes from the common NTRU key structure. Both schemes use the same public key \(h = g/f \bmod q\) and the same short secret pair \((f, g)\). The joint-security statement is given in Section 5.6, where YuanYang.KEM is analysed with access to a signing oracle for YuanYang.DSA, and YuanYang.DSA is analysed with access to a decapsulation oracle for YuanYang.KEM.

## 4 Algorithm Description

YuanYang.KEM is built in two stages. First, an NTRU-style public-key encryption scheme provides the encryption primitives; this is then upgraded into an IND-CCA-secure KEM by a standard CPA-to-CCA transform. We describe the parameters, then the underlying PKE, and finally the KEM construction.

### 4.1 Parameters

A YuanYang.KEM instance is fully determined by the following data:

- the working ring \(\mathscr{R} = \mathbb{Z}[X]/(X^d + 1)\) with \(d = 2^\ell\), the modulus \(q\), and the masking modulus \(p = X^{d/2} + 1\);

<!-- PDF page 8 -->

- the standard deviation \(\sigma_f\) of the secret-key coefficients;
- the standard deviation \(\sigma_s\) of the encryption randomness \(s\) and the standard deviation \(\sigma_e\) of the encryption randomness \(e\);
- the positive rounding parameter \(k\), which forces ciphertext coefficients to lie in \(\mathbb{Z}_b\) with \(b = \lceil q/k \rceil\).

Concrete values for the three target security levels are given in Table 2.

**Table 1:** Parameter sets for YuanYang.KEM.

| Target security level | 128 bits | 256 bits | 512 bits |
| --- | --- | --- | --- |
| ring degree \(d\) | 512 | 1024 | 2048 |
| modulus \(q\) | 2689 | 4481 | 7681 |
| \(k\) | 3 | 4 | 4 |
| \(\sigma_f\) | 1.69 | 1.60 | 1.49 |
| \(\sigma_s\) | \(\sqrt{3}\) | \(\sqrt{2}\) | \(\sqrt{2}\) |
| \(\sigma_e\) | \(\sqrt{2.5}\) | \(\sqrt{1.6}\) | 1 |
| decryption failure rate | \(2^{-130.5}\) | \(2^{-270.2}\) | \(2^{-531.5}\) |

### 4.2 Approximate Gaussian sampling

YuanYang.KEM uses Gaussian-like secret and encryption randomness. We use 7 bits to sample a half approximate Gaussian using an inverse CDT sampler, and one bit for the sign.

**Algorithm 1** \(\mathbb{Z}\)-Sampler

**Input:** A CDT table \(T\) \
**Output:** A random value \(v\)

1\. \(v \leftarrow 0\) \
2\. \(r \leftarrow \mathrm{Uniform}([0..255])\) \
3\. \(s \leftarrow 1 - 2(r \% 2)\) \
4\. \(r \leftarrow r >> 1\) \
5\. **for** \(0 \le i < T.length\) **do** \
6\. &emsp; \(v \leftarrow v + (T[i] \le r)\) \
**return** \(vs\)

The output probability of 0 is therefore \(T[0]/128\), and for \(i > 0\) and \(-i\), it is \(\frac{T[i] - T[i-1]}{256}\). For \(i = T.length\) this is replaced by \(\frac{128 - T[i-1]}{256}\). The concrete values are shown in Table 2.

<!-- PDF page 9 -->

**Table 2:** CDT tables used in sampling.

| standard deviation | 128 bits | 256 bits | 512 bits |
| --- | --- | --- | --- |
| \(\sigma_f\) | [30, 81, 111, 123, 127] | [32, 85, 114, 125] | [34, 89, 117, 126] |
| \(\sigma_s\) | [30, 79, 109, 123, 127] | [36, 92, 119, 127] | [36, 92, 119, 127] |
| \(\sigma_e\) | [32, 85, 114, 125] | [40, 99, 122, 127] | [51, 113, 127] |

### 4.3 Underlying Public-Key Encryption

**Key generation.**

Algorithm 2 samples a short pair \((f, g) \in \mathcal{R} \times \mathcal{R}\) from a discrete Gaussian of standard deviation \(\sigma_f\) and outputs \(h = g / f \bmod q\) as the public key. The value of \(\sigma_f\) matches the one used by YuanYang.DSA, which is what enables the two schemes to share keys. Two invertibility checks ensure that decryption is well defined: \(f\) must be invertible both modulo \(q\) (used in public key generation) and modulo 2 (used to recover the message bits during decryption). The auxiliary inverse \(f_2^{-1}\) is precomputed and stored in the secret key.

**Algorithm 2** | PKE.KeyGen

**Input:** The ring \(\mathcal{R} = \mathbb{Z}[X]/(X^d + 1)\), an integer \(q \in \mathbb{N}\), and \(\sigma_f > 0\) \
**Output:** A public key \(h \in \mathcal{R}_q\) and a secret key \((f, g, f_2^{-1}) \in \mathcal{R} \times \mathcal{R} \times \mathcal{R}\) such that \(h = g / f \bmod q\) and \(f \cdot f_2^{-1} = 1 \bmod 2\)

1. \(f, g \leftarrow D_{\mathcal{R},\sigma_f}\) \
2. **if** \(f\) is not invertible in \(\mathcal{R}_2\) **then** restart \
3. **if** \(f\) is not invertible in \(\mathcal{R}_q\) **then** restart \
4. Compute \(h \leftarrow f^{-1} g \bmod q\) \
5. Compute \(f_2^{-1}\) such that \(f \cdot f_2^{-1} = 1 \bmod 2\) \
6. **return** \((\mathtt{pk} = h,\ \mathtt{sk} = (f, g, f_2^{-1}))\)

**Encryption.**

The plaintext space is \(\{0, 1\}^{\lambda}\), with \(\lambda = d / 4\) matching the claimed classical security level. Encrypt (Algorithm 3) embeds a fresh random string in the low coefficients of \(\mathbb{Z}_2[X]/(X^{d/2} + 1)\), masks it via the small modulus \(p\), adds the fresh randomness term \(hs + e\), and then obtains the intermediate ciphertext \(\bar{c}\). The randomness \(s\) and \(e\) are drawn from the discrete Gaussian distributions \(D_{\mathcal{R},\sigma_s}\) and \(D_{\mathcal{R},\sigma_e}\) seeded by \(\rho\). Finally, YuanYang.KEM compresses \(\bar{c}\) into a smaller ciphertext \(c\) via the coefficient-wise compression function Compress : \(\mathcal{R}_q \to \mathcal{R}\):

\[
\mathtt{Compress}(x) = \left\lfloor \frac{x - 1 + k \% 2}{k} \right\rceil .
\]

To make the decryption-failure probability independent of the external message, Encrypt also uses a simple ACWC transformation [DHK<sup>+</sup>23]: it encrypts a fresh random string \(\mathsf{msg}'\) and includes \(\mathsf{msg} \oplus F(\mathsf{msg}')\) as part of the ciphertext, where \(F\) is a random oracle. The IND-CPA proof relies on the NTRU assumption for the public key and the Ring-LWE assumption for the mask \(hs + e\). The decryption-failure analysis separately accounts for the rounding error introduced by compression.

<!-- PDF page 10 -->

**Algorithm 3** | Encrypt

**Input:** A public key \(\mathbf{pk} = h \in \mathcal{R}_q\), the seed \(\rho \in \{0, 1\}^{\lambda}\), and the message \(\mathsf{msg} \in \{0, 1\}^{\lambda}\) \
**Output:** A ciphertext \((c, u) \in \mathcal{R} \times \{0, 1\}^{\lambda}\)

1. \(\mathsf{msg}' \xleftarrow{\$} (\mathcal{U}(\{0, 1\}^{\lambda}); \rho)\) \
2. \(m \leftarrow (\mathsf{msg}', 0, \cdots, 0) \in \mathbb{Z}_2[X]/(X^{d/2} + 1)\) \
3. \(s \xleftarrow{\$} (D_{\mathcal{R},\sigma_s}; \rho),\ e \xleftarrow{\$} (D_{\mathcal{R},\sigma_e}; \rho)\) \
4. \(\bar{c} \leftarrow (hs + e + mp^{-1}) \bmod q\) &emsp; \(\triangleright\) \(p^{-1} = \frac{(q+1)(1-X^{d/2})}{2}\) \
5. \(c \leftarrow \mathtt{Compress}(\bar{c})\) \
6. **return** \((c, F(\mathsf{msg}') \oplus \mathsf{msg})\)

**Decryption.**

The decryption Decrypt follows the classical NTRU pattern, with one key addition: a lightweight overflow-correction step that recovers from a single overshoot of the small-coefficient assumption. This correction is what makes the decryption failure rate negligible at all parameter sets. For a polynomial \(v = \sum_{i=0}^{d/2-1} v_i X^i\) in \(\mathbb{Z}[X]/(X^{d/2} + 1)\), we let \(\mathtt{Low}(v) = \sum_{i=0}^{d/4-1} v_i X^i\) and \(\mathtt{High}(v) = \sum_{i=d/4}^{d/2-1} v_i X^i\).

The procedure is summarized in Algorithm 4. Lines 1–2 mirror the standard NTRU unmasking. Because the encrypted message coordinates have mean one half on the low part, line 3 removes this bias before a centered lift; even \(k\) also bias the rounding at compression. The overflow term \(a\) is then identified by ErrCorrection (Algorithm 5). Removing \(qa\) leaves a polynomial that decodes uniquely to the message by multiplication with \(f_2^{-1}\) modulo \(p\).

**Algorithm 4** | Decrypt

**Input:** A ciphertext \((c, u) \in \mathcal{R} \times \{0, 1\}^{\lambda}\), the secret key \(\mathbf{sk} = (f, g, f_2^{-1})\) \
**Output:** The message \(\mathsf{msg} \in \{0, 1\}^{\lambda}\)

1. \(\bar{c} \leftarrow k \cdot c \bmod q\) &emsp; \(\triangleright\) \(\bar{c} = hs + e + e_{\mathsf{cmp}} + p^{-1}m\) \
2. \(\bar{c}' \leftarrow \bar{c} f p \bmod q\) \
3. \(\bar{c}' \leftarrow \bar{c}' - q \left\lfloor \frac{\bar{c}' - \frac{1}{2} f((1-k\%2)(\sum_{i=d/2}^{d-1} 2X^i) + \sum_{i=0}^{d/4-1} X^i)}{q} \right\rceil\) &emsp; \(\triangleright\) \(\bar{c}' = p(gs + f(e + e_{\mathsf{cmp}})) + fm + qa\) \
4. \(a \leftarrow \mathtt{ErrCorrection}(\bar{c}', \mathbf{sk})\) \
5. \(C \leftarrow \bar{c}' - qa\) \
6. \(m \leftarrow C \cdot f_2^{-1} \bmod p\) \
7. \(\mathsf{msg}' \leftarrow \mathsf{Low}(m)\) \
8. **return** \(F(\mathsf{msg}') \oplus u\)

The overflow-correction routine ErrCorrection exploits the fact that, with overwhelming probability, the overflow takes the form \(a \in \{0\} \cup \{\pm X^i : 0 \le i < d\}\). Modulo \(p = 1 + X^{d/2}\), the candidates with exponents \(i\) and \(i + d/2\) collapse up to sign, so it is enough to enumerate \(0 \le i < d/2\). The routine selects the unique candidate for which the residue modulo \(p\) has zero High-part, as expected for a valid plaintext.

<!-- PDF page 11 -->

**Algorithm 5** | ErrCorrection

**Input:** A polynomial \(t\) promised to have the form \(p(gs + fe) + fm + qa\), where \(a \in \{0\} \cup \left\{\pm X^i : 0 \le i < d\right\}\) and \(m = (\mathsf{msg}, 0, \ldots, 0) \in \mathbb{Z}_2[X]/(X^{d/2} + 1)\), together with the secret key \(\mathtt{sk} = (f, g, f_2^{-1})\) \
**Output:** The overflow error \(a\)

1. \(\bar{t} \leftarrow (t \bmod p)\) &emsp; \(\triangleright\) \(\bar{t} = fm + a \bmod p\) \
2. \(\bar{t}' \leftarrow \bar{t} \cdot f_2^{-1} \bmod p\) &emsp; \(\triangleright\) \(\bar{t}' = m + a \cdot f_2^{-1} \bmod p\) \
3. **for** \(a' \in \{0\} \cup \left\{\pm X^i : 0 \le i < d/2\right\}\) **do** \
4. &emsp;\(m' \leftarrow (\bar{t}' - a' \cdot f_2^{-1}) \bmod p\) \
5. &emsp;**if** \(\mathtt{High}(m') = 0\) **then return** \(a'\)

There are faster algorithms for finding \(a\) in Algorithm 5; for example, a Knuth–Morris–Pratt string search runs in linear time. Because that search is not naturally constant-time, we use a different method. A folklore observation is that all values \(\langle u, vX^i \rangle\) can be computed efficiently: each is the constant coefficient of \(uv^* X^i\), where \(v^*\) is the conjugate of \(v\). If \(u\) and \(v\) are random binary elements, then \(\langle u - \mathtt{Low}(u), v \rangle = \langle u - \mathtt{Low}(u), u - \mathtt{Low}(u) \rangle\) occurs with high probability only when \(\mathtt{High}(u - v) = 0\). It follows that we can identify any overflow equal to \(\pm X^i\) for \(0 \le i < d/4\) by computing \(\bar{t} = t \bmod p \in \mathbb{Z}[X]/(X^{d/2} + 1)\), \(\bar{f} = f_2^{-1} \bmod p\), and checking the coefficients of

\[
(\bar{t} - \mathtt{Low}(\bar{t}))^* \bar{f} \in \mathbb{Z}[X]/(X^{d/2} + 1) .
\]

Larger values of \(i\) lead to negative coefficients in \(\mathtt{High}(\bar{f} X^i)\), so they are checked by computing \(\bar{f}' = \bar{f} X^{d/4} \bmod 2\) and then using

\[
(\bar{t} - \mathtt{Low}(\bar{t}))^* \bar{f}' \in \mathbb{Z}[X]/(X^{d/2} + 1) .
\]

Equivalently, one can use a single multiplication modulo \(X^{d/2} - 1\); Algorithm 6 implements this idea in constant time.

**Algorithm 6** | ErrCorrection

**Input:** A polynomial \(t\) promised to have the form \(p(gs + fe) + fm + qa\), where \(a \in \{0\} \cup \left\{\pm X^i : 0 \le i < d\right\}\) and \(m = (\mathsf{msg}, 0, \ldots, 0) \in \mathbb{Z}_2[X]/(X^{d/2} + 1)\), together with the secret key \(\mathtt{sk} = (f, g, f_2^{-1})\) \
**Output:** The overflow error \(a\)

1. \(\bar{t} \leftarrow t \bmod (p, 2)\) &emsp; \(\triangleright\) \(\bar{t} = fm + a \bmod (p, 2)\) \
2. \(\bar{t}' \leftarrow \bar{t} \cdot f_2^{-1} \bmod (p, 2)\) &emsp; \(\triangleright\) \(\bar{t}' = m + a \cdot f_2^{-1} \bmod (p, 2)\) \
3. \(u \leftarrow \bar{t}' - \mathtt{Low}(\bar{t}')\) \
4. \(v \leftarrow u \cdot (f_2^{-1} \bmod (p, 2))\) \
5. \(v \leftarrow v \bmod X^{d/2} - 1\) &emsp; \(\triangleright\) \(\sum_{i=0}^{d/2-1} \langle u, (f_2^{-1} \bmod (p, 2)) X^i \bmod X^{d/2} - 1 \rangle X^i\) \
6. \(a' \leftarrow 0\) \
7. **for** \(0 \le i < d/2\) **do** \
8. &emsp;\(a' \leftarrow a' + X^i \cdot (v[i] == \mathtt{Hamming}(u))\) &emsp; \(\triangleright\) \(\mathit{Hamming}(u) = \lVert u \rVert^2\) \
**return** \(a' \cdot (\mathtt{Hamming}(u) > 0)\)

### 4.4 KEM Construction

The KEM is obtained from the underlying PKE by a Fujisaki–Okamoto-style transform. Key generation (Algorithm 7) wraps PKE.KeyGen with a fallback key \(K'\) used during implicit rejection and caches the public-key hash \(\mathbf{H}_{\mathrm{pk}}\) for later reuse. Encapsulation (Algorithm 8) commits to a uniform message, derives the encryption seed and the pre-key from a hash of the message and the public key, and re-encrypts deterministically. Decapsulation (Algorithm 9) recomputes the ciphertext from the decoded message and accepts only if the re-encryption matches; otherwise it returns an unforgeable but unrelated key derived from \(K'\).

<!-- PDF page 12 -->

**Algorithm 7** | KeyGen

**Output:** The public key \(\mathbf{pk}\) and the private key \(\mathbf{sk}\)

1. \((\mathbf{pk}, \mathbf{sk}') \leftarrow \mathtt{PKE.KeyGen}\) \
2. \(K' \xleftarrow{\$} \mathcal{U}(\{0, 1\}^{\lambda})\) \
3. \(\mathbf{H}_{\mathsf{pk}} \leftarrow \mathsf{Hash}_{\mathsf{pk}}(\mathbf{pk})\) \
4. \(\mathbf{sk} \leftarrow (K', \mathbf{sk}', \mathbf{pk}, \mathbf{H}_{\mathsf{pk}})\) \
5. **return** \((\mathbf{pk}, \mathbf{sk})\)

**Algorithm 8** | Encapsulate

**Input:** The public key \(\mathbf{pk}\) \
**Output:** The ciphertext \(c\) and the shared key \(K\)

1. \(\mathsf{msg} \xleftarrow{\$} \mathcal{U}(\{0, 1\}^{\lambda})\) \
2. \((\overline{K}, \rho) \leftarrow \mathsf{Hash}_{\mathsf{msg}}(\mathsf{msg}, \mathsf{Hash}_{\mathsf{pk}}(\mathbf{pk}))\) \
3. \(c \leftarrow \mathtt{Encrypt}(\mathbf{pk}, \rho, \mathsf{msg})\) \
4. \(K \leftarrow \mathsf{Hash}_K(\overline{K}, c)\) \
5. **return** \((c, K)\)

**Algorithm 9** | Decapsulate

**Input:** The ciphertext \(c\) and the private key \(\mathbf{sk}\) \
**Output:** The shared key \(K\)

1. Parse \(\mathbf{sk}\) as \((K', \mathbf{sk}', \mathbf{pk}, \mathbf{H}_{\mathsf{pk}})\) \
2. \(\mathsf{msg} \leftarrow \mathtt{Decrypt}(c, \mathbf{sk}')\) \
3. \((\overline{K}, \rho) \leftarrow \mathsf{Hash}_{\mathsf{msg}}(\mathsf{msg}, \mathbf{H}_{\mathsf{pk}})\) \
4. **if** \(c = \mathtt{Encrypt}(\mathbf{pk}, \rho, \mathsf{msg})\) **then** \
5. &emsp;\(K \leftarrow \mathsf{Hash}_K(\overline{K}, c)\) \
6. **else** \
7. &emsp;\(K \leftarrow \mathsf{Hash}_K(K', c)\) \
8. **return** \(K\)

*Remark 4.1.* There are several random oracles used in YuanYang.KEM, including \(F\) in Encrypt, \(\mathsf{Hash}_{\mathsf{pk}}\) in KeyGen, \(\mathsf{Hash}_{\mathsf{msg}}\) and \(\mathsf{Hash}_K\) in Encapsulate. We use different prefixes to separate RO domains.

## 5 Security Statements and Analyses

This section states the hardness assumptions used by YuanYang.KEM, proves the IND-CPA security of the underlying PKE, recalls the Fujisaki–Okamoto (FO) transformation, and provides the concrete security and decryption-failure estimates for the proposed parameter sets.

### 5.1 Hardness Assumptions

All assumptions are stated over the ring \(\mathcal{R} = \mathbb{Z}[X]/(X^d + 1)\) and its quotient \(\mathcal{R}_q = \mathcal{R}/q\mathcal{R}\) used in Section 4. The key-generation distribution samples \(f, g \leftarrow D_{\mathcal{R},\sigma_f}\) and conditions on the invertibility tests required by Algorithm 2; in particular, \(f\) is invertible in \(\mathcal{R}_q\) and in \(\mathcal{R}_2\). The encryption distributions sample \(s \leftarrow D_{\mathcal{R},\sigma_s}\) and \(e \leftarrow D_{\mathcal{R},\sigma_e}\) as in Algorithm 3.

<!-- PDF page 13 -->

**Definition 5.1 (Decisional NTRU assumption).** Let \(f, g \leftarrow D_{\mathcal{R},\sigma_f}\) be sampled as in Algorithm 2, and let

\[
h = f^{-1} g \bmod q \in \mathcal{R}_q .
\]

Let \(u \leftarrow \mathcal{U}(\mathcal{R}_q)\) be uniform and independent. The decisional NTRU assumption states that the NTRU public-key distribution \(h = f^{-1} g \bmod q\) is computationally indistinguishable from the uniform distribution over \(\mathcal{R}_q\). For an adversary \(\mathcal{B}\), its distinguishing advantage is

\[
\mathsf{Adv}^{\mathrm{NTRU}}_{\mathcal{R},q,\sigma_f}(\mathcal{B}) = \left\lvert \Pr\left[\mathcal{B}(f^{-1} g \bmod q) = 1\right] - \Pr\left[\mathcal{B}(u) = 1\right] \right\rvert .
\]

**Definition 5.2 (Decisional Ring-LWE assumption).** Let \(a \leftarrow \mathcal{U}(\mathcal{R}_q)\), \(s \leftarrow D_{\mathcal{R},\sigma_s}\), \(e \leftarrow D_{\mathcal{R},\sigma_e}\), and \(u \leftarrow \mathcal{U}(\mathcal{R}_q)\) be independent. The decisional Ring-LWE assumption states that the two distributions

\[
(a, as + e) \qquad \text{and} \qquad (a, u)
\]

are computationally indistinguishable. For an adversary \(\mathcal{C}\), its distinguishing advantage is

\[
\mathsf{Adv}^{\mathrm{RLWE}}_{\mathcal{R},q,\sigma_s,\sigma_e}(\mathcal{C}) = \left\lvert \Pr\left[\mathcal{C}(a, as + e) = 1\right] - \Pr\left[\mathcal{C}(a, u) = 1\right] \right\rvert .
\]

### 5.2 PKE Security

Let \(\Pi_{\mathsf{PKE}} = (\)PKE.KeyGen, Encrypt, Decrypt\()\) denote the public-key encryption scheme specified in Algorithms 2, 3, and 4. The function \(F : \{0, 1\}^{\lambda} \to \{0, 1\}^{\lambda}\) used in Algorithm 3 is modeled as a random oracle. We first spell out the form of a challenge encryption. On input a public key \(\mathtt{pk} = h\) and a message \(\mathsf{msg} \in \{0, 1\}^{\lambda}\), Algorithm 3 samples

\[
\mathsf{msg}' \leftarrow \mathcal{U}(\{0, 1\}^{\lambda}), \qquad m = (\mathsf{msg}', 0, \ldots, 0) \in \mathbb{Z}_2[X]/(X^{d/2} + 1),
\]

samples \(s \leftarrow D_{\mathcal{R},\sigma_s}\) and \(e \leftarrow D_{\mathcal{R},\sigma_e}\), computes

\[
\bar{c} = (hs + e + mp^{-1}) \bmod q, \qquad c = \mathtt{Compress}(\bar{c}),
\]

and outputs

\[
(c, F(\mathsf{msg}') \oplus \mathsf{msg}).
\]

Thus the NTRU component encrypts the fresh random string \(\mathsf{msg}'\), while the external message is hidden by the random-oracle value \(F(\mathsf{msg}')\).

**Theorem 5.3 (IND-CPA security of YuanYang.PKE in the ROM).** For every IND-CPA adversary \(\mathcal{A}\) against \(\Pi_{\mathsf{PKE}}\) that makes at most \(q_F\) classical queries to \(F\), there exist adversaries \(\mathcal{B}\) and \(\mathcal{C}\), running in essentially the same time as \(\mathcal{A}\), such that

\[
\mathsf{Adv}^{\mathsf{IND\text{-}CPA}}_{\Pi_{\mathsf{PKE}}}(\mathcal{A}) \le \mathsf{Adv}^{\mathrm{NTRU}}_{\mathcal{R},q,\sigma_f}(\mathcal{B}) + \mathsf{Adv}^{\mathrm{RLWE}}_{\mathcal{R},q,\sigma_s,\sigma_e}(\mathcal{C}) + q_F 2^{-\lambda} .
\]

Consequently, if the NTRU and Ring-LWE assumptions in Section 5.1 hold and \(\lambda\) is the message length used in Algorithm 3, then YuanYang.PKE is IND-CPA secure in the random-oracle model.

*Proof.* Let \(W_i\) be the event that \(\mathcal{A}\) wins in Game \(i\).

*Game 0.* Game 0 is the standard IND-CPA experiment for \(\Pi_{\mathsf{PKE}}\). The challenger generates \((\mathtt{pk}, \mathtt{sk})\) by Algorithm 2, gives \(\mathtt{pk} = h\) to \(\mathcal{A}\), receives two messages \(\mathsf{msg}_0, \mathsf{msg}_1 \in \{0, 1\}^{\lambda}\), samples \(b \leftarrow \{0, 1\}\), and computes the challenge ciphertext by Algorithm 3. Equivalently, the challenge ciphertext is

\[
(c^*, u^*) = \left(\mathtt{Compress}\left((hs + e + mp^{-1}) \bmod q\right), F(\mathsf{msg}') \oplus \mathsf{msg}_b\right),
\]

where

\[
\mathsf{msg}' \leftarrow \mathcal{U}(\{0, 1\}^{\lambda}), \qquad m = (\mathsf{msg}', 0, \ldots, 0), \qquad s \leftarrow D_{\mathcal{R},\sigma_s}, \qquad e \leftarrow D_{\mathcal{R},\sigma_e} .
\]

By definition,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}CPA}}_{\Pi_{\mathsf{PKE}}}(\mathcal{A}) = \left\lvert \Pr[W_0] - \frac{1}{2} \right\rvert .
\]

<!-- PDF page 14 -->

*Game 1.* Game 1 is identical to Game 0 except that the public key is sampled as

\[
h \leftarrow \mathcal{U}(\mathcal{R}_q)
\]

instead of \(h = f^{-1} g \bmod q\). This is exactly the decisional NTRU replacement from the assumption above. Hence there exists an adversary \(\mathcal{B}\) such that

\[
\lvert \Pr[W_0] - \Pr[W_1] \rvert \le \mathsf{Adv}^{\mathrm{NTRU}}_{\mathcal{R},q,\sigma_f}(\mathcal{B}).
\]

*Game 2.* Game 2 is identical to Game 1 except that the Ring-LWE mask \(hs + e\) in the challenge ciphertext is replaced by an independently uniform element of \(\mathcal{R}_q\). Thus the challenge ciphertext is now computed as

\[
(c^*, u^*) = \left(\mathtt{Compress}\left((z + mp^{-1}) \bmod q\right), F(\mathsf{msg}') \oplus \mathsf{msg}_b\right), \qquad z \leftarrow \mathcal{U}(\mathcal{R}_q).
\]

This is the decisional Ring-LWE replacement from the assumption above: in Game 1 the pair \((h, hs + e)\) is distributed as \((a, as + e)\), while in Game 2 it is distributed as \((a, z)\) with \(a, z \leftarrow \mathcal{U}(\mathcal{R}_q)\). Therefore there exists an adversary \(\mathcal{C}\) such that

\[
\lvert \Pr[W_1] - \Pr[W_2] \rvert \le \mathsf{Adv}^{\mathrm{RLWE}}_{\mathcal{R},q,\sigma_s,\sigma_e}(\mathcal{C}).
\]

*Game 3.* Game 3 is identical to Game 2 except that the second component of the challenge ciphertext is sampled uniformly and independently:

\[
(c^*, u^*) = \left(\mathtt{Compress}\left((z + mp^{-1}) \bmod q\right), u^*\right), \qquad z \leftarrow \mathcal{U}(\mathcal{R}_q), \qquad u^* \leftarrow \mathcal{U}(\{0, 1\}^{\lambda}).
\]

In Game 3, the value \(z + mp^{-1}\) is uniform over \(\mathcal{R}_q\) for every fixed \(m\), because \(z\) is uniform over \(\mathcal{R}_q\). Hence \(c^* = \mathtt{Compress}((z + mp^{-1}) \bmod q)\) is independent of \(\mathsf{msg}'\) and of the challenge bit \(b\). The second component \(u^*\) is also uniform and independent of \(b\). Therefore the whole challenge ciphertext is independent of \(b\), and

\[
\Pr[W_3] = \frac{1}{2}.
\]

It remains to bound the transition from Game 2 to Game 3. Let \(\mathsf{Query}\) be the event that \(\mathcal{A}\) queries the random oracle \(F\) at the point \(\mathsf{msg}'\) used in the challenge ciphertext. The two games are identical until \(\mathsf{Query}\) occurs: if \(\mathcal{A}\) never queries \(F\) at \(\mathsf{msg}'\), then the value \(F(\mathsf{msg}')\) used in \(F(\mathsf{msg}') \oplus \mathsf{msg}_b\) is a fresh uniform \(\lambda\)-bit string hidden from \(\mathcal{A}\), and therefore the second component of the challenge ciphertext is distributed exactly as a uniform element of \(\{0, 1\}^{\lambda}\). Thus

\[
\lvert \Pr[W_2] - \Pr[W_3] \rvert \le \Pr[\mathsf{Query}].
\]

Moreover, in Game 2 the first component \(c^*\) is independent of \(\mathsf{msg}'\), as argued above. Therefore each classical query to \(F\) hits the hidden value \(\mathsf{msg}' \leftarrow \mathcal{U}(\{0, 1\}^{\lambda})\) with probability at most \(2^{-\lambda}\), even conditioned on the adversary's current view. Since \(\mathcal{A}\) makes at most \(q_F\) queries to \(F\), the union bound gives

\[
\Pr[\mathsf{Query}] \le q_F 2^{-\lambda}.
\]

Combining the game hops, we obtain

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{IND\text{-}CPA}}_{\Pi_{\mathsf{PKE}}}(\mathcal{A}) &= \left\lvert \Pr[W_0] - \frac{1}{2} \right\rvert \\
&\le \lvert \Pr[W_0] - \Pr[W_1] \rvert + \lvert \Pr[W_1] - \Pr[W_2] \rvert + \lvert \Pr[W_2] - \Pr[W_3] \rvert \\
&\le \mathsf{Adv}^{\mathrm{NTRU}}_{\mathcal{R},q,\sigma_f}(\mathcal{B}) + \mathsf{Adv}^{\mathrm{RLWE}}_{\mathcal{R},q,\sigma_s,\sigma_e}(\mathcal{C}) + q_F 2^{-\lambda}.
\end{aligned}
\]

This proves the theorem.

<!-- PDF page 15 -->

### 5.3 KEM Security

The transformation from YuanYang.PKE to YuanYang.KEM follows the FO transformation with implicit rejection and public-key prefix hashing [HHK17, JZC<sup>+</sup>18, DHK<sup>+</sup>21].

**Theorem 5.4 (FO transform with implicit rejection, ROM form).** Let \(\Pi_{\mathsf{PKE}}\) be an IND-CPA-secure public-key encryption scheme with message space \(\mathcal{M}\) and decryption error at most \(\delta\). Let \(\Pi_{\mathsf{KEM}}\) be the KEM obtained from \(\Pi_{\mathsf{PKE}}\) by the FO transform with implicit rejection and public-key prefix hashing, as in Algorithms 7, 8, and 9. Let \(\lambda\) be the bit-length of \(K'\) sampled in Algorithm 7. Then, for every classical IND-CCA adversary \(\mathcal{A}\) making at most \(q_F\) random-oracle queries to the FO random oracles and at most \(q_D\) decapsulation queries, there exists an IND-CPA adversary \(\mathcal{B}\) against \(\Pi_{\mathsf{PKE}}\), with essentially the same running time, such that

\[
\mathsf{Adv}^{\mathsf{IND\text{-}CCA}}_{\Pi_{\mathsf{KEM}}}(\mathcal{A}) \le 2\mathsf{Adv}^{\mathsf{IND\text{-}CPA}}_{\Pi_{\mathsf{PKE}}}(\mathcal{B}) + \frac{2(q_F + 1)}{\lvert \mathcal{M} \rvert} + \frac{q_F}{2^{\lambda}} + (q_F + q_D)\delta.
\]

In particular, if \(\Pi_{\mathsf{PKE}}\) is IND-CPA secure, \(\delta\) is negligible, \(\lvert \mathcal{M} \rvert\) is superpolynomial in the security parameter, and \(2^{-\lambda}\) is negligible, then \(\Pi_{\mathsf{KEM}}\) is IND-CCA secure in the classical random-oracle model.

**Theorem 5.5 (FO transform with implicit rejection, QROM form).** Let \(\Pi_{\mathsf{PKE}}\) be an IND-CPA-secure public-key encryption scheme with message space \(\mathcal{M}\) and decryption error at most \(\delta\). Let \(\Pi_{\mathsf{KEM}}\) be the KEM obtained from \(\Pi_{\mathsf{PKE}}\) by the FO transform with implicit rejection and public-key prefix hashing, as in Algorithms 7, 8, and 9. Let \(\lambda\) be the bit-length of \(K'\) sampled in Algorithm 7. Then, for every quantum IND-CCA adversary \(\mathcal{A}\) making at most \(q_F\) quantum random-oracle queries to the FO random oracles and at most \(q_D\) decapsulation queries, there exists a quantum IND-CPA adversary \(\mathcal{B}\) against \(\Pi_{\mathsf{PKE}}\), with essentially the same running time, such that, for \(q := q_F + q_D + 1\),

\[
\mathsf{Adv}^{\mathsf{IND\text{-}CCA}}_{\Pi_{\mathsf{KEM}}}(\mathcal{A}) \le 2\sqrt{q\mathsf{Adv}^{\mathsf{IND\text{-}CPA}}_{\Pi_{\mathsf{PKE}}}(\mathcal{B})} + \frac{4q}{\sqrt{\lvert \mathcal{M} \rvert}} + \frac{4(q_F + 1)}{2^{\lambda/2}} + 16q^2\delta + \frac{1}{\lvert \mathcal{M} \rvert}.
\]

In particular, if \(\Pi_{\mathsf{PKE}}\) is IND-CPA secure, \(\delta\) is negligible, \(\lvert \mathcal{M} \rvert\) is superpolynomial in the security parameter, and \(2^{-\lambda}\) is negligible, then \(\Pi_{\mathsf{KEM}}\) is IND-CCA secure in the quantum random-oracle model.

Together with Theorem 5.3, these bounds give the asymptotic IND-CCA security of YuanYang.KEM from the NTRU and Ring-LWE assumptions, the FO transform with implicit rejection, and the decryption-error bound used in the FO theorem. The concrete parameter choices below are therefore driven by direct cryptanalytic estimates and decryption-failure estimates; the FO reduction is used as a qualitative security justification rather than as a tight concrete-security estimator.

### 5.4 Concrete Security

The reduction above provides qualitative assurance that breaking YuanYang.KEM is at least as hard as solving NTRU and RLWE, and hence rests on well-studied lattice assumptions. As is now standard practice for lattice-based signatures and KEMs – including the NIST standards ML-DSA, ML-KEM, and FN-DSA – we do *not* use the reduction itself to drive the choice of parameters. Provable bounds in this regime tend to be loose, and tracking them strictly would force unnecessarily large parameters. Instead, we follow the now-standard methodology of selecting parameters so that the cost of the best known cryptanalytic attacks comfortably exceeds the targeted security level. The remainder of this section is therefore devoted to estimating that cost: we describe the model used for lattice reduction, then analyze the two attack avenues – NTRU attack and RLWE attack – that determine our parameter choices.

#### 5.4.1 Model for lattice reduction.

Throughout, we adopt the *Geometric Series Assumption* (GSA), which states that the Gram–Schmidt norms of a reduced basis decay geometrically. Concretely, for the self-dual BKZ (DBKZ) reduction algorithm of Micciancio and Walter [MW17], the output basis \((\mathbf{b}_1, \ldots, \mathbf{b}_N)\) produced with block size \(\beta\) on a lattice \(\mathcal{L}\) of rank \(N\) satisfies

\[
\lVert \mathbf{b}_i^* \rVert = \delta_\beta^{N+1-2i} \det(\mathcal{L})^{1/N}, \qquad \text{where } \delta_\beta = \left( \frac{(\pi\beta)^{1/\beta} \cdot \beta}{2\pi e} \right)^{1/(2(\beta-1))},
\]

and \(\mathbf{b}_i^*\) denotes the \(i\)-th Gram–Schmidt vector of the basis.

<!-- PDF page 16 -->

#### 5.4.2 NTRU attack.

The NTRU attack consists in retrieving the secret key \((f, g) \in \mathcal{R}^2\) from the public data \(q\) and \(h\) alone. To the best of our knowledge, the strongest attacks proceed via lattice reduction. They build the algebraic lattice over \(\mathcal{R}\) spanned by \((q, 0)\) and \((h, 1)\) – the public NTRU basis – and search for the lattice vector \(\mathbf{s} = (\mathbf{g}, \mathbf{f})\) (or any functionally equivalent vector such as \((\mu g, \mu f)\) for a unit \(\mu\) of the number field) of norm \(\lVert \mathbf{s} \rVert = \sqrt{2d}\,\sigma\).

To avoid enumerating the full sphere of radius \(\sqrt{2d}\,\sigma\) – which, by the Gaussian heuristic, contains roughly \((2d\sigma^2/q)^d\) vectors – we rely on the so-called *projection trick*. Concretely, fix a block size \(\beta\) and run DBKZ on the public basis, yielding \([\mathbf{b}_1, \ldots, \mathbf{b}_{2d}]\). If the *projection* of the secret key onto \(\mathcal{P}\), the orthogonal complement of \(\mathrm{Span}(\mathbf{b}_1, \ldots, \mathbf{b}_{2d-\beta})\), can be recovered, then the full secret key is obtained in polynomial time via Babai's nearest-plane algorithm. It therefore suffices to find the projected secret key among the shortest vectors of the lattice generated by the last \(\beta\) basis vectors projected onto \(\mathcal{P}\). Sieving on this projected lattice classically recovers all vectors of norm at most \(\sqrt{4/3}\,\ell\), where \(\ell\) is the norm of the first Gram–Schmidt vector in the projected block, namely \(\mathbf{b}^*_{2d-\beta+1}\). Under the GSA,

\[
\ell = \sqrt{q}\,\delta_\beta^{-2d+2\beta-1}.
\]

Modeling \(\mathbf{s}\) as a random vector of norm \(\sqrt{2d}\,\sigma\) and using the GSA to bound the Gram–Schmidt norms of \(\mathbf{b}^*_1, \ldots, \mathbf{b}^*_{2d-\beta}\), the projection of \(\mathbf{s}\) onto \(\mathcal{P}\) has norm roughly

\[
\sqrt{\frac{\beta}{2d}}\,\lVert \mathbf{s} \rVert = \beta^{1/2}\sigma.
\]

The projection is therefore recovered by sieving as soon as \(\beta^{1/2}\sigma \le \sqrt{4/3}\,\ell\), i.e. when

\[
\sigma^2 \le \frac{4q}{3\beta}\,\delta_\beta^{-4d+4\beta-2}. \tag{1}
\]

#### 5.4.3 RLWE attack.

We evaluate the Ring-LWE after coefficient embedding as an asymmetric LWE instance

\[
(\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{d \times d} \times \mathbb{Z}_q^{d}, \qquad \mathbf{s} \leftarrow D_{\mathbb{Z}^d,\sigma_s}, \quad \mathbf{e} \leftarrow D_{\mathbb{Z}^d,\sigma_e},
\]

where the secret and error widths \(\sigma_s\) and \(\sigma_e\) are not necessarily equal. The main known lattice attacks against this instance are primal and dual attacks.

*Primal attack.* The primal attack embeds the RLWE relation into a unique-SVP instance. Equivalently, the attacker looks for the short vector determined by \((\mathbf{s}, \mathbf{e})\). For this asymmetric setting, the useful refinement is to rescale the secret coordinates by \(c = \frac{\sigma_e}{\sigma_s}\), so that the embedded target is balanced as \((c\mathbf{s}, \mathbf{e}, \sigma_e)\) and has expected norm about \(\sigma_e \sqrt{2d + 1}\). The primal estimate is obtained by optimizing the BKZ block size for this rescaled embedded lattice and applying the same Core-SVP cost model as for the NTRU attack.

*Dual attack.* The dual attack searches for short relations that turn the public RLWE sample into a distinguishing problem. One splits the coefficient vector of the secret as \(\mathbf{s} = (\mathbf{s}_0, \mathbf{s}_1)\) and searches for several short relations \(\mathbf{v}_i\) whose action on the \(\mathbf{s}_0\)-part is a short vector \(\mathbf{w}_i\) modulo \(q\). For each such relation, the sample satisfies a congruence of the form

\[
\langle \mathbf{v}_i, \mathbf{b} \rangle \equiv \langle \mathbf{u}_i, \mathbf{s}_1 \rangle + \langle \mathbf{w}_i, \mathbf{s}_0 \rangle + \langle \mathbf{v}_i, \mathbf{e} \rangle \pmod{q},
\]

where \(\mathbf{u}_i\) is public and determined by the same relation. The attacker enumerates the smaller part \(\mathbf{s}_1\) and subtracts the corresponding public term. For the correct guess, the residual is no longer uniform modulo \(q\) but is concentrated with width roughly \(\sqrt{\sigma_s^2 \lVert \mathbf{w}_i \rVert^2 + \sigma_e^2 \lVert \mathbf{v}_i \rVert^2}\). The estimated cost is the minimum, over the split size and BKZ block size, of the lattice-reduction cost for producing enough such relations plus the enumeration-and-testing cost for \(\mathbf{s}_1\). In the parameter selection, the reported RLWE security level is the minimum of the best primal and dual estimates under this asymmetric model.

<!-- PDF page 17 -->

#### 5.4.4 Concrete security estimates.

We assess the concrete security of YuanYang.KEM by following the standard cryptanalytic methodology: estimating the costs of the best known NTRU and RLWE attacks.

These cost estimates are converted into concrete bit-security values via the methodology of NewHope [ADPS16], often called the “core-SVP methodology”. In this model [BDGL16, Laa16], the bit complexity of lattice sieving – asymptotically the best SVP oracle – in dimension \(\beta\) is set to \(\lfloor 0.292\beta\rfloor\) in the classical setting and \(\lfloor 0.265\beta\rfloor\) in the quantum setting.

**Table 3:** Concrete security estimates for YuanYang.KEM (C is classical security, Q is quantum security.)

|  | YuanYang.KEM−512 | YuanYang.KEM−1024 | YuanYang.KEM−2048 |
| --- | --- | --- | --- |
| Key recovery (C/Q) | 129/117 | 267/243 | 546/496 |
| Message recovery (C/Q) | 128/116 | 256/232 | 520/472 |

#### 5.4.5 Other attacks.

For completeness, we review other attacks that have been considered against NTRU-style or LWE-style schemes. None of them improves on the estimates reported in Table 3 for the proposed parameter sets.

*Hybrid attack.* The hybrid attack combines lattice reduction with a meet-in-the-middle search and was introduced as an improved attack against early NTRU [HG07], with later refinements in [BGPW16, Ngu21, SC19]. It is effective only against NTRU or LWE instances with very sparse secret or error vectors. The secrets and errors in YuanYang.KEM carry enough entropy, with coefficient standard deviations at least 1, to neutralize this approach.

*Dual attack.* For NTRU key recovery, the classical dual attack is not the leading attack and does not improve on the projection-based primal analysis above. For the Ring-LWE message-recovery instance, dual attacks are already included in the estimator comparison leading to Table 3, and they do not lower the reported concrete security levels.

*Overstretched NTRU attacks.* The subfield and overstretched-modulus attacks of [ABD16, KF17] apply only when \(q\) is far larger than \(d\). The moduli used in YuanYang.KEM are well below this regime, so these attacks do not apply to the proposed parameters.

*Algebraic attacks.* YuanYang.KEM uses a power-of-two cyclotomic ring, which gives the system a rich algebraic structure. Known algebraic-lattice speed-ups, such as those in [KEF20], improve lattice reduction by at most polynomial factors and do not affect the Core-SVP security levels reported above.

### 5.5 Decryption Failure Analysis

The ACWC transformation [DHK<sup>+</sup>23] makes the decryption-failure probability independent of the external message encrypted by the KEM. For an honest ciphertext, after decompression we write

\[
\mathtt{Decompress}(c) = hs + e + e_{\mathsf{cmp}} + p^{-1}m,
\]

where \(e_{\mathsf{cmp}}\) denotes the rounded error. The intermediate polynomial \(\bar{c}'\) in decryption has the form

\[
\bar{c}' = p\big(gs + f(e + e_{\mathsf{cmp}})\big) + fm + qa
\]

for an overflow polynomial \(a\). The overflow-correction step is designed to handle the case where \(a \in \{0\} \cup \{\pm X^{i} : 0 \le i < d\}\). We model the coefficients of

\[
p\big(gs + f(e + e_{\mathsf{cmp}})\big) + fm
\]

<!-- PDF page 18 -->

as independent centered Gaussian variables of standard deviation

\[
\sigma_{\mathsf{dec}} = \sigma_f \sqrt{d} \cdot \sqrt{2\sigma_s^2 + 2\sigma_e^2 + 2\sigma_{\mathsf{cmp}}^2 + \left(\frac{1}{4}\right)^2}
\]

where \(\sigma_{\mathsf{cmp}} = \sqrt{(k^2-1)/12}\) denotes the standard deviation of \(e_{\mathsf{cmp}}\) and 1/4 is the standard-deviation contribution of the centered binary message component. Let

\[
\tau = \frac{q-1}{2\sigma_{\mathsf{dec}}}
\]

and let \(P_{\mathsf{est}}\) denote the probability that at least two coefficients exceed the centered modulus boundary. We use the conservative estimate

\[
\log_2 P_{\mathsf{est}} = 2\log_2\left(2\operatorname{erfc}\left(\frac{\tau}{\sqrt{2}}\right)\right) + 2\log_2 d.
\]

The extra factor 2 inside the logarithm is a safety margin on the one-coordinate Gaussian tail. This estimates the dominant event that the overflow lies outside the one-error-correctable set.

**On the independence hypothesis.** Recent reports have suggested strong deviations from the model of independent identically distributed coordinates, with significant amplification of outlier probabilities and therefore larger decryption-failure rates. We sampled \(2^{38}\) ternary ring elements in \(\mathbb{Z}[X]/(X^{512}+1)\) and computed the statistics of the second largest coordinate of \(ab\) by absolute value. The element \(a\) is fixed, with 363 non-zero values. We found 6 cases beyond 90, 211 samples beyond 85, and 6832 samples beyond 80; under the independence hypothesis, the predicted averages are respectively 4, 173, and 5888 samples. We observe outliers do not deviate much from the independence hypothesis. Furthermore, decryption uses the sum of two independent products of similar size, so we expect even less correlation.

### 5.6 Joint Security

The defining feature of YuanYang is that the KEM and the signature scheme are deployed with one NTRU public key and one shared NTRU secret core. This section records the resulting joint-security guarantee. The goal is not to repeat the standalone proofs: the IND-CCA proof of YuanYang.KEM is given above, and the UF-CMA proof of YuanYang.DSA is given in the companion signature specification. Instead, we make explicit why opening both interfaces under the same key does not create an additional attack surface beyond the losses already accounted for in the two standalone analyses.

For a concrete YuanYang parameter set, a joint key pair is generated once. The public key is the NTRU element

\[
\mathsf{pk} = h = g/f \bmod q \in \mathscr{R}_q.
\]

The shared secret core contains the short NTRU material used by both algorithms. On the signature side this material is completed into the NTRU trapdoor basis and accompanied by the sampler precomputation needed by YuanYang.DSA; on the KEM side it is accompanied by the inverse modulo the masking ideal and the FO implicit-rejection state needed by YuanYang.KEM. These auxiliary values are component-specific caches or rejection states. They do not constitute a second independently generated NTRU key.

*Joint KEM security.* The joint IND-CCA experiment is the usual KEM IND-CCA experiment, with an additional signing oracle for YuanYang.DSA under the same public key \(h\). More precisely, after joint key generation, the challenger gives \(h\) to the adversary, answers signing queries \(M \mapsto \mathsf{Sign}(\mathsf{sk}_{\mathsf{DSA}}, M)\), and answers decapsulation queries \(C \mapsto \mathsf{Decaps}(\mathsf{sk}_{\mathsf{KEM}}, C)\). The challenge is the usual KEM challenge: the challenger computes an honest encapsulation \((C^{\star}, K_0)\), samples an independent key \(K_1\) from the key space, gives \((C^{\star}, K_b)\) for a hidden bit \(b\), and refuses the decapsulation query \(C^{\star}\). The adversary wins if it outputs \(b' = b\). We write

\[
\mathsf{Adv}^{\text{J-IND-CCA}}_{\text{YY.KEM}}(\mathcal{A}) = \left\lvert \Pr[b' = b] - \frac{1}{2} \right\rvert .
\]

This is the security notion relevant when an attacker can see signatures and mount chosen-ciphertext attacks at the same time.

<!-- PDF page 19 -->

*Joint signature security.* The joint UF-CMA experiment is the ordinary UF-CMA experiment for YuanYang.DSA, except that the adversary is additionally given access to the KEM decapsulation oracle under the same public key \(h\). The challenger answers signing queries and decapsulation queries, and the adversary wins if it outputs a pair \((M^{\star}, \sigma^{\star})\) such that \(M^{\star}\) was not previously submitted to the signing oracle and

\[
\mathsf{Verif}(h, M^{\star}, \sigma^{\star}) = 1.
\]

We denote this winning probability by

\[
\mathsf{Adv}^{\text{J-UF-CMA}}_{\text{YY.DSA}}(\mathcal{A}) = \Pr[\mathcal{A} \text{ wins the joint UF-CMA experiment}].
\]

YuanYang is jointly secure if both advantages are negligible for every efficient adversary.

**Theorem 5.6 (Joint security of YuanYang).** Assume that all hash and XOF calls are domain-separated as specified in Section 4, and that the decapsulation implementation reveals only the final shared key and no intermediate decoding, correction, or failure information. Then, for every efficient joint adversary \(\mathcal{A}\), there exist adversaries \(\mathcal{B}_{\mathsf{KEM}}\) against the standalone IND-CCA security of YuanYang.KEM and \(\mathcal{B}_{\mathsf{DSA}}\) against the standalone UF-CMA security of YuanYang.DSA, with comparable running time and query complexity, such that

\[
\mathsf{Adv}^{\text{J-IND-CCA}}_{\text{YY.KEM}}(\mathcal{A}) \le \mathsf{Adv}^{\text{IND-CCA}}_{\text{YY.KEM}}(\mathcal{B}_{\mathsf{KEM}}) + \varepsilon_{\text{sig-sim}},
\]

and

\[
\mathsf{Adv}^{\text{J-UF-CMA}}_{\text{YY.DSA}}(\mathcal{A}) \le \mathsf{Adv}^{\text{UF-CMA}}_{\text{YY.DSA}}(\mathcal{B}_{\mathsf{DSA}}) + \varepsilon_{\text{fo-sim}}.
\]

Here \(\varepsilon_{\text{sig-sim}}\) is the signing-simulation loss bounded in the proof of YuanYang.DSA: the rejection-budget term, the salt-collision term, and the Rényi losses for replacing real trapdoor sampling by the simulated hash-and-sign distribution. Likewise, \(\varepsilon_{\text{fo-sim}}\) is the decapsulation-simulation loss bounded in the FO analysis of YuanYang.KEM: the random-oracle terms and the contribution of the decryption-error probability. Consequently, combining the standalone bounds gives joint security under the same NTRU, Ring-LWE, and Ring-ISIS assumptions used by the two standalone schemes.

*Proof (Proof overview).* We explain the two reductions at the level needed for a specification document. The full game transitions are the same as in the standalone proofs; the only additional point is that the two oracle interfaces are now available under the same \(h\).

First consider the joint IND-CCA experiment for the KEM. The adversary receives a signing oracle in addition to the usual KEM challenge and decapsulation oracle. By the hash-and-sign simulation used in the proof of YuanYang.DSA, real signatures can be replaced by simulated signatures whose distribution is indistinguishable from the real one up to the loss \(\varepsilon_{\text{sig-sim}}\). This replacement is possible without knowing the signing trapdoor, because the random-oracle output in the DSA domain is programmed together with a short preimage distributed as in the signature proof. Domain separation is the reason this programming does not alter the random oracles used by the KEM transform. After this replacement, the signing oracle is independent of the KEM challenge except through the public key \(h\), and the remaining experiment is precisely the standalone IND-CCA experiment for YuanYang.KEM. Any adversary distinguishing the challenge key can therefore be converted into \(\mathcal{B}_{\mathsf{KEM}}\), plus the signing-simulation loss.

Now consider the joint UF-CMA experiment for the signature. The extra oracle is KEM decapsulation. In the FO transform with implicit rejection, invalid ciphertexts are answered by a key derived from the fallback secret and the ciphertext, while valid ciphertexts are tied to the unique message recovered by deterministic re-encryption. The standalone KEM proof already shows how to simulate this interface up to the loss governed by random-oracle queries and the decryption-error probability. Since the KEM hash domains are disjoint from the DSA hash-to-target domain, this simulation does not interfere with the programming steps in the signature proof. After replacing the decapsulation oracle by its FO simulation, the adversary sees exactly the same signing interface as in the standalone UF-CMA experiment. A successful fresh forgery therefore yields the same Ring-ISIS solution as in the proof of YuanYang.DSA, except for the FO-simulation loss \(\varepsilon_{\text{fo-sim}}\).

The theorem follows by combining these two hybrid arguments. The shared NTRU public key \(h\) is already the public input in both standalone analyses, so sharing it does not by itself add a new secret-dependent transcript. The component-specific auxiliary states are also harmless: the signing sampler cache only affects how signatures are produced, and the KEM fallback state only affects implicit rejection. Both effects are already covered by the corresponding standalone simulations. What must be enforced

<!-- PDF page 20 -->

at implementation level is that the decapsulation routine returns only the final key and that the logical random-oracle domains remain separated by their fixed public labels.

*Remark 5.7.* In the algorithms above, we write the hash and XOF calls as \(\mathsf{Hash}_{\mathsf{msg}}\), \(\mathsf{Hash}_K\), and \(\mathsf{Hash}_{\mathsf{pk}}\) to keep the description readable. In the standalone security analysis, these calls are modeled as random oracles. For the joint-security statement in this section, we additionally require the random-oracle domains used by YuanYang.KEM to be separated from the hash domain used by the companion YuanYang.DSA. Thus, when YuanYang is deployed in the key-reuse setting, the implementation should realize the KEM hash/XOF calls and the signing hash call by using the same underlying XOF only after prepending fixed public labels identifying their respective roles.

## 6 Performance Evaluation

Integers are encoded with a batch size \(B\) of 4 in the public key and the ciphertext of the 256 bit version. Public-key and ciphertext sizes are computed analytically as \(\lceil B\log_2 q\rceil \cdot d/8/B\) and \(\lceil B\log_2(q/k+2)\rceil \cdot d/(8k)/B + \lambda/8\) bytes, respectively, where the second term in the ciphertext size accounts for the masked string \(u\). Cycle counts and wall-clock times are measured on a single core of an Intel i7-1360P. The code is compiled with GCC 15.2, with Ofast, march=native and suggestions for vectorizations (OpenMP SIMD).

Benchmarks are run by repeating 10, 000 times the API call; the code is run on a performance core. The arithmetic part of the code is competitive. A multiplication modulo \(q\) runs in 7 \(\mu\)s (respectively 14 and 31 for the larger proposals). A ring inversion runs in 45 \(\mu\)s (respectively 189, 198). The inversion modulo 2 is computed using a Newton iteration, and takes the time of roughly 3 full multiplications. The bias and the NTT of \(f\) are not stored in the secret key.

What dominates the running time of encapsulation/decapsulation is therefore hashing and random sampling.

**Table 4:** Performance of the reference implementation of YuanYang.KEM on an Intel i7-1360P.

|  |  | YuanYang.KEM–512 | YuanYang.KEM–1024 | YuanYang.KEM–2048 |
| --- | --- | --- | --- | --- |
| `KeyGen` | kcycles | 439 | 1263 | 1725 |
| `KeyGen` | time (\(\mu\)s) | 116 | 332 | 455 |
| `Encapsulate` | kcycles | 245 | 406 | 770 |
| `Encapsulate` | time (\(\mu\)s) | 65 | 107 | 203 |
| `Decapsulate` | kcycles | 293 | 529 | 1013 |
| `Decapsulate` | time (\(\mu\)s) | 77 | 139 | 267 |
| \(\mathsf{pk}\) size | Bytes | 736 | 1568 | 3328 |
| CT size | Bytes | 656 | 1344 | 2880 |

## 7 Conclusion

This document specifies the NTRU-based KEM scheme – YuanYang.KEM. The most distinctive feature of YuanYang.KEM is the shared-key compatibility with its signature companion YuanYang.DSA.

**Shared-key compatibility with YuanYang.DSA.** YuanYang.KEM uses the same parameters with YuanYang.DSA, and the key pair of YuanYang.DSA can be securely reused by YuanYang.KEM with joint security. This property facilitates the applications in payment cards, secure group communication and constrained environments.

<!-- PDF page 21 -->

As a standalone general-purpose KEM proposal, YuanYang.KEM has the following features in terms of security, efficiency and portability.

**Conservative security.** YuanYang.KEM admits a formal theoretical security proof based on well-studied assumptions. Furthermore, YuanYang.KEM adopts conservative parameters: its three parameter sets achieve the target security level under the Core-SVP model; its dense secret and randomness is beneficial to defeat the small-key attacks; the low decryption failure avoids the risk of failure-based attacks.

**Good overall performance.** YuanYang.KEM has a good overall performance in terms of size and speed. Its size is smaller than the NIST post-quantum KEM standards Kyber and HQC at the same security level. Its key generation, encapsulation and decapsulation run fast. This makes YuanYang.KEM suitable for most applications.

<!-- PDF page 22 -->

## References

[ABD16] M. Albrecht, S. Bai, and L. Ducas. A subfield lattice attack on overstretched NTRU assumptions. In *CRYPTO 2016*, pp. 153–178, 2016. 14

[ADPS16] E. Alkim, L. Ducas, T. Pöppelmann, and P. Schwabe. Post-quantum key exchange - A new hope. In *USENIX Security 2016*, pp. 327–343. USENIX Association, 2016. 14

[BBC<sup>+</sup>20] D. J. Bernstein, B. B. Brumley, M.-S. Chen, C. Chuengsatiansup, T. Lange, A. Marotzke, B.-Y. Peng, N. Tuveri, C. van Vredendaal, and B.-Y. Yang. NTRU Prime. Technical report, National Institute of Standards and Technology, 2020. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions. 3

[BDGL16] A. Becker, L. Ducas, N. Gama, and T. Laarhoven. New directions in nearest neighbor searching with applications to lattice sieving. In *27th SODA*, pp. 10–24. ACM-SIAM, 2016. 14

[BGPW16] J. Buchmann, F. Göpfert, R. Player, and T. Wunderer. On the hardness of LWE with binary error: Revisiting the hybrid lattice-reduction and meet-in-the-middle attack. In *AFRICACRYPT 2016*, pp. 24–43, 2016. 14

[BS20] N. Bindel and J. M. Schanck. Decryption failure is more likely after success. In *PQCrypto 2020*, pp. 206–225. Springer, Cham, 2020. 4

[CDH<sup>+</sup>20] C. Chen, O. Danba, J. Hoffstein, A. Hulsing, J. Rijneveld, J. M. Schanck, P. Schwabe, W. Whyte, Z. Zhang, T. Saito, T. Yamakawa, and K. Xagawa. NTRU. Technical report, National Institute of Standards and Technology, 2020. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions. 1

[DB22] J.-P. D’Anvers and S. Batsleer. Multitarget decryption failure attacks and their application to Saber and Kyber. In *PKC 2022, Part I*, vol. 13177 of *LNCS*, pp. 3–33. Springer, Cham, 2022. 4

[DHK<sup>+</sup>21] J. Duman, K. Hövelmanns, E. Kiltz, V. Lyubashevsky, and G. Seiler. Faster lattice-based kems via a generic fujisaki-okamoto transform using prefix hashing. pp. 2722–2737, 2021. 12

[DHK<sup>+</sup>23] J. Duman, K. Hövelmanns, E. Kiltz, V. Lyubashevsky, G. Seiler, and D. Unruh. A thorough treatment of highly-efficient NTRU instantiations. In *PKC 2023, Part I*, vol. 13940 of *LNCS*, pp. 65–94. Springer, Cham, 2023. 3, 4, 6, 14

[DLP<sup>+</sup>12] J. P. Degabriele, A. Lehmann, K. G. Paterson, N. P. Smart, and M. Strefler. On the joint security of encryption and signature in EMV. In *CT-RSA 2012*, vol. 7178 of *LNCS*, pp. 116–135. Springer, Berlin, Heidelberg, 2012. 1, 2

[DRV20] J.-P. D’Anvers, M. Rossi, and F. Virdia. (One) failure is not an option: Bootstrapping the search for failures in lattice-based encryption schemes. In *EUROCRYPT 2020, Part III*, vol. 12107 of *LNCS*, pp. 3–33. Springer, Cham, 2020. 4

[ETWY22] T. Espitau, M. Tibouchi, A. Wallet, and Y. Yu. Shorter hash-and-sign lattice-based signatures. In *CRYPTO 2022, Part II*, vol. 13508 of *LNCS*, pp. 245–275. Springer, Cham, 2022. 1, 4

[FGPZ25] R. Fiedler, F. Günther, J. Pan, and R. Zeng. XHMQV: Better efficiency and stronger security for signal’s initial handshake based on HMQV. In *CRYPTO 2025, Part VIII*, vol. 16007 of *LNCS*, pp. 109–140. Springer, Cham, 2025. 1, 2

[FKPY22] P.-A. Fouque, P. Kirchner, T. Pornin, and Y. Yu. BAT: Small and fast KEM over NTRU lattices. *IACR TCHES*, 2022(2):240–265, 2022. 2

[GPV08] C. Gentry, C. Peikert, and V. Vaikuntanathan. Trapdoors for hard lattices and new cryptographic constructions. In *40th ACM STOC*, pp. 197–206. ACM Press, 2008. 2

[GZB<sup>+</sup>19] O. Garcia-Morchon, Z. Zhang, S. Bhattacharya, R. Rietman, L. Tolhuizen, J.-L. Torre-Arce, H. Baan, M.-J. O. Saarinen, S. Fluhrer, T. Laarhoven, and R. Player. Round5. Technical report, National Institute of Standards and Technology, 2019. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-2-submissions. 3

[HG07] N. Howgrave-Graham. A hybrid lattice-reduction and meet-in-the-middle attack against ntru. In *CRYPTO 2007*, pp. 150–169, 2007. 14

[HHK17] D. Hofheinz, K. Hövelmanns, and E. Kiltz. A modular analysis of the fujisaki-okamoto transformation. In *Theory of Cryptography*, pp. 341–371, Cham, 2017. Springer International Publishing. 12

[How07] N. Howgrave-Graham. A hybrid lattice-reduction and meet-in-the-middle attack against NTRU. In *CRYPTO 2007*, vol. 4622 of *LNCS*, pp. 150–169. Springer, Berlin, Heidelberg, 2007. 1, 4

[HPS98] J. Hoffstein, J. Pipher, and J. H. Silverman. NTRU: A ring-based public key cryptosystem. In *Algorithmic Number Theory, Third International Symposium, ANTS-III, Portland, Oregon, USA, June 21-25, 1998*, vol. 1423 of *Lecture Notes in Computer Science*, pp. 267–288. Springer, 1998. 2, 3

[JZC<sup>+</sup>18] H. Jiang, Z. Zhang, L. Chen, H. Wang, and Z. Ma. Ind-cca-secure key encapsulation mechanism in the quantum random oracle model, revisited. In *Advances in Cryptology – CRYPTO 2018*, pp. 96–125, Cham, 2018. Springer International Publishing. 12

[KEF20] P. Kirchner, T. Espitau, and P.-A. Fouque. Fast reduction of algebraic lattices over cyclotomic fields. In *CRYPTO 2020*, pp. 155–185, 2020. 14

[KF17] P. Kirchner and P.-A. Fouque. Revisiting lattice attacks on overstretched NTRU parameters. In *EUROCRYPT 2017*, pp. 3–26, 2017. 14

<!-- PDF page 23 -->

[KKNM25] A. Karenin, E. Kirshanova, J. Nowakowski, and A. May. Fast slicer for batch-CVP: Making lattice hybrid attacks practical. In *ASIACRYPT 2025, Part III*, vol. 16247 of *LNCS*, pp. 100–132. Springer, Singapore, 2025. 1, 4

[Laa16] T. Laarhoven. *Search problems in cryptography: from fingerprinting to lattice sieving*. PhD thesis, Mathematics and Computer Science, 2016. Proefschrift. 14

[LDK<sup>+</sup>20] V. Lyubashevsky, L. Ducas, E. Kiltz, T. Lepoint, P. Schwabe, G. Seiler, D. Stehlé, and S. Bai. CRYSTALS-DILITHIUM. Technical report, National Institute of Standards and Technology, 2020. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions. 1

[LFZZ24] Z. Liang, B. Fang, J. Zheng, and Y. Zhao. Compact and efficient kems over ntru lattices. *Computer Standards & Interfaces*, 89:103828, 2024. 3

[LS19] V. Lyubashevsky and G. Seiler. NTTRU: Truly fast NTRU using NTT. *IACR TCHES*, 2019(3):180–201, 2019. 1

[LZL<sup>+</sup>25] Y. Liu, Y. Zhang, X. Lu, Y. Cheng, and Y. Yin. DAWN: Smaller and faster NTRU encryption via double encoding. In *ASIACRYPT 2025, Part III*, vol. 16247 of *LNCS*, pp. 396–427. Springer, Singapore, 2025. 1, 3, 4

[MW17] D. Micciancio and M. Walter. Gaussian sampling over the integers: Efficient, generic, constant-time. In *CRYPTO 2017, Part II*, vol. 10402 of *LNCS*, pp. 455–485. Springer, Cham, 2017. 12

[Ngu21] P. Q. Nguyen. Boosting the Hybrid Attack on NTRU: Torus LSH, Permuted HNF and Boxed Sphere. 2021. 14

[SAB<sup>+</sup>20] P. Schwabe, R. Avanzi, J. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J. M. Schanck, G. Seiler, and D. Stehlé. CRYSTALS-KYBER. Technical report, National Institute of Standards and Technology, 2020. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions. 1

[SC19] Y. Son and J. H. Cheon. Revisiting the hybrid attack on sparse secret LWE and application to HE parameters. In *WAHC 2019*, pp. 11–20, 2019. 14

[SCH<sup>+</sup>19] S. Samardjiska, M.-S. Chen, A. Hulsing, J. Rijneveld, and P. Schwabe. MQDSS. Technical report, National Institute of Standards and Technology, 2019. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-2-submissions. 3

[SS11] D. Stehlé and R. Steinfeld. Making NTRU as secure as worst-case problems over ideal lattices. In *EUROCRYPT 2011*, vol. 6632 of *LNCS*, pp. 27–47. Springer, Berlin, Heidelberg, 2011. 3

[TSPP21] M. Tiloca, G. Selander, F. Palombini, and J. Park. Group oscore-secure group communication for coap. 2021. Internet-Draft-work in progress 13, IETF(2021). 1, 2

[ZFY23] J. Zhang, D. Feng, and D. Yan. NEV: Faster and smaller NTRU encryption using vector decoding. In *ASIACRYPT 2023, Part VII*, vol. 14444 of *LNCS*, pp. 157–189. Springer, Singapore, 2023. 1, 3, 4
