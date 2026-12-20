<!-- PDF page 1 -->

Algorithm Specification for the NGCC standardization

# YuanYang.DSA

Digital Signature Algorithm

Daniel De Almeida Braga \
Thomas Espitau \
Pierre-Alain Fouque \
Huiwen Jia \
Paul Kirchner \
Bachir Lachguel \
Alexandre Wallet \
Yang Yu \
Shiduo Zhang

> **[Figure description]** Photograph of Mandarin ducks swimming on a pond and standing on rocks at the water's edge.

June 2026

The name YuanYang refers to Mandarin ducks, a symbol of paired constructions; YuanYang.DSA is designed alongside YuanYang.KEM.

<!-- PDF page 2 -->

**Abstract.** This document specifies the YuanYang.DSA signature scheme. YuanYang.DSA is a lattice-based signature scheme following the hash-and-sign paradigm (in the style of Gentry–Peikert–Vaikuntanathan signatures), and instantiated over NTRU lattices. In that sense, it is closely related to, and a successor of, several earlier schemes including Ducas–Lyubashevsky–Prest (DLP), Falcon and Mitaka. More precisely, YuanYang.DSA offers the “best of both worlds” between Falcon and Mitaka.

Falcon has the advantage of providing short public keys and signatures (offering essentially the best bandwidth trade-off among post-quantum constructions) as well as high security levels; however, it is hampered by a delicate signing algorithm that is difficult to implement correctly, not especially fast for signing, and hard to parallelize. It also has very little flexibility in its parameter settings. In contrast, Mitaka is much simpler to implement, about twice as fast at equal dimension, straightforward to parallelize, and fully versatile in terms of parameters; however, it has lower security than Falcon at equal dimension, has an even more involved key-generation algorithm that tends to be quite slow, and has somewhat larger keys and signatures at equivalent security levels.

YuanYang.DSA solves the conundrum of choosing between those two schemes by offering all the advantages of both. It uses the same simple, fast, parallelizable signing algorithm as Mitaka, with flexible parameters and without floating-point arithmetic. However, by leveraging the annular NTRU trapdoor-generation approach introduced in Antrag, YuanYang.DSA achieves the same high security and small bandwidth as Falcon. Moreover, it combines recently introduced weak-smoothness Gaussian sampling techniques to further reduce the key and signature sizes. This makes YuanYang.DSA state of the art for efficient lattice-based signatures over structured lattices.

**Keywords:** Signature schemes · Lattice-based cryptography · Hash-and-sign paradigm · NTRU lattices · Lattice Gaussian sampling

<!-- PDF page 3 -->

## Table of Contents

1 Introduction . . . 1 \
2 Preliminaries . . . 1 \
3 Design Rationale . . . 3 \
3.1 The GPV hash-and-sign framework . . . 3 \
3.2 Designs of YuanYang.DSA . . . 4 \
3.3 Criterion for parameter selection . . . 4 \
3.4 Differences with comparable schemes . . . 5 \
3.5 Joint security when used along with YuanYang.KEM . . . 5 \
4 Algorithm Description . . . 5 \
4.1 Design of KeyGen . . . 6 \
4.1.1 Overview . . . 6 \
4.1.2 Candidate generation: PairGen . . . 7 \
4.1.3 Security-loss filtering: SecurityLoss . . . 8 \
4.1.4 NTRU basis completion: NTRUSolver . . . 9 \
4.1.5 Signing-key precomputation: SamplerPrecomp . . . 10 \
4.2 Design of Sign . . . 11 \
4.2.1 Overview . . . 11 \
4.2.2 FPA-free hybrid preimage sampling: Sample . . . 13 \
4.2.3 Perturbation sampling: Presampler . . . 15 \
4.2.4 Ring Gaussian sampling: RingSamp . . . 15 \
4.3 Design of Verif: . . . 16 \
4.4 Miscellaneous . . . 17 \
4.4.1 Specifications of \(\mathsf{FFT}\) and \(\mathsf{FFT}^{-1}\): . . . 17 \
4.4.2 Integer Gaussian sampling: SamplerZ . . . 17 \
4.4.3 Specifications of Compress and Decompress: . . . 20 \
4.5 List of parameters . . . 22 \
5 Security Statements and Analyses . . . 23 \
5.1 Provable security . . . 23 \
5.2 From provable security to concrete parameters . . . 27 \
5.2.1 Model for lattice reduction. . . . 28 \
5.2.2 Key-recovery attack. . . . 28 \
5.2.3 Signature forgery by reduction to Approx-CVP. . . . 28 \
5.2.4 Concrete security. . . . 29 \
5.3 Other attacks on YuanYang.DSA . . . 29 \
5.3.1 Algebraic attacks . . . 29 \
5.3.2 Overstretched NTRU regime . . . 29 \
5.3.3 Hybrid attacks . . . 29 \
5.4 Joint Security . . . 29 \
6 Performance Evaluation . . . 31 \
6.1 Implementation and test platform . . . 31 \
6.2 Complete API performance . . . 32 \
6.3 Correctness, resources, and storage overhead . . . 32 \
6.4 Cost of the submission auxiliary software . . . 33 \
6.5 Internal performance distribution . . . 33 \
6.6 Batch and online–offline signing . . . 33 \
7 Conclusion . . . 34

<!-- PDF page 4 -->

## 1 Introduction

Post-quantum signature schemes built from lattices must meet several requirements simultaneously: they should provide compact public keys and signatures, fast signing and verification, convincing concrete security estimates, and an implementation strategy that is realistic on modern platforms. Achieving all of these goals at once is difficult. In the family of hash-and-sign constructions over NTRU lattices, the current landscape is largely shaped by two representative designs. On the one hand, Falcon [PFH<sup>+</sup>22] achieves an excellent bandwidth profile and strong concrete security, but its signing procedure relies on a highly specialised sampler whose implementation is delicate and whose structure lends itself poorly to parallelism and to side-channel countermeasures. On the other hand, Mitaka [EFG<sup>+</sup>22] demonstrates that much simpler signing algorithms are possible, at the cost of a less favourable compactness/security trade-off.

YuanYang.DSA is designed to reconcile these two lines. It is a GPV-style signature scheme [GPV08] instantiated over NTRU lattices [DLP14], and it aims to retain the compactness and security level of Falcon while using a signing procedure closer in spirit to the simpler approach of Mitaka [EFG<sup>+</sup>22]. Concretely, YuanYang.DSA uses a modified Mitaka\(_{\mathbb{Z}}\) sampler that achieves the same Gaussian width as Prest’s hybrid sampler [Pre15] while removing floating-point arithmetic in a simpler and more efficient way. Combined with the annular NTRU trapdoor-generation method of Antrag [ENS<sup>+</sup>23], this strips away much of the complexity traditionally associated with signing over structured lattices, without sacrificing the short keys and signatures that make the NTRU-based GPV approach attractive. YuanYang.DSA also adapts the sampler to the weak-smoothness setting [ZJR<sup>+</sup>25], yielding smaller sizes and stronger security. YuanYang.DSA offers three concrete parameter sets, in dimensions 512, 1024 and 2048, targeting respectively the 128-bit, 256-bit and 512-bit classical security levels. In particular, all three parameter sets admit a provable-security argument under standard assumptions, namely NTRU and NTRU-ISIS, based on the improved analysis of [JZYT26]. Overall, YuanYang.DSA is an efficient lattice-based signature scheme over NTRU lattices, achieving *strong security*, *small size*, *high speed* and *good portability*.

**Fig. 1:** Main components of YuanYang.DSA.

> **[Figure description]** Tree-style diagram with rounded boxes, bold text. Left box: "YuanYang.DSA". A horizontal line leaves its right side to a vertical trunk line; from the trunk, lines (one straight, the upper and lower ones diagonal) lead to three rounded boxes on the right, listed top to bottom: (1) "GPV framework over NTRU lattices" (two lines: "GPV framework" / "over NTRU lattices"); (2) "Modified Mitaka\(_{\mathbb{Z}}\) sampler with weak-smoothness" (two lines: "Modified Mitaka\(_{\mathbb{Z}}\) sampler" / "with weak-smoothness"); (3) "Annular NTRU trapdoor generation" (two lines: "Annular NTRU" / "trapdoor generation"). No arrowheads.

Our implementation results back up this positioning. In equal dimension, YuanYang.DSA has a smaller bandwidth than Falcon, while signing in YuanYang.DSA is already in the same practical range as in Falcon in our current software, and the online-offline structure leaves room for further speedups (see Section 6.2). Verification has the same algebraic shape as Falcon verification and is expected to benefit from the same implementation techniques. Key generation is currently slower, mainly because the optimized NTRUSolve implementation used in Falcon has not yet been fully adapted to our setting. Nevertheless, it remains practical despite using a different trapdoor-generation strategy. These numbers should be read alongside the analytical discussion later in the document: the concrete security claims rely on standard lattice-cryptanalysis heuristics.

## 2 Preliminaries

Vectors are written in bold lower case and viewed as column vectors. Matrices are written in bold upper case. When we say that a matrix is a basis of a space, we mean that its columns form the basis. The \(\ell_2\)-norm of a

<!-- PDF page 5 -->

vector \(\mathbf{x} = (x_1, \ldots, x_d)\) is \(\lVert \mathbf{x} \rVert = (\sum_i \lvert x_i \rvert^2)^{1/2}\), and its \(\ell_\infty\)-norm is \(\lVert \mathbf{x} \rVert_\infty = \max_i \lvert x_i \rvert\). For a precision parameter \(p\), we denote the rounding of \(x\) to precision \(1/p\) by \([x]_p := \frac{\lfloor px \rceil}{p}\).

**Lattices.** A lattice is a discrete subgroup of \(\mathbb{R}^n\), or equivalently the set of *integer* linear combinations of a basis \(\mathbf{B}\) of \(\mathbb{R}^n\). The volume of a lattice equals \(\lvert \det \mathbf{B} \rvert\) for any of its bases.

**Power-of-two cyclotomic rings.** For \(d = 2^n\), we let \(K = \mathbb{Q}[X]/(X^d + 1)\) denote the \(2d\)-th cyclotomic field. We will mostly work in its ring of integers \(R = \mathbb{Z}[X]/(X^d + 1)\), and occasionally in the larger ring \(K_\mathbb{R} = \mathbb{R}[X]/(X^d + 1)\). Let \(\zeta_j = \exp(i(2j - 1)\pi/d)\) for \(1 \le j \le d\) denote the primitive \(2d\)-th roots of unity, and, for \(f \in K_\mathbb{R}\), set \(\varphi_i(f) = f(\zeta_i)\). A polynomial in \(K_\mathbb{R}\) can be described in several ways. The first is the coefficient embedding \(f = \sum f_i X^i \mapsto \mathbf{f} = (f_0, \ldots, f_{d-1})\). A second is the canonical embedding \(f \mapsto \varphi(f) = (\varphi_1(f), \ldots, \varphi_d(f))\); the map \(\varphi\) is also known as the Discrete Fourier Transform (DFT), and it sends polynomial multiplication in \(K_\mathbb{R}\) to coordinate-wise multiplication. We write \(K_\mathbb{R}^{++}\) for the set of \(f \in K_\mathbb{R}\) whose canonical coordinates satisfy \(\varphi_i(f) \in \mathbb{R}_+\) for all \(i\), and we have \(\lVert \varphi(f) \rVert = \sqrt{d}\, \lVert \mathbf{f} \rVert\). For \(f \in K_\mathbb{R}\) we let \(f^\star\) denote its complex conjugate; explicitly,

\[
f^\star = f_0 - f_{d-1} X - \cdots - f_1 X^{d-1}, \quad \varphi(f^\star) = (\overline{\varphi_i(f)})_i .
\]

A third representation of cyclotomic elements is via the multiplication matrix

\[
f \mapsto [f] := \begin{bmatrix} f_0 & -f_{d-1} & \ldots & -f_1 \\ f_1 & f_0 & \ldots & -f_2 \\ \vdots & & \ddots & \vdots \\ f_{d-1} & f_{d-2} & \ldots & f_0 \end{bmatrix} .
\]

One checks that \([f^\star] = [f]^t\). In algorithms, the notation \((f_i)_i \in R^d\) emphasises that the coefficient vector is being manipulated, whereas \(f \in K_\mathbb{R}\) implicitly indicates the Fourier representation.

**Gram–Schmidt orthogonalization over rings.** For \((f, g), (F, G) \in K_\mathbb{R}^2\), define

\[
\langle (f, g), (F, G) \rangle_K = f^\star F + g^\star G .
\]

The Gram–Schmidt orthogonalization of \((F, G) \in K_\mathbb{R}^2\) with respect to \((f, g)\) is

\[
(\widetilde{F}, \widetilde{G}) = (F, G) - \frac{\langle (f, g), (F, G) \rangle_K}{\langle (f, g), (f, g) \rangle_K} \cdot (f, g),
\]

and one checks that \(\langle (f, g), (\widetilde{F}, \widetilde{G}) \rangle_K = 0\).

**NTRU.** Let \(q\) be a positive integer and let \(R_q = R/qR\). We write \(f \in R_q^\times\) if the reduction of \(f \in R\) modulo \(q\) is invertible in \(R_q\); equivalently, \(\gcd(\det[f], q) = 1\). Set \(h = g/f \bmod q\) and consider the NTRU module associated to \(h\),

\[
\mathscr{M}_{\mathrm{NTRU}} = \{(u, v) \in R^2 : hu - v \equiv 0 \pmod{q}\},
\]

together with its lattice incarnation

\[
\mathscr{L}_{\mathrm{NTRU}} = \{(\mathbf{u}, \mathbf{v}) \in \mathbb{Z}^{2d} : [h]\mathbf{u} - \mathbf{v} \equiv 0 \pmod{q}\}.
\]

This lattice has volume \(q^d\). Over \(R\), it is generated by \((f, g)\) together with any \((F, G)\) satisfying \(fG - gF = q\). For such a pair, \(\mathscr{L}_{\mathrm{NTRU}}\) admits a basis of the form

\[
\mathbf{B}_{f,g} = \begin{bmatrix} [f] & [F] \\ [g] & [G] \end{bmatrix},
\]

and one checks that \(([h], -\mathbf{I}_d) \cdot \mathbf{B}_{f,g} \equiv 0 \pmod{q}\), so the verification key is simply \(h\); further details are given in Section 4.1. The NTRU search problem asks, given \(h = g/f \bmod q\), to recover a short pair functionally equivalent to \((f, g)\), for instance a unit multiple \((f', g') = (\mu f, \mu g)\). Its decision variant asks instead to distinguish \(h = g/f \bmod q\) from a uniformly random \(h \in R_q := \mathbb{Z}[X]/(q, X^d + 1) = (\mathbb{Z}/q\mathbb{Z})[X]/(X^d + 1)\). Both problems are conjectured to be intractable for sufficiently large \(d\).

<!-- PDF page 6 -->

**Quality of an NTRU basis.** The secret basis cannot be arbitrary: it must also enable the sampling of short Gaussian vectors in \(\mathscr{L}_{\mathrm{NTRU}}\) via the hybrid sampler. We now define the *quality* of an NTRU basis \(\mathbf{B}_{f,g}\):

\[
\mathscr{Q}(f, g) = \max_{1 \le i \le d/2} \max\left( \frac{\lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2}{q}, \frac{q}{\lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2} \right)^{1/2} .
\]

Only half of the embeddings appear, since the remaining ones are obtained by complex conjugation. This is one of the main parameters driving the security of the scheme: \(\mathscr{Q}(f, g)\) is always at least 1, and the closer it is to 1, the harder forgery becomes.

**Gaussians.** The Gaussian function centred at \(\mathbf{c} \in \mathbb{R}^d\) with positive-definite covariance \(\Sigma\) is \(\rho_{\mathbf{c},\Sigma}(\mathbf{x}) = \exp\left(-\frac{1}{2} (\mathbf{x} - \mathbf{c})^t \Sigma^{-1} (\mathbf{x} - \mathbf{c})\right)\). The normal distribution \(\mathscr{N}_{\mathbf{c},\Sigma}\) has density proportional to \(\rho_{\mathbf{c},\Sigma}\). When we write \(x \leftarrow \mathscr{N}_\Sigma^{K_\mathbb{R}}\), we mean that the corresponding \(d\)-dimensional real vector

\[
\sqrt{\tfrac{2}{d}} \left( \Re \varphi_1(x), \Im \varphi_1(x), \ldots, \Re \varphi_{d/2}(x), \Im \varphi_{d/2}(x) \right)
\]

follows \(\mathscr{N}_\Sigma\), where \(\Re z\) and \(\Im z\) denote the real and imaginary parts of \(z \in \mathbb{C}\). For a lattice \(\mathscr{L} \subset \mathbb{R}^d\), the discrete Gaussian distribution over \(\mathscr{L}\) with parameters \(\mathbf{c} \in \mathbb{R}^d\) and \(\Sigma\) is defined, for all \(\mathbf{x} \in \mathscr{L}\), by

\[
D_{\mathscr{L},\mathbf{c},\Sigma}(\mathbf{x}) = \frac{\rho_{\mathbf{c},\Sigma}(\mathbf{x})}{\rho_\Sigma(\mathscr{L} - \mathbf{c})} .
\]

We omit the centre when it is 0, and when \(\Sigma = s^2 \mathbf{I}\) is scalar we write \(\mathscr{N}_s\) or \(D_{\mathscr{L},\mathbf{t},s}\).

## 3 Design Rationale

The leading design principles of YuanYang.DSA include **small bandwidth** (as measured in combined public key and signature size), **fast signing and verification** as well as **solid and well-understood security**. This led us to consider lattice-based signatures following the GPV hash-and-sign paradigm [GPV08]. The GPV hash-and-sign scheme comes with a modular security proof in the random oracle model. When instantiated over structured lattices, GPV lattice-based signatures can offer fast signing and verification (in quasi-linear time) as well as small key and signature sizes.

Falcon is the representative GPV signature algorithm selected by the US NIST for post-quantum standardization. Falcon has an excellent bandwidth profile among post-quantum signatures, fast signing and verification, and strong security. However, it has a highly complicated implementation and relies heavily on floating-point arithmetic. To reduce these drawbacks, Mitaka [EFG<sup>+</sup>22] was proposed as a simplified variant of Falcon using a simpler and parallelizable Gaussian sampler, at the cost of some security loss. Later, Espitau et al. presented an improved NTRU trapdoor-generation approach [ENS<sup>+</sup>23], making Mitaka as secure as Falcon; this technique was then used by the Solmae signature scheme [KTW<sup>+</sup>24], which has become a Korean TTA standard.

YuanYang.DSA is an efficient GPV hash-and-sign instantiation over NTRU lattices. Its security is based on standard NTRU lattice assumptions, namely NTRU and NTRU-ISIS, which have been studied for more than 20 years [CS97, GS02]. By leveraging several recent techniques [ZJR<sup>+</sup>25, JZYT26], YuanYang.DSA offers the “best of both worlds” between Falcon and Mitaka: it preserves the compact NTRU-based GPV interface of the former while shifting the signing procedure toward the simpler, more implementation-friendly style of the latter.

### 3.1 The GPV hash-and-sign framework

In a signature scheme, three algorithms must be instantiated: `KeyGen`, `Sign` and `Verif`. The GPV framework adds the following two requirements:

- a class of lattices on which `KeyGen` can compute trapdoor pairs;
- a procedure `Sample`, used by `Sign`, that generates random vectors in these lattices following a distribution that does not leak information about the trapdoor.

Concretely, `KeyGen` outputs a trapdoor pair \((\mathbf{A}, \mathbf{B})\) for a lattice \(\mathscr{L}\) satisfying \(\mathbf{AB} = 0 \bmod q\), where \(q\) is a public integer; the lattice \(\mathscr{L}\) is then spanned by \(\mathbf{B}\). Signing and verification proceed as follows:

<!-- PDF page 7 -->

1. \(\mathtt{Sign}(\mathbf{B}, M)\) first applies a cryptographic hash function \(\mathtt{H}\) to obtain a vector \(\mathbf{m} = \mathtt{H}(M)\) in the ambient space \(\mathbb{R}^m\), and computes a preimage \(\mathbf{c} = \mathbf{A}^{-1}\mathbf{m}\). The subroutine \(\mathtt{Sample}(\mathbf{B}, \mathbf{c})\) then returns a random vector \(\mathbf{v} \in \mathscr{L}\) close to \(\mathbf{c}\). Knowledge of the trapdoor \(\mathbf{B}\) ensures that \(\mathbf{s} = \mathbf{c} - \mathbf{v}\) is short.
2. \(\mathtt{Verif}(\mathbf{A}, M, \mathbf{s}, \gamma)\) recomputes \(\mathbf{m} = \mathtt{H}(M)\) and \(\mathbf{c}' = \mathbf{As} \bmod q\). If \(\mathbf{s}\) is valid, it can be written as \(\mathbf{s} = \mathbf{c} - \mathbf{v}\) with \(\mathbf{v} \in \mathscr{L}\), so \(\mathbf{c}' = \mathbf{Ac} = \mathbf{m} \bmod q\); `Verif` therefore checks this identity first. Since a valid signature must also be short, `Verif` additionally checks that \(\lVert \mathbf{s} \rVert\) does not exceed a fixed public bound \(\gamma\). The signature is accepted if and only if both checks succeed.

Beyond correctness, the resulting scheme must be *efficient* in practice: it should consume as little bandwidth as possible while keeping signing and verification fast. Concretely, this means that:

- `KeyGen` should produce *compact* trapdoor pairs, i.e. pairs with a small bit-representation;
- `Sample` should be fast and output short vectors; the shortness depends on the *quality* of the trapdoor;
- `Sign` should encode these random vectors into the smallest possible signature.

Intuitively, the shorter the output of `Sample`, the harder it becomes for an attacker to forge a valid signature; conversely, only a sufficiently good trapdoor allows `Sample` to return short vectors at all. The technical subtleties begin once one realises that the very notion of a “good” trapdoor depends heavily on how `Sample` is instantiated. Optimising this interplay is the main guiding principle of our design, and indeed of GPV instantiations in general.

### 3.2 Designs of YuanYang.DSA

The main technical choice in YuanYang.DSA is to clearly separate the two tasks that are often entangled in earlier designs:

1. **Trapdoor Generation:** generating a structured NTRU basis of the right geometric quality;
2. **Trapdoor Sampling:** exploiting the trapdoor basis through a Gaussian sampler that remains simple, both mathematically and at the implementation level.

The first task is handled by the annular NTRU trapdoor-generation procedure of Antrag [ENS<sup>+</sup>23]. The algorithm samples the first basis vector directly in Fourier representation and then rounds its coefficients to integers so as to meet a target quality parameter. Then it completes the NTRU basis with the `NtruSolve` machinery of Prest and Pornin [PP19]. While this introduces additional algebraic structures to the key pairs, no weakness was found by thorough cryptanalysis for concrete parameters.

The second task is handled by a modified Mitaka\(_{\mathbb{Z}}\) sampler that avoids the algorithmic intricacy of Fast Fourier sampling [DP16] while remaining efficient and naturally amenable to parallel execution. Compared to the original Mitaka\(_{\mathbb{Z}}\) sampler, our modified sampler removes floating-point arithmetic in a simple and more efficient way. Specifically, it performs Gaussian sampling with an approximate square Gram root decomposition to avoid the overly wide integral Gram decomposition [DGPY20] and then it rectifies the discrepancy with rejection sampling. In addition, we adapt the sampler to the weak-smoothness setting [ZJR<sup>+</sup>25]. This allows us to work with a larger closeness parameter in the smoothing analysis, and thus gives smaller sizes and higher concrete security.

### 3.3 Criterion for parameter selection

YuanYang.DSA adopts a conservative criterion for parameter selection.

1. **Solid theoretical security:** YuanYang.DSA selects parameters that admit a provable-security argument under standard assumptions, based on the improved analysis of [JZYT26]. In fact, the weak-smoothness GPV framework [ZJR<sup>+</sup>25] allows for smaller parameters if an additional non-standard assumption is used. However, YuanYang.DSA insists on a well-studied security foundation at the cost of some efficiency loss.
2. **Conservative security estimate:** The concrete security of YuanYang.DSA is estimated as the Core-SVP hardness of best known attacks. Under this conservative model, three parameter sets of YuanYang.DSA can achieve 128/80-bit, 256/128-bit and 512/256-bit classical/quantum security respectively. In addition, YuanYang.DSA chooses parameters such that the maximum signature norm remains strictly smaller than the modulus. This requires a slightly larger modulus, but rules out the so-called small-\(q\) attacks [DEP23].

<!-- PDF page 8 -->

### 3.4 Differences with comparable schemes

The design of YuanYang.DSA is indeed deeply inspired by the evolution of Falcon-type signatures. Its sampler is a modification of the Mitaka\(_{\mathbb{Z}}\) sampler, achieving almost identical quality. Also, YuanYang.DSA reuses the annular NTRU trapdoor generation of Antrag. Based on these, it further leverages some new techniques to obtain improved security, efficiency and portability.

More concretely, YuanYang.DSA adopts the weak-smoothness GPV preimage sampling technique [ZJR<sup>+</sup>25]. This reduces the signature length, and further allows a smaller modulus \(q\) while keeping the signature norm bound not exceed \(q\). Instead of pursuing extreme performance with non-standard assumptions, YuanYang.DSA chooses moderate parameters offering provable security based on standard assumptions via improved GPV analysis [JZYT26]. Furthermore, it removes floating-point arithmetic in a more efficient way than Mitaka\(_{\mathbb{Z}}\), which requires much less integer Gaussian samplings.

By combining these techniques, YuanYang.DSA improves on comparable schemes in terms of security, performance and portability.

**Security.** YuanYang.DSA uses the same hardness assumptions as Falcon and Mitaka, but its three parameter sets can achieve 128-bit, 256-bit and 512-bit classical security using power-of-two cyclotomic rings of degrees 512, 1024 and 2048 for up to \(2^{80}\) signatures. Note that Falcon, Mitaka and their variants cannot achieve 128-bit security in equal dimension, even for \(2^{64}\) signatures.

**Performance.** YuanYang.DSA has smaller key and signature sizes than Falcon and Solmae that is a Korean TTA standard based on Mitaka and Antrag. In addition, both signing and verification of YuanYang.DSA are practically fast. This makes YuanYang.DSA an attractive drop-in general-purpose signature scheme.

**Portability.** Compared to Falcon, the signing procedure of YuanYang.DSA is substantially simplified. In addition, another primary advantage of YuanYang.DSA over other Falcon-type signatures is its simple and efficient FPA-free sampler. This eases secure implementation and improves performance on constrained hardware platforms without floating-point units.

### 3.5 Joint security when used along with YuanYang.KEM

In addition to standalone signatures, the DSA component is paired with YuanYang.KEM. The two primitives are designed to use the same long-term key pair. This is motivated by applications where authentication and key establishment are both needed, but maintaining two independent public keys increases certificate size, key-distribution cost and secret-key storage. This is of clear interest in some real-world scenarios, e.g. chip-based payment cards [DLP<sup>+</sup>12], end-to-end-encrypted messaging [FGPZ25] and constrained environments where key management is as important as the cost of the cryptographic operations themselves.

However, using the same key for two primitives is not a consequence of their standalone security. A signing oracle and a decapsulation oracle give the adversary different views of the same secret material, and their interaction must be analysed explicitly. For this reason, YuanYang.DSA is not proposed as a generic key-reuse mechanism with arbitrary KEMs. It is designed to be paired with YuanYang.KEM, and their same-key use is included in the security analysis.

The compatibility comes from the common NTRU key structure. Both components use the same public key \(h = g/f \bmod q\) and the same short secret \((f, g)\). The DSA component further completes the NTRU basis for trapdoor sampling. The KEM component uses the same secret material together with its own auxiliary values for decapsulation and implicit rejection. The formal joint-security statement is given in Section 5.4. There, YuanYang.DSA is analysed with access to a decapsulation oracle for YuanYang.KEM, and YuanYang.KEM is analysed with access to a signing oracle for YuanYang.DSA.

## 4 Algorithm Description

This section describes the YuanYang.DSA signature scheme and explains how we instantiate the triple `KeyGen`, `Sign`, `Verif`. The scheme is specified by the following parameters:

- the ring \(R = \mathbb{Z}[X]/(X^d + 1)\) and the NTRU modulus \(q\);

<!-- PDF page 9 -->

- the standard deviation of the integer Gaussians, denoted by \(\eta\), which is the smoothing parameter of \(\mathbb{Z}\) with respect to the closeness parameter \(\epsilon\);
- the standard deviation of the Gaussian corresponding to signatures, denoted by \(\sigma_{\mathtt{sig}}\), and the signature norm bound \(\gamma = \tau \cdot \sigma_{\mathtt{sig}} \cdot \sqrt{2d}\), where \(\tau\) is the slack factor listed in Table 3;
- the quality parameter \(\alpha > 1\) and two radii parameters \((R_+, R_-)\) for the annular NTRU trapdoor generation.

Concrete parameters are summarized in Table 3 at the end.

### 4.1 Design of `KeyGen`

#### 4.1.1 Overview

Key generation computes a short NTRU basis

\[
\mathbf{B} = [\mathbf{b}_1 \mid \mathbf{b}_2] = [(f, g) \mid (F, G)]
\]

as the signing key; the associated public key is \(h = g/f \bmod q\). The procedure has four main steps, implemented by the following subroutines.

1. The `PairGen` algorithm generates a candidate pair \((f, g)\) using the annular NTRU trapdoor-generation method [ENS<sup>+</sup>23]. It samples the Fourier representations of \(f\) and \(g\) within a prescribed annular region, rounds the resulting real polynomials to elements of \(R\), and returns a pair satisfying the target quality bound.
2. The SecurityLoss algorithm estimates the candidate-dependent security loss arising from the random-oracle simulation [JZYT26]. Together with the norm and invertibility checks performed by `KeyGen`, it filters unsuitable candidates before the more expensive basis-completion step.
3. The NTRUSolver algorithm is the recursive basis-completion procedure of Prest and Pornin [PP19]. Given an accepted pair \((f, g)\), it computes \((F, G)\) satisfying

    \[
    fG - gF = q \pmod{X^d + 1},
    \]

    and hence produces a basis \(\mathbf{B} = [(f, g) \mid (F, G)]\) of the corresponding NTRU lattice. If the completion fails, `KeyGen` restarts with a new candidate.
4. The `SamplerPrecomp` algorithm derives the basis-dependent data required by `Sign` and `Sample`. In particular, it computes the rounded Gram–Schmidt coefficient \(\hat{u}\), the triangular inverse \(\hat{\mathbf{B}}^{-1}\), the rounded covariance factor \(\hat{\mathbf{A}}\), the residual covariance \(\Sigma_\delta\), and the constants \(r\) and \(C\). These quantities are computed once during `KeyGen` and reused for all subsequent signatures.

**Fig. 2:** The flowchart of `KeyGen`.

> **[Figure description]** Flowchart with five boxes, each a labeled rectangle. Top row: one box "KeyGen". Bottom row, left to right: "PairGen", "SecurityLoss", "NTRUSolver", "SamplerPrecomp".
>
> Solid arrows (from the bottom edge of KeyGen to the top of the target box):
>
> | # | From | To |
> | --- | --- | --- |
> | 1 | KeyGen | PairGen |
> | 2 | KeyGen | SecurityLoss |
> | 3 | KeyGen | NTRUSolver |
> | 4 | KeyGen | SamplerPrecomp |
>
> Dashed arrows (horizontal, left to right, between consecutive bottom boxes): PairGen \(\dashrightarrow\) SecurityLoss, SecurityLoss \(\dashrightarrow\) NTRUSolver, NTRUSolver \(\dashrightarrow\) SamplerPrecomp.

<!-- PDF page 10 -->

**Algorithm 1** \(\mathtt{KeyGen}\)

**Input:** The scheme parameters, including a modulus \(q\), a target quality parameter \(\alpha > 1\), and parameters \(\sigma_{\mathtt{sig}} = \eta \cdot \sigma\) with \(\eta > 0\). \
**Output:** A secret key \(\mathtt{sk}\) and a public key \(\mathtt{pk}\).

1: // Secret basis generation and filtering \
2: **repeat** \
3: &emsp;**repeat** \
4: &emsp;&emsp;\(\mathbf{b}_1 := (f, g) \leftarrow \mathtt{PairGen}(q, \alpha, R_-, R_+)\) \
5: &emsp;&emsp;\(\mathsf{loss} \leftarrow \mathsf{SecurityLoss}((f, g))\) \
6: &emsp;**until** \(\lVert (f, g) \rVert^2 \ge \mathsf{Norm}_{\mathsf{fg}} \;\land\; \mathsf{loss} \le \mathsf{LossBound} \;\land\; f \in R_2^\times \;\land\; f \in R_q^\times\) \
7: &emsp;\(\mathbf{b}_2 := (F, G) \leftarrow \mathsf{NTRUSolver}(q, f, g)\) \
8: **until** \(\mathbf{b}_2 \ne \perp\) \
9: \(\mathbf{B} \leftarrow [\mathbf{b}_1 \mid \mathbf{b}_2]\) \
10: // Public-key data computation \
11: \(h \leftarrow g/f \bmod q\) &emsp; \(\triangleright\) signature norm bound \
12: // Signing-key precomputation \
13: \((\hat{u}, \hat{\mathbf{B}}^{-1}, \hat{\mathbf{A}}, \Sigma_\delta, r, C) \leftarrow \mathtt{SamplerPrecomp}(\mathbf{B}, \sigma, \eta, p_1, p_2)\) \
14: \(\mathtt{sk} \leftarrow (\mathbf{B}, \hat{u}, \hat{\mathbf{B}}^{-1}, \hat{\mathbf{A}}, \Sigma_\delta, r, C)\) \
15: \(\mathtt{pk} \leftarrow (q, h, \sigma_{\mathtt{sig}}, \eta, \gamma)\) \
16: **return** \(\mathtt{sk}, \mathtt{pk}\)

#### 4.1.2 Candidate generation: PairGen

This algorithm is the annular trapdoor-generation step introduced in Antrag [ENS<sup>+</sup>23], specialised to our notation. The NTRU module associated to a public key \(h\) is morally a 2-dimensional object: when \(q\) is the lattice modulus and \(\big((f, g), (F, G)\big)\) is a basis, we have

\[
\det(\mathscr{M}_{\mathrm{NTRU}})^2 = (f f^\star + g g^\star)(\widetilde{F}\widetilde{F}^\star + \widetilde{G}\widetilde{G}^\star) = q^2 \in R,
\]

just as the area of a rectangle is the product of its sides. Consequently, the value of \(\widetilde{F}\widetilde{F}^\star + \widetilde{G}\widetilde{G}^\star\) is fully determined by \((f, g)\) and \(q\), which is why *only* \((f, g)\) is needed in order to predict the quality of the basis produced by NTRUSolver. Recall from Section 2 that this quality is

\[
\alpha := \mathscr{Q}(f, g) = \max_{1 \le i \le d/2} \max\left( \frac{\lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2}{q}, \frac{q}{\lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2} \right)^{1/2} .
\]

Equivalently, a basis has quality \(\alpha\) if and only if, for every \(i \le d/2\),

\[
\frac{q}{\alpha^2} \le \lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2 \le \alpha^2 q . \tag{1}
\]

Since this condition depends only on the evaluations of \(f\) and \(g\) — equivalently, on their FFT representations — it is natural to sample these polynomials directly through their complex evaluations. This is handled by the subroutine UnifCrown, described in Section 4.4 (Algorithm 3).

One subtlety is that inverting the FFT a priori yields only real polynomials \(f^\mathbb{R}, g^\mathbb{R} \in K_\mathbb{R}\). We therefore round their coefficients to the nearest integers, which may move the resulting pair slightly away from the ideal annular region.

To leave room for this rounding error, we sample the Fourier magnitudes from a slightly narrower annulus. More precisely, we take the radii \(R_-\) and \(R_+\) to be the following complementary convex combinations of \(\alpha\sqrt{q}\) and \(\sqrt{q}/\alpha\):

\[
R_- = \left( \frac{1}{3}\alpha + \frac{2}{3\alpha} \right) \sqrt{q}, \qquad R_+ = \left( \frac{2}{3}\alpha + \frac{1}{3\alpha} \right) \sqrt{q} .
\]

<!-- PDF page 11 -->

This choice should be understood as an experimentally calibrated margin around the ideal quality interval. It gives good acceptance rates for the parameter sets considered here, while the final quality bound is still checked after rounding. We use the PairGen procedure below with default target qualities \(\alpha_{512} = 1.29\), \(\alpha_{1024} = 1.4\), and \(\alpha_{2048} = 1.43\).

**Algorithm 2** \(\mathsf{PairGen}\)

**Input:** A modulus \(q\), a target quality parameter \(1 < \alpha\), two radii parameters \(R_+ > R_- > 0\). \
**Output:** A pair \((f, g)\) with \(\mathcal{Q}(f, g) \le \alpha\).

1: **for** \(i = 1\) **to** \(d/2\) **do** \
2: &emsp;\(x_i, y_i \leftarrow \mathsf{UnifCrown}(R_-, R_+)\) \(\triangleright\) see Algorithm 3 \
3: &emsp;\(\theta_x, \theta_y \leftarrow \mathcal{U}(0,1)\) \
4: &emsp;\(\varphi_{f,i} \leftarrow \lvert x_i \rvert \cdot e^{2i\pi\theta_x}\) \
5: &emsp;\(\varphi_{g,i} \leftarrow \lvert y_i \rvert \cdot e^{2i\pi\theta_y}\) \
6: \((f^{\mathbb{R}}, g^{\mathbb{R}}) \leftarrow \left(\mathsf{FFT}^{-1}((\varphi_{f,i})_{i \le d/2}), \mathsf{FFT}^{-1}((\varphi_{g,i})_{i \le d/2})\right)\) \
7: \((\mathbf{f}, \mathbf{g}) \leftarrow \left((\lfloor f_i^{\mathbb{R}} \rceil)_{0 \le i < d}, (\lfloor g_i^{\mathbb{R}} \rceil)_{0 \le i < d}\right)\) \
8: \((\varphi(f), \varphi(g)) \leftarrow (\mathsf{FFT}(\mathbf{f}), \mathsf{FFT}(\mathbf{g}))\) \
9: **for** \(i = 1\) **to** \(d/2\) **do** \
10: &emsp;**if** \(q/\alpha^2 > \lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2\) **or** \(\alpha^2 q < \lvert \varphi_i(f) \rvert^2 + \lvert \varphi_i(g) \rvert^2\) **then** restart \
11: **return** \((\mathbf{f}, \mathbf{g})\)

**Annulus sampling.** Algorithm 3 returns a uniformly distributed point in the planar annulus

\[
A_+(R_-, R_+) = \{(x, y) \in \mathbb{R}_{\ge 0}^2 : R_-^2 \le x^2 + y^2 \le R_+^2\}
\]

starting from uniform random samples in \((0, 1)\) — meaning uniformly distributed over the floating-point numbers in \((0, 1)\) with the given mantissa and exponent.

**Algorithm 3** \(\mathsf{UnifCrown}\)

**Input:** The radii parameters \(R_+ > R_- > 0\). \
**Output:** A point \((x, y)\) with uniform distribution in \(A_+(R_-, R_+)\).

1: \(u_\rho, u_\theta \leftarrow \mathcal{U}(0,1)\) \
2: \(\rho \leftarrow \sqrt{R_-^2 + u_\rho (R_+^2 - R_-^2)}\) \
3: \(x \leftarrow \rho \cdot \cos(\frac{\pi}{2} u_\theta)\) \
4: \(y \leftarrow \rho \cdot \sin(\frac{\pi}{2} u_\theta)\) \
5: **return** \((x, y)\)

#### 4.1.3 Security-loss filtering: SecurityLoss

Algorithm 4 estimates the candidate-dependent security loss arising from the random-oracle simulation using the basis-specific analysis of Jia et al. [JZYT26]. It is invoked by KeyGen after PairGen and before NTRUSolver. A candidate is retained only if the resulting estimate does not exceed LossBound.

At a high level, the algorithm first computes the GSO profile \((\ell_0, \ldots, \ell_{2d-1})\) of \(\mathbf{B}\) by the ffLDL algorithm of Falcon.

\[
\ell_i = \lVert \widetilde{b}_i \rVert^2 \text{ for } i < d
\]

\[
\ell_{2d-1-i} = q^2/\ell_i \text{ for } 0 \le i < d .
\]

<!-- PDF page 12 -->

As per the arguments of [JZYT26, Theorem 3 and Lemma 9], the algorithm computes \(\bar{\epsilon}\) such that

\[
\sigma_{\mathtt{sig}} = \max_i \sqrt{\ell_i} \cdot \sqrt{\frac{\log(4d(1 + 1/\bar{\epsilon}))}{2}} \cdot \frac{1}{\pi}
\]

and

\[
\epsilon' = \frac{T(\bar{\epsilon})}{1 - T(\bar{\epsilon})}
\]

where \(T(\bar{\epsilon}) = \sum_{i=0}^{2d-1} 2 \left(\frac{\bar{\epsilon}}{4d(1+\bar{\epsilon})}\right)^{\gamma_i}\) with \(L_{\max} = \max_j \ell_j\) and \(\gamma_i = 2L_{\max}/\ell_i\). Then the resulting profile-based loss is

\[
\mathsf{ProfileLoss}(\{\ell_i\}, \epsilon') = \min_{a>1} \left\{ \frac{\lambda}{a} + C_s \log_2 \left(1 + \frac{a\epsilon'}{2}\right) \right\}
\]

where \(C_s\) is the repetition budget for the parameter set. The pair \((f, g)\) is accepted only if

\[
\mathsf{ProfileLoss}(\{\ell_i\}, \epsilon') \le \mathsf{LossBound}.
\]

**Algorithm 4** \(\mathsf{SecurityLoss}\)

**Input:** The NTRU secret key \((f, g)\). \
**Output:** An estimated RO-simulation bit loss \(\mathsf{loss}\) for the current pair \((f, g)\).

1: \((\ell_0, \ldots, \ell_{d-1}) \leftarrow (\lVert \widetilde{b_0} \rVert^2, \cdots, \lVert \widetilde{b}_{d-1} \rVert^2)\) \(\triangleright\) by ffLDL of Falcon \
2: \((\ell_d, \ldots, \ell_{2d-1}) \leftarrow (q^2/\lVert \widetilde{b}_{d-1} \rVert^2, \cdots, q^2/\lVert \widetilde{b}_0 \rVert^2)\) \(\triangleright\) by NTRU symplecticity \
3: compute \(\bar{\epsilon}\) such that \(\sigma_{\mathtt{sig}} = \max_i \sqrt{\ell_i} \cdot \sqrt{\frac{\log(4d(1+1/\bar{\epsilon}))}{2}} \cdot \frac{1}{\pi}\) \
4: \(L_{\max} \leftarrow \max_j \ell_j\), \(\gamma_i \leftarrow \frac{2L_{\max}}{\ell_i}\), \(T(\bar{\epsilon}) \leftarrow \sum_{i=0}^{2d-1} 2 \left(\frac{\bar{\epsilon}}{4d(1+\bar{\epsilon})}\right)^{\gamma_i}\) \
5: \(\epsilon' \leftarrow \frac{T(\bar{\epsilon})}{1 - T(\bar{\epsilon})}\) \
6: \(\mathsf{loss} \leftarrow \mathsf{ProfileLoss}(\{\ell_i\}, \epsilon')\) \
7: **return** \(\mathsf{loss}\)

#### 4.1.4 NTRU basis completion: NTRUSolver

Algorithm 5 is the recursive NTRU basis-completion procedure of Prest and Pornin [PP19]. Given an accepted pair \((f, g) \in R^2\), it returns polynomials \((F, G) \in R^2\) satisfying

\[
fG - gF = q \quad (\mathrm{mod}\ X^d + 1),
\]

or \(\bot\) if no completion is obtained.

The algorithm recursively applies the field norm to reduce the ring dimension, lifts the solution to the original ring, and invokes `Reduce` to shorten the resulting second basis vector. If the algorithm returns \(\bot\), KeyGen discards the current candidate and starts again.

<!-- PDF page 13 -->

**Algorithm 5** \(\mathsf{NTRUSolver}_{d,q}\)

**Input:** \(f, g \in \mathbb{Z}[X]/(X^d + 1)\) with \(d\) a power of two. \
**Output:** Polynomials \(F, G\) such that \(fG - gF = q\) mod \(X^d + 1\).

1: **if** \(d = 1\) **then** \
2: &emsp;Compute \(u, v \in \mathbb{Z}\) such that \(uf - vg = \gcd(f, g)\) \(\triangleright\) using the extended GCD \
3: &emsp;**if** \(\gcd(f, g) \ne 1\) **then return** \(\bot\) \
4: &emsp;\((F, G) \leftarrow (vq, uq)\) \
5: &emsp;**return** \((F, G)\) \
6: **else** \
7: &emsp;\(f' \leftarrow f(x) \cdot f(-x)\) \(\triangleright\) \(f', g', F', G' \in \mathbb{Z}[X]/(X^{d/2} + 1)\) \
8: &emsp;\(g' \leftarrow g(x) \cdot g(-x)\) \
9: &emsp;\((F', G') \leftarrow \mathsf{NTRUSolver}_{d/2,q}(f', g')\) \(\triangleright\) recursive call \
10: &emsp;\(F \leftarrow F'(x^2) g(-x)\) \(\triangleright\) \(F, G \in \mathbb{Z}[X]/(X^d + 1)\) \
11: &emsp;\(G \leftarrow G'(x^2) f(-x)\) \
12: &emsp;\((F, G) \leftarrow \mathsf{Reduce}(f, g, F, G)\) \(\triangleright\) \((F, G)\) is reduced w.r.t. \((f, g)\) \
13: &emsp;**return** \((F, G)\)

**Algorithm 6** \(\mathsf{Reduce}\)

**Input:** Polynomials \(f, g, F, G \in \mathscr{R}\). \
**Output:** \((F, G)\) reduced with respect to \((f, g)\).

1: **repeat** \
2: &emsp;\(k \leftarrow \left\lfloor \frac{F f^{\star} + G g^{\star}}{f f^{\star} + g g^{\star}} \right\rceil\) \
3: &emsp;\(F \leftarrow F - kf\) \
4: &emsp;\(G \leftarrow G - kg\) \
5: **until** \(k = 0\) \
6: **return** \((F, G)\)

#### 4.1.5 Signing-key precomputation: SamplerPrecomp

Algorithm 7 computes the message-independent data required by the signature sampler from a completed NTRU basis. To avoid floating-point arithmetic in signing while keeping efficiency, it computes ring-structure-preserving integer approximations of the inverse Gram–Schmidt basis and of the Gram root of the residual perturbation covariance. It stores the residual covariance \(\Sigma_\delta\), whose small coefficients are encoded as signed 22-bit fixed-point values, instead of materializing its dense inverse-covariance correction matrix. The goal is to use \(\Sigma_\delta\) to rectify the Gaussian discrepancy caused by approximation errors during the signature. The algorithm returns

\[
(\hat{u}, \hat{\mathbf{B}}^{-1}, \hat{\mathbf{A}}, \Sigma_\delta, r, C),
\]

which is stored in the secret key and reused for all subsequent signing procedures. Note that \(\Sigma_\delta\) can be computed using NTT with small modulus, say \(< 2^{20}\), as its numerator is smaller than 16-bits.

One can choose to balance the trade-off between key generation time, secret key size, and signature time by deferring part, or all, of these precomputations to the signature.

<!-- PDF page 14 -->

**Algorithm 7** \(\mathsf{SamplerPrecomp}\)

**Input:** An NTRU basis \(\mathbf{B} = [\mathbf{b}_1 \mid \mathbf{b}_2]\), a Gaussian parameter \(\sigma\), a parameter \(\eta\), and precisions \(p_1, p_2\). \
**Output:** The precomputed signing data \((\hat{u}, \hat{\mathbf{B}}^{-1}, \hat{\mathbf{A}}, \Sigma_\delta, r, C)\).

1: \(u \leftarrow -\frac{\langle \mathbf{b}_1, \mathbf{b}_2 \rangle_K}{\langle \mathbf{b}_1, \mathbf{b}_1 \rangle_K}\) \
2: \(\hat{u} \leftarrow [u]_{p_1}\) \
3: \(\mathbf{U} \leftarrow [(1, 0), (\hat{u}, 1)]\) \
4: \(\hat{\mathbf{B}} \leftarrow \mathbf{B} \cdot \mathbf{U}^{-1}\) \
5: \(\hat{\mathbf{B}}^{-1} \leftarrow \mathbf{U} \cdot \mathbf{B}^{-1}\) \
6: \(\Sigma_p \leftarrow \sigma^2 \mathbf{I} - \hat{\mathbf{B}}\hat{\mathbf{B}}^t\) \
7: \(\mathbf{A} \leftarrow \sqrt{\Sigma_p - \mathbf{I}}\) \(\triangleright\) ring-structure-preserving Cholesky decomposition \
8: \(\hat{\mathbf{A}} \leftarrow [\mathbf{A}]_{p_2}\) \
9: \(\Sigma_\delta \leftarrow \Sigma_p - \mathbf{I} - \hat{\mathbf{A}}\hat{\mathbf{A}}^t\) \
10: \(r \leftarrow \exp(-2\pi^2\eta^2)\) \
11: \(C \leftarrow \exp\left(\frac{4d^2}{p_2 \cdot \sigma}\right)\) \
12: **return** \((\hat{u}, \hat{\mathbf{B}}^{-1}, \hat{\mathbf{A}}, \Sigma_\delta, r, C)\)

### 4.2 Design of Sign

#### 4.2.1 Overview

Recall that an NTRU lattice is embedded in \(\mathbb{R}^{2d}\). With the basis convention used in this specification, it is the kernel of the public map \(\phi_h(x_1, x_2) = x_2 - hx_1 \bmod q\). Given a message \(M\) and a salt \(\omega\), the signer computes \(\mathbf{m} = \mathtt{H}(\omega \parallel M \parallel \mathtt{pk}) \in R_q\), identifies \(\mathbf{m}\) with its centered representative, and sets \(\mathbf{c} = (0, \mathbf{m})\). Thus, \(\phi_h(\mathbf{c}) = \mathbf{m}\).

The sampler returns a lattice point \(\mathbf{v} = (\mathbf{v}_1, \mathbf{v}_2) \in \mathscr{L}_{\mathrm{NTRU}}\) close to \(\mathbf{c}\), and the signature vector is \((\mathbf{s}_1, \mathbf{s}_2) = \mathbf{c} - \mathbf{v}\). Since \(\phi_h(\mathbf{v}) = 0\), the signature satisfies \(\mathbf{s}_2 - h\mathbf{s}_1 = \mathbf{m} \bmod q\), or equivalently \(\mathbf{s}_2 = \mathbf{m} + h\mathbf{s}_1 \bmod q\). The verifier can therefore reconstruct \(\mathbf{s}_2\) from \(\mathbf{s}_1\), \(\mathbf{m}\), and \(h\), so only \(\mathbf{s}_1\) needs to be transmitted.

To obtain independently randomized hash targets across signing queries, Sign samples a salt \(\omega \in \{0, 1\}^{\lambda+80}\) and hashes \(\omega \parallel M \parallel \mathtt{pk}\) rather than the message alone. As in the Falcon-style analysis, we set \(\lambda + 80 = \lambda + \log_2(q_s)\), where \(\lambda\) is the target bit-security and \(q_s = 2^{80}\) is the prescribed upper bound on the number of signing queries.

The parameter \(\eta\) is chosen as an upper bound on the smoothing parameter of \(\mathbb{Z}\) under the weak-smoothness setting of [ZJR<sup>+</sup>25]. For the parameter sets of degrees \(d = 512\), 1024, and 2048, we use \(\epsilon = 2^{-29}\), \(2^{-26}\), and \(2^{-23.5}\), respectively. Accordingly, the smoothing standard deviation and the target signature standard deviation are set to

\[
\eta = \frac{1}{\pi}\sqrt{\frac{1}{2}\log\left(2\left(1 + \frac{1}{\epsilon}\right)\right)}, \qquad \sigma_{\mathtt{sig}} = \eta \cdot \sigma = \eta \cdot \chi \cdot \mathcal{Q}(f, g) \cdot \sqrt{q}. \tag{2}
\]

Here, \(\sigma = \chi \cdot \mathcal{Q}(f, g) \cdot \sqrt{q}\) is determined by the quality of the secret basis, and the scaling factor \(\chi\) accounts for the quantization of the Gram–Schmidt coefficient during key generation. The parameter \(\sigma_{\mathtt{sig}}\) determines both the typical signature length and the concrete hardness of forgery.

Finally, the norm-rejection threshold is chosen as

\[
\gamma = \tau \cdot \sigma_{\mathtt{sig}} \cdot \sqrt{2d}. \tag{3}
\]

The concrete value of \(\tau\) is given in Table 3. Thus, Sign retains only candidates satisfying \(\lVert (\mathbf{s}_1, \mathbf{s}_2) \rVert \le \gamma\).

Because \(\mathbf{s}_1\) is a Gaussian vector, it admits a more compact representation than the raw coefficient encoding. At the selected Gaussian width, approximately \(\lfloor \log_2 \sqrt{q} \rfloor\) low bits of each coefficient are close to

<!-- PDF page 15 -->

uniform and are therefore stored directly. Following [ETWY22, ZJR<sup>+</sup>25], we then encode all high parts jointly using rANS, which yields an additional compression gain while retaining efficient decoding. The resulting signature is of the form \(\mathtt{sig} = (\omega, \mathtt{Compress}(\mathbf{s}_1))\).

The signing algorithm uses two rejection loops. The inner loop repeats preimage sampling until the complete signature vector satisfies the norm bound. The outer loop handles the variable length of the entropy encoding: if Compress returns \(\bot\), signing restarts with a fresh salt and a new sample.

**Fig. 3:** Flowchart of Sign.

> **[Figure description]** Flowchart (call graph) of Sign; five levels of boxes, each box a labeled rectangle, arrows point downward from caller to callee:
>
> - Level 1: box "Sign (Algorithm 8)".
> - Level 2: box "Sample (Algorithm 10)" (lower left) and box "Compress (Algorithm 23)" (right).
> - Level 3: box "Presampler (Algorithm 11)" (left) and box "RingSamp (Algorithm 12)" (right).
> - Level 4: box "SamplerZ(Algorithm 17)" (left) and box "ThetaDiv (Algorithm 13)" (right).
>
> | # | From | To |
> | --- | --- | --- |
> | 1 | Sign (Algorithm 8) | Sample (Algorithm 10) |
> | 2 | Sign (Algorithm 8) | Compress (Algorithm 23) |
> | 3 | Sample (Algorithm 10) | Presampler (Algorithm 11) |
> | 4 | Sample (Algorithm 10) | RingSamp (Algorithm 12) |
> | 5 | Presampler (Algorithm 11) | SamplerZ(Algorithm 17) |
> | 6 | RingSamp (Algorithm 12) | SamplerZ(Algorithm 17) |
> | 7 | RingSamp (Algorithm 12) | ThetaDiv (Algorithm 13) |

**Algorithm 8** \(\mathtt{Sign}\)

**Input:** A message \(M \in \{0, 1\}^*\), a secret key \(\mathtt{sk}\), and a public key \(\mathtt{pk}\). \
**Output:** A signature \((\omega, str)\) with \(\omega \in \{0, 1\}^{\lambda+80}\).

1: **repeat** \
2: &emsp;**repeat** \
3: &emsp;&emsp;\(\omega \leftarrow \mathcal{U}(\{0, 1\}^{\lambda+80})\) \
4: &emsp;&emsp;\(\mathbf{m} \leftarrow \mathtt{H}(\omega \parallel M \parallel \mathtt{pk})\) \
5: &emsp;&emsp;\(\mathbf{c} \leftarrow (0, \mathbf{m})\) \
6: &emsp;&emsp;\(\mathbf{v} \leftarrow \mathtt{Sample}(\mathbf{c}, \mathtt{sk})\) \(\triangleright\) \(\mathbf{v} \sim D_{\mathscr{L}_{NTRU}, \mathbf{c}, \sigma_{sig}}\) \
7: &emsp;&emsp;\((\mathbf{s}_1, \mathbf{s}_2) \leftarrow \mathbf{c} - \mathbf{v}\) \
8: &emsp;**until** \(\lVert (\mathbf{s}_1, \mathbf{s}_2) \rVert^2 \le \gamma^2\) \
9: &emsp;\(str \leftarrow \mathtt{Compress}(\mathbf{s}_1)\) \
10: **until** \(str \ne \bot\) \
11: **return** \((\omega, str)\)

The four main subroutines correspond to the following stages of Sign.

1. The Sample algorithm implements an integer-arithmetic-friendly hybrid sampler. It combines perturbation sampling with two ring-level Gaussian decoding steps and applies two rejection corrections so that its output is distributed negligibly close to the target lattice Gaussian.
2. The Presampler algorithm samples the perturbation vector using the rounded Gram root \(\hat{\mathbf{A}}\). It realizes the required covariance through the convolution of two coefficient-wise discrete Gaussian vectors.
3. The RingSamp algorithm performs discrete Gaussian sampling over \(R\) coefficient-wise. It also computes the center-dependent Gaussian-mass ratio required by the first rejection step, using ThetaDiv.
4. The Compress algorithm encodes \(\mathbf{s}_1\) into a fixed-length string. If the representation exceeds the prescribed length, it returns \(\bot\) and Sign restarts.

<!-- PDF page 16 -->

### 4.2.2 FPA-free hybrid preimage sampling: Sample

The hybrid sampler of [Pre15, EFG<sup>+</sup>22] combines these two approaches. Nearest-plane decoding is performed over the ring module, while each randomized rounding step is implemented by a Peikert-style ring sampler. Since an NTRU lattice has rank two as an \(R\)-module, only two ring-level decoding steps are required, instead of the \(2d\) scalar steps appearing in an FFO sampler. The resulting procedure is simpler, faster, more parallelizable, and more amenable to protected implementations. The trapdoor-quality penalty traditionally associated with the hybrid sampler is largely mitigated by the high-quality bases generated using the Antrag technique [ENS<sup>+</sup>23].

Our implementation further avoids floating-point arithmetic during online sampling. The exact square Gram root of the perturbation covariance is computed during key generation and rounded to a fixed precision, yielding \(\hat{\mathbf{A}}\). A ring-structure-preserving Cholesky decomposition ensures that multiplication by \(\hat{\mathbf{A}}\) can still be implemented in quasi-linear time. The covariance discrepancy introduced by this quantization is then corrected by rejection sampling.

Algorithm 10 first invokes Presampler to generate a perturbation \(\mathbf{p}\), transforms the residual target using \(\hat{\mathbf{B}}^{-1}\), and applies RingSamp successively to the second and first ring coordinates. Writing \(c_1' = \hat{c}_1 - z_2\hat{u}\) and \(\mathbf{c}' = (\hat{c}_2, c_1')\), let \(\Sigma_p' = \hat{\mathbf{A}}\hat{\mathbf{A}}^t + \mathbf{I} = \Sigma_p - \Sigma_\delta\) and \(\mathbf{T} = \sum_{i=1}^{k} (\Sigma_\delta/\sigma^2)^i\). Here, the matrix \(\mathbf{T}\) is used for rectifying the Gaussian discrepancy caused by approximation errors

The two acceptance probabilities are

\[
\begin{aligned}
\Delta_1 &= \frac{\rho_{\eta,\hat{c}_2}(R)}{\rho_\eta(R)} \cdot \frac{\rho_{\eta,c_1'}(R)}{\rho_\eta(R)} = \frac{\rho_{\eta,\mathbf{c}'}(R^2)}{\rho_\eta(R^2)}, \\
\Delta_2 &= \frac{1}{C} \exp\left(\frac{(\mathbf{z} - \mathbf{c})^t \mathbf{T} (\mathbf{z} - \mathbf{c})}{2\sigma_{\mathtt{sig}}^2}\right).
\end{aligned}
\tag{4}
\]

Here \(\mathbf{t} = \mathbf{T}(\mathbf{z} - \mathbf{c})\) is the action of the inverse-covariance correction on \(\mathbf{x} = \mathbf{z} - \mathbf{c}\); it is computed from \(\Sigma_\delta\) by Algorithm 9 below.

The first rejection corrects the center-dependent normalization factors introduced by the two calls to RingSamp. Without this correction, the output probability would contain \(\rho_{\eta,\mathbf{c}'}(R^2)^{-1}\) and would therefore depend on the intermediate centers. Multiplication by \(\Delta_1\) replaces this quantity by the constant \(\rho_\eta(R^2)^{-1}\), which is independent of the sampled vector. This is the correction that permits the hybrid sampler to operate under the weak-smoothness condition.

The second rejection step corrects the covariance error introduced by using the rounded Gram root \(\hat{\mathbf{A}}\) instead of the exact one. Before this correction, the output density is, up to normalization, proportional to \(\rho_{\eta\sqrt{\sigma^2\mathbf{I} - \Sigma_\delta}}(\mathbf{z} - \mathbf{c})\), where \(\Sigma_\delta\) measures the covariance loss caused by rounding. Let

\[
\mathbf{T} = \sum_{i=1}^{k} \Sigma_\delta^i / \sigma^{2i}, \text{ for a truncation order } k. \tag{5}
\]

Since

\[
(\mathbf{I} - \mathbf{S})^{-1} = \mathbf{I} + \sum_{i=1}^{\infty} \mathbf{S}^i = \mathbf{I} + \mathbf{T} + \sum_{i=k+1}^{\infty} \mathbf{S}^i,
\]

multiplying by the correction factor

\[
\exp\left(\frac{(\mathbf{z} - \mathbf{c})^t \mathbf{T} (\mathbf{z} - \mathbf{c})}{2\sigma_{\mathtt{sig}}^2}\right)
\]

transforms the density into

\[
\rho_{\eta\sqrt{\sigma^2\mathbf{I} - \Sigma_\delta}}(\mathbf{z} - \mathbf{c}) \cdot \exp\left(\frac{(\mathbf{z} - \mathbf{c})^t \mathbf{T} (\mathbf{z} - \mathbf{c})}{2\sigma_{\mathtt{sig}}^2}\right) \propto \rho_{\sigma_{\mathtt{sig}}}(\mathbf{z} - \mathbf{c}) \cdot \exp\left(-\frac{(\mathbf{z} - \mathbf{c})^t \left(\sum_{i=k+1}^{\infty} \mathbf{S}^i\right) (\mathbf{z} - \mathbf{c})}{2\sigma_{\mathtt{sig}}^2}\right).
\]

By the choice of the truncation order \(k\), the residual multiplicative factor is negligibly close to 1 on all retained candidates. Thus the corrected distribution is negligibly close to the target Gaussian density \(\rho_{\sigma_{\mathtt{sig}}}(\mathbf{z} - \mathbf{c})\).

Accordingly, Algorithm 10 uses the rejection probability

\[
\Delta_2 = \frac{1}{C} \exp\left(\frac{(\mathbf{z} - \mathbf{c})^t \mathbf{T} (\mathbf{z} - \mathbf{c})}{2\sigma_{\mathtt{sig}}^2}\right).
\]

<!-- PDF page 17 -->

The constant \(C\) is chosen, so that \(\Delta_2 \le 1\) for every candidate reaching this step. In summary, \(\Delta_1\) removes the center-dependent normalization factors arising from arbitrary-centered ring sampling, while \(\Delta_2\) compensates for the covariance error introduced by quantizing the perturbation Gram root.

Materializing \(\mathbf{T}_k\) would require storing another matrix with high precision, and computing a multiplication. Neither is necessary because the rejection test uses only its action on the current vector. If \(\mathbf{t} = \mathbf{T}_k\mathbf{x}\), with \(\mathbf{x} = \mathbf{z} - \mathbf{c}\), then Equation (5) is equivalent to the linear system

\[
(\sigma^2 - \Sigma_\delta)\mathbf{t} = \sigma^2 \Sigma_\delta \mathbf{x}. \tag{6}
\]

Algorithm 9 solves them with a fixed number \(\ell_J\) of simultaneous Jacobi updates.

**Algorithm 9** \(\mathsf{JacobiAction}\)

**Input:** A residual covariance \(\Sigma_\delta\), a vector \(\mathbf{x} \in K_{\mathbb{R}}^2\), the parameter \(\sigma\), and an iteration count \(\ell_J\). \
**Output:** An approximation \(\mathbf{t}^{(\ell_J)}\) to \(\left((\mathbf{I} - \Sigma_\delta/\sigma^2)^{-1} - \mathbf{I}\right)\mathbf{x}\).

1: \(\mathbf{x} \leftarrow \sigma^2 \Sigma_\delta \mathbf{x}\) \
2: **for** \(\ell = 0\) **to** \(\ell_J - 1\) **do** \
3: &emsp;\(B \leftarrow \lVert \mathbf{t}_j \rVert_\infty / p_J\) \
4: &emsp;\(\mathbf{t}_j \leftarrow B \cdot \lfloor (\mathbf{x}/\sigma^2)/B \rceil\) \(\triangleright\) Rounding error of each coordinate is about \(\lVert \mathbf{t}_j \rVert_\infty / p_J\) for some parameter \(p_J\) \
5: &emsp;\(\mathbf{x} \leftarrow \mathbf{x} - (\sigma^2 - \Sigma_\delta)\mathbf{t}_j\) \
6: **return** \(\sum_{j=0}^{\ell_J - 1} \mathbf{t}_j\)

This algorithm corresponds to the expansion of \((\mathbf{I} - \Sigma_\delta/\sigma^2)^{-1}\), with the advantage that errors introduced by rounding at one step are corrected at the next step.

We empirically estimated \(\rho_{max}\) the spectral norm of \(\Sigma_\delta/\sigma^2\) for each parameter set by evaluating 10,000 signatures with different keys. The largest observed \(\rho_{max}\) was \(1.712 \cdot 10^{-7}\), \(1.738 \cdot 10^{-7}\) and \(1.887 \cdot 10^{-7}\) for degree 512, 1024 and 2048 respectively. We can therefore take a small \(1/p_J > \rho_{max}\), for example \(p_J = 2^{20}\); then each iteration has to multiply the matrix \(\Sigma_\delta\), which has a 15 bit numerator by a 20 bit vector. Since \(\sigma\) has low precision, JacobiAction uses only small integers. An implementation tailored to embedded processor can take a smaller \(p_J\).

The implementation targets an absolute error below \(2^{-50}\) in the \(\Delta_2\) acceptance probability, we therefore fixed \(\ell_J = 3\) for every parameter set.

In summary, \(\Delta_1\) removes the center-dependent normalization factors arising from arbitrary-centered ring sampling, while \(\Delta_2\) compensates for the covariance error introduced by quantizing the perturbation Gram root.

<!-- PDF page 18 -->

**Algorithm 10** \(\mathtt{Sample}\)

**Input:** A target \(\mathbf{c} \in K_{\mathbb{R}}^2\), secret sampling data \((\mathbf{B}, \hat{\mathbf{B}}^{-1}, \hat{u}, \hat{\mathbf{A}}, \Sigma_\delta, C, r)\), and parameters \(L, k_\Theta\) and \(B_{\mathsf{samp}}\). \
**Output:** A vector \(\mathbf{z} \in \mathscr{L}_{\mathrm{NTRU}}\) following a distribution negligibly close to \(D_{\mathscr{L}_{\mathrm{NTRU}}, \mathbf{c}, \sigma_{\mathtt{sig}}}\).

1: \(\mathbf{p} \leftarrow \mathsf{Presampler}(\hat{\mathbf{A}}, \eta, L)\) \
2: \(\hat{\mathbf{c}} \leftarrow \hat{\mathbf{B}}^{-1}(\mathbf{c} - \mathbf{p})\) \(\triangleright\) \(\hat{\mathbf{c}} = (\hat{c}_1, \hat{c}_2)\) \
3: \((z_2, \Delta') \leftarrow \mathsf{RingSamp}(\hat{c}_2, \eta, r, k_\Theta)\) \
4: \(c_1' \leftarrow \hat{c}_1 - z_2\hat{u}\) \
5: \((z_1, \Delta'') \leftarrow \mathsf{RingSamp}(c_1', \eta, r, k_\Theta)\) \
6: \(\mathbf{z} \leftarrow \mathbf{B}(z_1, z_2)\) \
7: \(\Delta_1 \leftarrow \Delta'\Delta''\) \
8: \(u_1 \leftarrow \mathcal{U}(0, 1)\) \
9: **if** \(u_1 > \Delta_1\) **then** restart \
10: \(\mathbf{x} \leftarrow \mathbf{z} - \mathbf{c}\) \
11: \(\mathbf{t} \leftarrow \mathsf{JacobiAction}(\Sigma_\delta, \mathbf{x}, \sigma, 3)\) \
12: \(\Delta_2 \leftarrow \frac{1}{C}\exp\left(\frac{\mathbf{x}^t\mathbf{t}}{2\sigma_{\mathtt{sig}}^2}\right)\) \
13: \(u_2 \leftarrow \mathcal{U}(0, 1)\) \
14: **if** \(u_2 > \Delta_2\) **then** restart \
15: **return** \(\mathbf{z}\)

#### 4.2.3 Perturbation sampling: Presampler

Algorithm 11 samples the perturbation corresponding to the rounded covariance factor \(\hat{\mathbf{A}}\). The scaling parameter \(L\) places the intermediate samples on the denser lattice \(\frac{1}{L}R^2\), while the two Gaussian layers realize the covariance \(\Sigma_p' = \hat{\mathbf{A}}\hat{\mathbf{A}}^t + \mathbf{I}\).

**Algorithm 11** \(\mathsf{Presampler}\)

**Input:** A matrix \(\hat{\mathbf{A}} \in \frac{1}{p}R^{2\times 2}\), a standard deviation \(\eta\), and an integer \(L\). \
**Output:** A vector \(\mathbf{p} \in \frac{1}{L}R^2\) distributed close to \(D_{\frac{1}{L}R^2, \eta\sqrt{\Sigma_p'}}\), where \(\Sigma_p' = \hat{\mathbf{A}}\hat{\mathbf{A}}^t + \mathbf{I}\).

1: **for** \(i = 1\) **to** \(2d\) **do** \
2: &emsp;\(x_i \leftarrow \mathsf{SamplerZ}(0, L\eta)\) \
3: \(\mathbf{p}' \leftarrow \hat{\mathbf{A}}\mathbf{x}\) \
4: **for** \(i = 1\) **to** \(2d\) **do** \
5: &emsp;\(p_i \leftarrow \frac{1}{L}\mathsf{SamplerZ}(Lp_i', L\eta)\) \
6: **return** \(\mathbf{p}\)

#### 4.2.4 Ring Gaussian sampling: RingSamp

Algorithm 12 samples a ring element coefficient-wise from one-dimensional discrete Gaussians. In addition to the sampled ring element, it returns the correction factor

\[
\Delta = \frac{\rho_{\eta,\mathbf{c}}(R)}{\rho_\eta(R)} = \prod_{i=1}^{d} \frac{\rho_{\eta,c_i}(\mathbb{Z})}{\rho_\eta(\mathbb{Z})},
\]

which is used in the first rejection step of Sample.

<!-- PDF page 19 -->

**Algorithm 12** \(\mathsf{RingSamp}\)

**Input:** A center \(\mathbf{c} = (c_1, \ldots, c_d) \in R\), a standard deviation \(\eta\), the precomputed value \(r\), and a truncation order \(k_\Theta\). \
**Output:** A ring element \(\mathbf{v} \in R\) and a correction factor \(\Delta \approx \rho_{\eta,\mathbf{c}}(R)/\rho_\eta(R)\).

1: \(\Delta \leftarrow 1\) \
2: **for** \(i = 1\) **to** \(d\) **do** \
3: &emsp;\(v_i \leftarrow \mathsf{SamplerZ}(c_i, \eta)\) \
4: &emsp;\(\Delta_i \leftarrow \mathsf{ThetaDiv}(c_i, r, k_\Theta)\) \
5: &emsp;\(\Delta \leftarrow \Delta \cdot \Delta_i\) \
6: **return** \((\mathbf{v}, \Delta)\)

**Theta-function division.** Let \(\Delta(c) = \rho_{\eta,c}(\mathbb{Z})/\rho_\eta(\mathbb{Z})\). Using Poisson summation and the Jacobi triple-product identity, it can be expressed as

\[
\Delta(c) = \prod_{i=1}^{\infty}\left(1 + \frac{2\cos(2\pi c) - 2}{r^{2i-1} + r^{1-2i} + 2}\right), \qquad r = \exp(-2\pi^2\eta^2).
\]

The product converges rapidly, so it is truncated after \(k_\Theta\) terms. Since \(r\) is fixed for a parameter set, the powers of \(r\) and the corresponding denominators can be precomputed; only \(\cos(2\pi c)\) must be evaluated online.

**Algorithm 13** \(\mathsf{ThetaDiv}\)

**Input:** A center \(c \in \mathbb{R}\), the precomputed value \(r = \exp(-2\pi^2\eta^2)\), and a truncation order \(k_\Theta\). \
**Output:** An approximation of \(\Delta(c) = \rho_{\eta,c}(\mathbb{Z})/\rho_\eta(\mathbb{Z})\).

1: \(\Delta \leftarrow 1\) \
2: \(a \leftarrow \cos(2\pi c)\) \
3: **for** \(i = 1\) **to** \(k_\Theta\) **do** \
4: &emsp;\(\Delta \leftarrow \Delta \cdot \left(1 + \frac{2a - 2}{r^{2i-1} + r^{1-2i} + 2}\right)\) \
5: **return** \(\Delta\)

### 4.3 Design of Verif:

The verification is much simpler. On receiving a signature \((\omega, s)\) and a message \(M\), the verifier decompresses \(s\) into a polynomial \(s_1\), computes \(c = \mathtt{H}(\omega \Vert M \Vert \mathtt{pk})\), and reconstructs the full signature vector \(\mathbf{s} = (s_1, s_2)\). The defining congruence is

\[
s_2 - hs_1 \equiv c \quad (\mathrm{mod}\ q),
\]

and hence the verifier computes

\[
s_2 \equiv c + hs_1 \quad (\mathrm{mod}\ q).
\]

This computation takes place in \(R_q\) and, for a suitable choice of modulus \(q\), can be carried out very efficiently via the Number Theoretic Transform (NTT). Finally, the verifier checks that \(\lVert (\mathbf{s}_1, \mathbf{s}_2) \rVert^2 \le \gamma^2\) and accepts the signature only in this case.

The rejection bound \(\gamma\) is derived from the expected length of the vectors produced by Sample. Since these are morally Gaussian, they concentrate around their standard deviation; the slack parameter \(\tau\) is tuned so that the overwhelming majority of the vectors generated by Sample pass the rejection step: \(\gamma = \tau \cdot \sigma_{\mathtt{sig}} \cdot \sqrt{2d}\).

<!-- PDF page 20 -->

**Algorithm 14** \(\mathtt{Verif}\)

**Input:** A signature \((\omega, s)\) on \(M\), a public key \(\mathtt{pk} = (q, h, \sigma_{\mathtt{sig}}, \eta, \gamma)\). \
**Output:** Accept or reject.

1: \(s_1 \leftarrow \mathtt{Decompress}(s)\) \
2: **if** \(s_1 = \bot\) **then** Reject \
3: \(c \leftarrow \mathtt{H}(\omega \parallel M \parallel \mathtt{pk})\) \
4: \(s_2 \leftarrow c + hs_1 \bmod q\) \
5: **if** \(\lVert (\mathbf{s}_1, \mathbf{s}_2) \rVert^2 > \gamma^2\) **then return** Reject \
6: **return** Accept

### 4.4 Miscellaneous

This section gathers the auxiliary algorithms invoked by KeyGen, Sign, and Verif.

#### 4.4.1 Specifications of FFT and \(\mathsf{FFT}^{-1}\):

Algorithms 15 and 16 describe, respectively, the FFT over \(K_{\mathbb{R}}\) and its inverse.

**Algorithm 15** \(\mathsf{FFT}\)

**Input:** \(f \in K_{\mathbb{R}} = \mathbb{R}[X]/(X^d + 1)\). \
**Output:** The FFT representation of \(f\).

1: \(\zeta = \exp(i\pi/d)\) \
2: \(\varphi(f) \leftarrow (f(\zeta^1), f(\zeta^3), \ldots, f(\zeta^{2d-1}))\) \
3: **return** \(\varphi(f)\)

**Algorithm 16** \(\mathsf{FFT}^{-1}\)

**Input:** \(\mathbf{c} = (c_0, \ldots, c_{d-1}) \in \mathbb{C}^d\) such that \(c_{d-1-i} = \overline{c_i}\). \
**Output:** \(f \in K_{\mathbb{R}}\) such that \(\mathbf{c} = \varphi(f)\).

1: \(\zeta = \exp(i\pi/d)\) \
2: \(\mathbf{V} = \left(\overline{\zeta^{jk}}\right)_{j \in \mathbb{Z}_d, k \in \mathbb{Z}_{2d}^*}\) \
3: \(f \leftarrow \frac{1}{d} \cdot \mathbf{V}\mathbf{c}\) \
4: **return** \(f\)

#### 4.4.2 Integer Gaussian sampling: SamplerZ

The signing sampler requires arbitrary-centered integer Gaussian sampling at the two fixed standard deviations \(\eta\) and \(L\eta\), where \(L = 4\). To describe both cases uniformly, we write \(\bar{\eta} \in \{\eta, L\eta\}\). Our construction follows the integer Gaussian sampler of Falcon [PFH<sup>+</sup>22], specialized to the two fixed widths used by YuanYang.DSA.

Algorithm 17 obtains an arbitrary-centered sample by combining two subroutines: the half-Gaussian sampler BaseSampler and the Bernoulli rejection test BerExp.

<!-- PDF page 21 -->

**Algorithm 17** SamplerZ

**Input:** A center \(\mu \in \mathbb{R}\) and a standard deviation \(\bar\eta \in \{\eta, L\eta\}\). \
**Output:** An integer \(z \in \mathbb{Z}\) sampled from a distribution close to \(D_{\mathbb{Z},\mu,\bar\eta}\).

1: \(a \leftarrow \lfloor \mu \rfloor\) \
2: \(c \leftarrow \mu - a\) \
3: **while** \(1\) **do** \
4: &emsp;\(z_0 \leftarrow \texttt{BaseSampler}(\bar\eta)\) \
5: &emsp;\(b \leftarrow \mathcal{U}(\{0,1\})\) \
6: &emsp;\(z \leftarrow b + (2b-1)z_0\) \
7: &emsp;\(x \leftarrow \dfrac{(z-c)^2 - z_0^2}{2\bar\eta^2}\) \
8: &emsp;**if** \(\texttt{BerExp}(x, 1) = 1\) **then return** \(z + a\)

**RCDT base sampling.** Algorithm 18 samples from the centered half-Gaussian \(D^{+}_{\mathbb{Z},\bar\eta}\) using a 96-bit reverse cumulative distribution table \(\mathsf{RCDT}_{\bar\eta}\). For each parameter set, separate tables are provided for \(\bar\eta = \eta\) and \(\bar\eta = 4\eta\).

**Algorithm 18** BaseSampler

**Input:** A standard deviation \(\bar\eta \in \{\eta, L\eta\}\). \
**Output:** A nonnegative integer \(z_0\) sampled from a distribution close to \(D^{+}_{\mathbb{Z},\bar\eta}\).

1: \(u \leftarrow \mathcal{U}(\{0, \ldots, 2^{96} - 1\})\) \
2: \(z_0 \leftarrow 0\) \
3: **for** \(i = 0\) **to** \(\mathrm{len}(\mathsf{RCDT}_{\bar\eta}) - 1\) **do** \
4: &emsp;\(z_0 \leftarrow z_0 + \llbracket u < \mathsf{RCDT}_{\bar\eta}[i] \rrbracket\) \
5: **return** \(z_0\)

In the reference implementation, every 96-bit threshold is stored as three 32-bit limbs. Tables 1 and 2 list the corresponding complete integer thresholds for all parameter sets.

**Table 1:** RCDT thresholds used by `BaseSampler` at standard deviation \(\eta\).

| \(i\) | \(\mathsf{RCDT}_\eta[i]\) / \(d = 512\), \(\eta = 1.026\) | \(\mathsf{RCDT}_\eta[i]\) / \(d = 1024\), \(\eta = 0.974\) | \(\mathsf{RCDT}_\eta[i]\) / \(d = 2048\), \(\eta = 0.899\) |
| --- | --- | --- | --- |
| 0 | 34 865 012 908 650 868 144 707 915 501 | 33 184 765 138 833 518 093 412 043 706 | 31 588 619 392 639 700 572 488 302 970 |
| 1 | 7 275 680 111 900 916 072 112 508 013 | 6 003 334 535 413 659 071 708 200 966 | 4 931 210 010 448 158 513 954 395 550 |
| 2 | 639 813 060 982 194 083 955 722 052 | 411 077 055 761 821 968 350 987 348 | 260 649 502 342 656 826 968 743 039 |
| 3 | 22 519 414 226 109 127 103 122 033 | 10 107 031 860 821 288 740 123 852 | 4 424 933 144 200 052 363 665 142 |
| 4 | 310 691 074 910 044 736 286 254 | 87 520 252 750 386 145 193 961 | 23 711 420 554 445 033 494 971 |
| 5 | 1 666 494 246 248 217 449 628 | 265 097 006 637 069 927 572 | 39 884 972 986 093 141 857 |
| 6 | 3 464 131 885 340 719 787 | 280 201 182 929 081 019 | 21 023 577 635 896 876 |
| 7 | 2 787 163 525 452 926 | 103 261 853 947 769 | 3 470 664 864 187 |
| 8 | 867 560 125 521 | 13 264 403 122 | 179 412 737 |
| 9 | 104 454 032 | 593 839 | 2904 |
| 10 | 4864 | 9 | – |

<!-- PDF page 22 -->

**Table 2:** RCDT thresholds used by `BaseSampler` at standard deviation \(4\eta\).

| \(i\) | \(\mathsf{RCDT}_{4\eta}[i]\) / \(d = 512\), \(4\eta = 4.104\) | \(\mathsf{RCDT}_{4\eta}[i]\) / \(d = 1024\), \(4\eta = 3.896\) | \(\mathsf{RCDT}_{4\eta}[i]\) / \(d = 2048\), \(4\eta = 3.596\) |
| --- | --- | --- | --- |
| 0 | 65 189 579 802 234 483 245 806 349 635 | 64 509 704 494 613 519 003 435 694 854 | 63 850 926 995 224 426 193 104 732 411 |
| 1 | 51 561 624 774 198 811 465 316 619 118 | 50 268 183 552 486 540 306 059 106 821 | 49 021 686 337 848 591 519 756 024 799 |
| 2 | 39 094 882 779 319 188 737 911 676 172 | 37 366 732 742 758 300 980 661 039 798 | 35 722 016 661 244 523 262 505 610 059 |
| 3 | 28 347 812 106 349 510 342 704 182 308 | 26 424 426 944 894 272 440 191 476 808 | 24 629 142 403 956 998 198 386 088 286 |
| 4 | 19 617 252 308 857 507 705 590 438 139 | 17 735 477 648 030 101 925 850 863 040 | 16 024 583 343 621 402 856 826 192 417 |
| 5 | 12 933 675 691 266 905 580 348 321 346 | 11 275 756 110 523 620 537 400 095 462 | 9 817 401 852 675 083 142 425 124 655 |
| 6 | 8 112 081 847 357 840 100 943 486 700 | 6 779 526 826 994 225 867 185 622 697 | 5 653 106 137 683 492 812 801 537 935 |
| 7 | 4 834 246 228 491 509 074 986 080 991 | 3 849 502 533 121 790 597 675 416 392 | 3 054 921 715 989 399 003 263 518 718 |
| 8 | 2 734 346 440 299 545 797 520 364 445 | 2 061 854 104 874 944 651 978 079 096 | 1 547 344 098 049 058 224 006 187 599 |
| 9 | 1 466 622 118 438 790 972 514 532 555 | 1 040 723 905 965 223 490 022 891 997 | 733 819 513 069 945 270 657 907 720 |
| 10 | 745 405 162 335 652 034 327 687 446 | 494 628 846 210 489 013 668 729 045 | 325 553 735 607 354 821 864 418 690 |
| 11 | 358 751 713 824 355 446 596 047 792 | 221 200 526 322 343 481 656 259 045 | 135 009 170 300 551 134 927 762 198 |
| 12 | 163 411 031 419 351 021 426 348 632 | 93 024 483 711 846 538 022 165 491 | 52 304 230 493 083 819 972 714 065 |
| 13 | 70 412 012 631 826 631 836 512 227 | 36 769 844 677 110 298 494 241 167 | 18 919 518 985 797 699 072 817 360 |
| 14 | 28 688 690 052 092 793 535 099 065 | 13 654 629 288 802 444 698 297 338 | 6 386 805 835 760 000 870 234 399 |
| 15 | 11 048 865 632 958 460 386 323 264 | 4 762 092 603 806 501 906 791 752 | 2 011 344 345 995 864 380 119 476 |
| 16 | 4 020 983 265 309 121 445 603 064 | 1 559 206 427 134 231 966 249 850 | 590 704 713 847 661 058 129 119 |
| 17 | 1 382 407 540 015 860 454 855 155 | 479 152 442 753 771 049 033 867 | 161 736 333 805 566 255 124 117 |
| 18 | 448 874 926 532 056 705 794 701 | 138 165 663 876 854 536 411 712 | 41 274 927 308 148 870 083 877 |
| 19 | 137 628 567 053 027 894 985 806 | 37 375 596 383 132 908 110 694 | 9 815 423 193 275 698 251 308 |
| 20 | 39 838 685 715 339 722 601 810 | 9 483 185 744 083 096 486 965 | 2 174 653 490 591 487 827 141 |
| 21 | 10 885 362 990 803 674 034 764 | 2 256 444 858 315 240 890 052 | 448 801 127 680 964 042 958 |
| 22 | 2 807 104 300 414 213 809 913 | 503 424 195 606 037 096 723 | 86 264 853 456 435 708 375 |
| 23 | 683 116 807 559 170 331 698 | 105 298 961 076 191 368 018 | 15 440 831 289 465 535 648 |
| 24 | 156 856 025 341 724 616 114 | 20 646 323 431 023 682 939 | 2 573 425 378 205 109 846 |
| 25 | 33 980 634 559 817 011 091 | 3 794 402 903 101 019 785 | 399 309 390 656 089 231 |
| 26 | 6 944 557 823 802 695 194 | 653 558 451 086 170 971 | 57 679 617 750 363 150 |
| 27 | 1 338 761 917 492 445 003 | 105 494 075 133 848 526 | 7 755 544 804 570 260 |
| 28 | 243 429 989 889 564 019 | 15 956 601 191 152 904 | 970 611 231 555 775 |
| 29 | 41 747 095 565 911 621 | 2 261 469 262 337 600 | 113 055 240 460 699 |
| 30 | 6 751 995 741 732 289 | 300 297 093 655 128 | 12 255 209 653 836 |
| 31 | 1 029 832 259 716 469 | 37 359 102 048 791 | 1 236 261 527 981 |
| 32 | 148 117 441 963 891 | 4 354 151 992 435 | 116 047 759 010 |
| 33 | 20 087 699 846 889 | 475 391 734 482 | 10 136 295 669 |
| 34 | 2 568 734 431 832 | 48 620 722 141 | 823 794 830 |
| 35 | 309 710 181 244 | 4 657 956 281 | 62 292 958 |
| 36 | 35 206 492 902 | 417 982 013 | 4 382 511 |
| 37 | 3 773 167 493 | 35 131 219 | 286 849 |
| 38 | 381 234 017 | 2 765 594 | 17 465 |
| 39 | 36 313 382 | 203 904 | 988 |
| 40 | 3 260 763 | 14 078 | 51 |
| 41 | 276 017 | 909 | 2 |
| 42 | 22 023 | 54 | – |
| 43 | 1655 | 2 | – |
| 44 | 116 | – | – |
| 45 | 7 | – | – |

**Fixed-point exponential approximation.** Algorithm 19 implements the fixed-point polynomial approximation of \(ccs \cdot \exp(-x)\) required by `BerExp`. The approximation coefficients are inherited from the Falcon sampler.

<!-- PDF page 23 -->

**Algorithm 19** ApproxExp

**Input:** Values \(x \in [0, \ln 2]\) and \(ccs \in [0, 1]\). \
**Output:** An integer approximation of \(2^{63} \cdot ccs \cdot \exp(-x)\).

1: \(C \leftarrow \begin{bmatrix} \mathtt{0x00000004741183A3}, & \mathtt{0x00000036548CFC06}, & \mathtt{0x0000024FDCBF140A}, \\ \mathtt{0x0000171D939DE045}, & \mathtt{0x0000D00CF58F6F84}, & \mathtt{0x000680681CF796E3}, \\ \mathtt{0x002D82D8305B0FEA}, & \mathtt{0x011111110E066FD0}, & \mathtt{0x0555555555070F00}, \\ \mathtt{0x155555555581FF00}, & \mathtt{0x400000000002B400}, & \mathtt{0x7FFFFFFFFFFF4800}, \\ \mathtt{0x8000000000000000} \end{bmatrix}\) \
2: \(y \leftarrow C[0]\) \
3: \(z \leftarrow \lfloor 2^{63} \cdot x \rfloor\) \
4: **for** \(u = 1\) **to** \(12\) **do** \
5: &emsp;\(y \leftarrow C[u] - \bigl((z \cdot y) \gg 63\bigr)\) \
6: \(z \leftarrow \lfloor 2^{63} \cdot ccs \rfloor\) \
7: \(y \leftarrow (z \cdot y) \gg 63\) \
8: **return** \(y\)

**Bernoulli exponential sampling.** Algorithm 20 returns 1 with probability approximately \(ccs \cdot \exp(-x)\) using ApproxExp and a byte-wise comparison with uniform random bits. In Algorithm 17, it is invoked with \(ccs = 1\).

**Algorithm 20** BerExp

**Input:** Values \(x \ge 0\) and \(ccs \in [0, 1]\). \
**Output:** A bit equal to 1 with probability approximately \(ccs\exp(-x)\).

1: \(s \leftarrow \lfloor x / \ln 2 \rfloor\) \
2: \(r \leftarrow x - s \cdot \ln 2\) \
3: \(s \leftarrow \min(s, 63)\) \
4: \(z \leftarrow \bigl(2 \cdot \texttt{ApproxExp}(r, ccs) - 1\bigr) \gg s\) &emsp; \(\triangleright\) \(z \approx 2^{64} ccs\exp(-x)\) \
5: \(i \leftarrow 64\) \
6: **do** \
7: &emsp;\(i \leftarrow i - 8\) \
8: &emsp;\(w \leftarrow \mathsf{UniformBits}(8) - \bigl((z \gg i) \mathbin{\&} \mathtt{0xFF}\bigr)\) \
9: **while** \((w = 0) \wedge (i > 0)\) \
10: **return** \(\llbracket w < 0 \rrbracket\)

#### 4.4.3 Specifications of Compress and Decompress:

We use an rANS-based encoding following the strategy of [ZJR<sup>+</sup>25]. Each coefficient is decomposed into a sign bit, \(\ell\) low bits, and a high part. The sign bits and low bits are stored directly, while the high parts are compressed by rANS. The parameter \(\ell\) controls the compression level.

We also adopt the secure rANS checks of [ZJR<sup>+</sup>25]: the encoder starts from a fixed public state, and the decoder accepts only if the final state is correct and the rANS input is fully consumed. The output is padded to the fixed length \(slen\), so no extra length field is needed.

<!-- PDF page 24 -->

**Algorithm 21** rANSEncode

**Input:** The radix \(b\), the state interval \(I\), the fixed initial state \(x_{\mathsf{init}} \in I\), the packed-state width \(w\), the symbol intervals \(\{I_a\}_{a \in \mathcal{H}}\), and symbols \((a_1, \ldots, a_n) \in \mathcal{H}^n\). \
**Output:** A rANS string, or \(\perp\).

1: \(x \leftarrow x_{\mathsf{init}}\) \
2: \(j \leftarrow -1\) \
3: **for** \(i = n\) **downto** \(1\) **do** \
4: &emsp;**if** \(a_i \notin \mathcal{H}\) **then return** \(\perp\) \
5: &emsp;**while** \(x \notin I_{a_i}\) **do** \
6: &emsp;&emsp;\(str_j \leftarrow x \bmod b\) \
7: &emsp;&emsp;\(j \leftarrow j - 1\) \
8: &emsp;&emsp;\(x \leftarrow \lfloor x / b \rfloor\) \
9: &emsp;\(x \leftarrow C(a_i, x)\) \
10: \((str_{j-w+1}, \ldots, str_j) \leftarrow \mathsf{PackState}_w(x)\) \
11: **return** \((str_{j-w+1}, \ldots, str_j, str_{j+1}, \ldots, str_{-1})\)

**Algorithm 22** rANSDecode

**Input:** The radix \(b\), the state interval \(I\), the fixed initial state \(x_{\mathsf{init}} \in I\), the packed-state width \(w\), the number of symbols \(n\), and a rANS string \((str_1, \ldots, str_N)\). \
**Output:** The decoded symbols \((a_1, \ldots, a_n) \in \mathcal{H}^n\), or \(\perp\).

1: **if** \(w > N\) **then return** \(\perp\) \
2: \(x \leftarrow \mathsf{UnpackState}_w(str_1, \ldots, str_w)\) \
3: \(j \leftarrow w + 1\) \
4: **if** \(x \notin I\) **then return** \(\perp\) \
5: **for** \(i = 1\) **to** \(n\) **do** \
6: &emsp;\((a_i, x) \leftarrow D(x)\) \
7: &emsp;**if** \(a_i \notin \mathcal{H}\) **then return** \(\perp\) \
8: &emsp;**while** \(x \notin I\) **do** \
9: &emsp;&emsp;**if** \(j > N\) **then return** \(\perp\) \
10: &emsp;&emsp;\(x \leftarrow b \cdot x + str_j\) \
11: &emsp;&emsp;\(j \leftarrow j + 1\) \
12: **if** \(x \ne x_{\mathsf{init}}\) **then return** \(\perp\) \
13: **if** \(j \ne N + 1\) **then return** \(\perp\) \
14: **return** \((a_1, \ldots, a_n)\)

<!-- PDF page 25 -->

**Algorithm 23** Compress

**Input:** A polynomial \(s = \sum_{i=0}^{d-1} s_i X^i \in R = \mathbb{Z}[X]/(X^d + 1)\), an integer \(\ell\), and an integer \(slen\). \
**Output:** A compressed representation \(str\) of \(s\) of bitsize \(slen\), or \(\perp\).

1: \(\vec{h} \leftarrow ()\) \
2: \(str_{\mathsf{aux}} \leftarrow \{\}\) \
3: **for** \(i = 0\) **to** \(d - 1\) **do** \
4: &emsp;\(a_i \leftarrow \lvert s_i \rvert\) \
5: &emsp;\(\sigma_i \leftarrow 1\) if \(s_i < 0\), and \(\sigma_i \leftarrow 0\) otherwise \
6: &emsp;\(l_i \leftarrow a_i \bmod 2^{\ell}\) \
7: &emsp;\(h_i \leftarrow a_i \gg \ell\) \
8: &emsp;**if** \(h_i \notin \mathcal{H}\) **then return** \(\perp\) \
9: &emsp;\(\vec{h} \leftarrow \vec{h} \Vert h_i\) \
10: &emsp;\(str_{\mathsf{aux}} \leftarrow str_{\mathsf{aux}} \Vert \sigma_i \Vert \mathsf{bin}_\ell(l_i)\) \
11: \(str_{\mathsf{rANS}} \leftarrow \texttt{rANSEncode}_{\mathsf{rp}}(\vec{h})\) \
12: **if** \(str_{\mathsf{rANS}} = \perp\) **then return** \(\perp\) \
13: \(str \leftarrow str_{\mathsf{rANS}} \Vert str_{\mathsf{aux}} \Vert 1\) \
14: **if** \(\lvert str \rvert > slen\) **then return** \(\perp\) \
15: \(str \leftarrow str \Vert 0^{slen - \lvert str \rvert}\) \
16: **return** \(str\)

**Algorithm 24** Decompress

**Input:** A bitstring \(str\) of bitsize \(slen\) and an integer \(\ell\). \
**Output:** A polynomial \(s = \sum_{i=0}^{d-1} s_i X^i \in R = \mathbb{Z}[X]/(X^d + 1)\), or \(\perp\).

1: **if** \(\lvert str \rvert \ne slen\) **then return** \(\perp\) \
2: Parse \(str\) as \(str' \Vert 1 \Vert 0^t\) for some \(t \ge 0\), where the displayed 1 is the last nonzero bit of \(str\) \
3: **if** no such bit exists **then return** \(\perp\) \
4: **if** \(\lvert str' \rvert < d(\ell + 1)\) **then return** \(\perp\) \
5: \(str_{\mathsf{rANS}} \leftarrow str'[0 : \lvert str' \rvert - d(\ell + 1)]\) \
6: \(str_{\mathsf{aux}} \leftarrow str'[\lvert str' \rvert - d(\ell + 1) : ]\) \
7: \((h_0, \ldots, h_{d-1}) \leftarrow \texttt{rANSDecode}_{\mathsf{rp}}(str_{\mathsf{rANS}}, d)\) \
8: **if** \((h_0, \ldots, h_{d-1}) = \perp\) **then return** \(\perp\) \
9: **for** \(i = 0\) **to** \(d - 1\) **do** \
10: &emsp;Parse the next \(\ell + 1\) bits of \(str_{\mathsf{aux}}\) as \(\sigma_i \Vert \mathsf{bin}_\ell(l_i)\) \
11: &emsp;\(a_i \leftarrow (h_i \ll \ell) + l_i\) \
12: &emsp;**if** \(a_i = 0\) **and** \(\sigma_i = 1\) **then return** \(\perp\) \
13: &emsp;\(s_i \leftarrow -a_i\) if \(\sigma_i = 1\), and \(s_i \leftarrow a_i\) otherwise \
14: **return** \(s = \sum_{i=0}^{d-1} s_i X^i\)

### 4.5 List of parameters

For convenience, the concrete values of all parameters introduced in this section are summarised in Table 3.

<!-- PDF page 26 -->

**Table 3:** List of parameters for YuanYang.DSA

|  | YuanYang.DSA–512 | YuanYang.DSA–1024 | YuanYang.DSA–2048 |
| --- | --- | --- | --- |
| ring degree \(d\) | 512 | 1024 | 2048 |
| dimension \(2d\) | 1024 | 2048 | 4096 |
| modulus \(q\) | 2689 | 4481 | 7681 |
| salt length \(\lambda + 80\) | 208 | 336 | 592 |
| smoothing \(\eta\) | 1.026 | 0.974 | 0.928 |
| smoothness \(\epsilon\) | \(2^{-29}\) | \(2^{-26}\) | \(2^{-23.5}\) |
| scaling \(\chi\) | 1.016 | 1.012 | 1.017 |
| precision \((p_1, p_2)\) | \((2^{11}, 2^{22})\) | \((2^{11}, 2^{22})\) | \((2^{11}, 2^{22})\) |
| repetitions \(M\) | 1.1 | 1.1 | 1.1 |
| \(\mathsf{Norm}_{fg}\) | 2840 | 5076 | 9000 |
| \(\mathsf{LossBound}\) | 3.8 | 22 | 128 |
| quality \(\alpha\) | 1.29 | 1.4 | 1.43 |
| lower radius \(R_-\) | 49.1 | 63.12 | 82.63 |
| upper radius \(R_+\) | 58.0 | 78.41 | 103.98 |
| signature width \(\sigma_{\mathtt{sig}}\) | 69.768 | 92.40825 | 128.262 |
| \(\sigma\) | 68 | 1518/16 | 255/2 |
| slack \(\tau\) | 1.047 | 1.033 | 1.010 |
| rejection bound \(\gamma\) | 2337 | 4317 | 7641 |

## 5 Security Statements and Analyses

### 5.1 Provable security

The provable security of YuanYang.DSA relies on the following hardness assumption.

**Definition 5.1 (\(t\)-\(\mathscr{R}\)-ISIS).** The Ring Inhomogeneous Short Integer Solution problem relative to the NTRU trapdoor algorithm \(\mathsf{TpdGen}\) with parameters \(m, q > 0\) and \(\alpha, \beta > 0\) is defined via the game \(t\)-\(\mathscr{R}\)-ISIS in Fig. 4. The advantage of \(\mathsf{A}\) is defined as

\[
\mathsf{Adv}^{t\text{-}\mathscr{R}\text{-}\mathsf{ISIS}}_{m,q,\alpha,\beta,\mathsf{A}} = \Pr[t\text{-}\mathscr{R}\text{-}\mathsf{ISIS}_{m,q,\alpha,\beta}(\mathsf{A}) \Rightarrow 1].
\]

**Game** \(t\)-\(\mathscr{R}\)-\(\mathsf{ISIS}_{m,q,\alpha,\beta}(\mathsf{A})\)

1: **for** \(i \in [m]\) **do** \
2: &emsp;\((h_i, \cdot, \cdot) \leftarrow \mathsf{TpdGen}(q, \alpha)\) \
3: **for** \(j \in [t]\) **do** \
4: &emsp;\(c_j \leftarrow \mathscr{R}_q\) \
5: \((j, u, v_1, \ldots, v_m) \leftarrow \mathsf{A}(h_1, \ldots, h_m, c_1, \ldots, c_t)\) \
6: **return** \(\llbracket u - \sum_i h_i \cdot v_i = c_j \wedge \lVert (u, v_1, \ldots, v_m) \rVert \le \beta \rrbracket\)

Fig. 4: Games defining \(t\)-\(\mathscr{R}\)-\(\mathsf{ISIS}_{m,q,\alpha,\beta}\)

**Theorem 5.2 (Unforgeability).** Let \(\mathsf{A}\) be any adversary against the **UF-CMA** security of YuanYang.DSA running in time \(t_{\mathsf{A}}\), making at most \(Q_s\) signing queries and \(Q_{\mathsf{H}}\) random oracle queries. Then there exists an adversary \(\mathsf{B}\) against \((Q_{\mathsf{H}} + 1)\)-\(\mathscr{R}\)-**ISIS** running in time \(t_{\mathsf{B}} \approx t_{\mathsf{A}}\) such that, for all \(C_s \in \mathbb{N}^{\ge 1}\) and \(a_p, a_u \in \mathbb{R}^{>1}\),

<!-- PDF page 27 -->

\[
\mathsf{Adv}^{Q_s\text{-}\mathbf{UF\text{-}CMA}}_{\text{YuanYang.DSA},\mathsf{A}} \le \left( r_u^{C_s} \cdot \left( r_p^{C_s} \cdot \mathsf{Adv}^{(Q_{\mathsf{H}}+1)\text{-}\mathscr{R}\text{-}\mathbf{ISIS}}_{1,q,\alpha,\beta,\mathsf{B}} \right)^{\frac{a_p-1}{a_p}} \right)^{\frac{a_u-1}{a_u}} + \sum_{i=0}^{Q_s-1} \binom{C_s}{i} (1 - p_{\mathsf{Sample},\beta})^{C_s-i} (p_{\mathsf{Sample},\beta})^i + \frac{Q_s(C_s + Q_{\mathsf{H}})}{2^k},
\]

where

- \(p_{\mathsf{Sample},\beta}\) is the minimum, over \((\mathbf{B}, \cdot) \in \mathsf{TpdGen}\) and \(c \in \mathscr{R}_q\), of

  \[
  \Pr_{(s_1,s_2) \leftarrow \mathsf{Sample}(\mathbf{B},s,(0,c))} [\lVert (s_1, s_2) \rVert \le \beta].
  \]

- \(r_u = R_{a_u}(\mathscr{P} \Vert \mathscr{Q}_h)\) with \(\mathscr{P} = \mathcal{U}(\mathscr{R}_q)\) and \(\mathscr{Q}_h\) the distribution of \(s_2 - hs_1 \bmod q\), where \(s_1, s_2 \sim D_{\mathscr{R},s}\) and \((\cdot, h) \in \mathsf{TpdGen}\)
- \(r_p = R_{a_p}(\mathsf{Sample}(\mathbf{B}, s, (0,c)) \Vert D_{\Lambda(\mathbf{B}),s,(0,c)})\).

*Proof.* Consider the sequence of games defined in Fig. 5.

*Game \(G_0\).* This is the unforgeability game for YuanYang.DSA. We have

\[
\Pr[G_0^{\mathsf{A}} \Rightarrow 1] = \mathsf{Adv}^{Q_s\text{-}\mathbf{UF\text{-}CMA}}_{\text{YuanYang.DSA},\mathsf{A}}.
\]

*Game \(G_1\).* This game is identical to the previous one, except that it aborts whenever the total number of preimages sampled by the signing oracle — counting repetitions — exceeds the threshold \(C_s\).

*Claim.* For \(p_{\mathsf{Sample},\beta} = \min_{c \in \mathscr{R}_q} \Pr_{(s_1,s_2) \leftarrow \mathsf{Sample}(\mathbf{B},s,(0,c))} [\lVert (s_1, s_2) \rVert_2 \le \beta]\) it holds that

\[
\left\lvert \Pr[G_0^{\mathsf{A}} \Rightarrow 1] - \Pr[G_1^{\mathsf{A}} \Rightarrow 1] \right\rvert \le \sum_{i=0}^{Q_s-1} \binom{C_s}{i} (1 - p_{\mathsf{Sample},\beta})^{C_s-i} (p_{\mathsf{Sample},\beta})^i.
\]

*Proof.* Model the experiment by a binomial random variable \(X \sim B(C_s, p_{\mathsf{Sample},\beta})\): we run \(C_s\) Bernoulli trials of success probability \(p_{\mathsf{Sample},\beta}\), where each trial corresponds to a preimage produced by \(\mathsf{Sample}\) in the signing oracle, and is declared successful when \(\lVert (s_1, s_2) \rVert_2 \le \beta\). The total number of successes equals the number of signing queries we can answer; since we must answer \(Q_s\) queries, the bound of interest is \(\Pr[X < Q_s]\), which is exactly the claim. \(\square\)

*Game \(G_2\).* This game is identical to the previous one, except that the signing oracle \(\mathsf{Sign}\) aborts whenever the random oracle has already been queried on the same public key, salt \(\mathsf{r}\), and message \(M\). To simplify subsequent hybrids, we introduce a new random oracle \(\mathsf{H}'\) that shares the table \(\mathscr{H}\) with \(\mathsf{H}\) but aborts on inputs already seen; the signing oracle then calls \(\mathsf{H}'\) in place of \(\mathsf{H}\).

*Claim.* \(\left\lvert \Pr[G_1^{\mathsf{A}} \Rightarrow 1] - \Pr[G_2^{\mathsf{A}} \Rightarrow 1] \right\rvert \le \frac{Q_s(C_s + Q_{\mathsf{H}})}{2^k}\).

*Proof.* The salt \(\mathsf{r}\) is drawn uniformly at random from \(\{0,1\}^k\) for every signing query. The set \(\mathscr{H}\) contains at most \(C_s + Q_{\mathsf{H}}\) entries, since each query to \(\mathsf{H}\) or \(\mathsf{H}'\) adds at most one entry, and there are at most \(C_s\) implicit queries via \(\mathsf{Sign}\) together with \(Q_{\mathsf{H}}\) direct ones. Hence the probability that the freshly chosen salt collides with a previous query is at most \((C_s + Q_{\mathsf{H}})/2^k\), and summing over \(Q_s\) queries to \(\mathsf{Sign}\) yields the claimed bound. \(\square\)

*Game \(G_3\).* This game is identical to the previous one, except that the random oracle \(\mathsf{H}'\) no longer returns a uniformly random element \(c \leftarrow \mathscr{R}_q\). Instead, it samples \(s_1, s_2 \leftarrow D_{\mathscr{R},s}\) and sets \(c = s_2 - h \cdot s_1 \bmod q\), where \(h\) is the public key. For later use, \(s_1\) and \(s_2\) are returned alongside the random-oracle output (recall that \(\mathsf{H}'\) is not exposed to the adversary).

*Claim.* For \(h \in \mathscr{R}\), let \(\mathscr{P} = \mathcal{U}(\mathscr{R}_q)\) and let \(\mathscr{Q}_h\) be the distribution of \(s_2 - h \cdot s_1 \bmod q\), where \(s_1, s_2 \leftarrow D_{\mathscr{R},s}\). Then, for any \(a_u \in (1, \infty)\),

\[
\Pr[G_2^{\mathsf{A}} \Rightarrow 1] \le \left( R_{a_u}(\mathscr{P} \Vert \mathscr{Q}_h)^{C_s} \cdot \Pr[G_3^{\mathsf{A}} \Rightarrow 1] \right)^{\frac{a_u-1}{a_u}}
\]

<!-- PDF page 28 -->

**Fig. 5:** Games for the proof of Theorem 5.2.

Games \(G_0 - G_5\)

1: \(\mathscr{H}, \mathscr{Q} \leftarrow \emptyset\) \
2: \(cnt \leftarrow 0\) \
3: \((\mathbf{B}, h) \leftarrow \mathsf{Gen}\) \
4: \((M^*, \mathtt{sig}^*) \leftarrow \mathsf{A}^{\mathsf{Sign}(\cdot), \mathsf{H}(\cdot,\cdot,\cdot)}(h)\) \
5: **return** \(\llbracket \mathsf{Verify}(h, M^*, \mathtt{sig}^*) = 1 \wedge (M^*, \cdot) \notin \mathscr{Q} \rrbracket\)

Oracle \(\mathsf{Sign}(M)\)

1: **repeat** \
2: &emsp;\(cnt \leftarrow cnt + 1\) &emsp; \(/\ G_1 - G_5\) \
3: &emsp;**if** \(cnt > C_s\) &emsp; \(/\ G_1 - G_5\) \
4: &emsp;&emsp;**abort** &emsp; \(/\ G_1 - G_5\) \
5: &emsp;\(\mathsf{r} \leftarrow \{0,1\}^k\) \
6: &emsp;\(c = \mathsf{H}(h, \mathsf{r}, \mathsf{m})\) &emsp; \(/\ G_0 - G_1\) \
7: &emsp;\((c, s_1, s_2) \leftarrow \mathsf{H}'(h, \mathsf{r}, \mathsf{m})\) &emsp; \(/\ G_2 - G_5\) \
8: &emsp;\((s_1, s_2) \leftarrow \mathsf{Sample}(\mathbf{B}, s, (0, c))\) &emsp; \(/\ G_0 - G_3\) \
9: &emsp;\((s_1, s_2) \leftarrow D_{\Lambda(\mathbf{B}),s,(0,c)}\) &emsp; \(/\ G_4\) \
10: **until** \(\lVert (s_1, s_2) \rVert \le \beta\) \
11: \(\mathsf{sig} \leftarrow (\mathsf{r}, s_1)\) \
12: \(\mathscr{Q} \leftarrow \mathscr{Q} \cup \{(M, \mathtt{sig})\}\) \
13: **return** \(\mathtt{sig}\)

Oracle \(\mathsf{H}'(h, r, M)\)

1: **if** \(\exists\ c\ s.t.\ (c, h, r, M) \in \mathscr{H}\) \
2: &emsp;**abort** \
3: \(c \leftarrow \mathscr{R}_q\) \
4: \((s_1, s_2) \leftarrow (\perp, \perp)\) \
5: \(s_1, s_2 \leftarrow D_{\mathscr{R},s}\) &emsp; \(/\ G_3 - G_5\) \
6: \(c \leftarrow s_2 - h \cdot s_1 \bmod q\) &emsp; \(/\ G_3 - G_5\) \
7: \(\mathscr{H} \leftarrow \mathscr{H} \cup \{(c, h, r, M)\}\) \
8: **return** \((c, s_1, s_2)\)

Oracle \(\mathsf{H}(h, r, M)\)

1: **if** \(\exists\ c\ s.t.\ (c, h, r, M) \in \mathscr{H}\) \
2: &emsp;**return** \(c\) \
3: \(c \leftarrow \mathscr{R}_q\) \
4: \(\mathscr{H} \leftarrow \mathscr{H} \cup \{(c, h, r, M)\}\) \
5: **return** \(c\)

<!-- PDF page 29 -->

*Proof.* Define two underlying distributions for a \((Q+1)\)-tuple of random variables \((c_0 = (\mathbf{B}, h), c_1, \ldots, c_Q)\).

\(\bar{\mathscr{P}}\) \
\((\mathbf{B}, h) \xleftarrow{s} \mathsf{TpdGen}\) \
**for** \(i \in [Q]\) \
&emsp;\(c_i \leftarrow \mathscr{R}_q\) \
**return** \(((\mathbf{B}, h), c_1, \ldots, c_Q)\)

\(\bar{\mathscr{Q}}\) \
\((\mathbf{B}, h) \leftarrow \mathsf{TpdGen}\) \
**for** \(i \in [Q]\) \
&emsp;\((s_1, s_2) \leftarrow D_{\mathscr{R},s}\) \
&emsp;\(c_i = s_2 - h \cdot s_1 \bmod q\) \
**return** \(((\mathbf{B}, h), c_1, \ldots, c_Q)\)

These distributions describe the underlying distributions of \(G_2\) and \(G_3\). By the data processing inequality it holds that, for any \(a \in (1, \infty)\),

\[
R_a(G_2 \Vert G_3) \le R_a(\bar{\mathscr{P}} \Vert \bar{\mathscr{Q}}).
\]

Let the marginal distribution of \(c_i\) be denoted by \(\bar{\mathscr{P}}_i\) (\(\bar{\mathscr{Q}}_i\) resp.) and the distribution of \(c_i\) conditioned on \(c_{<i} = (c_0, \ldots, c_{i-1})\) as \(\bar{\mathscr{P}}_{i\vert c_{<i}}\) (\(\bar{\mathscr{Q}}_{i\vert c_{<i}}\) resp.). Since the distribution of \(c_0 = (\mathbf{B}, h)\) is the same for \(\bar{\mathscr{P}}\) and \(\bar{\mathscr{Q}}\), it holds that

\[
R_a(\bar{\mathscr{P}}_0 \Vert \bar{\mathscr{Q}}_0) = 1.
\]

For the conditional distributions, note that random variable \(c_i\) is independent of the previous random variables \(c_1, \ldots, c_{i-1}\). However, \(c_i\) might depend on \(h\) and thus on random variable \(c_0 = (\mathbf{B}, h)\). Hence for all \(i \in [Q+1]\),

\[
\begin{aligned}
R_a(\bar{\mathscr{P}}_{i\vert c_{<i}} \Vert \bar{\mathscr{Q}}_{i\vert c_{<i}}) &= R_a(\bar{\mathscr{P}}_{i\vert (c_0,\ldots,c_{i-1})} \Vert \bar{\mathscr{Q}}_{i\vert (c_0,\ldots,c_{i-1})}) \\
&= R_a(\mathscr{P} \Vert \bar{\mathscr{Q}}_{i\vert c_0}) \\
&= R_a(\mathscr{P} \Vert \mathscr{Q}_h),
\end{aligned}
\]

where \(\mathscr{P} = \mathcal{U}(R_q)\) and \(\mathscr{Q}_h\) is the distribution of \(s_2 - h \cdot s_1 \bmod q\) where \(s_1, s_2 \leftarrow D_{R,s}\). Note that \(h\) does not occur in distribution \(\mathscr{P}\) because the individual random variables \(c_i\) (for \(i \ge 1\)) are independent of \(h\). It then follows that

\[
R_a(\bar{\mathscr{P}} \Vert \bar{\mathscr{Q}}) \le R_a(\mathscr{P} \Vert \mathscr{Q}_h)^Q.
\]

Finally, we obtain

\[
\Pr[G_3^{\mathsf{A}} \Rightarrow 1] \ge \frac{\Pr[G_2^{\mathsf{A}} \Rightarrow 1]^{\frac{a}{a-1}}}{R_a(G_2 \Vert G_3)} \ge \frac{\Pr[G_2^{\mathsf{A}} \Rightarrow 1]^{\frac{a}{a-1}}}{R_a(\mathscr{P} \Vert \mathscr{Q}_h)^Q}.
\]

The claim follows by setting \(Q = C_s\) due to at most \(C_s\) queries from \(\mathsf{Sign}\) to \(\mathsf{H}'\).

*Game \(G_4\).* This game is identical to the previous one, except that the output of the preimage sampler \(\mathsf{Sample}(\mathbf{B}, s, (0, c))\) is replaced by an exact sample from \(D_{\Lambda(\mathbf{B}),s,(0,c)}\).

*Claim.* For distributions \(\mathsf{Sample} = \mathsf{Sample}(\mathbf{B}, s, (0, c))\), \(D = D_{\Lambda(\mathbf{B}),s,(0,c)}\), and \(a_p \in (1, \infty)\) it holds that

\[
\Pr[G_3^{\mathsf{A}} \Rightarrow 1] \le \left( R_{a_p}(\mathsf{Sample} \Vert D)^{C_s} \cdot \Pr[G_4^{\mathsf{A}} \Rightarrow 1] \right)^{\frac{a_p-1}{a_p}}.
\]

*Proof.* The claim follows analogously to Game \(G_3\).

*Game \(G_5\).* This game is identical to the previous one, except that \(s_1, s_2\) are no longer sampled from a Gaussian distribution centred at \((0, c)\). Instead, the signing oracle reuses the preimages of \(c\) already sampled inside \(\mathsf{H}\) or \(\mathsf{H}'\).

*Claim.* \(\Pr[G_4^{\mathsf{A}} \Rightarrow 1] = \Pr[G_5^{\mathsf{A}} \Rightarrow 1]\).

*Proof.* We must show that the two games induce the same distribution. The random-oracle output \(c\) is identical in both games. In \(G_4\) the signing oracle returns \((s_1, s_2) \sim D_{\Lambda(\mathbf{B}),s,(0,c)}\); since \(\Lambda(\mathbf{B})\) is the NTRU lattice associated with \(h\) and \(q\), and the distribution is shifted by \((0, c)\), this is exactly \(D_{\mathscr{R},s}\) conditioned on \(s_2 - hs_1 \equiv c \pmod q\). In \(G_5\) the output is again drawn from \(D_{\mathscr{R},s}\), and the condition \(s_2 - hs_1 \equiv c \pmod q\) holds by construction.

<!-- PDF page 30 -->

*Reduction from \(\mathscr{R}\)-**ISIS**.* We can now reduce \(\mathscr{R}\)-**ISIS** to Game \(G_5\).

*Claim.* There exists an adversary \(\mathsf{B}\) against \(\mathscr{R}\)-**ISIS** such that

\[
\Pr[G_5^{\mathsf{A}} \Rightarrow 1] \le \mathsf{Adv}^{(Q_{\mathsf{H}}+1)\text{-}\mathscr{R}\text{-}\mathbf{ISIS}}_{1,q,\alpha,\beta,\mathsf{B}}.
\]

*Proof.* The adversary \(\mathsf{B}\) is formally specified in Fig. 6. Thanks to the previous game hops, \(\mathsf{B}\) can perfectly simulate \(G_5\) for \(\mathsf{A}\) without knowing the secret key for \(h\). Suppose that \(\mathsf{A}\) wins \(G_5\), i.e. the forgery verifies and \((m^*, \cdot)\) was never queried before. The challenge random-oracle output \(c^*\) then either matches one of \(\mathsf{B}\)'s targets \(\hat{c}_{i^*}\) or coincides with a signing-oracle query; the latter case is excluded by the freshness condition on \((m^*, \cdot)\), so there must exist some \(i^*\) with \(\hat{c}_{i^*} = c^*\). The winning condition for \(\mathsf{B}\) is therefore \(s_2 - hs_1 \equiv \hat{c} \pmod q\), and the norm bound for \(\mathsf{A}\) directly yields \(\lVert (s_1^*, s_2^*) \rVert \le \beta\), completing the proof. \(\square\)

**Fig. 6:** Adversary \(\mathsf{B}\) against \(t\)-\(\mathscr{R}\)-**ISIS**.

\(\mathsf{B}(h, \hat{c}_1, \ldots, \hat{c}_{Q_{\mathsf{H}}+1})\)

1: \(\mathscr{H}, \mathscr{Q} \leftarrow \emptyset\) \
2: \(cnt, l \leftarrow 0\) \
3: \((M^*, \mathtt{sig}^*) \leftarrow \mathsf{A}^{\mathsf{Sign}(\cdot), \mathsf{H}(\cdot,\cdot,\cdot)}(h)\) \
4: **parse** \(\sigma^* \to (r^*, s_1^*)\) \
5: \(c^* \leftarrow \mathsf{H}(h, r^*, M^*)\) \
6: \(s_2^* \leftarrow c^* + h \cdot s_1^* \bmod q\) \
7: **find** \(i^*\ s.t.\ c^* = \hat{c}_{i^*}\) \
8: **return** \((i^*, s_2^*, s_1^*)\)

Oracle \(\mathsf{Sign}(M)\)

1: **return** \(G_5.\mathsf{Sign}(M)\)

Oracle \(\mathsf{H}(h, r, M)\)

1: **if** \(\exists\ c\ s.t.\ (c, h, r, M) \in \mathscr{H}\) \
2: &emsp;**return** \(c\) \
3: \(l \leftarrow l + 1\) \
4: \(c \leftarrow \hat{c}_l\) \
5: \(\mathscr{H} \leftarrow \mathscr{H} \cup \{(c, h, r, M)\}\) \
6: **return** \(c\)

Oracle \(\mathsf{H}'(h, r, M)\)

1: **return** \(G_5.\mathsf{H}'(h, r, M)\)

**Table 4:** Concrete security of YuanYang.DSA for plain unforgeability.

|  | YuanYang.DSA-512 | YuanYang.DSA-1024 | YuanYang.DSA-2048 |
| --- | --- | --- | --- |
| Degree of \(\mathscr{R}\) | 512 | 1024 | 2048 |
| Bit security for \(t\)-\(\mathscr{R}\)-**ISIS** | 129 | 293 | 653 |
| Max signing queries, \(Q_s\) | \(2^{80}\) | \(2^{80}\) | \(2^{80}\) |
| Max repetitions, \(C_s\) | \(2^{80} + 2^{77}\) | \(2^{80} + 2^{73}\) | \(2^{80} + 2^{66}\) |
| Rényi order, \(a_p\) | 21592.9 | 1908.6 | 168.7 |
| Rényi order, \(a_u\) | 103.02 | 120.04 | 13.76 |
| Bits lost from \(r_p^{C_s}\), \(loss_p\) | 0.06 | 0.69 | 7.75 |
| Bits lost from \(r_u^{C_s}\), \(loss_u\) | 3.8 | 22 | 128 |
| Final bit security | 124 | 270 | 515 |

### 5.2 From provable security to concrete parameters

The reduction above provides qualitative assurance that breaking YuanYang.DSA is at least as hard as solving \(t\)-\(\mathscr{R}\)-**ISIS**, and hence rests on well-studied lattice assumptions. As is now standard practice for lattice-based signatures and KEMs — including the NIST standards ML-DSA, ML-KEM, and FN-DSA — we do *not* use the reduction itself to drive the choice of parameters. Provable bounds in this regime tend to be loose, and tracking them strictly would force unnecessarily large parameters. Instead, we follow the now-standard methodology of selecting parameters so that the cost of the best known cryptanalytic attacks

<!-- PDF page 31 -->

comfortably exceeds the targeted security level. The remainder of this section is therefore devoted to estimating that cost: we describe the model used for lattice reduction, then analyse the two attack avenues — key recovery and signature forgery — that determine our parameter choices.

### 5.2.1 Model for lattice reduction.

Throughout, we adopt the *Geometric Series Assumption* (GSA), which states that the Gram–Schmidt norms of a reduced basis decay geometrically. Concretely, for the self-dual BKZ (DBKZ) reduction algorithm of Micciancio and Walter [MW17], the output basis \((\mathbf{b}_1, \ldots, \mathbf{b}_n)\) produced with block size \(\beta\) on a lattice \(\mathscr{L}\) of rank \(n\) satisfies

\[
\lVert \mathbf{b}_i^* \rVert = \delta_\beta^{\,n-2(i-1)} \det(\mathscr{L})^{1/n}, \qquad \text{where } \delta_\beta = \left( \frac{(\pi\beta)^{1/\beta} \cdot \beta}{2\pi e} \right)^{1/2(\beta-1)},
\]

and \(\mathbf{b}_i^*\) denotes the \(i\)-th Gram–Schmidt vector of the basis.

### 5.2.2 Key-recovery attack.

The key-recovery problem consists in retrieving the secret key \((f, g) \in \mathscr{R}^2\) from the public data \(q\) and \(h\) alone. To the best of our knowledge, the strongest attacks proceed via lattice reduction. They build the algebraic lattice over \(\mathscr{R}\) spanned by \((1, h)\) and \((0, q)\), namely the public NTRU basis, and search for the lattice vector \(\mathbf{s} = (\mathbf{f}, \mathbf{g})\) (or any functionally equivalent vector such as \((\mu f, \mu g)\) for a unit \(\mu\) of the number field). We write \(\lVert \mathbf{s} \rVert = \sqrt{2d}\, \sigma_{\mathsf{key}}\) for the resulting effective coefficient width.

To avoid enumerating the full sphere of radius \(\sqrt{2d}\, \sigma_{\mathsf{key}}\) — which, by the Gaussian heuristic, contains roughly \((2d\sigma_{\mathsf{key}}^2 / q)^d\) vectors — we rely on the so-called *projection trick*. Concretely, fix a block size \(\beta\) and run DBKZ on the public basis, yielding \([\mathbf{b}_1, \ldots, \mathbf{b}_{2d}]\). If the *projection* of the secret key onto \(\mathscr{P}\), the orthogonal complement of Span\((\mathbf{b}_1, \ldots, \mathbf{b}_{2d-\beta-1})\), can be recovered, then the full secret key is obtained in polynomial time via Babai’s nearest-plane algorithm. It therefore suffices to find the projected secret key among the shortest vectors of the lattice generated by the last \(\beta\) basis vectors projected onto \(\mathscr{P}\). Sieving on this projected lattice classically recovers all vectors of norm at most \(\sqrt{4/3}\, \ell\), where \(\ell\) is the norm of the \((2d - \beta)\)-th Gram–Schmidt vector \(\mathbf{b}_{2d-\beta}^*\) of the reduced basis. Under the GSA,

\[
\ell = \sqrt{q}\, \delta_\beta^{-2d+2\beta+2} \approx \sqrt{q} \left( \frac{\beta}{2\pi e} \right)^{1-d/\beta} .
\]

Modelling \(\mathbf{s}\) as a random vector of norm \(\sqrt{2d}\, \sigma_{\mathsf{key}}\) and using the GSA to bound the Gram–Schmidt norms of \(\mathbf{b}_1^*, \ldots, \mathbf{b}_{2d-\beta}^*\), the projection of \(\mathbf{s}\) onto \(\mathscr{P}\) has norm roughly

\[
\sqrt{\frac{\beta}{2d}}\, \lVert \mathbf{s} \rVert = \beta^{1/2} \sigma_{\mathsf{key}}.
\]

The projection is therefore recovered by sieving as soon as \(\beta^{1/2} \sigma_{\mathsf{key}} \le \sqrt{4/3}\, \ell\), i.e. when

\[
\sigma_{\mathsf{key}}^2 \le \frac{4q}{3\beta}\, \delta_\beta^{4(\beta+1-d)} . \tag{7}
\]

### 5.2.3 Signature forgery by reduction to Approx-CVP.

In a hash-and-sign signature, producing a forgery amounts to finding a lattice point \(\mathbf{v}\) at bounded distance from a random target \(\mathbf{x}\) in the ambient space. This Approx-CVP problem can be tackled with the *Nearest-Cospace* framework of [EK20]. Under the GSA, Theorem 3.3 of [EK20] guarantees that, whenever \(\lVert \mathbf{x} - \mathbf{v} \rVert \le \delta_\beta^{2d} q^{1/2}\), decoding can be performed in Poly\((d)\) calls to a CVP oracle in dimension \(\beta\).

As noted in [CPS<sup>+</sup>20], a standard refinement of this attack restricts the decoding to the sublattice spanned by a subset of the public basis vectors. The only useful subset turns out to be obtained by dropping the first \(k \le n\) vectors: the working dimension shrinks by \(k\), at the price of inflating the covolume by a factor \(q^{k/(2(2d-k))}\). The decoding condition then becomes the slightly more general inequality \(\lVert \mathbf{x} - \mathbf{v} \rVert \le \min_{k \le d} \delta_\beta^{2d-k} q^{d/(2d-k)}\), so that we need

\[
\gamma \ge \min_{k \le d} \delta_\beta^{2d-k} q^{d/(2d-k)} . \tag{8}
\]

<!-- PDF page 32 -->

### 5.2.4 Concrete security.

We assess the concrete security of YuanYang.DSA by following the standard cryptanalytic methodology: we estimate the cost of the best known attacks against *key recovery* and against *signature forgery*.

These cost estimates are converted into concrete bit-security values via the methodology of NewHope [ADPS16]. This approach is often called the “core-SVP methodology”. In this model [BDGL16, Laa16], the bit complexity of lattice sieving — asymptotically the best \(\mathsf{SVP}\) oracle — in dimension \(\beta\) is set to \(\lfloor 0.292\beta \rfloor\) in the classical setting and \(\lfloor 0.265\beta \rfloor\) in the quantum setting.

**Table 5:** Security level for YuanYang.DSA (C is classical security, Q is quantum security.)

|  | YuanYang.DSA−512 | YuanYang.DSA−1024 | YuanYang.DSA−2048 |
| --- | --- | --- | --- |
| Key recovery (C/Q) | 128/116 | 266/242 | 545/494 |
| Sig forgery (C/Q) | 128/116 | 293/266 | 651/591 |

## 5.3 Other attacks on YuanYang.DSA

We now briefly review additional families of attacks on the signature that turn out to be irrelevant for our parameter sets.

### 5.3.1 Algebraic attacks

As is well known from the design of NTRU-based schemes (e.g. Falcon or ModFalcon), the convolution ring \(\mathscr{R}\) underlying YuanYang.DSA carries a rich algebraic structure. Nevertheless, no known technique exploits this structure to beat its general-lattice counterpart by more than polynomial factors (see, for instance, the lattice-reduction speed-up of [KEF20]).

### 5.3.2 Overstretched NTRU regime

As observed in [KF17], when the modulus \(q\) is much larger than the magnitudes of the NTRU secret-key coefficients, lattice-reduction-based key-recovery attacks become significantly more effective than the analysis above suggests. This “overstretched NTRU” regime is reached when \(q > (2d)^{2.83}\) for binary secrets; as is the case for Falcon and other NTRU-based NIST candidates, our parameters lie far from this regime, so even very significant improvements to this attack would not threaten YuanYang.DSA.

### 5.3.3 Hybrid attacks

Odlyzko’s meet-in-the-middle attack and, more recently, Howgrave-Graham’s hybrid attack [How07] — which combines meet-in-the-middle with lattice-reduction-based key recovery — were effective against NTRU largely because the original NTRU secrets were sparse. In YuanYang.DSA the secrets are dense elements of \(\mathscr{R}\), so these attacks have no meaningful impact on parameter selection.

## 5.4 Joint Security

The defining feature of YuanYang is that the KEM and the signature are not two unrelated primitives placed next to each other. They are deployed with one NTRU public key and one shared NTRU secret core. This section records the resulting joint-security guarantee. The goal is not to repeat the standalone proofs: the UF-CMA proof of YuanYang.DSA is given above, while the IND-CCA proof of YuanYang.KEM is given in the companion KEM specification. Instead, we make explicit why opening both interfaces under the same key does not create an additional attack surface beyond the losses already accounted for in the two standalone analyses.

<!-- PDF page 33 -->

For a concrete YuanYang parameter set, a joint key pair is generated once. The public key is the NTRU element

\[
\mathsf{pk} = h = g / f \bmod q \in \mathscr{R}_q .
\]

The shared secret core contains the short NTRU material used by both algorithms. On the signature side, this material is completed into the NTRU trapdoor basis and accompanied by the sampler precomputation needed by YuanYang.DSA. On the KEM side, it is accompanied by the inverse modulo the masking ideal and the FO implicit-rejection state needed by YuanYang.KEM. These auxiliary values are component-specific caches or rejection states. They do not constitute a second independently generated NTRU key.

*Joint KEM security.* The joint IND-CCA experiment is the ordinary IND-CCA experiment for the KEM component, except that the adversary is additionally given access to a signing oracle for the DSA component under the same public key \(h\). More precisely, after joint key generation, the challenger gives \(h\) to the adversary, answers signing queries \(M \mapsto \mathsf{Sign}(\mathsf{sk}_{\mathsf{DSA}}, M)\), and answers decapsulation queries \(C \mapsto \mathsf{Decaps}(\mathsf{sk}_{\mathsf{KEM}}, C)\). The challenge is a usual KEM challenge: the challenger computes an honest encapsulation \((C^\star, K_0)\), samples an independent key \(K_1\) from the key space, gives \((C^\star, K_b)\) for a hidden bit \(b\), and refuses the decapsulation query \(C^\star\). The adversary wins if it outputs \(b' = b\). We write

\[
\mathsf{Adv}^{\text{J-IND-CCA}}_{\text{YY.KEM}}(\mathscr{A}) = \left\lvert \Pr[b' = b] - \frac{1}{2} \right\rvert .
\]

This is the security notion relevant when an attacker can see signatures and mount chosen-ciphertext attacks at the same time.

*Joint signature security.* The joint UF-CMA experiment is the ordinary UF-CMA experiment for the DSA component, except that the adversary is additionally given access to the KEM decapsulation oracle under the same public key \(h\). The challenger answers signing queries and decapsulation queries. The adversary wins if it outputs a pair \((M^\star, \sigma^\star)\) such that \(M^\star\) was not previously submitted to the signing oracle and

\[
\mathsf{Verif}(h, M^\star, \sigma^\star) = 1.
\]

We denote this winning probability by

\[
\mathsf{Adv}^{\text{J-UF-CMA}}_{\text{YY.DSA}}(\mathscr{A}) = \Pr[\mathscr{A} \text{ wins the joint UF-CMA experiment}].
\]

YuanYang is jointly secure if both advantages are negligible for every efficient adversary.

**Theorem 5.3 (Joint security of YuanYang).** Assume that all hash and XOF calls are domain-separated as specified in the Specifications section, and that the decapsulation implementation reveals only the final shared key and no intermediate decoding, correction, or failure information. Then, for every efficient joint adversary \(\mathscr{A}\), there exist adversaries \(\mathscr{B}_{\mathsf{KEM}}\) against the standalone IND-CCA security of YuanYang.KEM and \(\mathscr{B}_{\mathsf{DSA}}\) against the standalone UF-CMA security of YuanYang.DSA, with comparable running time and query complexity, such that

\[
\mathsf{Adv}^{\text{J-IND-CCA}}_{\text{YY.KEM}}(\mathscr{A}) \le \mathsf{Adv}^{\text{IND-CCA}}_{\text{YY.KEM}}(\mathscr{B}_{\mathsf{KEM}}) + \varepsilon_{\text{sig-sim}},
\]

and

\[
\mathsf{Adv}^{\text{J-UF-CMA}}_{\text{YY.DSA}}(\mathscr{A}) \le \mathsf{Adv}^{\text{UF-CMA}}_{\text{YY.DSA}}(\mathscr{B}_{\mathsf{DSA}}) + \varepsilon_{\text{fo-sim}}.
\]

Here \(\varepsilon_{\text{sig-sim}}\) is exactly the signing-simulation loss already bounded in the proof of YuanYang.DSA: the rejection-budget term, the salt-collision term, and the Rényi losses for replacing real trapdoor sampling by the simulated hash-and-sign distribution. Likewise, \(\varepsilon_{\text{fo-sim}}\) is the decapsulation-simulation loss already bounded in the FO analysis of YuanYang.KEM: the random-oracle terms and the contribution of the decryption-error probability. Consequently, combining the standalone bounds gives joint security under the same NTRU, Ring-LWE, and Ring-ISIS assumptions used in the preceding sections.

*Proof (Proof overview).* We explain the two reductions at the level needed for a specification document. The full game transitions are the same as in the standalone proofs; the only additional point is that the two oracle interfaces are now available under the same \(h\).

First consider the joint IND-CCA experiment for the KEM. The adversary receives a signing oracle in addition to the usual KEM challenge and decapsulation oracle. By the hash-and-sign simulation used in

<!-- PDF page 34 -->

the proof of YuanYang.DSA, real signatures can be replaced by simulated signatures whose distribution is indistinguishable from the real one up to the loss \(\varepsilon_{\text{sig-sim}}\). This replacement is possible without knowing the signing trapdoor, because the random-oracle output in the DSA domain is programmed together with a short preimage distributed as in the signature proof. Domain separation is the reason this programming does not alter the random oracles used by the KEM transform. After this replacement, the signing oracle is independent of the KEM challenge except through the public key \(h\), and the remaining experiment is precisely the standalone IND-CCA experiment for YuanYang.KEM. Any adversary distinguishing the challenge key can therefore be converted into \(\mathscr{B}_{\mathsf{KEM}}\), plus the signing-simulation loss.

Now consider the joint UF-CMA experiment for the signature. The extra oracle is KEM decapsulation. In the FO transform with implicit rejection, invalid ciphertexts are answered by a key derived from the fallback secret and the ciphertext, while valid ciphertexts are tied to the unique message recovered by deterministic re-encryption. The standalone KEM proof already shows how to simulate this interface up to the loss governed by random-oracle queries and the decryption-error probability. Since the KEM hash domains are disjoint from the DSA hash-to-target domain, this simulation does not interfere with the programming steps in the signature proof. After replacing the decapsulation oracle by its FO simulation, the adversary sees exactly the same signing interface as in the standalone UF-CMA experiment. A successful fresh forgery therefore yields the same Ring-ISIS solution as in the proof of YuanYang.DSA, except for the FO-simulation loss \(\varepsilon_{\text{fo-sim}}\).

The theorem follows by combining these two hybrid arguments. The shared NTRU public key \(h\) is already the public input in both standalone analyses, so sharing it does not by itself add a new secret-dependent transcript. The component-specific auxiliary states are also harmless: the signing sampler cache only affects how signatures are produced, and the KEM fallback state only affects implicit rejection. Both effects are already covered by the corresponding standalone simulations. What must be enforced at implementation level is that the decapsulation routine returns only the final key and that the logical random-oracle domains remain separated by their fixed public labels.

*Remark 5.4.* In the algorithms above, we write the hash call simply as `H` in order to keep the description readable. In the standalone security analysis, `H` is modelled as a random oracle. For the joint-security statement in this section, we additionally require the random oracle domain used by YuanYang.DSA to be separated from the hash/XOF domains used by the companion YuanYang.KEM. Thus, when YuanYang is deployed in the key reuse setting, the implementation should realise the signing hash `H` and the KEM hash/XOF calls by the same underlying XOF only after prepending fixed public labels identifying their respective roles.

## 6 Performance Evaluation

This section therefore reports both the complete API cost and the internal cost distribution. Unless explicitly identified as a diagnostic comparison, all figures include the submission-provided hash, XOF, and deterministic random number generation software.

### 6.1 Implementation and test platform

*Implementation method.* The reference and performance-optimized versions are assessed separately for all three parameter sets. The optimized implementation uses separate x86 intrinsic translation units, 64-bit fixed-point/integer arithmetic for signing and verification, and native floating-point arithmetic only during key generation. Polynomial and matrix–vector products in the signer use negacyclic NTTs, with two-prime CRT reconstruction when one prime does not provide enough range. The optimized x86 build contains separate AVX2 translation units for the signing NTT. Support for these instructions is selected at compilation time. The implementation uses the ICCS-supplied SM3 and KDF-SM3 auxiliary functions and software SM3-DRNG for the submission measurements. It uses no external cryptographic library.

*Hardware and operating system.* Measurements were made on a Dell Precision 3591 with one Intel Core Ultra 7 155H processor (16 physical cores and 22 logical CPUs), 32GB RAM, 18MiB aggregate L2 cache, and 24MiB L3 cache. The operating system was 64-bit Ubuntu 24.04.4 LTS with Linux kernel `6.17.0-35-generic`. Every measured process was pinned with `taskset -c 1` to logical CPU 1, a performance core; the benchmark itself is single-threaded.

The `intel_pstate` governor was set to `performance`; the resulting P-core policy reported a 4.80 GHz.

<!-- PDF page 35 -->

*Compiler, flags, and libraries.* The compiler was Ubuntu GCC `13.3.0`; the build used GNU Make 4.3. Following the x86 self-assessment guideline, the reference version used

```text
-std=c99 -Wpedantic -Wall -Wextra -O2,
```

and the performance-optimized version used

```text
-Ofast -march=x86-64 -mavx2 -mtune=native -flto
-fomit-frame-pointer -std=c99 -Wpedantic -Wall -Wextra.
```

Executables were linked only against the system C runtime and `libm` (`-lm`).

*Measurement method.* For each parameter set and implementation version, a warmed-up process performed 1000 key generations, signatures, and successful verifications. Every iteration generated a new key pair and signed the same reproducible 64-byte message \(00\,01 \ldots 3f\). The submission software DRNG was reinitialized from a documented deterministic seed for each key generation and signature. The tables give arithmetic means over all 1000 measurements. DRNG initialization was outside the timed region, while random-byte generation, key/signature encoding, and all rejection retries were included.

### 6.2 Complete API performance

Table 6 reports the complete API with the submission-provided software DRNG and auxiliary hash/XOF.

**Table 6:** Performance-optimized-version single-thread self-assessment. Values are averages over 1000 operations on an exact 64-byte message. Operation cells report average CPU time, average cycles, and throughput, in that order.

|  | \(d = 512\) | \(d = 1024\) | \(d = 2048\) |
| --- | --- | --- | --- |
| `KeyGen` | 2.884 ms<br>8.637 Mcy<br>346.673 ops/s | 4.593 ms<br>13.759 Mcy<br>217.632 ops/s | 19.292 ms<br>57.787 Mcy<br>51.826 ops/s |
| `Sign` | 1.289 ms<br>3.862 Mcy<br>775.241 ops/s | 2.432 ms<br>7.286 Mcy<br>172.958 ops/s | 5.780 ms<br>17.315 Mcy<br>64.203 ops/s |
| `Verif` | 46.342 \(\mu\)s<br>138.190 Kcy<br>21,485.527 ops/s | 98.557 \(\mu\)s<br>294.593 Kcy<br>10,118.833 ops/s | 203.829 \(\mu\)s<br>609.935 Kcy<br>4,898.101 ops/s |
| public key | 738 bytes | 1,570 bytes | 3,330 bytes |
| private key | 15,584 bytes | 31,264 bytes | 62,720 bytes |
| signature | 561 bytes | 1,150 bytes | 2,364 bytes |
| static memory | 2,048 KiB | 2,176 KiB | 2,156 KiB |
| peak memory | 3,896 KiB | 4,424 KiB | 6,084 KiB |

### 6.3 Correctness, resources, and storage overhead

All 1000 signatures in each measured instance verified successfully. Separately, the deterministic `kat_ngcc` workflow generated, replayed, and verified the ten checked-in KAT cases for every reference and optimized parameter set. The corresponding vectors are recorded under `API_PKC/Test_Vector`.

The key and signature sizes in Table 6 are the lengths returned by the API. Signature size includes the salt. Static memory is measured as resident memory after the executable and benchmark I/O are initialized but before the first cryptographic operation. Peak memory is the process maximum resident set across the measured key-generation, signature, and verification operations. These process-level values therefore include the executable, constants, globals, stack, heap, and linked runtime.

<!-- PDF page 36 -->

### 6.4 Cost of the submission auxiliary software

The auxiliary software has a material effect on these figures. In particular, the ICCS software DRNG is an SM3-based generator and is called repeatedly by the Gaussian samplers. To isolate this cost, we rebuilt the same source with the same compiler flags, but switched the software DRNG to the system-RNG. On Linux this selects the buffered `getrandom` backend. This comparison changes only the source of random bytes. It is a diagnostic, not the submission/KAT configuration. Each entry below is an average over 1000 operations with the same 64-byte message and single-core pinning as the formal optimized assessment.

**Table 7:** Matched software-DRNG versus operating-system-RNG comparison. Times are 1000-operation averages.

|  |  | \(d = 512\) | \(d = 1024\) | \(d = 2048\) |
| --- | --- | --- | --- | --- |
| `KeyGen` | software DRNG (ms) | 2.884 | 4.596 | 19.292 |
| `KeyGen` | system RNG (ms) | 2.181 | 4.463 | 15.317 |
| `Sign` | software DRNG (ms) | 1.289 | 2.432 | 5.780 |
| `Sign` | system RNG (ms) | 0.746 | 1.479 | 3.482 |

Thus, replacing the required software DRNG raises signing throughput by factors of 1.73, 1.64, and 1.66 respectively. This does not indicate an algorithmic difference: it measures the cost of generating the same type of sampler input through two different backends. The smaller and more variable key-generation difference is expected because PairGen and the NTRU solver, rather than random-byte expansion alone, dominate key generation.

Verification consumes no signing randomness, but it is strongly affected by the mandatory auxiliary hash/XOF. A fresh instrumented 1,000-verification run for YuanYang.DSA–512 attributed 11.29% of verification time to SM3\((m \parallel h)\) and 48.43% to KDF-SM3 HashToChallenge, for 59.72% combined. Signature decompression accounted for 20.53%, recovery of \(s_2 = c + hs_1\) for 14.21%, and the final squared-norm test for 1.03%. Consequently, the auxiliary XOF is the largest individual verification cost. These auxiliary functions are for correctness checking and preliminary performance evaluation and will be replaced in a later evaluation round; comparisons with implementations using a different hash/XOF backend are not like-for-like, which prevents meaningful comparison to raw numbers from other schemes like Falcon.

### 6.5 Internal performance distribution

Instrumentation adds timing calls and therefore its absolute totals are not substituted into Table 6; its purpose is to locate the expensive steps. In a 100-run YuanYang.DSA–512 key-generation profile, NTRUSolve used 48.03% and PairGen 41.22% of the total time. The high cost of PairGen is mostly due to it’s high restart rate: on average, we need to re-sample f and g 35.6 times to pass the checks. Key assembly used 4.73%, the perturbation decomposition 2.93%, public-key construction 1.79%, and the SecurityLoss check 1.21%. There were 1.680 outer attempts per generated key on average; 68 of 168 candidates were rejected by SecurityLoss. Optimization of signing NTTs therefore has little effect on key generation, whose principal costs are trapdoor-pair generation and solving the NTRU equation.

In the corresponding 1,000-signature profile, lattice sampling occupied 85.29% of instrumented signing time. The largest nested components were ring sampling (49.76%), offline-capable presampling (24.08%), and the fixed-point theta correction (16.55%). Key-dependent NTT precomputation used 10.73%, and the NTT/CRT quadratic-form work for the \(\delta_2\) rejection test used 8.95%. These percentages are hierarchical and overlap: for example, presampling and \(\delta_2\) are contained in the lattice-sampling total. The current signing bottleneck is therefore the sampler and its rejection work, not a single remaining NTT butterfly.

### 6.6 Batch and online–offline signing

YuanYang.DSA exposes a useful online–offline structure when many messages are signed with one key. The ordinary submission API remains stateless: every `sig_sign` call decodes the secret key, performs

<!-- PDF page 37 -->

the key-dependent NTT precomputation, and generates presamples on demand. The batch path instead decodes once, computes the NTT representation once per key, and fills a caller-owned ring buffer with message-independent presamples. The online phase then hashes the message, constructs the challenge, consumes one fresh presample for each sampling attempt, completes rejection sampling, and encodes the signature. This behavior would match one of a system service or a long-lived application, that will reuse the same key to sign, and can generate presamples on down-time.

The NTT precomputation is required to make the repeated matrix–vector arithmetic fast. It converts the key-dependent \(\widehat{A}\), \(\widehat{u}\), trapdoor-basis, \(\widehat{B}^{-1}\), and \(\Sigma_\delta\) correction polynomials to one-prime or two-prime NTT representations and imports reusable operands to Montgomery form. Negacyclic polynomial matrix–vector products then become pointwise products plus only the transforms of the message- or sample-dependent operand; wide products are reconstructed with CRT. Without this per-key step, the same key polynomials would be transformed again for every product and signature.

The offline presampler depends only on the key, the NTT precomputation, and fresh randomness; it does not consume a message, salt, or challenge. Each stored presample is single-use. A refill occurs when the buffer drops below 128 entries (or below its capacity if smaller), and fills it back to the selected depth. More presamples can be generated than signatures because a signature may require several rejection attempts and because the final refill can leave unused entries.

Table 8 reports one 1,000-signature run with a 256-slot buffer, on the same pinned core and with the submission DRNG (timing should therefor be compared to Table 6). “Online” excludes all explicitly offline work. “Amortized” adds total presampling time divided by 1,000 to online time; it deliberately excludes the separately reported one-time key generation, key decode, and NTT precomputation.

**Table 8:** Depth-256 batch signing with the submission software DRNG.

|  | \(d = 512\) | \(d = 1024\) | \(d = 2048\) |
| --- | --- | --- | --- |
| one-time setup keygen (ms) | 3.834 | 5.930 | 13.616 |
| private-key decode (\(\mu\)s) | 13 | 29 | 49 |
| NTT precomputation (\(\mu\)s) | 172 | 377 | 763 |
| offline presample/slot (ms) | 0.412 | 0.916 | 1.875 |
| presamples generated | 1,418 | 1,288 | 1,551 |
| presamples consumed | 1,181 | 1,076 | 1,304 |
| full signature (ms) | 1.222 | 2.374 | 6.044 |
| online batch signature (ms) | 0.559 | 1.052 | 2.672 |
| full/online speedup | 2.18× | 2.26× | 2.26× |

The one-key setup values in Table 8 are diagnostic single measurements, not replacements for the 1000-operation formal averages in Table 6. The full-signature row also uses that one fixed key, which explains normal differences from the multiple-key API benchmark.

## 7 Conclusion

This document specifies the YuanYang.DSA signature scheme: a lattice-based GPV hash-and-sign signature instantiated over NTRU lattices. As a general-purpose signature algorithm, YuanYang.DSA has the following advantages in terms of security, efficiency and portability.

**Small size.** YuanYang.DSA offers very small public keys and signatures among comparable lattice-based signatures. This compactness makes YuanYang.DSA an attractive choice for large-scale post-quantum transitions, especially in bandwidth-limited applications, e.g. digital certificates, smart cards, and blockchains.

**Strong security.** YuanYang.DSA admits a formal theoretical security proof based on well-studied assumptions, and its parameters achieve the target security level in a conservative manner. The GPV framework also

<!-- PDF page 38 -->

gives a clear security proof in the quantum random oracle model (QROM) [BDF<sup>+</sup>11]. In contrast, the QROM security of Fiat-Shamir lattice-based signatures would require either certain conditions [DFMS19, LZ19] or larger parameters [KLS18, JMW24].

**Fast signing and verification.** The signing and verification procedures are quite fast, significantly outperforming widely deployed RSA signatures. In particular, the signing algorithm is well suited for parallelization, allowing high-throughput implementations on GPUs, which is of special interest in cloud services. Additionally, verification is very fast and simple, which makes YuanYang.DSA suitable for certain applications, e.g. vehicle-to-vehicle communications.

**Good portability.** YuanYang.DSA avoids the delicate signing procedure and reliance on floating-point arithmetic of Falcon-type signatures. This facilitates implementation on various platforms, especially on constrained devices, and avoids potential risks.

The algorithmic structure of YuanYang.DSA enables several specialized modes and optimizations facilitating certain applications.

**Key-recovery and message-recovery modes.** Like Falcon, YuanYang.DSA can be instantiated in both key-recovery and message-recovery modes. The key-recovery mode compresses the public key into a short hash at the cost of doubling the signature size, which further reduces the combined public key and signature size. In the message-recovery mode [dPLP16], the signature is also twice as long, but it allows recovery of an even longer message, which also reduces the bandwidth.

**Online-offline mode.** Like Mitaka, YuanYang.DSA has an online-offline structure in which most randomness-consuming Gaussian samplings can be performed in the offline phase. This further accelerates and simplifies the signing procedure.

In addition, YuanYang.DSA offers some attractive features beyond a standalone signature scheme, making it a building block for versatile protocols.

**Key reuse along with YuanYang.KEM.** As indicated by its name, YuanYang.DSA has a paired KEM — YuanYang.KEM. They can share the same key pair in a provably secure manner. This opens up promising avenues for designing more efficient protocols, e.g. chip-based payments [DLP<sup>+</sup>12] and end-to-end-encrypted messaging [FGPZ25].

**Function extensions.** YuanYang.DSA can be converted into a (hierarchical) identity-based encryption (IBE) scheme [DLP14, ZMS<sup>+</sup>24]. In particular, the Falcon-based IBE [ZMS<sup>+</sup>24] is under consideration for NCSC and ETSI standardization, and YuanYang.DSA can further improve this IBE scheme. Moreover, YuanYang.DSA can also be adapted to aggregate signatures [AAB<sup>+</sup>24] and ring signatures [LAZ19, GJK24] by existing constructions.

<!-- PDF page 39 -->

## References

[AAB<sup>+</sup>24] M. A. Aardal, D. F. Aranha, K. Boudgoust, S. Kolby, and A. Takahashi. Aggregating falcon signatures with LaBRADOR. In *CRYPTO 2024, Part I*, vol. 14920 of *LNCS*, pp. 71–106. Springer, Cham, 2024. 35

[ADPS16] E. Alkim, L. Ducas, T. Pöppelmann, and P. Schwabe. Post-quantum key exchange - A new hope. In *USENIX Security 2016*, pp. 327–343. USENIX Association, 2016. 29

[BDF<sup>+</sup>11] D. Boneh, Ö. Dagdelen, M. Fischlin, A. Lehmann, C. Schaffner, and M. Zhandry. Random oracles in a quantum world. In *ASIACRYPT 2011*, vol. 7073 of *LNCS*, pp. 41–69. Springer, Berlin, Heidelberg, 2011. 35

[BDGL16] A. Becker, L. Ducas, N. Gama, and T. Laarhoven. New directions in nearest neighbor searching with applications to lattice sieving. In *27th SODA*, pp. 10–24. ACM-SIAM, 2016. 29

[CPS<sup>+</sup>20] C. Chuengsatiansup, T. Prest, D. Stehlé, A. Wallet, and K. Xagawa. ModFalcon: Compact signatures based on module-NTRU lattices. In *ASIACCS 20*, pp. 853–866. ACM Press, 2020. 28

[CS97] D. Coppersmith and A. Shamir. Lattice attacks on NTRU. In *EUROCRYPT’97*, vol. 1233 of *LNCS*, pp. 52–61. Springer, Berlin, Heidelberg, 1997. 3

[DEP23] L. Ducas, T. Espitau, and E. W. Postlethwaite. Finding short integer solutions when the modulus is small. In *CRYPTO 2023, Part III*, vol. 14083 of *LNCS*, pp. 150–176. Springer, Cham, 2023. 4

[DFMS19] J. Don, S. Fehr, C. Majenz, and C. Schaffner. Security of the Fiat-Shamir transformation in the quantum random-oracle model. In *CRYPTO 2019, Part II*, vol. 11693 of *LNCS*, pp. 356–383. Springer, Cham, 2019. 35

[DGPY20] L. Ducas, S. Galbraith, T. Prest, and Y. Yu. Integral matrix gram root and lattice gaussian sampling without floats. In *EUROCRYPT 2020, Part II*, vol. 12106 of *LNCS*, pp. 608–637. Springer, Cham, 2020. 4

[DLP<sup>+</sup>12] J. P. Degabriele, A. Lehmann, K. G. Paterson, N. P. Smart, and M. Strefler. On the joint security of encryption and signature in EMV. In *CT-RSA 2012*, vol. 7178 of *LNCS*, pp. 116–135. Springer, Berlin, Heidelberg, 2012. 5, 35

[DLP14] L. Ducas, V. Lyubashevsky, and T. Prest. Efficient identity-based encryption over NTRU lattices. In *ASIACRYPT 2014, Part II*, vol. 8874 of *LNCS*, pp. 22–41. Springer, Berlin, Heidelberg, 2014. 1, 35

[DP16] L. Ducas and T. Prest. Fast fourier orthogonalization. In *Proceedings of the ACM on International Symposium on Symbolic and Algebraic Computation, ISSAC 2016, Waterloo, ON, Canada, July 19-22, 2016*, pp. 191–198. ACM, 2016. 4

[dPLP16] R. del Pino, V. Lyubashevsky, and D. Pointcheval. The whole is less than the sum of its parts: Constructing more efficient lattice-based AKEs. In *SCN 16*, vol. 9841 of *LNCS*, pp. 273–291. Springer, Cham, 2016. 35

[EFG<sup>+</sup>22] T. Espitau, P.-A. Fouque, F. Gérard, M. Rossi, A. Takahashi, M. Tibouchi, A. Wallet, and Y. Yu. Mitaka: A simpler, parallelizable, maskable variant of falcon. In *EUROCRYPT 2022, Part III*, vol. 13277 of *LNCS*, pp. 222–253. Springer, Cham, 2022. 1, 3, 13

[EK20] T. Espitau and P. Kirchner. The nearest-colattice algorithm: Time-approximation tradeoff for approx-cvp. *Open Book Series*, 4(1):251–266, 2020. 28

[ENS<sup>+</sup>23] T. Espitau, T. T. Q. Nguyen, C. Sun, M. Tibouchi, and A. Wallet. Antrag: Annular NTRU trapdoor generation - making mitaka as secure as falcon. In *ASIACRYPT 2023, Part VII*, vol. 14444 of *LNCS*, pp. 3–36. Springer, Singapore, 2023. 1, 3, 4, 6, 7, 13

[ETWY22] T. Espitau, M. Tibouchi, A. Wallet, and Y. Yu. Shorter hash-and-sign lattice-based signatures. *IACR Cryptol. ePrint Arch., to appear at CRYPTO 2022*, p. 785, 2022. 12

[FGPZ25] R. Fiedler, F. Günther, J. Pan, and R. Zeng. XHMQV: Better efficiency and stronger security for signal’s initial handshake based on HMQV. In *CRYPTO 2025, Part VIII*, vol. 16007 of *LNCS*, pp. 109–140. Springer, Cham, 2025. 5, 35

[GJK24] P. Gajland, J. Janneck, and E. Kiltz. Ring signatures for deniable AKEM: Gandalf’s fellowship. In *CRYPTO 2024, Part I*, vol. 14920 of *LNCS*, pp. 305–338. Springer, Cham, 2024. 35

[GPV08] C. Gentry, C. Peikert, and V. Vaikuntanathan. Trapdoors for hard lattices and new cryptographic constructions. In *40th ACM STOC*, pp. 197–206. ACM Press, 2008. 1, 3

[GS02] C. Gentry and M. Szydlo. Cryptanalysis of the revised NTRU signature scheme. In *EUROCRYPT 2002*, vol. 2332 of *LNCS*, pp. 299–320. Springer, Berlin, Heidelberg, 2002. 3

[How07] N. Howgrave-Graham. A hybrid lattice-reduction and meet-in-the-middle attack against NTRU. In *CRYPTO 2007*, vol. 4622 of *LNCS*, pp. 150–169. Springer, Berlin, Heidelberg, 2007. 29

[HPRR20] J. Howe, T. Prest, T. Ricosset, and M. Rossi. Isochronous gaussian sampling: From inception to implementation. In *PQCrypto 2020*, pp. 53–71. Springer, Cham, 2020.

[JMW24] K. A. Jackson, C. A. Miller, and D. Wang. Evaluating the security of CRYSTALS-Dilithium in the quantum random oracle model. In *EUROCRYPT 2024, Part VI*, vol. 14656 of *LNCS*, pp. 418–446. Springer, Cham, 2024. 35

[JZYT26] H. Jia, S. Zhang, Y. Yu, and C. Tang. Revisiting the Concrete Security of Falcon-type Signatures. In *PKC 2026*, 2026. 1, 3, 4, 5, 6, 8, 9

[KEF20] P. Kirchner, T. Espitau, and P.-A. Fouque. Fast reduction of algebraic lattices over cyclotomic fields. In *CRYPTO 2020, Part II*, vol. 12171 of *LNCS*, pp. 155–185. Springer, Cham, 2020. 29

[KF17] P. Kirchner and P.-A. Fouque. Revisiting lattice attacks on overstretched NTRU parameters. In *EUROCRYPT 2017, Part I*, vol. 10210 of *LNCS*, pp. 3–26. Springer, Cham, 2017. 29

<!-- PDF page 40 -->

[Kle00] P. N. Klein. Finding the closest lattice vector when it’s unusually close. In *Proceedings of the Eleventh Annual ACM-SIAM Symposium on Discrete Algorithms, January 9-11, 2000, San Francisco, CA, USA*, pp. 937–941. ACM/SIAM, 2000.

[KLS18] E. Kiltz, V. Lyubashevsky, and C. Schaffner. A concrete treatment of Fiat-Shamir signatures in the quantum random-oracle model. In *EUROCRYPT 2018, Part III*, vol. 10822 of *LNCS*, pp. 552–586. Springer, Cham, 2018. 35

[KTW<sup>+</sup>24] K. Kim, M. Tibouchi, A. Wallet, T. Espitau, Y. Yu, and Y. Kim. Solmae: Faster and simpler quantum-safe signature based on ntru-lattices. *Technical Report, Ver. 2.0.*, 2024. Available at: https://solmae-sign.info/. 3

[Laa16] T. Laarhoven. *Search problems in cryptography: from fingerprinting to lattice sieving.* PhD thesis, Mathematics and Computer Science, 2016. Proefschrift. 29

[LAZ19] X. Lu, M. H. Au, and Z. Zhang. Raptor: A practical lattice-based (linkable) ring signature. In *ACNS 2019*, vol. 11464 of *LNCS*, pp. 110–130. Springer, Cham, 2019. 35

[LZ19] Q. Liu and M. Zhandry. Revisiting post-quantum Fiat-Shamir. In *CRYPTO 2019, Part II*, vol. 11693 of *LNCS*, pp. 326–355. Springer, Cham, 2019. 35

[MW17] D. Micciancio and M. Walter. Gaussian sampling over the integers: Efficient, generic, constant-time. In *CRYPTO 2017, Part II*, vol. 10402 of *LNCS*, pp. 455–485. Springer, Cham, 2017. 28

[Pei10] C. Peikert. An efficient and parallel Gaussian sampler for lattices. In *CRYPTO 2010*, vol. 6223 of *LNCS*, pp. 80–97. Springer, Berlin, Heidelberg, 2010.

[PFH<sup>+</sup>20] T. Prest, P.-A. Fouque, J. Hoffstein, P. Kirchner, V. Lyubashevsky, T. Pornin, T. Ricosset, G. Seiler, W. Whyte, and Z. Zhang. FALCON. Technical report, National Institute of Standards and Technology, 2020. available at https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions.

[PFH<sup>+</sup>22] T. Prest, P.-A. Fouque, J. Hoffstein, P. Kirchner, V. Lyubashevsky, T. Pornin, T. Ricosset, G. Seiler, W. Whyte, and Z. Zhang. FALCON. Technical report, National Institute of Standards and Technology, 2022. available at https://csrc.nist.gov/Projects/post-quantum-cryptography/selected-algorithms-2022. 1, 17

[PP19] T. Pornin and T. Prest. More efficient algorithms for the NTRU key generation using the field norm. In *PKC 2019, Part II*, vol. 11443 of *LNCS*, pp. 504–533. Springer, Cham, 2019. 4, 6, 9

[Pre15] T. Prest. *Gaussian Sampling in Lattice-Based Cryptography.* PhD thesis, École Normale Supérieure, Paris, France, 2015. 1, 13

[ZJR<sup>+</sup>25] S. Zhang, H. Jia, D. Ran, Y. Yu, Y. Yu, and X. Wang. GPV preimage sampling with weak smoothness and its applications to lattice signatures. Cryptology ePrint Archive, Report 2025/1940, 2025. 1, 3, 4, 5, 11, 12, 20

[ZMS<sup>+</sup>24] R. K. Zhao, S. McCarthy, R. Steinfeld, A. Sakzad, and M. O’Neill. Quantum-safe HIBE: does it cost a latte? *IEEE Trans. Inf. Forensics Secur.*, 19:2680–2695, 2024. 35

[ZSS20] R. K. Zhao, R. Steinfeld, and A. Sakzad. Facct: Fast, compact, and constant-time discrete gaussian sampler over integers. *IEEE Transactions on Computers*, 69(1):126–137, 2020.
