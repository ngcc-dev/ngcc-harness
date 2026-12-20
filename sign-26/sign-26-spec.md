<!-- PDF page 1 -->

# The SQIsign2d-push\(^{1/2}\) Signature Scheme: Algorithm Specifications and Supporting Documentation

Yu Dai<sup>1</sup>, Debiao He<sup>2</sup>, Guanju Xiao<sup>3</sup>, Gang Tang<sup>4,5</sup>, Cong Peng<sup>5</sup>, Min Luo<sup>5</sup>, Jiang Zhang<sup>6</sup>, Xinyi Huang<sup>7</sup>, Zihao Yu<sup>5</sup>, Runqing Xu<sup>5</sup>, Nian Li<sup>3</sup>, and Bingbing Xia<sup>8</sup>

<sup>1</sup> School of Mathematics and Statistics, Wuhan University of Technology, Wuhan, China.

<sup>2</sup> School of Computer Science, Wuhan University,Wuhan, China

<sup>3</sup> School of Cyber Science and Technology, Hubei University, Wuhan, China

<sup>4</sup> Institute for Math & AI, Wuhan, Wuhan, China

<sup>5</sup> School of Cyber Science and Engineering, Wuhan University, Wuhan, China

<sup>6</sup> State Key Laboratory of Cryptology, China

<sup>7</sup> College of Computer Science and Technology, Nanjing University of Aeronautics and Astronautics, Nanjing, China

<sup>8</sup> Beijing Certificate Authority Co. Ltd, Beijing, China

<!-- PDF page 2 -->

## Table of Contents

1 Introduction 4

1.1 Overview of the scheme 4

1.2 Advantages and limitations 5

2 Basic operations 6

2.1 Finite fields 6

2.2 Montgomery curves 7

2.3 Isogenies between Montgomery elliptic curves 12

2.4 Quaternion algebras over \(\mathbb{Q}\) 13

2.5 Quaternion orders and ideals 18

2.6 Isogenies between principally polarized abelian surfaces 20

3 The transform between isogenies and ideals 22

3.1 Deuring correspondence 22

3.2 Converting between ideals and isogenies 24

4 The SQIsign2d-push\(^{1/2}\) Signature Scheme 25

4.1 \(\Sigma\) protocols and the Fiat–Shamir Transform 26

4.2 The system parameters 27

4.3 key generation 27

4.4 Signing 28

4.5 Verification 32

5 Parameters 33

5.1 Parameter requirements 33

5.2 Parameter sets 35

6 Security Reductions 36

6.1 Definitions for the FSwA and FSwH framework 36

6.2 Special Soundness 39

6.3 Hint-assist wHVZK\(^{\perp}\) 40

6.4 Resistance to known attacks 41

7 Computing a \((2,2)\)-isogeny chain between products of elliptic curves 42

7.1 Generic \((2,2)\)-isogeny computation 44

7.2 Gluing \((2,2)\)-isogeny computation 46

7.3 Splitting Change of Coordinates 50

7.4 Computing a \((2,2)\)-isogeny chain between products of elliptic curves 52

8 Performance Analysis 56

8.1 Key and signature sizes 56

8.2 Computational cost 56

8.3 Reference implementation 56

8.4 Performance evaluation 57

<!-- PDF page 3 -->

## Notations

Unless otherwise specified, the following symbols and notations are used in this document.

| symbol | Description |
| --- | --- |
| \(\lambda\) | Classical security level of the signature scheme. |
| \(p\) | Size of the base field, a prime of the form \(c2^{e_1}3^{e_2} - 1\). |
| \(\mathbb{Z}/d\mathbb{Z}\) | Ring of residue classes module \(d\), where \(d\) is a positive integer. |
| \(\mathbb{F}_p\) | Finite fields with \(p\) elements. |
| \(\mathbb{F}_{p^2}\) | The quadratic extension of the finite field \(\mathbb{F}_p\). |
| \(E/\mathbb{F}_{p^2}\) | An elliptic curve over \(\mathbb{F}_{p^2}\). |
| \(E \times E'\) | A product of two elliptic curves \(E\) and \(E'\). |
| \(A\) | An abelian variety of dimension 2 over some finite field \(\mathbb{F}_q\). |
| \(E_{A,B}\) | An elliptic curve in Montgomery form with parameters \(A, B \in \mathbb{F}_q\). |
| \(E_0\) | The elliptic curve of the form \(y^2 = x^3 + x\). |
| \(E_i\) | The elliptic curve of the form \(y^2 = x^3 + A_i x^2 + x\), where \(A_i \in \mathbb{F}_{p^2}\). |
| \(E_i^j\) | The elliptic curve of the form \(y^2 = x^3 + A_i^j x^2 + x\), where \(A_i^j \in \mathbb{F}_{p^2}\). |
| \(O_E\) | Point at infinity of an elliptic curve \(E\). |
| \(\widetilde{O}(g)\) | The time complexity \(O(g\ell(g))\) with \(g\) a polylogarithmic function. |
| \(E(\mathbb{F}_{p^2})\) | The points on \(E\) with coordinates in \(\mathbb{F}_{p^2}\). |
| \(E[n]\) | The \(n\)-torsion subgroup on \(E\). |
| \(j(E)\) | The \(j\)-invariant of the elliptic curve \(E\). |
| \(x_P\) **resp.** \(y_P\) | The \(x\)- resp. \(y\)-coordinate of a point \(P \in E\). |
| \(\varphi : E \to E'\) | An isogeny between elliptic curves. |
| \(\Phi : A \to A'\) | An isogeny between abelian surface. |
| \(\mathrm{End}(E)\) | The endomorphism ring of the elliptic curve \(E\). |
| \(B_{p,\infty}\) | A quaternion algebra, ramified at \(p\) and \(\infty\). |
| \(\mathcal{O}\) | An order in \(B_{p,\infty}\) |
| \(\mathrm{trd}(\alpha)\) | The trace of an element \(\alpha \in B_{p,\infty}\). |
| \(\mathrm{nrd}(\alpha)\) | The norm of an element \(\alpha \in B_{p,\infty}\). |
| \(n(I)\) | The norm of an ideal \(I \subset \mathcal{O}\). |
| \(\mathrm{ord}(P)\) | The order of a point \(P\) on an elliptic curve. |
| \(\mathrm{adic}_2(n)\) | The two adic evaluation of an integer \(n\). |

<!-- PDF page 4 -->

## 1 Introduction

We present SQIsign2d-push\(^{1/2}\), a new digital signature scheme whose security relies on the hardness of computing isogenies between supersingular elliptic curves. Building on the framework of SQIsign2d-push [NO25], which is conjectured to be resistant to quantum adversaries, SQIsign2d-push\(^{1/2}\) preserves the exceptionally compact signatures of its predecessor while substantially improving computational efficiency.

The name SQIsign2d-push\(^{1/2}\) reflects the fact that the length of its \((2,2)\)-isogeny chain in the signing phase is roughly half that required by SQIsign2d-push. **Consequently, compared with all variants of SQIsign2D [BDF<sup>+</sup>25,NOC<sup>+</sup>25,XLZO26,DF25], the new scheme achieves the lowest computational cost for \((2,2)\)-isogeny evaluations during the signing stage**.

### 1.1 Overview of the scheme

SQIsign2d-push\(^{1/2}\) is designed as a proof of knowledge, more precisely as a \(\Sigma\)-protocol, which is then compiled into a digital signature scheme via the Fiat-Shamir transform. The underlying \(\Sigma\)-protocol proves knowledge of an elliptic curve endomorphism ring. We begin by recalling the basic notions of elliptic curves and isogenies. Over a fixed finite field \(\mathbb{F}_{p^2}\), there are approximately \(\lfloor p/12 \rfloor\) supersingular elliptic curves up to isomorphism. An *isogeny* is a non-constant rational group homomorphism between two elliptic curves. The fundamental hardness assumption underlying isogeny-based cryptography is the following problem:

*Problem 1 (isogeny path problem).* Given two elliptic curves \(E_1\) and \(E_2\), compute an isogeny \(\varphi : E_1 \to E_2\) between them.

An *endomorphism* of an elliptic curve \(E\) is an isogeny from the curve to itself. The set of all such endomorphisms, together with the zero map, forms a ring under addition and composition; this ring is called the endomorphism ring of \(E\) and is denoted by \(\mathrm{End}(E)\).

*Problem 2 (endomorphism ring problem).* Given an elliptic curve \(E\), compute the endomorphism ring \(\mathrm{End}(E)\).

For supersingular elliptic curves, the endomorphism ring problem is known to be computationally equivalent to the isogeny path problem under polynomial-time reductions [EHL<sup>+</sup>18a,Wes22].

The underlying \(\Sigma\)-protocol has the following structure. The prover's public key is an elliptic curve \(E_{\mathsf{pk}}\), while the corresponding secret key is its endomorphism ring, \(\mathrm{End}(E_{\mathsf{pk}})\). Given the public curve \(E_{\mathsf{pk}}\), the prover aims to convince a verifier that he knows \(\mathrm{End}(E_{\mathsf{pk}})\) without revealing it. The protocol proceeds as follows:

1. **Commitment:** The prover generates a random supersingular elliptic curve together with its endomorphism ring, \((E_{\mathsf{com}}, \mathrm{End}(E_{\mathsf{com}}))\), and sends \(E_{\mathsf{com}}\) to the verifier.
2. **Challenge:** The verifier samples a random isogeny \(\varphi_{\mathsf{chl}} : E_{\mathsf{pk}} \to E_{\mathsf{chl}}\) and sends it to the prover.
3. **Response:** Using the secret \(\mathrm{End}(E_{\mathsf{pk}})\) and the challenge isogeny \(\varphi_{\mathsf{chl}}\), the prover computes \(\mathrm{End}(E_{\mathsf{chl}})\). Knowing both \(\mathrm{End}(E_{\mathsf{com}})\) and the newly derived \(\mathrm{End}(E_{\mathsf{chl}})\), the prover can efficiently compute a response isogeny \(\varphi_{\mathsf{rsp}} : E_{\mathsf{com}} \to E_{\mathsf{chl}}\) and send it to the verifier.

<!-- PDF page 5 -->

4. **Verification:** The verifier accepts the proof if \(\varphi_{\mathsf{rsp}}\) is a valid isogeny from the commitment curve \(E_{\mathsf{com}}\) to the challenge curve \(E_{\mathsf{chl}}\).

> **[Figure description]** Commutative diagram with four vertices \(E_0\) (top left), \(E_{\mathsf{pk}}\) (top right), \(E_{\mathsf{com}}\) (bottom left), \(E_{\mathsf{chl}}\) (bottom right). Arrows: \(E_0 \to E_{\mathsf{pk}}\) labeled \(\varphi_{\mathsf{sk}}\) (horizontal, top); \(E_0 \to E_{\mathsf{com}}\) labeled \(\varphi_{\mathsf{com}}\) (vertical, left); \(E_{\mathsf{pk}} \to E_{\mathsf{chl}}\) labeled \(\varphi_{\mathsf{chl}}\) (diagonal, right); \(E_{\mathsf{com}} \to E_{\mathsf{chl}}\) labeled \(\varphi_{\mathsf{rsp}}\) (horizontal, bottom).

However, the naive protocol sketched above is insecure against malicious provers. An adversary could forge a commitment by simply sampling a random isogeny \(\varphi_{\mathsf{com}}^{\mathsf{cheat}} : E_{\mathsf{pk}} \to E_{\mathsf{com}}\). Even without knowing \(\mathrm{End}(E_{\mathrm{com}})\), after receiving the challenge isogeny \(\varphi_{\mathsf{chl}} : E_{\mathsf{pk}} \to E_{\mathsf{chl}}\), the adversary can construct a valid response by evaluating \(\varphi_{\mathsf{rsp}}^{\mathsf{cheat}} = \varphi_{\mathsf{chl}} \circ \widehat{\varphi}_{\mathsf{com}}^{\mathsf{cheat}} : E_{\mathsf{com}} \to E_{\mathsf{chl}}\), where \(\widehat{\varphi}_{\mathsf{com}}^{\mathsf{cheat}}\) denotes the dual isogeny of \(\varphi_{\mathsf{com}}^{\mathsf{cheat}}\).

This vulnerability can be addressed by requiring that the challenge \(\varphi_{\mathsf{chl}}\) is not a "sub-isogeny" of the response \(\varphi_{\mathsf{rsp}}\). This structural constraint rules out the naive composition \(\varphi_{\mathsf{chl}} \circ \varphi_{\mathsf{sk}} \circ \widehat{\varphi}_{\mathsf{com}}\) as a valid response. As a result, the prover must compute an equivalent but distinct isogeny as the response, a task that requires knowledge of both \(\mathrm{End}(E_{\mathsf{com}})\) and \(\mathrm{End}(E_{\mathsf{pk}})\).

### 1.2 Advantages and limitations

SQIsign2d-push\(^{1/2}\) is a new variant of SQIsign that introduces a mechanism for evaluating an auxiliary isogeny during the response phase. This mechanism improves computational efficiency while preserving the security guarantees of the original scheme.

1. **Innovation:** SQIsign2d-push\(^{1/2}\) provides a strong balance between post-quantum security and exceptionally small signatures. Its signature and public-key sizes are among the smallest across post-quantum signature schemes. Moreover, compared to the existing variants of SQIsign, SQIsign2d-push\(^{1/2}\) achieves the least computational cost at the signing stage.
2. **Performance:** Although it has higher computational latency than ML-DSA and Falcon, SQIsign2d-push\(^{1/2}\) remains viable for real-world applications. At Level I, our 128-bit implementation performs signing and verification in approximately 64.04 ms and 12.54 ms, respectively (Intel(R) Core(TM) i7-1360P CPU@2.60Hz; see Table 3, Chapter 8). These improvements make SQIsign2d-push\(^{1/2}\) competitive among leading post-quantum signature candidates.
3. **Flexibility:** The scheme offers substantial parameter and design flexibility. It can scale to different post-quantum security levels by adjusting the finite field characteristic \(p\).
4. **Compatibility:** With public-key and signature sizes of only a few hundred bytes, comparable to other post quantum signature schemes, SQIsign2d-push\(^{1/2}\) offers strong system-level compatibility. Thus, it is well-suit for resource-limited devices.
5. **Scalability:** The core mathematical framework is extensible to advanced cryptographic functionalities. The underlying proof-of-knowledge mechanism and quaternionic tools provide a foundation for constructing more complex primitives, such as blind signatures, ring signatures, and threshold signatures. Furthermore, the architecture supports extensions to higher-dimensional abelian varieties (such as \((2,2)\)-isogeny chains), leaving room for further development and performance improvements.

<!-- PDF page 6 -->

SQIsign2d-push\(^{1/2}\) provides valuable cryptographic diversity by relying on the endomorphism ring problem, a security foundation mathematically distinct from lattice-based schemes such as ML-DSA and Falcon. Despite the inherent complexity of the SQIsign2d-push\(^{1/2}\) signing procedure, the scheme achieves a level of computational efficiency that makes it practical for many real-world applications. Its main limitation, however, is the relative maturity of its cryptanalytic study: despite its number-theoretic origins in 1996 [Koh96], the problem has only recently received intensive cryptanalytic scrutiny.

## 2 Basic operations

In this section, we introduce the mathematical background needed for SQIsign2d-push\(^{1/2}\), including supersingular elliptic curves over finite fields, isogenies between Montgomery elliptic curves, quaternion algebras over \(\mathbb{Q}\), and isogenies between principally polarized abelian surfaces.

### 2.1 Finite fields

A finite field is a field with finitely many elements. It is equipped with addition and multiplication operations. In particular, it has additive and multiplicative identity elements, denoted by 0 and 1, respectively; every element has an additive inverse, and every nonzero element has a multiplicative inverse.

The cardinality \(q\) of a finite field must be a prime power, i.e., \(q = p^r\) for some prime \(p\) and positive integer \(r\). There is a unique finite field of cardinality \(q\) up to isomorphism, denoted by \(\mathbb{F}_q\). For \(q = p^r\), we call \(\mathrm{char}(\mathbb{F}_q) = p\) the characteristic of \(\mathbb{F}_q\). In our scheme, the prime \(p\) is of the form \(p = c \cdot 2^{e_1} \cdot 3^{e_2} - 1\) for some integers \(e_1\) and \(e_2\) satisfying \(2^{e_1} \approx 3^{e_2}\); hence \(p \equiv 3 \pmod 4\).

**2.1.1 The prime field \(\mathbb{F}_{\boldsymbol{p}}\).** When the extension degree \(r=1\), the finite field \(\mathbb{F}_q = \mathbb{F}_p\). We represent the elements of \(\mathbb{F}_p\) uniquely by the integers \(\{0, \ldots, p-1\}\). The algebraic operations are defined as follows:

- **Addition:** For \(a, b \in \mathbb{F}_p\), the sum \(c = a + b\) is given by the unique integer \(c \in \{0, \ldots, p-1\}\) that satisfies \(c \equiv a + b \pmod p\).
- **Additive inverse:** For \(a \in \mathbb{F}_p\), its additive inverse \(-a\) is the unique integer \((-a) \in \{0, \ldots, p-1\}\) that satisfies \(a + (-a) \equiv 0 \pmod p\).
- **Multiplication:** For \(a, b \in \mathbb{F}_p\), the product \(c = a \cdot b\) is given by the unique integer \(c \in \{0, \ldots, p-1\}\) that satisfies \(c \equiv a \cdot b \pmod p\).
- **Multiplicative inverse:** For \(a \in \mathbb{F}_p\), \(a \neq 0\), its multiplicative inverse \(a^{-1}\) is the unique integer \(a^{-1} \in \{0, \ldots, p-1\}\) that satisfies \(a \cdot a^{-1} \equiv 1 \pmod p\). It can be computed directly as \(a^{-1} = a^{p-2} \pmod p\).
- **Quadratic residuosity:** Let \(a \in \mathbb{F}_p\), \(a \neq 0\). Whether \(a\) is a square, i.e., whether there exists an element \(b \in \mathbb{F}_p\) such that \(a = b^2\), is determined by computing the Legendre symbol \(a^{\frac{p-1}{2}}\), which equals 1 if \(a\) is a square and \(-1\) otherwise.
- **Square root:** Let \(a\) be a square in \(\mathbb{F}_p\), where \(p \equiv 3 \pmod 4\). The canonical square root of \(a\) is computed as

\[
\sqrt{a} = a^{\frac{p+1}{4}} \pmod p . \tag{1}
\]

<!-- PDF page 7 -->

**2.1.2 The finite field \(\mathbb{F}_{\boldsymbol{p^2}}\).** The finite field \(\mathbb{F}_{p^2}\) is a quadratic extension of \(\mathbb{F}_p\). Since \(p \equiv 3\) mod 4, the polynomial \(x^2 + 1\) is irreducible over \(\mathbb{F}_p\). Let \(i\) be a root of \(x^2 + 1 = 0\); then \(\mathbb{F}_{p^2}\) can be defined as \(\mathbb{F}_{p^2} = \mathbb{F}_p(i)\). Thus, every \(a \in \mathbb{F}_{p^2}\) can be represented uniquely as \(a = a_0 + a_1 \cdot i\) for some \(a_0, a_1 \in \mathbb{F}_p\). The basic algebraic operations over \(\mathbb{F}_{p^2}\) are defined as follows:

- **Addition:** For \(a = a_0 + a_1 \cdot i\), \(b = b_0 + b_1 \cdot i \in \mathbb{F}_{p^2}\), the sum \(c = a + b\) is given by \((a_0 + a_1) + (b_0 + b_1)i\).
- **Additive inverse:** For \(a = a_0 + a_1 \cdot i \in \mathbb{F}_{p^2}\), its additive inverse is given by \(-a = (-a_0) + (-a_1) \cdot i\).
- **Multiplication:** For \(a = a_0 + a_1 \cdot i\), \(b = b_0 + b_1 \cdot i \in \mathbb{F}_{p^2}\), the product is given by \(c = c_0 + c_1 \cdot i\) with \(c_0 - a_0 b_0 - a_1 b_1\) and \(c_1 = a_0 b_1 + a_1 b_0\), using additions, additive inversions, and multiplications in \(\mathbb{F}_p\).
- **Multiplicative inverse:** For \(a = a_0 + a_1 \cdot i \in \mathbb{F}_{p^2}\), its multiplicative inverse is given by

  \[
  a^{-1} = \frac{a_0 - a_1 \cdot i}{a_0^2 + a_1^2},
  \]

  where \(a_0^2 + a_1^2 \in \mathbb{F}_p\).
- **Quadratic residuosity:** An element \(a = a_0 + a_1 \cdot i \in \mathbb{F}_{p^2}\) is a square if and only if \(a^{p+1} = a_0^2 + a_1^2 \in \mathbb{F}_p\) is a square in \(\mathbb{F}_p\).
- **Square root:** Let \(a = a_0 + a_1 \cdot i \in \mathbb{F}_{p^2}\). If there exists an element \(b \in \mathbb{F}_{p^2}\) such that \(b^2 = a\), then we say that \(a\) is a square in \(\mathbb{F}_{p^2}\). Following [AAA<sup>+</sup>25a], we define the canonical square root of \(a\) as

  \[
  \sqrt{a} = (-i)^{\frac{1-\chi}{2}} S \cdot (a + \delta),
  \]

  where \(\delta = \sqrt{a_0^2 + a_1^2}\), \(S = [2(a + \delta)]^{\frac{p-3}{4}}\), and \(\chi = [2(a + \delta)]^{\frac{p-1}{2}}\).

### 2.2 Montgomery curves

The Montgomery form of an elliptic curve over a finite field \(\mathbb{F}_q\) with \(\mathrm{char}(\mathbb{F}_q) > 3\) is defined by the equation

\[
E_{A,B} : By^2 = x^3 + Ax^2 + x,
\]

where \(A, B \in \mathbb{F}_q\) and \(B(A^2 - 4) \neq 0\). In particular, we abbreviate \(E_{A,1}\) as \(E_A\). The \(j\)-invariant of \(E_{A,B}\) is given by

\[
j(E_{A,B}) = \frac{256(A^2 - 3)^3}{A^2 - 4} .
\]

The Montgomery curve \(E_{A,B}\) over \(\mathbb{F}_q\), denoted by \(E_{A,B}/\mathbb{F}_q\), consists of the set of points \(P = (x, y)\), defined over any extension of \(\mathbb{F}_q\), that satisfy the above equation, together with the point at infinity \(O_E\). In particular, we use \(E_{A,B}(\mathbb{F}_q)\) to denote the points on \(E_{A,B}\) with coordinates in \(\mathbb{F}_q\).

**2.2.1 Group law on Montgomery elliptic curves** The set of points of a Montgomery curve forms an abelian group under the addition operation defined below. Let \(P = (x_P, y_P)\) and \(Q = (x_Q, y_Q)\) be points on \(E_{A,B}\) with \(P, Q \neq O_E\). Define \(P + Q = R = (x_R, y_R)\) as follows:

<!-- PDF page 8 -->

- If \(x_P \neq x_Q\), then

  \[
  x_R = B\lambda^2 - A - x_P - x_Q ,
  \]

  and

  \[
  y_R = \lambda(x_P - x_R) - y_P ,
  \]

  where \(\lambda = (y_P - y_Q)/(x_P - x_Q)\).
- If \(x_P = x_Q\), but \(y_P \neq y_Q\), then \(R = P + Q = O_E\).
- If \(P = Q\) and \(y_P = y_Q \neq 0\), then

  \[
  x_R = B\lambda^2 - A - 2x_P ,
  \]

  and

  \[
  y_R = \lambda(x_P - x_R) - y_P ,
  \]

  where \(\lambda = \frac{3x_P^2 + 2Ax_P + 1}{2By_P}\).
- If \(P = Q\) and \(y_P = y_Q = 0\), then \(R = P + Q = O_E\).

Furthermore, define \(P + O_E = P\) for all \(P \in E_{A,B}\).

One can verify that the above addition law on \(E_{A,B}\) is commutative and associative. Moreover, every point \(P = (x_P, y_P)\) has a unique additive inverse \(-P = (x_P, -y_P)\) with respect to the identity element \(O_E\).

**Algorithm 1:** \(\mathsf{xDBL}((X_P : Z_P))\)

**Input:** \((X_P : Z_P)\) where \(P \in E_{A_{Pr}/C_{Pr}}\) and \((A_{24}^{+} : C_{24})\). \
**Output:** \([2]P = (X_{[2]P} : Z_{[2]P})\)

1 \(t_0 \leftarrow X_P - Z_P\) \
2 \(t_1 \leftarrow X_P + Z_P\) \
3 \(t_0 \leftarrow t_0^2\) \
4 \(t_1 \leftarrow t_1^2\) \
5 \(Z_{[2]P} \leftarrow C_{24} \cdot t_0\) \
6 \(X_{[2]P} \leftarrow Z_{[2]P} \cdot t_1\) \
7 \(t_1 \leftarrow t_1 - t_0\) \
8 \(t_0 \leftarrow A_{24}^{+} \cdot t_1\) \
9 \(Z_{[2]P} \leftarrow Z_{[2]P} + t_0\) \
10 \(Z_{[2]P} \leftarrow Z_{[2]P} \cdot t_1\) \
11 **return** \((X_{[2]P} : Z_{[2]P})\)

**2.2.2 Projective \(\boldsymbol{x}\)-only computations** Let \(\mathbb{P}^2_{\mathbb{F}_q}\) be the projective plane over \(\mathbb{F}_q\). A point in \(\mathbb{P}^2_{\mathbb{F}_q}\) is represented by homogeneous coordinates \((X : Y : Z)\), where not all coordinates are zero. For any nonzero \(\lambda \in \mathbb{F}_q\), \((X : Y : Z)\) is equivalent to \((\lambda X : \lambda Y : \lambda Z)\).

Consider a Montgomery curve \(E_{A,B}/\mathbb{F}_q\) given by the projective equation

\[
BY^2 Z = X^3 + AX^2 Z + XZ^2 .
\]

When \(Z \neq 0\), the projective point \(P = (X : Y : Z)\) corresponds to the affine point \((x, y) = (X/Z, Y/Z)\). The point at infinity \(O_{E_{A,B}}\) is represented by \((0 : 1 : 0)\) (i.e., \(Z = 0\)).

In optimized implementations of arithmetic on Montgomery curves, the above projective coordinates are used to avoid inversions (see [CS18]). We also use \(x\)-only arithmetic and represent points only as \(P = (X_P : Z_P)\). This representation is sufficient for point doubling and addition on Montgomery curves, since the group law can be expressed solely in terms of affine \(x\)-coordinates or projective \((X : Z)\) coordinates.

<!-- PDF page 9 -->

To facilitate efficient computation, we use \((A_{Pr} : C_{Pr})\) to denote the equivalent class \((A_{Pr} : C_{Pr}) \sim (A : 1) \in \mathbb{P}^1_{\mathbb{F}_q}\). Furthermore, we define \((A_{24}^{+} : C_{24}) \sim (A_{Pr} + 2C_{Pr} : 4C_{Pr})\), \((A_{24}^{+} : A_{24}^{-}) \sim (A_{Pr} + 2C_{Pr} : A_{Pr} - 2C_{Pr})\).

Using these projective representations, **Alg.** 1 and **Alg.** 3 describe point doubling and point addition, respectively, using only \(x\)-coordinates (i.e., \((X : Z)\)-only arithmetic).

**Algorithm 2:** \(\mathsf{xTPL}((X_P : Z_P), (A_{24}^{+} : A_{24}^{-}))\)

**Input:** \((X_P : Z_P)\) and \((A_{24}^{+} : A_{24}^{-})\) \
**Output:** \((X_{[3]P} : Z_{[3]P})\)

1 \(t_0 \leftarrow X_P - Z_P\); \
2 \(t_2 \leftarrow t_0^2\); \
3 \(t_1 \leftarrow X_P + Z_P\); \
4 \(t_3 \leftarrow t_1^2\); \
5 \(t_4 \leftarrow t_1 + t_0\); \
6 \(t_0 \leftarrow t_1 - t_0\); \
7 \(t_1 \leftarrow t_4^2\); \
8 \(t_1 \leftarrow t_1 - t_3\); \
9 \(t_1 \leftarrow t_1 - t_2\); \
10 \(t_5 \leftarrow t_3 \cdot A_{24}^{+}\); \
11 \(t_3 \leftarrow t_5 \cdot t_3\); \
12 \(t_6 \leftarrow t_2 \cdot A_{24}^{-}\); \
13 \(t_2 \leftarrow t_2 \cdot t_6\); \
14 \(t_3 \leftarrow t_2 - t_3\); \
15 \(t_2 \leftarrow t_5 - t_6\); \
16 \(t_1 \leftarrow t_2 \cdot t_1\); \
17 \(t_2 \leftarrow t_3 + t_1\); \
18 \(t_2 \leftarrow t_2^2\); \
19 \(X_{[3]P} \leftarrow t_2 \cdot t_4\); \
20 \(t_1 \leftarrow t_3 - t_1\); \
21 \(t_1 \leftarrow t_1^2\); \
22 \(Z_{[3]P} \leftarrow t_1 \cdot t_0\); \
23 **return** \((X_{[3]P} : Z_{[3]P})\);

**Algorithm 3:** \(\mathsf{xADD}((X_P : Z_P), (X_Q : Z_Q), (X_{P-Q} : Z_{P-Q}))\)

**Input:** \((X_P : Z_P), (X_Q : Z_Q), (X_{P-Q} : Z_{P-Q})\) where \(P, Q \in E_{A_{Pr}/C_{Pr}}\). \
**Output:** \((X_{P+Q} : Z_{P+Q})\) where \(P + Q \in E_{A_{Pr}/C_{Pr}}\).

1 \(t_0 \leftarrow X_P - Z_P\) \
2 \(t_1 \leftarrow X_P + Z_P\) \
3 \(t_2 \leftarrow X_Q - Z_Q\) \
4 \(t_3 \leftarrow X_Q + Z_Q\) \
5 \(t_1 \leftarrow t_1 \cdot t_2\) \
6 \(t_0 \leftarrow t_0 \cdot t_3\) \
7 \(t_2 \leftarrow t_1 - t_0\) \
8 \(t_3 \leftarrow t_1 + t_0\) \
9 \(t_2 \leftarrow t_2^2\) \
10 \(t_3 \leftarrow t_3^2\) \
11 \(X_{P+Q} \leftarrow Z_{P-Q} \cdot t_3\) \
12 \(Z_{P+Q} \leftarrow X_{P-Q} \cdot t_2\) \
13 **return** \((X_{P+Q} : Z_{P+Q})\)

**2.2.3 Torsion subgroups** Let \(E\) be an elliptic curve defined over \(\mathbb{F}_q\) of characteristic \(p\). Given an integer \(n\) and a point \(P \in E(\overline{\mathbb{F}}_q)\), we define the scalar multiplication \([n]P := \underbrace{P + P + \cdots + P}_{n \text{ times}}\). The \(n\)-torsion subgroup is then defined as

\[
E[n] = \{P \in E(\overline{\mathbb{F}}_q) : [n]P = O_E\} .
\]

<!-- PDF page 10 -->

If \(p \nmid n\), then \(E[n] \cong \mathbb{Z}/n\mathbb{Z} \times \mathbb{Z}/n\mathbb{Z}\) and has cardinality \(n^2\). Furthermore, there exist non-unique points \(R, S \in E[n]\) that generate \(E[n]\). We call \((R, S)\) a basis of \(E[n]\).

**2.2.4 The Weil pairing** Let \(E\) be an elliptic curve defined over \(\mathbb{F}_q\) of characteristic \(p\), and let \(n\) be a positive integer not divisible by \(p\). Let \(\mu_n = \{x \in \overline{\mathbb{F}}_q : x^n = 1\}\) be the group of \(n\)-th roots of unity in \(\overline{\mathbb{F}}_q\), and let \(\zeta\) be a primitive \(n\)-th root of unity. The Weil pairing of degree \(n\), introduced by Weil [Wei40], is a map

\[
e_n : E[n] \times E[n] \to \mu_n
\]

that satisfies the following properties:

1. Bilinearity: \(\forall S_1, S_2, T_1, T_2 \in E[n]\), \(e_n(S_1 + S_2, T_1) = e_n(S_1, T_1)e_n(S_2, T_1)\) and \(e_n(S_1, T_1 + T_2) = e_n(S_1, T_1)e_n(S_1, T_2)\).
2. Non-degeneracy: \(\forall T \in E[n]\), if \(e_n(S, T) = 1\), then \(S = O_E\); similarly, \(\forall S \in E[n]\), if \(e_n(S, T) = 1\), then \(T = O_E\).
3. Symmetry: \(\forall S, T \in E[n]\), \(e_n(T, S) = e_n(S, T)^{-1}\).
4. Compatibility: \(\forall S, T \in E[n], \alpha \in \mathrm{End}(E)\), \(e_n(\alpha(S), \alpha(T)) = e_n(S, T)^{\deg(\alpha)}\).

**2.2.5 The reduced Tate-Lichtenbaum pairing** Let \(E\) be an elliptic curve defined over \(\mathbb{F}_q\), and let \(n\) be an integer such that \(n \mid q - 1\). The reduced Tate-Lichtenbaum pairing, introduced by Tate [Tat62], is a bilinear pairing

\[
t_n : E(\mathbb{F}_q)[n] \times E(\mathbb{F}_q)/nE(\mathbb{F}_q) \to \mu_n
\]

computed as \(t_n(P, Q) = e_n(P, R - \Phi_q(R))\), where \(R \in E(\overline{\mathbb{F}}_q)\) satisfies \([n]R = Q\) and \(\Phi_q\) is the \(q\)-th power Frobenius endomorphism.

**2.2.6 Deterministic Basis Computation** For a Montgomery curve \(E_A : y^2 = x^3 + Ax^2 + x\) over \(\mathbb{F}_{p^2}\), we give an algorithm TorsionofBasis (**Alg.** 4) that generates a deterministic basis of \(E_A[\ell^e]\), where \(\ell \in \{2, 3\}\) and \(e\) is an integer.

**2.2.7 Change basis** In SQIsign2d-push\(^{1/2}\), we use Tate pairings to compute the matrix associated with different bases of \(E[2^e]\) or \(E[3^e]\). Concretely, if \((P_1, P_2)\) and \((Q_1, Q_2)\) are different bases of \(E[2^e]\) (or \(E[3^e]\)), we need to compute \(x_1, x_2, x_3, x_4\) such that

\[
\begin{pmatrix} x_1 & x_2 \\ x_3 & x_4 \end{pmatrix} \cdot \begin{pmatrix} P_1 \\ P_2 \end{pmatrix} = \begin{pmatrix} Q_1 \\ Q_2 \end{pmatrix} .
\]

Note that \(t_n(P, P) = 1\) for any \(P \in E[n]\). Then we have \(t_n(P_1, Q_1) = t_n(P_1, [x_1]P_1 + [x_2]P_2) = t_n(P_1, P_1)^{x_1} \cdot t_n(P_1, P_2)^{x_2} = \zeta^{x_2}\). Applying discrete logarithms, we obtain \(x_2\). Similarly, we can obtain \(x_1, x_3, x_4\). We describe this algorithm in **Alg.** 6.

**2.2.8 Supersingular elliptic curves** An elliptic curve \(E\) in characteristic \(p\) is called ordinary if \(E[p] \cong \mathbb{Z}_p\). It is called supersingular if \(E[p] = O_E\). When \(p \equiv 3 \pmod 4\), the elliptic curve \(E_0 : y^2 = x^3 + x\) over \(\mathbb{F}_{p^2}\) is supersingular. Furthermore, \(\#E_0(\mathbb{F}_{p^2}) = (p+1)^2\) and \(E_0(\mathbb{F}_{p^2}) \cong \mathbb{Z}/(p+1)\mathbb{Z} \times \mathbb{Z}/(p+1)\mathbb{Z}\). If \(E_1\) is an elliptic curve defined over \(\mathbb{F}_{p^2}\) that is isogenous to \(E_0\) (see the definitions in Subsection 2.3), then \(E_1(\mathbb{F}_{p^2})\) and \(E_0(\mathbb{F}_{p^2})\) have the same group structure.

<!-- PDF page 11 -->

**Algorithm 4** \(\mathsf{TorsionofBasis}(E_A, \ell, e)\)

**Input:** A Montgomery curve \(E_A : y^2 = x^3 + Ax^2 + x\), a small prime \(\ell \in \{2, 3\}\) and an integer \(e\). \
**Output:** A deterministic basis \(\{P, Q\}\) of \(E_A[\ell^e]\).

1 \(a \leftarrow 0\), \(P \leftarrow O_{E_A}\); \
2 **repeat** \
3 &emsp;\(a \leftarrow a + 1\); \
4 &emsp;\(x_P \leftarrow 1 + ia\); \
5 &emsp;\(y_P \leftarrow (x_P^3 + Ax_P)^{\frac{p+1}{4}}\); \
6 &emsp;**if** \(y_P^2 = x_P^3 + Ax_P\) **then** \
7 &emsp;&emsp;\(P \leftarrow [\frac{p+1}{\ell^e}](x_P, y_P)\); \
8 **until** \([\ell^e - 1]P \neq O_{E_A}\) *and* \([\ell^e]P = O_{E_A}\); \
9 \(b \leftarrow a\), \(Q \leftarrow O_{E_A}\); \
10 **repeat** \
11 &emsp;\(b \leftarrow b + 1\); \
12 &emsp;\(x_Q \leftarrow 1 + ib\); \
13 &emsp;\(y_Q \leftarrow (x_Q^3 + Ax_Q)^{\frac{p+1}{4}}\); \
14 &emsp;**if** \(y_Q^2 = x_Q^3 + Ax_Q\) **then** \
15 &emsp;&emsp;\(Q \leftarrow [\frac{p+1}{\ell^e}](x_Q, y_Q)\); \
16 **until** \([\ell^e - 1]Q \neq O_{E_A}\), \([\ell^e - 1]Q \neq [\ell^e - 1]P\) *and* \([\ell^e]Q = O_{E_A}\); \
17 **return** \((P, Q)\);

**Algorithm 5** \(\mathsf{TorsionDesLog}((P_1, P_2), Q, n)\)

**Input:** Integer \(n\). Basis \((P_1, P_2)\) of \(E[n]\). Point \(Q \in E[n]\). \
**Output:** Integers \(x_1, x_2 \in \mathbb{Z}/n\mathbb{Z}\) satisfying \(Q = [x_1]P_1 + [x_2]P_2\).

1 \(\zeta \leftarrow t_n(P_1, P_2)\) \
2 \(\zeta_1 \leftarrow t_n(P_2, Q)\) \
3 \(\zeta_2 \leftarrow t_n(P_1, Q)\) \
4 \(x_1 \leftarrow \log_\zeta(\zeta_1)\) \
5 \(x_2 \leftarrow \log_\zeta(\zeta_2)\) \
6 **return** \((x_1, x_2)\).

**Algorithm 6** \(\mathsf{ChangeofBasis}(Q_1, Q_2, P_1, P_2, \ell, e)\)

**Input:** Bases \((P_1, P_2)\) and \((Q_1, Q_2)\) of \(E[\ell^e]\), where \(\ell \in \{2, 3\}\), and \(e\) is an integer. \
**Output:** A change-of-basis matrix \(\mathbb{M} = \begin{pmatrix} x_1 & x_2 \\ x_3 & x_4 \end{pmatrix}\) such that \(Q_1 = [x_1]P_1 + [x_2]P_2\) and \(Q_2 = [x_3]P_1 + [x_4]P_2\).

1 \((x_1, x_2) \leftarrow \mathsf{TorsionDesLog}((P_1, P_2), Q_1, \ell^e)\) \
2 \((x_3, x_4) \leftarrow \mathsf{TorsionDesLog}((P_1, P_2), Q_2, \ell^e)\) \
3 \(\mathbb{M} \leftarrow \begin{pmatrix} x_1 & x_2 \\ x_3 & x_4 \end{pmatrix}\) \
4 **return** \(\mathbb{M}\)

<!-- PDF page 12 -->

### 2.3 Isogenies between Montgomery elliptic curves

An isogeny between two elliptic curves \(E_1\) and \(E_2\) over \(\mathbb{F}_q\) is a non-constant rational map

\[
\varphi : E_1 \to E_2
\]

that is also a group homomorphism with respect to the point addition laws on \(E_1\) and \(E_2\). In other words, \(\varphi\) maps the point at infinity \(O_{E_1}\) to \(O_{E_2}\) and satisfies \(\varphi(P + Q) = \varphi(P) + \varphi(Q)\) for all \(P, Q \in E_1\). If such a map exists, we say that \(E_1\) is isogenous to \(E_2\).

An isogeny \(\varphi : E_1 \to E_2\) can be expressed as \(\varphi(x, y) = (r_1(x), r_2(x) \cdot y)\) for \((x, y) \in E_1\), where \(r_1(x)\) and \(r_2(x)\) are rational functions. Write

\[
r_1(x) = p(x)/q(x)
\]

with polynomials \(p(x)\) and \(q(x)\) that have no common factor. The degree of \(\varphi\) is defined as

\[
\deg(\varphi) = \max\{\deg p(x), \deg q(x)\}.
\]

An isogeny can be characterized by its kernel \(\ker(\varphi) = \{P \in E_1 : \varphi(P) = O_{E_2}\}\). More precisely, given a subgroup \(G \subset E\) of cardinality \(N\), there exists a unique isogeny \(\varphi : E \to E'\) up to isomorphism such that \(\ker \varphi = G\) and \(\deg \varphi = N\). The codomain curve \(E'\) and the isogeny can be computed explicitly using Vélu's formulas [Vél71].

**2.3.1 Isogeny formulas on Montgomery elliptic curves** In our signature scheme, we use isogenies of small degree \(\ell \in \{2, 3, 4\}\). We recall below the corresponding isogeny formulas for Montgomery elliptic curves [AAA<sup>+</sup>25b,CCH<sup>+</sup>19].

- **2-isogenies** Let \(Q = (x_Q, 0) \in E_{A,B}\) be a point of order 2. The map \(\varphi : E_{A,B} \to E_{A',B'}\) is the unique 2-isogeny with kernel \(\langle Q \rangle\). If \(x_Q \neq 0\), then

\[
(A', B') = \left(2 \cdot (1 - 2x_Q^2), Bx_Q\right),
\]

and

\[
\varphi(x, y) = \left(\frac{x_Q x^2 - x}{x - x_Q},\ y \cdot \frac{x_Q x^2 - 2x_Q^2 x + x_Q}{(x - x_Q)^2}\right).
\]

- **4-isogenies** Let \(Q = (x_Q, y_Q) \in E_{A,B}\) be a point of order 4 with \(x_Q \neq \pm 1\). The map \(\varphi : E_{A,B} \to E_{A',B'}\) is the unique 4-isogeny with kernel \(\langle Q \rangle\). Then

\[
(A', B') = \left(4x_Q^4 - 2,\ -x_Q(x_Q^2 + 1) \cdot B/2\right),
\]

and \(\varphi(x, y) = (r_1(x), y \cdot r_2(x))\), where

\[
r_1(x) = \frac{-(x_Q^4 x + x - 2x_Q)x(x_Q x - 1)^2}{(x - x_Q)^2(2x_Q x - x_Q^2 - 1)},
\]

and

\[
r_2(x) = \frac{-2x_Q^2(x_Q x - 1)(x^4(x_Q^2 + 1) - 4(x_Q^3 + x_Q)x^3 + 2(x_Q^4 + 5x_Q^2)x^2 - 4(x_Q^3 + x_Q)x + x_Q^2 + 1)}{(x - x_Q)^3(2x_Q x - x_Q^2 - 1)^2}.
\]

- **3-isogenies** Let \(Q = (x_Q, y_Q) \in E_{A,B}\) be a point of order 3. The map \(\varphi : E_{A,B} \to E_{A',B'}\) is the unique 3-isogeny with kernel \(\langle Q \rangle\). Then

\[
(A', B') = \left((Ax_Q - 6x_Q^3 + 6) \cdot x_Q,\ Bx_Q^2\right),
\]

and

\[
\varphi(x, y) = \left(\frac{x(x_Q x - 1)^2}{(x - x_Q)^2},\ y \cdot \frac{(x_Q x - 1)(x_Q x^2 - 3x_Q^2 x + x + x_Q)}{(x - x_Q)^3}\right).
\]

<!-- PDF page 13 -->

**2.3.2 Projective \(x\)-only algorithms for isogeny evaluation** The formulas above show that the \(x\)-coordinate of \(\varphi(P)\), for \(P \in E_{A,B}\), depends only on \(x_P\) and \(x_Q\). This allows us to evaluate isogenies using only projective \((X : Z)\) coordinates. We now describe algorithms for evaluating an isogeny \(\varphi : E_{A,B} \to E_{A',B'}\) of degree \(\ell \in 2, 4, 3\) at a point \(P = (X_P : Z_P)\) (with \(x_P = X_P/Z_P\)).

Given a point \(Q\) of order 2, **Alg.** 7 and **Alg.** 9 compute the image curve under the 2-isogeny \(\varphi\) with kernel \(\langle Q \rangle\), while **Alg.** 8 and **Alg.** 10 evaluate the projective \((X : Z)\) coordinates of \(\varphi(P)\). Similarly, given a point \(Q\) of order 4 or 3, **Alg.** 11 and **Alg.** 13 compute the image curve under the corresponding 4- or 3-isogeny \(\varphi\) with kernel \(\langle Q \rangle\), respectively. **Alg.** 12 and **Alg.** 14 evaluate the \((X : Z)\) coordinates of \(\varphi(P)\) using the outputs of **Alg.** 11 and **Alg.** 13, respectively.

**2.3.3 Computing isogeny chains** Using the basic algorithms for isogeny evaluation of degrees \(2, 4, 3\), we can compute \(2^e\)- and \(3^e\)-isogenies from a given point of order \(2^e\) or \(3^e\) (see more details in [CCH<sup>+</sup>19,AAA<sup>+</sup>25b]).

In the following, TwoIsogenyChainSmall(**Alg.** 15) takes as input the elliptic curve \(E\), a small integer \(e\), and a kernel generator \(R\) on \(E\) of order \(2^e\) with kernel \(\langle R \rangle\). It outputs the image curve under an isogeny of degree \(2^e\). In addition, given a list of points on \(E\), it can output their images. ThreeIsogenyChain(**Alg.** 16) takes as input the elliptic curve \(E\), an integer \(e\), and a kernel generator \(R\) on \(E\) of order \(3^e\). It outputs the image curve under an isogeny of degree \(3^e\) with kernel \(\langle R \rangle\). It can also evaluate the images of points on \(E\). TwistIsogenyChainSmall (**Alg.** 17) takes as input the elliptic curve \(E\), an integer \(L\), and a kernel generator \(R\) on \(E\) of order \(L\) with kernel \(\langle R \rangle\). It outputs the image curve \(E'\) under an isogeny \(\varphi\) from the twist of \(E\) with kernel \(\langle R \rangle\). In this algorithm, we use the notation \(p_i\)\_iso\_curve to denote the algorithm that computes the image curve from a kernel generator \(\langle R \rangle\) of prime order \(p_i\). Similarly, \(p_i\)\_iso\_eval denotes the algorithm that evaluates image points under the isogeny with kernel \(\langle R \rangle\). These two algorithms are analogous to \(\ell\)\_iso\_curve and \(\ell\)\_iso\_eval (\(\ell \in \{2, 4, 3\}\)) introduced above.

**Algorithm 7** \(\mathsf{2\_iso\_curve}((X_Q : Z_Q))\)

**Input:** \(Q = (X_Q : Z_Q) \neq (0 : 1)\) of order 2 on \(E_{A/C}\) \
**Output:** \((A_{24}^+ : C_{24}) \sim (A' + 2C' : 4C')\) corresponding to \(E_{A'/C'} = E_{A/C}/\langle Q \rangle\)

1 \(A_{24} \leftarrow X_Q^2\) \
2 \(C_{24} \leftarrow Z_Q^2\) \
3 \(A_{24} \leftarrow C_{24} - A_{24}^+\) \
4 **return** \((A_{24}^+ : C_{24})\)

### 2.4 Quaternion algebras over \(\mathbb{Q}\)

Quaternion algebras over \(\mathbb{Q}\) [Voi21] are 4-dimensional non-commutative algebras generated by four elements \(\{1, \mathrm{i}, \mathrm{j}, \mathrm{k}\}\) with the following multiplication rules:

\[
\mathrm{i}^2 = a, \quad \mathrm{j}^2 = b, \quad \mathrm{ij} = -\mathrm{ji} = \mathrm{k},
\]

where \(a\) and \(b\) are rational numbers. In SQIsign2d-push\(^{1/2}\), we restrict to quaternion algebras over \(\mathbb{Q}\) that are ramified only at \(p\) and \(\infty\), denoted by \(B_{p,\infty}\). Moreover, because \(p \equiv 3 \pmod{4}\), we can choose \(a = -1\) and \(b = -p\). Henceforth, any element \(\alpha \in B_{p,\infty}\) can be represented as \(\alpha = w + x\mathrm{i} + y\mathrm{j} + z\mathrm{k}\) with \(w, x, y, z \in \mathbb{Q}\) and \(\mathrm{i}^2 = -1\), \(\mathrm{j}^2 = -p\).

<!-- PDF page 14 -->

**Algorithm 8** \(\mathsf{2\_iso\_eval}((X_Q : Z_Q))\)

**Input:** \(Q = (X_Q : Z_Q) \neq (0 : 1)\) of order 2 on \(E_{A/C}\) \
**Output:** \((X_{P'} : Z_{P'})\) corresponding to \(P' \in E_{A'/C'}\), where \(E_{A'/C'}\) is 2-isogenous to \(E_{A/C}\)

1 \(t_0 \leftarrow X_Q + Z_Q\) \
2 \(t_1 \leftarrow X_Q - Z_Q\) \
3 \(t_2 \leftarrow X_P + Z_P\) \
4 \(t_3 \leftarrow X_P - Z_P\) \
5 \(t_0 \leftarrow t_0 \cdot t_3\) \
6 \(t_1 \leftarrow t_1 \cdot t_2\) \
7 \(t_2 \leftarrow t_0 + t_1\) \
8 \(t_3 \leftarrow t_0 - t_1\) \
9 \(X_{P'} \leftarrow X_P \cdot t_2\) \
10 \(Z_{P'} \leftarrow Z_P \cdot t_3\) \
11 **return** \((X_{P'}, Z_{P'})\)

**Algorithm 9** \(\mathsf{2\_iso\_curve\_singular}((A_{24} : C_{24}))\)

**Input:** Montgomery coefficient \((A_{24} : C_{24})\) of the curve \(E\). \
**Output:** The coefficients \((A'_{24} : C'_{24})\) corresponding to the image curve \(E' := E/\langle P \rangle\) under the 2-isogeny with \(P = (0 : 1)\), and constants \(\mathtt{consts} = (c_0, c_1)\).

1 \(t_0 \leftarrow A_{24} + A_{24}\); \
2 \(t_0 \leftarrow t_0 - C_{24}\); \
3 \(t_0 \leftarrow t_0 + t_0\); \
4 \(t_1 \leftarrow C_{24}^{-1}\); \
5 \(t_0 \leftarrow t_0 \cdot t_1\); \
6 \(c_1 \leftarrow t_0\); \
7 \(A'_{24} \leftarrow t_0 + t_0\); \
8 \(t_0 \leftarrow t_0^2\); \
9 \(t_0 \leftarrow t_0 - 4\); \
10 \(t_0 \leftarrow \sqrt{t_0}\); \
11 \(c_1 \leftarrow -t_0\); \
12 \(C'_{24} \leftarrow t_0 + t_0\); \
13 \(A'_{24} \leftarrow A'_{24} + C'_{24}\); \
14 \(C'_{24} \leftarrow C'_{24} + C'_{24}\); \
15 \(\mathtt{consts} \leftarrow (c_0, c_1)\); \
16 **return** \((A'_{24} : C'_{24})\), \(\mathtt{consts}\);

**Algorithm 10** \(\mathsf{2\_iso\_eval\_singular}((X_Q : Z_Q), \mathtt{consts})\)

**Input:** Projective point \(Q = (X_Q : Z_Q)\) where \(Q \in E\), constants \(\mathtt{consts}\) returned by \(\mathsf{2\_iso\_curve\_singular}\). \
**Output:** Projective point \(Q' = (X_{Q'} : Z_{Q'}) \in E'\) corresponding to the image of \(Q\) under the 2-isogeny defined by \(P = (0 : 1)\).

1 \(c_0, c_1 \leftarrow \mathrm{consts}\); \
2 \(t_0 \leftarrow X_Q \cdot Z_Q\); \
3 \(t_1 \leftarrow c_0 \cdot Z_Q\); \
4 \(t_1 \leftarrow t_1 + X_Q\); \
5 \(t_1 \leftarrow t_1 \cdot X_Q\); \
6 \(X_{Q'} \leftarrow Z_Q^2\); \
7 \(X_{Q'} \leftarrow X_{Q'} + t_1\); \
8 \(Z_{Q'} \leftarrow t_0 \cdot c_1\); \
9 **return** \((X_{Q'} : Z_{Q'})\);

<!-- PDF page 15 -->

**Algorithm 11** \(\mathsf{4\_iso\_curve}((X_Q : Z_Q), (X_P : Z_P))\)

**Input:** \(Q = (X_Q : Z_Q)\) where \(Q\) has order 4 on \(E_{A/C}\), and \((X_P : Z_P)\) where \(P \in E_{A/C}\) \
**Output:** \((A_{24}^+ : C_{24}) \sim (A' + 2C' : 4C')\) corresponding to \(E_{A'/C'} = E_{A/C}/\langle Q \rangle\) and constants \((K_1, K_2, K_3) \in \mathbb{F}_{p^2}^3\)

1 \(K_2 \leftarrow X_Q - Z_Q\) \
2 \(K_3 \leftarrow X_Q + Z_Q\) \
3 \(k_1 \leftarrow Z_Q^2\) \
4 \(K_1 \leftarrow k_1 + k_1\) \
5 \(C_{24} \leftarrow K_1^2\) \
6 \(K_1 \leftarrow k_1 + k_1\) \
7 \(A_{24}^+ \leftarrow X_Q^2\) \
8 \(A_{24}^+ \leftarrow A_{24}^+ + A_{24}^+\) \
9 \(A_{24}^+ \leftarrow (A_{24})^2\) \
10 **return** \((A_{24}^+ : C_{24}), (K_1, K_2, K_3)\)

**Algorithm 12** \(\mathsf{4\_iso\_eval}((K_1, K_2, K_3), (X_P : Z_P))\)

**Input:** Constants \((K_1, K_2, K_3) \in \mathbb{F}_{p^2}^3\) from \(\mathsf{4\_iso\_curve}\), and \(P = (X_P : Z_P)\) where \(P \in E_{A/C}\) \
**Output:** \(P' = (X_{P'} : Z_{P'})\) corresponding to \(P' \in E_{A'/C'}\), where \(E_{A'/C'}\) is 4-isogenous to \(E_{A/C}\)

1 \(t_0 \leftarrow X_P + Z_P\) \
2 \(t_1 \leftarrow X_P - Z_P\) \
3 \(X_P \leftarrow t_0 \cdot K_2\) \
4 \(Z_P \leftarrow t_1 \cdot K_3\) \
5 \(t_0 \leftarrow t_0 \cdot t_1\) \
6 \(t_0 \leftarrow t_0 \cdot K_1\) \
7 \(t_1 \leftarrow X_P + Z_P\) \
8 \(Z_P \leftarrow X_P - Z_P\) \
9 \(t_1 \leftarrow t_1^2\) \
10 \(Z_P \leftarrow Z_P^2\) \
11 \(X_P \leftarrow t_0 + t_1\) \
12 \(t_0 \leftarrow Z_P - t_0\) \
13 \(X_{P'} \leftarrow X_P \cdot t_1\) \
14 \(Z_{P'} \leftarrow Z_P \cdot t_0\) \
15 **return** \((X_{P'} : Z_{P'})\)

For an element \(\alpha = w + x\mathrm{i} + y\mathrm{j} + z\mathrm{k} \in B_{p,\infty}\), we define its conjugate \(\bar{\alpha} = w - x\mathrm{i} - y\mathrm{j} - z\mathrm{k}\). Its reduced trace is \(\operatorname{trd}(\alpha) = \alpha + \bar{\alpha} = 2w\), and its reduced norm is \(\operatorname{nrd}(\alpha) = \alpha\bar{\alpha} = w^2 + x^2 + p(y^2 + z^2)\).

We define the inner product of two elements \(\alpha, \beta \in B_{p,\infty}\) by the map \(\langle \alpha, \beta \rangle = \operatorname{trd}(\alpha\bar{\beta})\), which is a symmetric bilinear form. Given a basis \(\alpha_1, \alpha_2, \alpha_3, \alpha_4\), its Gram matrix is the symmetric matrix whose \((i, j)\)-th entry is \(\langle \alpha_i, \alpha_j \rangle\). Let \(\mathbf{G}\) be the Gram matrix of the basis \((1, \mathrm{i}, \mathrm{j}, \mathrm{k})\), which is a diagonal matrix with entries \((2, 2, 2p, 2p)\). If \(\alpha = (1, \mathrm{i}, \mathrm{j}, \mathrm{k})\mathbf{a}\) and \(\beta = (1, \mathrm{i}, \mathrm{j}, \mathrm{k})\mathbf{b}\), then \(\langle \alpha, \beta \rangle = \mathbf{a}^\top \mathbf{G} \mathbf{b}\).

**Definition 1 (Reduced basis).** Let \(\mathbf{b}_0, \mathbf{b}_1, \ldots, \mathbf{b}_d\) be a basis of a positive definite quadratic space. Define the Gram-Schmidt vectors \(\bar{\mathbf{b}}_i\) as

\[
\bar{\mathbf{b}}_i = \mathbf{b}_i - \sum_{j=0}^{i-1} \mu_{i,j}\bar{\mathbf{b}}_j,
\]

where \(\mu_{i,j} = \frac{r_{i,j}}{r_{j,j}}\) and \(r_{i,j} = \langle \mathbf{b}_i, \mathbf{b}_j \rangle\). The basis is said to be \((\eta, \delta)\)-reduced for parameters \(1/2 < \eta < 1\) and \(1/4 < \delta < 1\) if:

- (1) \(\lvert\mu_{i,j}\rvert < \eta\) for \(0 \le j < i \le d\), and
- (2) \(\langle \bar{\mathbf{b}}_i, \bar{\mathbf{b}}_i \rangle \ge (\delta - \mu_{i,i-1}^2)\langle \bar{\mathbf{b}}_{i-1}, \bar{\mathbf{b}}_{i-1} \rangle\) for \(1 \le i < d\).

<!-- PDF page 16 -->

**Algorithm 13** \(\mathsf{3\_iso\_curve}((X_Q : Z_Q))\)

**Input:** \(Q = (X_Q : Z_Q)\), where \(Q\) has order 3 on \(E_{A/C}\) \
**Output:** \((A_{24}^+ : A_{24}^-) \sim (A' + 2C' : A' - 2C')\) corresponding to \(E_{A'/C'} = E_{A/C}/\langle Q \rangle\), and constants \((K_1, K_2) \in (\mathbb{F}_{p^2})^2\)

1 \(K_1 \leftarrow X_Q - Z_Q\) \
2 \(t_0 \leftarrow K_1^2\) \
3 \(K_2 \leftarrow X_Q + Z_Q\) \
4 \(t_1 \leftarrow K_2^2\) \
5 \(t_2 \leftarrow t_0 + t_1\) \
6 \(t_3 \leftarrow K_1 + K_2\) \
7 \(t_3 \leftarrow t_3^2\) \
8 \(t_3 \leftarrow t_3 - t_2\) \
9 \(t_2 \leftarrow t_1 + t_3\) \
10 \(t_3 \leftarrow t_3 + t_0\) \
11 \(t_4 \leftarrow t_3 + t_0\) \
12 \(t_4 \leftarrow t_4 + t_4\) \
13 \(t_4 \leftarrow t_1 + t_4\) \
14 \(A_{24}^- \leftarrow t_2 \cdot t_4\) \
15 \(t_4 \leftarrow t_1 + t_2\) \
16 \(t_4 \leftarrow t_4 + t_4\) \
17 \(t_4 \leftarrow t_0 + t_4\) \
18 \(A_{24}^+ \leftarrow t_3 \cdot t_4\) \
19 **return** \((A_{24}^+ : A_{24}^-), (K_1, K_2) \in (\mathbb{F}_{p^2})^2\)

**Algorithm 14** \(\mathsf{3\_iso\_eval}((K_1, K_2), P = (X_P : Z_P))\)

**Input:** Constants \((K_1, K_2) \in \mathbb{F}_{p^2}^2\) from \(\mathsf{3\_iso\_curve}\), and \(P = (X_P : Z_P)\) where \(P \in E_{A/C}\) \
**Output:** \((X_{P'} : Z_{P'})\) corresponding to \(P' \in E_{A'/C'}\), where \(E_{A'/C'}\) is 3-isogenous to \(E_{A/C}\)

1 \(t_0 \leftarrow X_P + Z_P\) \
2 \(t_1 \leftarrow X_P - Z_P\) \
3 \(t_0 \leftarrow K_1 \cdot t_0\) \
4 \(t_1 \leftarrow K_2 \cdot t_1\) \
5 \(t_2 \leftarrow t_0 + t_1\) \
6 \(t_0 \leftarrow t_1 - t_0\) \
7 \(t_2 \leftarrow t_2^2\) \
8 \(t_0 \leftarrow t_0^2\) \
9 \(X_{P'} \leftarrow X_P \cdot t_2\) \
10 \(Z_{P'} \leftarrow Z_P \cdot t_0\) \
11 **return** \((X_{P'} : Z_{P'})\)

**2.4.1 Quaternion lattices** The four elements \(\alpha_1, \alpha_2, \alpha_3, \alpha_4 \in B_{p,\infty}\) are \(\mathbb{Q}\)-linearly independent if \(x_1\alpha_1 + x_2\alpha_2 + x_3\alpha_3 + x_4\alpha_4 = 0\) with \(x_i \in \mathbb{Q}\) implies \(x_1 = x_2 = x_3 = x_4 = 0\). In this case, \(\Lambda = \alpha_1\mathbb{Z} + \alpha_2\mathbb{Z} + \alpha_3\mathbb{Z} + \alpha_4\mathbb{Z}\) is a quaternion lattice. Since \(\{1, \mathrm{i}, \mathrm{j}, \mathrm{k}\}\) is a basis of \(B_{p,\infty}\), we have

\[
(\alpha_1, \alpha_2, \alpha_3, \alpha_4) = (1, \mathrm{i}, \mathrm{j}, \mathrm{k})L,
\]

where \(L\) is an invertible matrix over \(\mathbb{Q}\). We call \(L\) the basis matrix of \(\Lambda\). Given two quaternion lattices \(\Lambda_1\) and \(\Lambda_2\) with basis matrices \(L_1\) and \(L_2\), respectively, the basic operations are as follows.

- **Equality:** The lattices \(\Lambda_1\) and \(\Lambda_2\) are equal if and only if \(L_1\) and \(L_2\) have the same Hermite normal form (HNF) [Coh93, § 2.4.2].
- **Sum:** The basis matrix of \(\Lambda_1 + \Lambda_2\) is the HNF of the matrix \([L_1\vert L_2]\).
- **Intersection:** Compute the dual lattices \(\Lambda_1^*\) and \(\Lambda_2^*\) of \(\Lambda_1\) and \(\Lambda_2\), respectively. Then the intersection \(\Lambda_1 \cap \Lambda_2\) is the dual of \(\Lambda_1^* + \Lambda_2^*\).
- **Multiplication:** The product \(\Lambda_1\Lambda_2\) can be computed by \(A_1L_2 + A_2L_2 + A_3L_2 + A_4L_2\), where \(A_i\) is the \(i\)-th column of \(L_1\).

<!-- PDF page 17 -->

**Algorithm 15** \(\mathsf{TwoIsogenyChainSmall}(E, R = (X_R : Z_R), \{P_i\}_{i \in \mathcal{I}}, e)\)

**Input:** An elliptic curve \(E\) with coefficient \((A_{24} : C_{24})\). A point \(R = (X_R : Z_R) \in E\) of order \(2^e\). A list \(\{P_i\}_{i \in \mathcal{I}}\) on \(E\). A small integer \(e\). \
**Output:** The image curve \(E'\) under an isogeny \(\varphi : E_0 \to E'\) of kernel \(\langle R \rangle\). A list \(\{Q_i\}_{i \in \mathcal{I}} = \{\varphi(P_i)\}_{i \in \mathcal{I}}\).

1 \((A'_{24} : C'_{24}) \leftarrow (A_{24} : C_{24})\); \
2 **for** \(i \leftarrow 0\) **to** \(e - 1\) **do** \
3 &emsp;\(K \leftarrow R\); \
4 &emsp;**for** \(j \leftarrow 0\) **to** \(e - i - 2\) **do** \
5 &emsp;&emsp;\(K \leftarrow \mathsf{xDBL}(K, (A_{24} : C_{24}))\); \
6 &emsp;**if** \(i = 0\) **then** \
7 &emsp;&emsp;**if** \([2]K \neq 0_E\) **then** \
8 &emsp;&emsp;&emsp;**raise Exception:** “TwolosogenyChainSmall failed: wrong order” \
9 &emsp;**if** \(K = (0 : 1)\) **then** \
10 &emsp;&emsp;\((A'_{24} : C'_{24}), \mathtt{consts} \leftarrow \mathsf{2\_iso\_curve\_singular}((A'_{24} : C'_{24}))\); \
11 &emsp;&emsp;\(R \leftarrow \mathsf{2\_iso\_eval\_singular}(R, \mathtt{consts})\); \
12 &emsp;&emsp;\(\{Q_i\} \leftarrow \{\mathsf{2\_iso\_eval\_singular}(P_i, \mathtt{consts})\}_{i \in \mathcal{I}}\); \
13 &emsp;**else** \
14 &emsp;&emsp;\((A'_{24} : C'_{24}) \leftarrow \mathsf{2\_iso\_curve}(K)\); \
15 &emsp;&emsp;\(R \leftarrow \mathsf{2\_iso\_eval}(K, R)\); \
16 &emsp;&emsp;\(\{Q_i\}_{i \in \mathcal{I}} \leftarrow \{\mathsf{2\_iso\_eval}(K, P_i)\}_{i \in \mathcal{I}}\); \
17 **return** \((A'_{24} : C'_{24}), \{Q_i\}\);

- **Containment:** Given an element \(\alpha = (1, \mathrm{i}, \mathrm{j}, \mathrm{k})\mathbf{a} \in B_{p,\infty}\), we have \(\alpha \in \Lambda\) if the vector \(X\) satisfying \(LX = \mathbf{a}\) has integer entries.
- **Inclusion:** The lattice \(\Lambda_1\) is contained in a lattice \(\Lambda_2\) if all 4 basis vectors of \(\Lambda_1\) are contained in \(\Lambda_2\), or equivalently if \(\Lambda_1 + \Lambda_2 = \Lambda_2\).
- **Index:** When \(\Lambda_1 \subseteq \Lambda_2\), the index of \(\Lambda_1\) in \(\Lambda_2\) is the order of the finite quotient group \(\Lambda_2/\Lambda_1\), which is equal to \(\lvert\det(L_1)/\det(L_2)\rvert\).
- **Basis reduction:** A lattice is reduced when its basis is reduced with respect to the chosen inner product. One can use the L2 algorithm of [NS09], which takes as input a lattice basis and its associated Gram matrix and computes an \((\eta, \delta)\)-reduced basis for the same lattice.

**Algorithm 16** \(\mathsf{ThreeIsogenyChain}(E, (X_R : Z_R), \{P_i\}_{i \in \mathcal{I}}, e)\)

**Input:** An elliptic curve \(E\) with constants \((A_{24}^+ : A_{24}^-)\). A projective point \(R = (X_R : Z_R) \in E\) of order \(3^e\). A list \(\{P_i\}_{i \in \mathcal{I}}\) of points on \(E\). An integer \(e\). \
**Output:** The image curve \(E'\) under an isogeny \(\varphi : E_0 \to E'\) of kernel \(\langle R \rangle\). A list \(\{Q_i\}_{i \in \mathcal{I}} = \{\varphi(P_i)\}_{i \in \mathcal{I}}\)

1 **for** \(i = e - 1\) **to** \(0\) **do** \
2 &emsp;\(T \leftarrow R\); \
3 &emsp;**for** \(j = 1\) **to** \(i\) **do** \
4 &emsp;&emsp;\(T \leftarrow \mathsf{xTPL}(T, (A_{24}^+ : A_{24}^-))\) \
5 &emsp;\(((A_{24}^+ : A_{24}^-), (K_1, K_2)) \leftarrow \mathsf{3\_iso\_curve}(T)\); \
6 &emsp;**if** \(i \neq 0\) **then** \
7 &emsp;&emsp;\(R \leftarrow \mathsf{3\_iso\_eval}((K_1, K_2), R)\); \
8 &emsp;&emsp;**for** \(P_k, k \in \mathcal{I}\) **do** \
9 &emsp;&emsp;&emsp;\(Q_k = (X_k : Z_k) \leftarrow \mathsf{3\_iso\_eval}((K_1, K_2), (X_k : Z_k))\) \
10 **return** \((A_{24}^+ : A_{24}^-), \{Q_i\}_{i \in \mathcal{I}}\);

<!-- PDF page 18 -->

**Algorithm 17:** \(\mathsf{TwistIsogenyChainSmall}(E, l, R, \{P_i\}_{i \in \mathcal{I}})\)

**Input:** An elliptic curve \(E\). An integer \(L\). A kernel generator \(R \in E\) of order \(L\). A list \(\{P_i\}_{i \in \mathcal{I}}\) on the twist curve of \(E\). \
**Output:** The image curve \(E'\) under an isogeny \(\varphi\) from the twist of \(E\) of kernel \(\langle R \rangle\). A list \(\{Q_i\}_{i \in \mathcal{I}} = \{\varphi(P_i)\}_{i \in \mathcal{I}}\)

1 Decompose \(L\) to \(L = \varPi_{i=1}^{t} p_i^{e_i}\); \
2 **for** \(i = 1\) **to** \(t\) **do** \
3 &emsp;**for** \(j = e_i - 1\) **to** \(1\) **do** \
4 &emsp;&emsp;\(T \leftarrow R\); \
5 &emsp;&emsp;\(T \leftarrow [\varPi_{\ell=i+1}^{t} p_i^{e_i}]T\); \
6 &emsp;&emsp;\(T \leftarrow [p^j]T\); \
7 &emsp;&emsp;\(E \leftarrow \mathsf{p_i\_iso\_curve}(E, T)\); \
8 &emsp;&emsp;\(R \leftarrow \mathsf{p_i\_iso\_eval}(R)\); \
9 &emsp;&emsp;**for** \(k \in \mathcal{I}\) **do** \
10 &emsp;&emsp;&emsp;\(Q_k \leftarrow \mathsf{p_i\_iso\_eval}(E, P_k)\) \
11 **return** \(E, \{Q_i\}_{i \in \mathcal{I}}\)

### 2.5 Quaternion orders and ideals

An order \(\mathcal{O} \subseteq B_{p,\infty}\) is a subring of \(B_{p,\infty}\) that is also a lattice of rank 4. Every element in an order \(\mathcal{O}\) is said to be integral, since it has reduced trace and reduced norm in \(\mathbb{Z}\). Given a basis \(\langle \alpha_1, \alpha_2, \alpha_3, \alpha_4 \rangle\) of \(\mathcal{O}\), the discriminant of \(\mathcal{O}\) is defined as \(\operatorname{disc}(\mathcal{O}) = \det(\langle \alpha_i, \alpha_j \rangle)_{i,j \in \{1,2,3,4\}}\). The discriminant of an order is an integer and is independent of the choice of basis. An order is called maximal if it is not properly contained in any other order. The discriminant of a maximal order in \(B_{p,\infty}\) is \(p^2\).

Let \(\mathcal{O}\) be a maximal order. A left (right) integral ideal \(I\) of \(\mathcal{O}\) is a sublattice of \(\mathcal{O}\) satisfying \(\mathcal{O}I \subseteq I\). Define the left order \(\mathcal{O}_L(I)\) and the right order \(\mathcal{O}_R(I)\) of \(I\) by

\[
\mathcal{O}_L(I) = \{x \in B_{p,\infty} : xI \subseteq I\}\,, \quad \mathcal{O}_R(I) = \{x \in B_{p,\infty} : Ix \subseteq I\}\,.
\]

Moreover, \(\mathcal{O}_L(I) = \mathcal{O}\), and \(\mathcal{O}_R(I)\) is also a maximal order, in which case we say that \(I\) connects \(\mathcal{O}_L(I)\) and \(\mathcal{O}_R(I)\). The reduced norm of \(I\) can be defined as \(n(I) = \gcd(\{\operatorname{nrd}(\alpha) : \alpha \in I\})\). Any ideal \(I\) can be written as \(I = \mathcal{O}\alpha + \mathcal{O}\operatorname{nrd}(I)\) for some \(\alpha \in I\).

If the two ideals \(I\) and \(J\) satisfy \(\mathcal{O}_R(I) = \mathcal{O}_L(J)\), then we can define the product \(IJ\) by the product of \(I\) and \(J\) as lattices. It follows that \(IJ\) is also an ideal and \(\mathcal{O}_L(IJ) = \mathcal{O}_L(I)\) and \(\mathcal{O}_R(IJ) = \mathcal{O}_R(J)\). The ideal norm is multiplicative with respect to ideal products.

Two orders \(\mathcal{O}_1\) and \(\mathcal{O}_2\) are equivalent if and only if there exists an element \(\alpha \in B_{p,\infty}^\times\) such that \(\mathcal{O}_1 = \alpha^{-1}\mathcal{O}_2\alpha\). Two left \(\mathcal{O}\)-ideals \(I_1\) and \(I_2\) are equivalent if there exists \(\beta \in B_{p,\infty}^\times\) such that \(I_2 = I_1\beta\). Moreover, \(\mathcal{O}_R(I_1)\) and \(\mathcal{O}_R(I_2)\) are equivalent since \(\beta\mathcal{O}_R(I_1) = \mathcal{O}_R(I_2)\beta\).

We can represent ideals by their lattices and compute equality, sum, intersection, inclusion, and multiplication using the corresponding lattice operations. Given \(\alpha \in B_{p,\infty}\) and an integer \(N\) with \(N \mid \operatorname{nrd}(\alpha)\), one can compute \(\mathcal{O}\alpha\) and \(\mathcal{O}N\) by lattice multiplication, and the lattice sum \(\mathcal{O}\alpha + \mathcal{O}N\) gives the ideal \(I = \mathcal{O}\langle \alpha, N \rangle\) with norm \(N\). Conversely, given an ideal \(I\) with norm \(N\), we can find its generator by sampling arbitrary elements in \(I\) until finding one such that \(\gcd(\operatorname{nrd}(\alpha), N^2) = N\).

Every ideal in a maximal order has an inverse. Let \(\bar{I} = \{\alpha : \bar{\alpha} \in I\}\) be the conjugate ideal of \(I\). Since \(I\bar{I} = n(I)\mathcal{O}_L(I)\) and \(\bar{I}I = n(I)\mathcal{O}_R(I)\), the inverse of \(I\) is \(I^{-1} = \frac{1}{n(I)}\bar{I}\).

<!-- PDF page 19 -->

Note that \(I^{-1}\) is not an ideal but a rank-4 lattice. The left and right orders of an ideal \(I\) can be computed using its inverse, since \(II^{-1} = \mathcal{O}_L(I)\) and \(I^{-1}I = \mathcal{O}_R(I)\).

For an ideal \(I \subseteq B_{p,\infty}\), we need to compute an equivalent ideal \(J\) with bounded norm. The ideal \(J = \chi_I(\alpha) = I\frac{\bar{\alpha}}{n(I)}\) is equivalent to \(I\) and has \(n(J) = \operatorname{nrd}(\bar{\alpha})/n(I)\). Let \(\{\alpha_1, \alpha_2, \alpha_3, \alpha_4\}\) be a reduced basis of \(I\). By randomly sampling constants \(c_i \in \mathbb{Z}\), we can construct a primitive element \(\beta = \sum_{i=1}^{4} c_i\alpha_i\) such that the norm of \(J = \chi_I(\alpha)\) is expected to be \(\approx \sqrt{p}\) heuristically. **Alg.** 18 can output an equivalent ideal \(J\) satisfying \(\ell \nmid n(J)\) with a certain probability.

**Algorithm 18** \(\mathsf{RandomEquivalentIdeal}_\ell(I)\)

**Input:** \(I\), a left \(\mathcal{O}\)-ideal(\(\mathsf{bound\_coeff}\) is a system parameter). \
**Output:** \(\mathsf{found}\): 1 if we find the target ideal, and 0 otherwise. \(J \sim I\) has small norm.

1 counter \(\leftarrow 0\); \
2 Compute a LLL-reduced basis \(\alpha_1, \alpha_2, \alpha_3, \alpha_4\) of \(I\); \
3 **if** \(\ell \mid \gcd(\operatorname{nrd}(\alpha_1), \operatorname{nrd}(\alpha_2), \operatorname{nrd}(\alpha_3), \operatorname{nrd}(\alpha_4))\) **then** \
4 &emsp;**return** \(0, \perp\); \
5 **while** \(\mathit{counter} < \mathit{bound\_coeff}\) **do** \
6 &emsp;counter \(\leftarrow\) counter \(+ 1\); \
7 &emsp;Sample \(c_1, c_2, c_3, c_4\) uniformly at random from \([-b, \ldots, b]\) for a bound \(b\); \
8 &emsp;\(c \leftarrow \gcd(c_1, c_2, c_3, c_4)\); \
9 &emsp;\(m \leftarrow \mathsf{adic}_2(c)\); \
10 &emsp;\(c_1 \leftarrow c_1/2^m, c_2 \leftarrow c_2/2^m, c_3 \leftarrow c_3/2^m, c_4 \leftarrow c_4/2^m\); \
11 &emsp;\(\alpha \leftarrow c_1\alpha_1 + c_2\alpha_2 + c_3\alpha_3 + c_4\alpha_4\); \
12 &emsp;\(J = I\frac{\bar{\alpha}}{n(I)}\); \
13 &emsp;**if** \(\mathit{nrd}(J) \bmod 3 \neq 0\) **then** \
14 &emsp;&emsp;**return** \(1, J\);

**2.5.1 Solving norm equations** The key generation and signing procedures in SQIsign2d-push\(^{1/2}\) often need to solve norm equations in the maximal order \(\mathcal{O}_0 = \mathbb{Z} + \mathrm{i}\mathbb{Z} + \frac{\mathrm{i}+\mathrm{j}}{2}\mathbb{Z} + \frac{1+\mathrm{k}}{2}\mathbb{Z}\).

**Cornacchia's algorithm** Cornacchia's algorithm finds an integer solution to the quadratic equation \(x^2 + ny^2 = m\), provided that one exists for the given \(m\) and \(n\). Its efficiency depends heavily on the difficulty of computing a square root modulo \(m\), which essentially reduces to factoring \(m\). To preserve this efficiency, we assume that the algorithm first checks whether \(m\) is prime or nearly prime using trial factorization. If \(m\) meets this condition, trial factorization returns the factorization of \(m\) and the algorithm proceeds; otherwise, Cornacchia's algorithm outputs \(\perp\). Given an integer \(m\), we provide pseudocode for solving the quadratic equation \(x^2 + ny^2 = m\).

**Representing integers by the maximal order \(\mathcal{O}_0\)** In SQIsign2d-push\(^{1/2}\), we often need to solve norm equations in the maximal order \(\mathcal{O}_0 = \mathbb{Z} + \mathrm{i}\mathbb{Z} + \frac{\mathrm{i}+\mathrm{j}}{2}\mathbb{Z} + \frac{1+\mathrm{k}}{2}\mathbb{Z}\). Specifically, for a given integer \(M > p\), we require an element \(\alpha \in \mathcal{O}_0\) such that \(\operatorname{nrd}(\alpha) = M\). Write \(\alpha = w + x\mathrm{i} + y\frac{\mathrm{i}+\mathrm{j}}{2} + z\frac{1+\mathrm{k}}{2} \in \mathcal{O}_0\). Its reduced norm is \(\operatorname{nrd}(\alpha) = (w + z/2)^2 + (x + y/2)^2 + p/4(y^2 + z^2)\). Multiplying by 4 gives the equivalent equation

\[
4M = (2w + z)^2 + (2x + y)^2 + p(y^2 + z^2).
\]

To solve this equation, we first sample \(y\) uniformly from \([-m, m]\) with \(m = \left\lfloor \sqrt{4M/p} \right\rfloor\), and then sample \(z\) uniformly from \([-m', m']\) where \(m' = \left\lfloor \sqrt{4M/p - y^2} \right\rfloor\). For each such pair \((y, z)\), the remaining unknowns \(w, x\) must satisfy \((2w + z)^2 + (2x + y)^2 = 4M - p(y^2 + z^2)\). This is a binary quadratic equation that can be solved using Cornacchia's algorithm.

<!-- PDF page 20 -->

**Algorithm 19** \(\mathsf{Cornacchia}(n, m)\)

**Input:** \(n, m \in \mathbb{N}\) \
**Output:** \(\perp\) or \(x, y \in \mathbb{Z}\) such that \(x^2 + ny^2 = m\)

1 fac \(\leftarrow\) `TrialFactorization`\((m)\); \
2 **if** \(\mathit{fac} = \perp\) **then** \
3 &emsp;**return** \(\perp\); \
4 Determine whether \(-n\) is a square modulo \(m\) using fac; \
5 **if** \(-n\) *is not a square modulo* \(m\) **then** \
6 &emsp;**return** \(\perp\); \
7 Compute \(r_{-2}\) as a square root of \(-n\) \((\bmod m)\) using fac; \
8 Set \(r_{-1} = m\) and \(i = -1\); \
9 **repeat** \
10 &emsp;\(i \leftarrow i + 1\); \
11 &emsp;\(r_i \leftarrow r_{i-2} \bmod r_{i-1}\); \
12 **until** \(r_i^2 < m < r_{i-1}^2\); \
13 **if** \(m - r_i^2 \not\equiv 0 \pmod{n}\) **then** \
14 &emsp;Try again with another square root of \(-n\) \((\bmod m)\); \
15 &emsp;**if** *no such square root exists* **then** \
16 &emsp;&emsp;**return** \(\perp\); \
17 \(x \leftarrow r_i\); \
18 \(y \leftarrow \sqrt{(m - x^2)/n}\); \
19 **if** \(y \notin \mathbb{Z}\) **then** \
20 &emsp;Try again with another square root of \(-n\) \((\bmod m)\); \
21 &emsp;**if** *no such square root exists* **then** \
22 &emsp;&emsp;**return** \(\perp\); \
23 **return** \(x, y\);

We give the pseudocode in the following algorithm, \(\mathsf{FullRepresentInteger}_{\mathcal{O}_0}\). The algorithm \(\mathsf{FullRepresentInteger}_{\mathcal{O}_0}\) is heuristically believed to return well-distributed solutions in \(\mathcal{O}_0\).

### 2.6 Isogenies between principally polarized abelian surfaces

In SQIsign2d-push\(^{1/2}\), to efficiently compute isogenies between elliptic curves of non-smooth degree, we introduce two-dimensional isogenies between principally polarized abelian surfaces (PPAS). A PPAS is a natural generalization of an elliptic curve to two dimensions. Over an algebraically closed field, every PPAS is isomorphic to one of the following [OU73]:

1. a product of elliptic curves \(E_1 \times E_2\);
2. the Jacobian \(\operatorname{Jac}(C)\) of a genus-2 hyperelliptic curve \(C\).

For the first type, the arithmetic on the Cartesian product \(A := E_1 \times E_2\) follows directly from that of elliptic curves. Indeed, the addition of two points \((P_1, P_2), (Q_1, Q_2) \in A\) is defined as

\[
(P_1, P_2) \oplus (Q_1, Q_2) := (P_1 \oplus_1 Q_1,\ P_2 \oplus_2 Q_2),
\]

where \(\oplus_1\) and \(\oplus_2\) are the group laws on \(E_1\) and \(E_2\), respectively. The group law \(\oplus\) has identity \(O_A = (O_{E_1}, O_{E_2})\).

We now briefly describe the second type of PPAS. Every genus-2 hyperelliptic curve defined over \(\mathbb{F}_{p^2}\) can be written as

\[
C : y^2 = f(x),
\]

where \(f\) is squarefree and \(\deg(f) = 5\) or 6, provided \(p > 5\). Unlike elliptic curves, the curve \(C\) does not form a group under point addition. Instead, we construct its Jacobian \(\operatorname{Jac}(C)\)

<!-- PDF page 21 -->

**Algorithm 20** \(\mathsf{FullRepresentInteger}_{\mathcal{O}_0}(M)\)

**Input:** An integer \(M > p\) \
**Output:** \(\alpha = w + x\mathrm{i} + y\frac{\mathrm{i}+\mathrm{j}}{2} + z\frac{1+\mathrm{k}}{2}\) with \(\mathrm{nrd}(\alpha) = M\) or raise an exception \
1 Set counter \(\leftarrow 0\) and bound \(\leftarrow \left\lfloor \sqrt{4M/p} \right\rfloor^{2}\); \
2 **repeat** \
3 &emsp; \(m \leftarrow \left\lfloor \sqrt{4M/p} \right\rfloor\); \
4 &emsp; Sample a random integer \(y \in [-m, m]\); \
5 &emsp; \(m' \leftarrow \left\lfloor \sqrt{4M/p - y^2} \right\rfloor\); \
6 &emsp; Sample a random integer \(z \in [-m', m']\); \
7 &emsp; \(M' \leftarrow 4M - p(y^2 + z^2)\); \
8 &emsp; **if** \(\mathit{Cornacchia}(1, M') = \perp\) **then** \
9 &emsp;&emsp; counter = counter +1; \
10 &emsp;&emsp; **go back** to sampling of \((y, z)\); \
11 &emsp; \((w, x) \leftarrow \mathsf{Cornacchia}(1, M')\); \
12 &emsp; **if** \(w \not\equiv z \pmod 2\) *or* \(x \not\equiv y \pmod 2\) **then** \
13 &emsp;&emsp; counter = counter +1; \
14 &emsp;&emsp; **go back** to sampling of \((y, z)\); \
15 &emsp; \(\alpha \leftarrow \frac{w-z}{2} + \frac{x-y}{2}\mathrm{i} + y\frac{\mathrm{i}+\mathrm{j}}{2} + z\frac{1+\mathrm{k}}{2}\); \
16 **until** \(\alpha\) *is found or counter* \(\ge\) *bound*; \
17 **return** \(\alpha\) or FullRepresentation failed;

[Mil86], which is the group associated to \(C\). Note that for an elliptic curve \(E\), we have \(\mathrm{Jac}(E) \cong E\), which is why the construction of the Jacobian can usually be avoided. The group law on \(A := \mathrm{Jac}(C)\) with identity \(O_A\) can be computed using Cantor's algorithms [Can87].

Let \(A_1\) and \(A_2\) be principally polarized abelian surfaces over a finite field. An isogeny \(\Phi : A_1 \to A_2\) is a surjective morphism of algebraic groups with a finite kernel. In dimension \(g = 1\) (elliptic curves), the theory is relatively straightforward: taking the quotient by any finite subgroup uniquely determines another elliptic curve, which inherently carries a canonical principal polarization. In higher dimensions, however, ensuring that the quotient variety inherits a principal polarization imposes strict structural constraints. To understand these constraints, recall that a principal polarization on \(A_1\) induces an isomorphism between \(A_1\) and its dual \(\widehat{A}_1\). For any integer \(N\), this isomorphism endows the \(N\)-torsion subgroup \(A_1[N]\) with a non-degenerate alternating symplectic form known as the *Weil pairing*, denoted by \(e_N(\cdot, \cdot)\). Consequently, let \(K\) be a subgroup of \(A_1[N]\). The necessary and sufficient condition for the quotient \(A_1/K\) to canonically inherit a principal polarization is that \(K\) must be a maximally isotropic subgroup with respect to the \(N\)-Weil pairing.

Building upon this framework, an isogeny \(\Phi\) is defined as an \((N, N)\)-isogeny if its kernel \(K \subset A_1[N]\) is isomorphic to \((\mathbb{Z}/N\mathbb{Z})^2\). Such a kernel can be generated by a basis of two linearly independent \(N\)-torsion points, say \(P, Q \in A_1[N]\). To satisfy the aforementioned isotropy condition, these generators must exhibit a trivial \(N\)-Weil pairing, meaning \(e_N(P, Q) = 1\). When this pairing condition is met, the kernel is maximally isotropic, and the resulting quotient abelian surface \(A_2 \cong A_1/\langle P, Q\rangle\) is guaranteed to inherit the principal polarization from \(A_1\).

Kani's lemma gives an connections between non-smooth isogenies of elliptic curves and some smooth isogenies of PPAS.

**Theorem 1 (Kani's Lemma [Kan97]).** Let \(d_1, d_2\) be pairwise coprime integers and \(D = d_1 + d_2\). Let \(E_1, E_2, E_3\), and \(E_4\) be elliptic curves connected by the following commu-

<!-- PDF page 22 -->

tative diagram of isogenies:

> **[Figure description]** Commutative diagram with four vertices: \(E_3\) (top left), \(E_2\) (top right), \(E_1\) (bottom left), \(E_4\) (bottom right). Arrows: \(E_3 \to E_2\) labeled \(\varphi_2\) (top); \(E_3 \to E_1\) labeled \(\varphi_1\) (left); \(E_2 \to E_4\) labeled \(\varphi_1'\) (right); \(E_1 \to E_4\) labeled \(\varphi_2'\) (bottom); diagonal \(E_1 \to E_2\) labeled \(f\).

where \(\varphi_1' \circ \varphi_2 = \varphi_2' \circ \varphi_1\), \(f = \varphi_2 \circ \hat{\varphi}_1\) and \(\deg(\varphi_i) = \deg(\varphi_i') = d_i\) for \(i = 1, 2\). Then, the map

\[
\Phi = \begin{pmatrix} \hat{\varphi}_1 & -\hat{\varphi}_2 \\ \varphi_2' & \varphi_1' \end{pmatrix} : E_1 \times E_2 \to E_3 \times E_4
\]

is a \((D, D)\)-isogeny with respect to the natural product polarizations on \(E_1 \times E_2\) and \(E_3 \times E_4\), and has kernel \(\{([d_2]P, f(P)) \mid P \in E_1[D]\}\).

Explicitly, given \(E_1, E_2, d_1, d_2, D = 2^e\) and \(\{f(P_1), f(P_2)\}\) with \(\langle P_1, P_2 \rangle = E_1[2^e]\), we can compute the \((2^e, 2^e)\)-isogeny \(\Phi : E_1 \times E_2 \to E_3 \times E_4\). Moreover, for \(Q \in E_1\), the first component of \(\Phi(Q, O_{E_2})\) is \(\hat{\varphi}_1(Q)\) or \(\hat{\varphi}_2(Q)\) (up to a post-composition isomorphism). We can determine which one is the case by computing the Weil pairing as follows. Let \((Q_1, Q_2)\) be a basis of \(E_1[2^{e'}]\) for \(e' \ge 2\) and \((R_1, S_1) = \Phi(Q_1, O_{E_2})\), \((R_2, S_2) = \Phi(Q_2, O_{E_2})\). Then, we have \(e_{2^{e'}}(R_1, R_2) = e_{2^{e'}}(Q_1, Q_2)^{d_1}\) if \(R_1 = \varphi_1(\hat{Q}_1)\), and \(e_{2^{e'}}(R_1, R_2) = e_{2^{e'}}(Q_1, Q_2)^{d_2}\) if \(R_1 = \varphi_2(\hat{Q}_1)\). Since \(d_1 \equiv -d_2 \pmod{2^e}\) and \(\gcd(d_1, d_2) = 1\), we have \(d_1 \not\equiv d_2 \pmod{2^{e'}}\).

We give an **Alg.** 47 to compute a \((2^e, 2^e)\)-isogenies \(\Phi : E_1 \times E_2 \to E_3 \times E_4\) between elliptic curve products \(E_1 \times E_2\) and \(E_3 \times E_4\) in Section 7.

## 3 The transform between isogenies and ideals

In this section, we introduce the Deuring correspondence, with a particular focus on algorithms that convert between isogenies and ideals.

### 3.1 Deuring correspondence

An endomorphism of an elliptic curve \(E\) is an isogeny from \(E\) to itself. For an elliptic curve \(E\) defined over \(\mathbb{F}_{p^2}\), the Frobenius map \(\pi : (x, y) \mapsto (x^{p^2}, y^{p^2})\) is an inseparable endomorphism. Its characteristic polynomial is \(x^2 - tx + p^2\), where \(t\) denotes the trace of \(\pi\). It is well known that \(E\) is supersingular if \(p \mid t\) and ordinary otherwise. Moreover, the \(j\)-invariant of any supersingular elliptic curve over \(\overline{\mathbb{F}}_{p^2}\) lies in \(\mathbb{F}_{p^2}\) and is called a supersingular \(j\)-invariant.

The set \(\mathrm{End}(E)\) of all endomorphisms of \(E\) (including the zero map) over \(\overline{\mathbb{F}}_{p^2}\) forms a ring under addition and composition (as multiplication). For a supersingular elliptic curve \(E\) over \(\mathbb{F}_{p^2}\), Deuring [Deu41] proved that \(\mathrm{End}(E)\) is isomorphic to a maximal order in the quaternion algebra \(B_{p,\infty}\). This correspondence in fact gives an equivalence of categories between supersingular elliptic curves and left ideals of a maximal order \(\mathcal{O}\) in \(\mathcal{B}_{p,\infty}\).

Given a supersingular elliptic curve \(E\) over \(\mathbb{F}_{p^2}\), we assume that its endomorphism ring is isomorphic to a maximal order \(\mathcal{O}\) in \(B_{p,\infty}\). The explicit correspondence between isogenies and ideals is given via kernel ideals [Wat69]. For an integral left \(\mathcal{O}\)-ideal \(I\), we define the kernel of \(I\) as

\[
E\,[I] = \left\{ P \in E\left(\overline{\mathbb{F}}_{p^2}\right) : \alpha\,(P) = O_E \text{ for all } \alpha \in I \right\}
\]

<!-- PDF page 23 -->

which is a finite group, and we associate the isogeny \(\varphi_I\) with kernel \(E[I]\), i.e., \(\varphi_I : E \to E/E[I]\). Conversely, given an isogeny \(\varphi\), the corresponding kernel ideal is

\[
I_\varphi = \left\{ \alpha \in \mathcal{O} : \alpha\,(P) = O_E \text{ for all } P \in \ker\,(\varphi) \right\}.
\]

In SQIsign2d-push\(^{1/2}\), we always use a prime \(p \equiv 3 \pmod 4\). In this case, the curve

\[
E_0 : y^2 = x^3 + x
\]

is supersingular, and its endomorphism ring is isomorphic to

\[
\mathcal{O}_0 = \mathbb{Z} + \mathrm{i}\mathbb{Z} + \frac{\mathrm{i}+\mathrm{j}}{2}\mathbb{Z} + \frac{1+\mathrm{k}}{2}\mathbb{Z}.
\]

The isomorphism is given by sending \(\mathrm{i}\) to the automorphism \((x, y) \mapsto (-x, \sqrt{-1}\,y)\) and \(\mathrm{j}\) to the Frobenius endomorphism \((x, y) \mapsto (x^p, y^p)\) on \(E_0\).

For the remainder of this document, we fix this choice of \(E_0\), \(\mathcal{O}_0\), and the isomorphism \(\varepsilon : \mathrm{End}(E_0) \cong \mathcal{O}_0\). Let \(\varphi : E_0 \to E\) be a \(d\)-isogeny. Then the isogeny \(\varphi\) can be associated to a left \(\mathcal{O}_0\)-ideal \(I_\varphi\) of norm \(d\), and its right order \((\mathcal{O}_R(I_\varphi) =)\mathcal{O}\) is isomorphic to \(\mathrm{End}(E)\). In particular, \(\varphi\) induces an isomorphism from \(\mathrm{End}(E)\) to \(\mathcal{O}\) defined by

\[
\alpha \mapsto \frac{1}{\deg\varphi}\,\varepsilon(\widehat{\varphi} \circ \alpha \circ \varphi)\,.
\]

**3.1.1 Pushforward and pullback** Let \(\varphi_1 : E \to E_1\) and \(\varphi_2 : E \to E_2\) be two separable isogenies with coprime degrees. Then \(\varphi_1(\ker\varphi_2)\) and \(\varphi_2(\ker\varphi_1)\) are subgroups of \(E_1\) and \(E_2\) of orders \(\deg\varphi_2\) and \(\deg\varphi_1\), respectively. The pushforward of \(\varphi_2\) through \(\varphi_1\) is the isogeny \(\psi_2 = [\varphi_1]_*\varphi_2\) defined by \(\ker\psi_2 = \varphi_1(\ker\varphi_2)\). Similarly, the pushforward of \(\varphi_1\) through \(\varphi_2\) is \(\psi_1 = [\varphi_2]_*\varphi_1\) with \(\ker\psi_1 = \varphi_2(\ker\varphi_1)\). These isogenies fit into the commutative diagram shown in Fig. 1. Moreover, one can verify that \(\hat{\varphi}_1(\ker\psi_2) = \ker\varphi_2\), which justifies calling \(\varphi_2\) the pullback of \(\psi_2\) through \(\varphi_1\), denoted \(\varphi_2 = [\varphi_1]^*\psi_2\); likewise, \(\varphi_1 = [\varphi_2]^*\psi_1\).

**Fig. 1:** Commutative diagram of pushforward and pullback isogenies

> **[Figure description]** Commutative diagram with vertices \(E\) (left), \(E_1\) (top), \(E_2\) (bottom), \(E_3\) (right). Arrows: \(E \to E_1\) labeled \(\varphi_1\); \(E \to E_2\) labeled \(\varphi_2\); \(E_1 \to E_3\) labeled \(\psi_2\); \(E_2 \to E_3\) labeled \(\psi_1\).

Assume that the isogenies \(\varphi_1\) and \(\varphi_2\) correspond to the left ideals \(I_1\) and \(I_2\), respectively. Then the pushforward isogeny \(\psi_2 = [\varphi_1]_*\varphi_2\) corresponds to the ideal [DFKL<sup>+</sup>20, Lemma 3]

\[
[I_1]_* I_2 = \frac{1}{n(I_1)}\bar{I}_1(I_1 \cap I_2),
\]

and similarly \(\psi_1 = [\varphi_2]_*\varphi_1\) corresponds to \([I_2]_* I_1\). Note that \(I_1[I_1]_* I_2 = I_1 \cap I_2\) if \(\gcd(n(I_1), n(I_2)) = 1\). Moreover, if the isogenies \(\psi_1\) and \(\psi_2\) correspond to the ideals \(J_1\) and \(J_2\), respectively, then the pullback isogenies \(\varphi_2 = [\varphi_1]^*\psi_2\) and \(\varphi_1 = [\varphi_2]^*\psi_1\) correspond to the ideals \([I_1]^*[J_2] = [\bar{I}_1]_* J_2\) and \([I_2]^*[J_1] = [\bar{I}_2]_* J_1\) respectively.

<!-- PDF page 24 -->

### 3.2 Converting between ideals and isogenies

Let \(E\) be a supersingular elliptic curve defined over \(\mathbb{F}_{p^2}\). Assume that its endomorphism ring is isomorphic to a maximal order \(\mathcal{O} = \mathbb{Z}\alpha_1 + \mathbb{Z}\alpha_2 + \mathbb{Z}\alpha_3 + \mathbb{Z}\alpha_4\).

**3.2.1 Ideals to isogenies** Given an ideal \(I = \mathcal{O}\alpha + \mathcal{O}N\) with \(N \mid \mathrm{nrd}(\alpha)\), we can write \(\alpha = x_1\alpha_1 + x_2\alpha_2 + x_3\alpha_3 + x_4\alpha_4\), where \(x_i \in \mathbb{Z}\) and \(\gcd(x_1, x_2, x_3, x_4) = 1\). Let \(E[N] = \langle P, Q \rangle \subseteq E(\mathbb{F}_{p^2})\). Using the isomorphism \(\varepsilon : \mathrm{End}(E) \to \mathcal{O}\), we precompute the actions of \(\alpha_1, \alpha_2, \alpha_3, \alpha_4\) on the basis of \(E[N]\). In particular,

\[
[\alpha_1](P,\ Q) = (P,\ Q)\mathbb{M}_1,\ [\alpha_2](P,\ Q) = (P,\ Q)\mathbb{M}_2,
\]

\[
[\alpha_3](P,\ Q) = (P,\ Q)\mathbb{M}_3,\ [\alpha_4](P,\ Q) = (P,\ Q)\mathbb{M}_4,
\]

and \(\mathbb{M}_\alpha = x_1\mathbb{M}_1 + x_2\mathbb{M}_2 + x_3\mathbb{M}_3 + x_4\mathbb{M}_4 \in M^{2\times 2}(\mathbb{Z}/N\mathbb{Z})\). Then we compute a vector \((a, b)^\top \in \ker\mathbb{M}_\alpha\), which gives the corresponding generator \([a]P + [b]Q\) of the desired isogeny.

We denote by KernelToIsogeny an algorithm that takes as input an elliptic curve point and outputs the separable isogeny whose kernel is generated by that point, for instance using the appropriate choice of Vélu or \(\sqrt{\text{\'e}}\)lu [BFLS20].

**Algorithm 21** \(\mathsf{IdealToIsogenyEvaluation}_N(I, P, Q, R, S)\)

**Input:** \(I\): a left \(\mathcal{O}\)-ideal with \(n(I) \mid N\); \(P, Q \subseteq E[N]\); \(R, S \in E(\mathbb{F}_{p^2})\) with order coprime to \(N\). \
**Output:** \(\varphi_I(R), \varphi_I(S)\) \
1 Compute \(\alpha\) such that \(I = \mathcal{O}\langle\alpha, \mathrm{nrd}(I)\rangle\); \
2 Let \(\mathbf{B} = [\alpha_1, \alpha_2, \alpha_3, \alpha_4]\) be a basis of \(\mathcal{O}\); \
3 Compute \(\mathbf{v}_\alpha := [x_1, x_2, x_3, x_4]^\top \in \mathbb{Z}^4\) satisfying \(\mathbf{B}\mathbf{v}_\alpha = \alpha\); \
4 \(\mathbf{M}_\alpha := x_1\mathbb{M}_1 + x_2\mathbb{M}_2 + x_3\mathbb{M}_3 + x_4\mathbb{M}_4\); \
5 Compute \([a, b]^\top \in \ker\mathbf{M}_\alpha\); \
6 \(K := [a]P + [b]Q\); \
7 \(\varphi_I = \mathsf{KernelToIsogeny}(K)\); \
8 **return** \(\varphi_I(R), \varphi_I(S)\);

*Remark 1.* In SQIsign2d-push\(^{1/2}\), we often apply IdealToIsogenyEvaluation for elliptic curve \(E_0\) with \(N\) a smooth integer, and \(\alpha\) can be computed by \(\mathsf{FullRepresentationInteger}_{\mathcal{O}_0}\).

**3.2.2 Isogenies to ideals** Let \(\varphi : E \to E/E[I]\) be an isogeny with \(\ker\varphi = \langle P \rangle\) of order \(N\). First, compute \(\alpha_1(P), \alpha_2(P), \alpha_3(P), \alpha_4(P)\). Then \(E[N] = \langle \alpha_i(P), \alpha_j(P) \rangle\) for some \(i, j \in \{1, 2, 3, 4\}\). Using discrete logarithms via Weil pairings, we obtain \(a, b\) such that \(\alpha_k(P) = a\alpha_i(P) + b\alpha_j(P)\) for \(k \neq i, j\). Define \(\alpha = a\alpha_i + b\alpha_j - \alpha_k\); then \(I = \langle \alpha, N \rangle\) is the kernel ideal of \(\varphi\).

**Algorithm 22** \(\mathsf{KernelToIdeal}_N(P)\)

**Input:** A point \(P\) of order \(N\) in \(E[N]\) \
**Output:** The ideal \(I\) corresponding to the isogeny with kernel \(\langle P \rangle\) \
1 Compute \(\varepsilon : \mathrm{End}(E) \hookrightarrow B_{p,\infty}\) and set \(\mathcal{O} = \varepsilon(\mathrm{End}(E))\); \
2 Compute a basis \(\alpha_1, \alpha_2, \alpha_3, \alpha_4\) of \(\mathcal{O}\) where each \(\alpha_i\) has norm coprime to \(N\); \
3 Find \(i, j\) such that \(\alpha_i(P), \alpha_j(P)\) is a basis of \(E[N]\); \
4 Take \(k \neq i, j\) and compute \(a, b \in \mathbb{Z}/N\mathbb{Z}\) such that \(\alpha_k(P) = a\alpha_i(P) + b\alpha_j(P)\); \
5 Compute \(\alpha = \alpha_k - a\alpha_i - b\alpha_j\); \
6 **return** \(\mathcal{O}\langle\alpha, N\rangle\);

<!-- PDF page 25 -->

**3.2.3 Generating two isogeny paths** Let \(p = c \cdot 2^{e_1} \cdot 3^{e_2} - 1\) with \(c \in \mathbb{N}^*\) small. Let \((P, Q)\) be a basis of \(E_0[2^{e_1}3^{e_2}]\), \((P_0, Q_0) = [3^{e_2}](P, Q)\) a basis of \(E_0[2^{e_1}]\), \((U_0, V_0) = [2^{e_1}](P, Q)\) a basis of \(E_0[3^{e_2}]\). The algorithm FastDoublePath [DLRW24] is used to generate two isogeny paths \(\Phi, \Phi' : E_0 \to E\) of degree dividing \(2^{2e_1} \approx p\) and \(3^{2e_2} \approx p\) respectively. This algorithm can be divided into the following steps:

1. Find \(\gamma \in \mathcal{O}_0\) of norm \(2^{2e_1}3^{2e_2}\). Decompose \(\gamma = \widehat{\rho}_2 \circ \rho_1\), where \(\rho_1\) and \(\rho_2\) are isogenies \(E_0 \to E'\) of degree \(2^{e_1}3^{e_2}\). The kernel of \(\rho_1\) and \(\rho_2\) can be computed by Lemma 1 and **Alg**. 23.
2. Decompose \(\rho_1\) and \(\rho_2\) into \(\rho_1 = \widehat{\theta'}_1 \circ \theta_1\) and \(\rho_2 = \widehat{\theta}_2 \circ \theta_2'\), where \(\theta_i\) are isogenies of degree \(2^{e_1}\) and \(\theta_i'\) are isogenies of degree \(3^{e_2}\).
3. Compute the pushforward isogenies \([\theta_1']_*\theta_2\) and \([\theta_2]_*\theta_1'\).
4. Isogenies \(\Phi := [\theta_1']_*\theta_2 \circ \theta_1\) and \(\Phi' := [\theta_2]_*\theta_1' \circ \theta_2'\) are desired.

**Lemma 1.** [DLRW24] Let \(\rho : E \to E'\) be a cyclic isogeny decomposed into \(\rho = \theta \circ \rho_1\). Then we have:

1. \(\ker(\rho_1) = \ker(\rho) \cap E[d_1]\) with \(d_1 := \deg(\rho_1)\).
2. If \(\rho\) is a cyclic endomorphism, then the kernel ideal of \(\rho_1\) is \(K_1 = \mathcal{O}\rho + \mathcal{O}d_1\), where \(\mathcal{O} := \mathrm{End}(E)\).

**Fig. 2:** Commutative diagram of DoublePath

> **[Figure description]** Diagram with vertices \(E_0\) (left), \(F_2\) (top), \(E\) (center), \(F_1\) (bottom), \(E'\) (right). Arrows: \(E_0 \to F_2\) labeled \(\theta_2'\); \(E_0 \to F_1\) labeled \(\theta_1\); \(E' \to F_2\) labeled \(\theta_2\); \(E' \to F_1\) labeled \(\theta_1'\); \(F_2 \to E\) labeled \([\theta_2]_*\theta_1'\); \(F_1 \to E\) labeled \([\theta_1']_*\theta_2\).

**Algorithm 23** \(\mathsf{KernelofDecomp}(\rho, d_1, d_2, (P_1, Q_1), (P_2, Q_2))\)

**Input:** A cyclic isogeny \(\rho : E \to E'\) of degree \(d\). Degrees \(d_1\) and \(d_2\) of isogenies \(\rho_1\) and \(\rho_2\) such that \(\rho = \rho_2 \circ \rho_1\). A basis \((P_1, Q_1)\) of \(E[d_1]\) and a basis \((P_2, Q_2)\) of \(E'[d_2]\). \
**Output:** A generator \(G_1\) of \(\ker(\rho_1)\) and a generator \(G_2\) of \(\ker(\widehat{\rho}_2)\). \
1 \((x_1, x_2) \leftarrow \mathsf{TorsionDesLog}((P_1, Q_1), \rho(P), d)\); \
2 \((x_3, x_4) \leftarrow \mathsf{TorsionDesLog}((P, Q), \rho(Q), d)\); \
3 \((x_1', x_2') \leftarrow \mathsf{TorsionDesLog}((P_2, Q_2), \widehat{\rho}(P), d)\); \
4 \((x_3', x_4') \leftarrow \mathsf{TorsionDesLog}((P_2, Q_2), \widehat{\rho}(Q), d)\); \
5 Find nonzero \(a, b \in \mathbb{Z}/d_1\mathbb{Z}\) such that \(ax_2 + bx_4 = 0\) and \(ax_1 + bx_3 = 0\); \
6 Find nonzero \(a', b' \in \mathbb{Z}/d_2\mathbb{Z}\) such that \(a'x_2 + b'x_4 = 0\) and \(a'x_1 + b'x_3 = 0\); \
7 \(G_1 \leftarrow [a]P_1 + [b]Q_1\); \
8 \(G_2 \leftarrow [a']P_2 + [b']Q_2\); \
9 **return** \(G_1, G_2\)

*Remark 2.* DoublePath for `mode` = 0 will be used in Key Generation of SQIsign2d-push\(^{1/2}\). DoublePath for `mode` = 1 will be used in Commitment of SQIsign2d-push\(^{1/2}\).

## 4 The SQIsign2d-push\(^{1/2}\) Signature Scheme

In this section, we elaborate in detail on the steps of the SQIsign2d-push\(^{1/2}\) signature scheme, including the algorithms for key generation, signing, and verification. This scheme is an improved version of SQIsign2d-push[NO25].

<!-- PDF page 26 -->

**Algorithm 24** \(\mathsf{DoublePath}(\mathtt{mode})\)

**Input:** A bit `mode` \
**Output:** If `mode` = 0: an element \(\gamma \in \mathcal{O}_0\) of norm \(2^{2e_1}3^{2e_2}\), two kernel ideals \(J\) and \(J'\), a basis \((P_1, Q_1)\) of \(E[2^{e_1}]\), and a basis \((U_1, V_1)\) of \(E[3^{e_2}]\) where \(E\) is isogenous to \(E_0\); Otherwise: an elliptic curve \(E_m\) isogenous to \(E_0\), two kernel subgroups \(K_0 \subseteq E_0\) and \(K_1 \subseteq E_m\), a basis \((P_m, Q_m)\) of \(E_m[2^{e_1}]\), \((P_1, Q_1)\) and \(J'\). \
1 \(\gamma \leftarrow \mathsf{FullRepresentInteger}_{\mathcal{O}_0}(2^{2e_1}3^{2e_2})\); \
2 \((G_1, G_2) \leftarrow \mathsf{KernelofDecomp}(\gamma, 2^{e_1}3^{e_2}, 2^{e_1}3^{e_2}, (P, Q), (P, Q))\); \
3 Compute \(\rho_i : E_0 \to E'\) of kernel \(\mathcal{G}_i = \langle G_i \rangle\) ; // Decompose \(\gamma = \widehat{\rho}_2 \circ \rho_1\) \
4 \((P_2, Q_2) \leftarrow \mathsf{TorsionofBasis}(E', 2, e_1)\); \
5 \((P_3, Q_3) \leftarrow \mathsf{TorsionofBasis}(E', 3, e_2)\); \
6 \((K_1, K_1') \leftarrow \mathsf{KernelofDecomp}(\rho_1, 2^{e_1}, 3^{e_2}, (P_0, Q_0), (P_3, Q_3))\); \
7 \((K_2, K_2') \leftarrow \mathsf{KernelofDecomp}(\rho_2, 3^{e_2}, 2^{e_1}, (U_0, V_0), (P_2, Q_2))\); \
8 Compute isogenies \(\theta_1 : E_0 \to F_1\) with kernel \(\mathcal{H}_1 = \langle K_1 \rangle\) and \(\theta_1' : E' \to F_1\) with kernel \(\mathcal{H}_1' = \langle K_1' \rangle\) ; // Decompose \(\rho_1 = \widehat{\theta'}_1 \circ \theta_1\) \
9 Compute isogenies \(\theta_2 : E' \to F_2\) with kernel \(\mathcal{H}_2 = \langle K_2 \rangle\) and \(\theta_2' : E_0 \to F_2\) with kernel \(\mathcal{H}_2' = \langle K_2' \rangle\) ; // Decompose \(\rho_2 = \widehat{\theta}_2 \circ \theta_2'\) \
10 \(E_m \leftarrow F_2\), \(P_m \leftarrow \theta_2'(P_0)\), \(Q_m \leftarrow \theta_2'(Q_0)\); \
11 Compute isogenies \([\theta_1']_*\theta_2 : F_1 \to E\) with kernel \(\theta_1'(K_2)\) and \([\theta_2]_*\theta_1' : E_m \to E\) with kernel \(\theta_2(K_1') = \langle K_m \rangle\); \
12 Let \(\Phi := [\theta_1']_*\theta_2 \circ \theta_1\) and \(\Phi' := [\theta_2]_*\theta_1' \circ \theta_2'\) be isogenies from \(E_0\) to \(E\); \
13 Compute \(P_1 = \Phi(P_0)\), \(Q_1 = \Phi(Q_0)\), \(U_1 = \Phi'(P_0)\) and \(V_1 = \Phi'(Q_0)\); \
14 Let \(J := \mathcal{O}_0\gamma + \mathcal{O}_0 2^{2e_1}\) be the kernel ideal of \(\Phi\) and \(J' := \mathcal{O}_0\bar{\gamma} + \mathcal{O}_0 3^{2e_2}\) be the kernel ideal of \(\Phi'\); \
15 **if** `mode` = 0 **then** \
16 &emsp; **return** \((E, \gamma, J, J', P_1, Q_1, U_1, V_1)\) \
17 **if** `mode` = 1 **then** \
18 &emsp; **return** \((E, K_2', K_m, P_m, Q_m, P_1, Q_1, J')\)

### 4.1 \(\Sigma\) protocols and the Fiat–Shamir Transform

The signature scheme SQIsign2d-push\(^{1/2}\) is obtained from a three-move identification protocol of \(\Sigma\)-protocol type. At a high level, the prover demonstrates knowledge of a valid secret witness for the public key by producing a commitment, answering a random challenge, and returning a response that is consistent with both the commitment and the public key.

Let \(\mathcal{R} \subseteq \mathcal{X} \times \mathcal{W}\) be the relation of valid statement-witness pairs underlying our construction. For \(x \in \mathcal{X}\) and \(w \in \mathcal{W}\), the condition \((x, w) \in \mathcal{R}\) means that \(w\) is a valid witness for the public statement \(x\). In our setting, the statement \(x\) corresponds to a public key, and the witness \(w\) corresponds to the associated secret key. We denote by

\[
\mathcal{L}_{\mathcal{R}} := \{x \in \mathcal{X} : \exists\, w \in \mathcal{W} \text{ such that } (x, w) \in \mathcal{R}\}
\]

the language of valid public statements.

**Definition 2 (\(\Sigma\)-protocol).** Let \(\mathcal{R} \subseteq \mathcal{X} \times \mathcal{W}\) be a relation and let \(\mathcal{C}\) be challenge space. A \(\Sigma\)-protocol for \(\mathcal{R}\) is a three-move interactive protocol consists of three probabilistic polynomial-time algorithms \((\mathsf{P}_1, \mathsf{P}_2, \mathsf{V})\), where \(\mathsf{V}\) is deterministic and we assume that \(\mathsf{P}_1\) and \(\mathsf{P}_2\) share the same state. For any \((x, w) \in \mathcal{R}\), the protocol proceeds as follows:

- The prover computes a commitment \(\mathsf{com} \leftarrow \mathsf{P}_1(x, w)\) and sends \(\mathsf{com}\) to the verifier.
- The verifier samples a challenge string \(\mathsf{chl} \xleftarrow{\$} \mathcal{C}\) and sends \(\mathsf{chl}\) to the prover.
- The prover computes \(\mathsf{rsp} \leftarrow \mathsf{P}_2(x, w, \mathsf{chl}, \mathsf{com})\) and sends \(\mathsf{rsp}\) to the verifier who will run \(\mathsf{V}(x, \mathsf{com}, \mathsf{chl}, \mathsf{rsp})\) and outputs 1 if the transcript \((\mathsf{com}, \mathsf{chl}, \mathsf{rsp})\) is valid and 0 otherwise.

<!-- PDF page 27 -->

The above \(\Sigma\)-protocol is the interactive identification primitive underlying our signature scheme: the prover convinces the verifier that it knows a witness for the public statement \(x\), without revealing the witness itself.

*Fiat–Shamir transformation.* To obtain a non-interactive signature scheme, we apply the Fiat–Shamir transform and replace the verifier's random challenge by the output of a cryptographic hash function \(H : \{0, 1\}^* \to \{0, 1\}^\lambda\). More precisely, on input a message \(m\), the signer first computes \(\mathsf{com} \leftarrow \mathsf{P}_1(x, w)\) then sets \(\mathsf{chl} := H(\mathsf{com}, m)\) and finally computes \(\mathsf{rsp} \leftarrow \mathsf{P}_2(x, w, \mathsf{chl}, \mathsf{com})\). Given a statement \(x\), a message \(m\), and a signature \(\sigma\), the verifier parses \(\sigma\), recomputes the challenge as \(\mathsf{chl} := H(\mathsf{com}, m)\) and accepts if and only if the corresponding verification procedure succeeds.

### 4.2 The system parameters

We first describe our \(\Sigma\)-protocol underlying SQIsign2d-push\(^{1/2}\). The \(\Sigma\)-protocol is based on the following diagram.

**Fig. 3:** The sketch of SQIsign2d-push\(^{1/2}\).

> **[Figure description]** Diagram of curves and isogenies. Vertices: \(E_0\) (top left), \(E_{\mathsf{pk}}\) (top right), \(E_{\mathsf{com}}\) (middle left), \(E'_{\mathsf{chl}}\) (middle center), \(E_{\mathsf{chl}}\) (middle right), \(E_{\mathsf{aux}}\) (bottom left). Arrows: two parallel horizontal arrows with two-headed arrowheads \(E_0 \to E_{\mathsf{pk}}\), labeled \(\phi_{\mathsf{sk}_1}\) (above the upper arrow) and \(\phi_{\mathsf{sk}_2}\) (below the lower arrow); \(E_0 \to E_{\mathsf{com}}\) labeled \(\phi_{\mathsf{com}}\) (vertical, left); \(E_{\mathsf{pk}} \to E_{\mathsf{chl}}\) labeled \(\phi_{\mathsf{chl}}\) (diagonal, right); \(E_{\mathsf{com}} \to E'_{\mathsf{chl}}\) labeled \(\phi_{\mathsf{rsp}}^{\mathsf{odd}}\); \(E'_{\mathsf{chl}} \to E_{\mathsf{chl}}\) labeled \(\phi_{\mathsf{rsp}}^{\mathsf{even}}\); curved arrow above them \(E_{\mathsf{com}} \to E_{\mathsf{chl}}\) labeled \(\phi_{\mathsf{rsp}}\); \(E_{\mathsf{com}} \to E_{\mathsf{aux}}\) labeled \(\phi_{\mathsf{aux}}\) (vertical, down). The arrows \(\phi_{\mathsf{rsp}}^{\mathsf{odd}}\), \(\phi_{\mathsf{rsp}}^{\mathsf{even}}\) and \(\phi_{\mathsf{rsp}}\) all lie on the middle row, with \(E_{\mathsf{com}}\), \(E'_{\mathsf{chl}}\), \(E_{\mathsf{chl}}\) from left to right; \(\phi_{\mathsf{rsp}}\) arcs over \(E'_{\mathsf{chl}}\), with the labels \(\phi_{\mathsf{rsp}}^{\mathsf{odd}}\), \(\phi_{\mathsf{rsp}}^{\mathsf{even}}\) are printed below their arrows, \(\phi_{\mathsf{rsp}}\) above the arc.

The main system parameters of SQIsign2d-push\(^{1/2}\) is as follows.

- The prime \(p\) has the form \(p = c \cdot 2^{e_1} \cdot 3^{e_2} - 1\), where \(2^{e_1} \approx 3^{e_2} \approx \lambda\), and the integer \(c\) is chosen as small as possible.
- The integer \(p - 1\) has a cofactor \(L = \prod \ell_i^{m_i}\) such that \(L \ge (\log p)^2\).
- The initial curve \(E_0\) is defined by the equation \(y^2 = x^3 + x\).
- \(\langle P_0, Q_0 \rangle\) is a basis of \(E_0[2^{e_1}]\), and \(\langle U_0, V_0 \rangle\) is a basis of \(E_0[3^{e_2}]\).
- The degree of the challenge isogeny is defined as \(D_{\mathsf{chl}} = 3^{e_2}\).
- The degree of the commitment isogeny is defined as \(D_{\mathsf{com}} = 3^{2e_2}\).
- The degree of the response isogeny is bounded by \(D_{\mathsf{rsp}} = 2^{\mathrm{e}_{\mathrm{rsp}}}\) where \(\mathrm{e}_{\mathrm{rsp}} \le e_1 - 1 \approx \log_2(\sqrt{p})\).

### 4.3 key generation

The key generation algorithm SQIsign2d-push\(^{1/2}\).KeyGen is a procedure to generate a pair of public key \(\mathsf{pk}\) and secret key \(\mathsf{sk}\). The public key \(\mathsf{pk}\) is a random elliptic curve \(E_{\mathsf{pk}}\) such that there exist two equivalent isogenies \(\phi_{\mathsf{sk1}} : E_0 \to E_{\mathsf{pk}}\) and \(\phi_{\mathsf{sk2}} : E_0 \to E_{\mathsf{pk}}\) of degree \(2^{2e_1}\) and \(3^{2e_2}\) respectively, which can be obtained by performing **Alg**. 24. The secret key \(\mathsf{sk}\) consists of

<!-- PDF page 28 -->

- The public elliptic curve \(E_{\mathsf{pk}}\).
- The two points \(P_{\mathsf{pk}} = \phi_{\mathsf{sk2}}(P_0)\), \(Q_{\mathsf{pk}} = \phi_{\mathsf{sk2}}(Q_0)\).
- The ideal \(I_{\mathsf{sk1}}\) corresponding to the secret isogeny \(\phi_{\mathsf{sk1}}\).
- The quaternion element \(\gamma \in \mathcal{O}_0\) of norm \(2^{2e_1} \cdot 3^{2e_2}\) such that \(I_{\mathsf{sk1}} \cdot \overline{I_{\mathsf{sk2}}} = \gamma\mathcal{O}_0\), where \(I_{\mathsf{sk2}}\) corresponds to \(\phi_{\mathsf{sk2}}\).
- The change-of-basis matrix \(\mathbb{M}_{\mathsf{sk1}}\) such that

\[
(\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}}) = \left(U_{\mathsf{pk}}, V_{\mathsf{pk}}\right) \cdot \mathbb{M}_{\mathsf{sk1}} = \left(\phi_{\mathsf{sk1}}(U_0), \phi_{\mathsf{sk1}}(V_0)\right) \cdot \mathbb{M}_{\mathsf{sk1}},
\]

where \((\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}})\) is a deterministic basis of \(E_{\mathsf{pk}}[3^{e_2}]\).

**Algorithm 25** \(\mathsf{SQIsign2d\text{-}push}^{1/2}\mathsf{.KeyGen}\)

**Output:** Secret key \(\mathsf{sk}\) and public key \(\mathsf{pk}\) \
1 \((E_{\mathsf{pk}}, \gamma, I_{\mathsf{sk1}}, I_{\mathsf{sk2}}, P_{\mathsf{pk}}, Q_{\mathsf{pk}}, U_{\mathsf{pk}}, V_{\mathsf{pk}}) \leftarrow \mathsf{DoublePath}(0)\); \
2 \(\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}} \leftarrow \mathsf{TorsionofBasis}(E_{\mathsf{pk}}, 3, e_2)\) \
3 \(\mathbb{M}_{\mathsf{sk1}} \leftarrow \mathsf{ChangeofBasis}(\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}}, U_{\mathsf{pk}}, V_{\mathsf{pk}}, 3, e_2)\) \
4 \(\mathsf{sk} \leftarrow (E_{\mathsf{pk}}, P_{\mathsf{pk}}, Q_{\mathsf{pk}}, \gamma, I_{\mathsf{sk1}}, \mathbb{M}_{\mathsf{sk1}})\) \
5 \(\mathsf{pk} \leftarrow E_{\mathsf{pk}}\) \
6 **return** \(\mathsf{sk}, \mathsf{pk}\);

### 4.4 Signing

\(\mathsf{SQIsign2d\text{-}push}^{1/2}\) is a digital signature scheme derived from an isogeny-based \(\Sigma\)-protocol. The signing procedure consists of three phases: *commitment*, *challenge*, and *response*. During the commitment phase, it computes a random \(D_{\mathsf{com}}\)-isogeny \(\phi_{\mathsf{com}} : E_0 \to E_{\mathsf{com}}\) and the corresponding ideal \(I_{\mathsf{com}}\). The main task of the challenge phase is to generate a \(D_{\mathsf{chl}}\)-isogeny \(\phi_{\mathsf{chl}} : E_{\mathsf{pk}} \to E_{\mathsf{chl}}\) and the corresponding ideal \(I_{\mathsf{chl}}\). The kernel of \(\phi_{\mathsf{chl}}\) is determined by the challenge value \(\mathsf{chl}\), which is generated by a hash function on the inputs \(E_{\mathsf{pk}}\), \(E_{\mathsf{com}}\), and the message \(\mathsf{msg}\). The response phase is the core of the signing procedure, which needs to find an ideal \(I_{\mathsf{rsp}}\) equivalent to \(\overline{I_{\mathsf{com}}} \cdot I_{\mathsf{sk1}} \cdot I_{\mathsf{chl}}\) such that \(D_{\mathsf{rsp}} < 2^{\mathrm{e}_{\mathrm{rsp}}}\) and obtain the corresponding isogeny \(\phi_{\mathsf{rsp}} : E_{\mathsf{com}} \to E_{\mathsf{chl}}\). Below, we provide more details on each phase of the signing procedure.

**4.4.1 Commitment.** At the commitment stage, we first sample a random endomorphism \(\alpha \in \mathcal{O}_0\) of norm \(2^{2e_1} \cdot 3^{2e_2}\) by **Alg**. 20. Then, the codomain of the commitment isogeny \(\phi_{\mathsf{com}} : E_0 \to E_{\mathsf{com}}\) can also be obtain by **Alg**. 24. In fact, the commitment isogeny \(\phi_{\mathsf{com}}\) can be decomposed as \(\phi_{\mathsf{com}} = \phi_m \circ \phi_0\), where the degree of \(\phi_m\) and \(\phi_0\) are both \(3^{e_2}\). The kernels of \(\phi_0\) and \(\phi_m\), and the images of \(\phi_0\) and \(\phi_{\mathsf{com}}\) evaluated on the basis \(\langle P_0, Q_0 \rangle\) can be also obtained when performing DoublePath. The ideal \(I_{\mathsf{com}}\) can be represented as \(I_{\mathsf{com}} = \mathcal{O}_0\langle\alpha, D_{\mathsf{com}}\rangle\).

**4.4.2 Challenge.** The challenge stage is quite simple, which only needs to obtain the challenge value \(\mathsf{chl}\) by hashing the public key, the commitment curve and the message \(\mathsf{msg}\) into \(\mathbb{Z}_{D_{\mathsf{chl}}}\). This value is used to determine the kernel of \(\phi_{\mathsf{chl}} : E_{\mathsf{pk}} \to E_{\mathsf{chl}}\). In more detail, \(\mathsf{Ker}\langle\phi_{\mathsf{chl}}\rangle\) is given as \(\langle \widetilde{U}_{\mathsf{pk}} + [\mathsf{chl}]\widetilde{V}_{\mathsf{pk}} \rangle\), where \(\langle \widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}} \rangle\) is a deterministic basis of \(E_{\mathsf{pk}}[D_{\mathsf{chl}}]\).

<!-- PDF page 29 -->

**Algorithm 26** \(\mathsf{GenerateAuxiliaryIsogeny}\)

**Input:** \(K_0\): the kernel of \(\phi_0\), \(K_m\): the kernel of \(\phi_m\), \(\langle P_0, Q_0 \rangle\): the basis of \(E_0[2^{e_1}]\), \(E_m\): the middle curve of the commitment isogeny, \(\langle P_m, Q_m \rangle\): the basis of \(E_m[2^{e_1}]\) where \(P_m = \phi_0(P_0)\) and \(Q_m = \phi_0(Q_0)\), \(E_{\mathsf{com}}\): the commitment curve, \(q_{\mathsf{aux}}\): the degree of the random auxiliary isogeny, \(e'_{\mathsf{rsp}}\) : the number of \((2, 2)\)-isogeny \
**Output:** \(E_{\mathsf{aux}}\): the codomain of the auxiliary isogeny \(\phi_{\mathsf{aux}} : E_{\mathsf{com}} \to E_{\mathsf{aux}}\), \(\langle P_{\mathsf{aux}}, Q_{\mathsf{aux}} \rangle\): the image of \(\langle P_{\mathsf{com}}, Q_{\mathsf{com}} \rangle\) under \(\phi_{\mathsf{aux}}\) \
1 \(\alpha \leftarrow \mathbf{FullRepresentInteger}_{\mathcal{O}_0}\left(q_{\mathsf{aux}} \cdot (2^{e'_{\mathsf{rsp}}} - q_{\mathsf{aux}}) \cdot 2^{e_1 - e'_{\mathsf{rsp}}} \cdot L\right)\) \
2 \(\mathsf{cof} \leftarrow L^{-1} \bmod 2^{e_1}\) \
3 \(P_\alpha \leftarrow [\mathsf{cof}]\varepsilon(\alpha)(P_0)\) \
4 \(Q_\alpha \leftarrow [\mathsf{cof}]\varepsilon(\alpha)(Q_0)\) \
5 \(K_\alpha \leftarrow \varepsilon(\alpha)(K_0)\) \
6 \(R_0 \leftarrow E_0[2^{e_1 - e'_{\mathsf{rsp}}}] \cap \ker(\varepsilon(\bar{\alpha}))\). \
7 \(R_1 \leftarrow E_0[L] \cap \ker(\varepsilon(\bar{\alpha}))\). \
8 \(F_0, \{R_1', P_\alpha', Q_\alpha', K_\alpha'\} \leftarrow \mathsf{TwoIsogenyChainSmall}(E_0, R_0, \{R_1, P_\alpha, Q_\alpha, K_\alpha\}, e_1 - e'_{\mathsf{rsp}})\) \
9 \(E_0'', \{P_0'', Q_0'', K_0''\} \leftarrow \mathsf{TwistIsogenyChainSmall}(F_0, R_1', \{P_\alpha', Q_\alpha', K_\alpha'\}, L)\) \
10 \(E_m'', \{P_m'', Q_m''\} \leftarrow \mathsf{ThreeIsogenyChain}(E_0'', K_0'', \{P_0'', Q_0''\}, e_2)\) \
11 \(R_m \leftarrow [(2^{e_1 - e'_{\mathsf{rsp}}}) \cdot (2^{e'_{\mathsf{rsp}}} - q_{\mathsf{aux}})]P_m\), \(S_m \leftarrow [(2^{e_1 - e'_{\mathsf{rsp}}}) \cdot (2^{e'_{\mathsf{rsp}}} - q_{\mathsf{aux}})]Q_m\) \
12 \(E_m', F_m', P_m', Q_m', K_m' \leftarrow\) \
&emsp; \(\mathsf{2X2IsogenyChain}\left((R_m, P_m''), (S_m, Q_m''), e'_{\mathsf{rsp}}, \{(P_m, O_{E_m''}), (Q_m, O_{E_m''}), (K_m, O_{E_m''})\}\right)\) \
13 \(E_{\mathsf{aux}}, P_{\mathsf{aux}}, Q_{\mathsf{aux}} \leftarrow \mathsf{ThreeIsogenyChain}(E_m', K_m', \{P_m', Q_m'\}, e_2)\) \
14 **return** \(E_{\mathsf{aux}}, P_{\mathsf{aux}}, Q_{\mathsf{aux}}\)

**4.4.3 Response.** Upon obtaining \(\mathsf{chl}\), the first step at the response stage is to compute the kernel \(\langle \widetilde{U}_{\mathsf{pk}} + [\mathsf{chl}]\widetilde{V}_{\mathsf{pk}} \rangle\) and codomain of \(\phi_{\mathsf{chl}}\) as above. Let \((a_0, b_0) \in \mathbb{Z}_{D_{\mathsf{chl}}} \times \mathbb{Z}_{D_{\mathsf{chl}}}\) such that

\[
(a_0, b_0) = \mathbb{M}_{\mathsf{sk1}} \cdot (1, \mathsf{chl})^\top \bmod D_{\mathsf{chl}}.
\]

Then, the kernel of \(\phi_{\mathsf{chl}}\) can be represented by \(\widetilde{U}_{\mathsf{pk}}\) and \(\widetilde{V}_{\mathsf{pk}}\) as

\[
\begin{aligned}
\widetilde{U}_{\mathsf{pk}} + [\mathsf{chl}]\widetilde{V}_{\mathsf{pk}} &= (\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}})(1, \mathsf{chl})^\top \\
&= (U_{\mathsf{pk}}, V_{\mathsf{pk}}) \cdot \mathbb{M}_{\mathsf{sk1}} \cdot (1, \mathsf{chl})^\top \\
&= [a_0]U_{\mathsf{pk}} + [b_0]V_{\mathsf{pk}}.
\end{aligned}
\]

Hence, the point \([a_0]U_0 + [b_0]V_0\) is preimage of \(\widetilde{U}_{\mathsf{pk}} + [\mathsf{chl}]\widetilde{V}_{\mathsf{pk}}\) under the isogeny \(\phi_{\mathsf{sk1}}\). Using the \(\mathsf{KernelToIdeal}\) algorithm, we can find the ideal \(I'_{\mathsf{chl}} \subset \mathcal{O}_0\) corresponding to the kernel \(\langle [a_0]U_0 + [b_0]V_0 \rangle\). Since the challenge ideal \(I_{\mathsf{chl}} = [I_{\mathsf{sk1}}]_* I'_{\mathsf{chl}}\), the ideal corresponding to the isogeny \(\phi_{\mathsf{chl}} \circ \phi_{\mathsf{sk2}} \circ \hat{\phi}_{\mathsf{com}}\) is given as

\[
I = \overline{I_{\mathsf{com}}} \cdot I_{\mathsf{sk2}} \cdot I_{\mathsf{chl}} = \overline{I_{\mathsf{com}}} \cdot I_{\mathsf{sk1}} \cdot I_{\mathsf{chl}} \cdot \bar{\gamma}/n(I_{\mathsf{sk1}}).
\]

At the response stage, one of important step is to construct a response ideal \(I_{\mathsf{rsp}}\) that satisfying the following conditions:

(1). The response ideal \(I_{\mathsf{rsp}}\) is equivalent to \(I\) with norm \(n(I_{\mathsf{rsp}}) < D_{\mathsf{rsp}}\).

(2). We can not extract a scalar \([2^\ell]\) from the correspnding response isogeny for any \(\ell > 0\).

(3). The norm \(n(I_{\mathsf{rsp}})\) is coprime to 3.

To construct such a ideal, we first sample uniformly a quaternion element \(\alpha_{\mathsf{rsp}} \in \overline{I_{\mathsf{com}}} \cdot I_{\mathsf{sk1}} \cdot I_{\mathsf{chl}}\) such that \(\mathrm{nrd}(\alpha_{\mathsf{rsp}}) < D_{\mathsf{rsp}} \cdot n(I)\), which can be done using the LLL algorithm. We can treat \(\alpha_{\mathsf{rsp}}\) as an element of \(\mathcal{O}_0\) and write it as \(\alpha_{\mathsf{rsp}} = a_0 + a_1\mathrm{i} + a_2\frac{i+\mathrm{j}}{2} + a_3\frac{1+\mathrm{k}}{2}\), where \(a_i \in \mathbb{Z}\). Let \(\ell\) be the two adic evaluation of \(\gcd(a_1, a_2, a_3, a_4)\). Then, we can update \(\alpha_{\mathsf{rsp}}\) as

\[
\alpha_{\mathsf{rsp}} = \tilde{a}_0 + \tilde{a}_1\mathrm{i} + \tilde{a}_2\frac{i+\mathrm{j}}{2} + \tilde{a}_3\frac{1+\mathrm{k}}{2},
\]

<!-- PDF page 30 -->

where \(\tilde{a}_i = a_i/2^\ell\). It is straightforward to see that \(\alpha_{\mathsf{rsp}}\) is still in \(\mathcal{O}_0\), and thus \(\tilde{I} = I \cdot \bar{\alpha}_{\mathsf{rsp}}/n(I)\) is equivalent to \(I\). If \(n(\tilde{I})\) is coprime to 3, we then set \(I_{\mathsf{rsp}}\) as \(\tilde{I}\) ; otherwise, we resample a quaternion element \(\alpha_{\mathsf{rsp}}\) until the condition meets. We summarize the details of computing \(\tilde{I}\) in **Alg**. 18. As discussed in [NO25, Appendix C], the failure probability of **Alg**. 18 is below \(2^{-18}\).

Based on the above analysis, the response isogeny \(\phi_{\mathsf{rsp}}\) can be written as

\[
\phi_{\mathsf{rsp}} = \phi_{\mathsf{chl}} \circ \phi_{\mathsf{sk2}} \circ \varepsilon(\bar{\alpha}_{\mathsf{rsp}}) \circ \hat{\phi}_{\mathsf{com}}/3^{5\mathsf{e}_2}.
\]

Let \(\langle P_{\mathsf{com}}, Q_{\mathsf{com}} \rangle\) be the image of \(\langle P_0, Q_0 \rangle\) under the commitment isogeny \(\phi_{\mathsf{com}}\). Let \(\langle P_{\mathsf{rsp}}, Q_{\mathsf{rsp}} \rangle\) be the image of \(\langle P_{\mathsf{com}}, Q_{\mathsf{com}} \rangle\) under the response isogeny \(\phi_{\mathsf{rsp}}\). Then,

\[
\begin{aligned}
(P_{\mathsf{rsp}}, Q_{\mathsf{rsp}}) &= [3^{-5\mathsf{e}_2}]\phi_{\mathsf{chl}} \circ \phi_{\mathsf{sk2}} \circ \varepsilon(\bar{\alpha}_{\mathsf{rsp}}) \circ \hat{\phi}_{\mathsf{com}}(P_{\mathsf{com}}, Q_{\mathsf{com}}) \\
&= [3^{-3\mathsf{e}_2}]\phi_{\mathsf{chl}} \circ \phi_{\mathsf{sk2}} \circ \varepsilon(\bar{\alpha}_{\mathsf{rsp}})(P_0, Q_0) \\
&= [3^{-3\mathsf{e}_2}]\phi_{\mathsf{chl}}(P_{\mathsf{pk}}, Q_{\mathsf{pk}})\mathbb{M}_{\bar{\alpha}} \\
&= [3^{-3\mathsf{e}_2}](P_{\mathsf{chl}}, Q_{\mathsf{chl}})\mathbb{M}_{\bar{\alpha}},
\end{aligned}
\]

where \(\mathbb{M}_{\bar{\alpha}}\) is the change-of-basis matrix such that

\[
\varepsilon(\bar{\alpha}_{\mathsf{rsp}})(P_0, Q_0) = (P_0, Q_0)\mathbb{M}_{\bar{\alpha}}.
\]

The response isogeny \(\phi_{\mathsf{rsp}}\) can be decomposed as \(\phi_{\mathsf{rsp}} = \phi_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}}^{\mathsf{odd}}\), where \(\phi_{\mathsf{rsp}}^{\mathsf{odd}} : E_{\mathsf{com}} \to E'_{\mathsf{chl}}\) has an odd degree \(q_{\mathsf{rsp}}\) and \(\phi_{\mathsf{rsp}}^{\mathsf{even}} : E'_{\mathsf{chl}} \to E_{\mathsf{chl}}\) has an even degree \(2^{n_{\mathsf{rsp}}}\) for some non-negative integer \(n_{\mathsf{rsp}}\). It is clear that the integer \(n_{\mathsf{rsp}} = \mathrm{adic}_2\left(n(I_{\mathsf{rsp}})\right)\). We define that

\[
e'_{\mathsf{rsp}} = e_{\mathsf{rsp}} + v, \quad q_{\mathsf{aux}} = 2^{e'_{\mathsf{rsp}}} - q_{\mathsf{rsp}},
\]

where \(v\) is an integer such that \(\gcd(q_{\mathsf{aux}}, 3) = 1\). Clearly, it is sufficient to select \(v = 0\) or 1. Since \(e_{\mathsf{rsp}} \le e_1 - 1\), we have \(e'_{\mathsf{rsp}} \le e_1\), which implies we can always find a \(2^{e'_{\mathsf{rsp}}}\)-torison group on \(E(\mathbb{F}_{p^2})\). The computional cost at the response stage largely comes from generating a random \(q_{\mathsf{aux}}\)-isogeny \(\phi_{\mathsf{aux}} : E_{\mathsf{com}} \to E_{\mathsf{aux}}\) and computing \(\phi_{\mathsf{aux}}(P_{\mathsf{com}})\) and \(\phi_{\mathsf{aux}}(Q_{\mathsf{com}})\). The procedure of this computation is presented in **Alg**. 26. We now illustrate it in detail.

**Step 1: Constructing a random \(q_{\mathsf{aux}} \cdot q_{\mathsf{rsp}}\)-isogeny starting from \(E_0\).** Firstly, one can sample an endomorphism \(\alpha_0 \in \mathcal{O}_0\) with norm \(n(\alpha_0) = q_{\mathsf{aux}} \cdot q_{\mathsf{rsp}} \cdot 2^{e_1 - e'_{\mathsf{rsp}}} \cdot L\). Indeed, since \(n(\alpha_0) \approx p\log^2 p\), it follows from [BDF<sup>+</sup>25, Remark 2.6] that the target endomorphism can be sampled by executing the \(\mathsf{FullRepresentInteger}_{\mathcal{O}_0}\) algorithm, which succeeds with overwhelming probability. Then, one can obtain a \(2^{e_1 - e'_{\mathsf{rsp}}}\)-isogeny \(\tau_0 : E_0 \to F_0\) with kernel \(E_0[2^{e_1 - e'_{\mathsf{rsp}}}] \cap \ker(\varepsilon(\bar{\alpha}_0))\) and an \(L\)-isogeny \(\tau_1 : E_0 \to H_0\) with kernel \(E_0[L] \cap \ker(\varepsilon(\bar{\alpha}_0))\). Since \(\gcd(2^{e_1 - e'_{\mathsf{rsp}}}, L) = 1\), using the *push-forward* technique, the above two isogenies induces a \(2^{e_1 - e'_{\mathsf{rsp}}} \cdot L\)-isogeny \(\tau : E_0 \to E_0''\), where \(\tau = [\tau_0]_*\tau_1 \circ \tau_0\). Hence, there exists a \(q_{\mathsf{aux}} \cdot q_{\mathsf{rsp}}\)-isogeny \(\rho_0 : E_0 \to E_0''\) such that

\[
\varepsilon(\alpha_0) = \hat{\tau} \circ \rho_0,
\]

wich implies that

\[
[2^{e_1 - e'_{\mathsf{rsp}}} \cdot L]\rho_0 = \tau \circ \varepsilon(\alpha_0).
\]

**Step 2: Constructing a \(q_{\mathsf{aux}}\)-isogeny starting from \(E_m\).** Recall that the commitment isogeny \(\phi_{\mathsf{com}}\) can be decomposed as \(\phi_{\mathsf{com}} = \phi_m \circ \phi_0\), where \(\phi_0 : E_0 \to E_m\) and \(\phi_m : E_m \to E_{\mathsf{com}}\) are two \(3^{e_2}\)-isogenies with kernels \(K_0\) and \(K_m\), respectively. The images

<!-- PDF page 31 -->

of the pair \((P_0, Q_0)\) under the maps \(\phi_0\) and \(\phi_{\mathsf{com}}\) are denoted as \((P_m, Q_m)\) and \((P_{\mathsf{com}}, Q_{\mathsf{com}})\), respectively. Since \(\gcd(\deg([\deg \tau]\rho_0), 3^{e_2}) = 1\), the point \(K_0'' = \tau \circ \varepsilon(\alpha_0)(K_0) \in E_0''\) also has order \(3^{e_2}\). Thus, we can generate a \(3^{e_2}\)-isogeny: \(\phi_0'' : E_0'' \to E_m''\) with kernel \(\langle K_0'' \rangle\). As shown in **Fig.** 4, there exists a \(q_{\mathsf{aux}} \cdot q_{\mathsf{rsp}}\)-isogeny: \(\rho_m : E_m \to E_m''\) such that

\[
\rho_m \circ \phi_0 = \phi_0'' \circ \rho_0 .
\]

Thus, the images of \((P_m, Q_m)\) under the isogeny \(\rho_m\) can be computed as

\[
\rho_m(P_m, Q_m) = \rho_m \circ \phi_0(P_0, Q_0) = \phi_0'' \circ \rho_0(P_0, Q_0).
\]

Write \(\rho_m\) as \(\varphi_m' \circ \varphi_m\) such that \(\deg(\varphi_m) = q_{\mathsf{aux}}\) and \(\deg(\varphi_m') = q_{\mathsf{rsp}}\). It is obvious that the codomain of \(\varphi_m\), denoted by \(E_m'\), is our target isogeny. It actually can be obtained by computing the \((2^{e_{\mathsf{rsp}}'}, 2^{e_{\mathsf{rsp}}'})\)-isogeny \(\Phi\) with kernel

\[
\begin{aligned}
&\left\langle ([2^{e_1 - e_{\mathsf{rsp}}'} \cdot q_{\mathsf{rsp}}]P_m, [2^{e_1 - e_{\mathsf{rsp}}'}]\phi_0'' \circ \rho_0(P_0), ([2^{e_1 - e_{\mathsf{rsp}}'} \cdot q_{\mathsf{rsp}}]Q_m, [2^{e_1 - e_{\mathsf{rsp}}'}]\phi_0'' \circ \rho_0(Q_0) \right\rangle \\
={}&\left\langle ([2^{e_1 - e_{\mathsf{rsp}}'} \cdot q_{\mathsf{rsp}}]P_m, [1/L]\phi_0'' \circ \tau \circ \varepsilon(\alpha_0)(P_0), ([2^{e_1 - e_{\mathsf{rsp}}'} \cdot q_{\mathsf{rsp}}]Q_m, [1/L]\phi_0'' \circ \tau \circ \varepsilon(\alpha_0)(Q_0) \right\rangle .
\end{aligned}
\]

The \((2^{e_{\mathsf{rsp}}'}, 2^{e_{\mathsf{rsp}}'})\)-isogeny \(\Phi\) can be represented by the following matrix

\[
\Phi = \begin{pmatrix} \varphi_m & \widehat{-\varphi_m'} \\ [\varphi_m]^{*}\varphi_m' & \widehat{[\varphi_m']_{*}\varphi_m} \end{pmatrix} : E_m \times E_m'' \to E_m' \times F_m',
\]

for some elliptic curve \(F_m'\).

**Step 3: Constructing the target \(q_{\mathsf{aux}}\)-isogeny \(\phi_{\mathsf{aux}} : E_{\mathsf{com}} \to E_{\mathsf{aux}}\).** Evaluating the two-dimensional isogeny \(\Phi\) on \((K_m, O_{E_m''})\), we first obtain the point \(K_m' = \varphi_m(K_m) \in E_m'\). Using the kernel \(\langle K_m' \rangle\), we then generate a \(3^{e_2}\)-isogeny \(\phi_m' : E_m' \to E_{\mathsf{aux}}\) such that \(\phi_m' \circ \varphi_m = \phi_{\mathsf{aux}} \circ \phi_m\). Finally, the images of the points \(P_{\mathsf{com}}\) and \(Q_{\mathsf{com}}\) under the auxiliary isogeny \(\phi_{\mathsf{aux}}\), denoted by \(P_{\mathsf{aux}}\) and \(Q_{\mathsf{aux}}\), are given as

\[
\begin{aligned}
(P_{\mathsf{aux}}, Q_{\mathsf{aux}}) &= \phi_{\mathsf{aux}}(P_{\mathsf{com}}, Q_{\mathsf{com}}) \\
&= \phi_{\mathsf{aux}} \circ \phi_m(P_m, Q_m) \\
&= \phi_m' \circ \varphi_m(P_m, Q_m).
\end{aligned}
\]

In total, the signing of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) consists of

- The elliptic curve \(E_{\mathsf{aux}}\);
- The challenge value \(\mathsf{chl}\);
- The integer \(n_{\mathsf{rsp}}\);
- The integer \(v \in \{0, 1\}\);
- The matrix \(\mathbb{M}_{\mathsf{rsp}}\) such that

  \[
  \phi_{\mathsf{rsp}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) = ([q_{\mathsf{aux}}]\widetilde{P}_{\mathsf{chl}}, [q_{\mathsf{aux}}]\widetilde{Q}_{\mathsf{chl}})\mathbb{M}_{\mathsf{rsp}},
  \]

  where \((\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}})\) and \((\widetilde{P}_{\mathsf{chl}}, \widetilde{Q}_{\mathsf{chl}})\) are the two deterministic basis of \(E_{\mathsf{aux}}[2^{e_1}]\) and \(E_{\mathsf{chl}}[2^{e_1}]\), respectively.

Using the ChangeofBasis algorithm (see **Alg.** 6), we compute the two matrixes \(\mathbb{M}_{\mathsf{chl}}\) and \(\mathbb{M}_{\mathsf{aux}}\) such that

\[
(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) = (P_{\mathsf{aux}}, Q_{\mathsf{aux}}) \cdot \mathbb{M}_{\mathsf{aux}}, \qquad (P_{\mathsf{rsp}}, Q_{\mathsf{rsp}}) = (\widetilde{P}_{\mathsf{chl}}, \widetilde{Q}_{\mathsf{chl}}) \cdot \mathbb{M}_{\mathsf{chl}}.
\]

<!-- PDF page 32 -->

Then the matrix \(\mathbb{M}_{\mathsf{rsp}} = \mathbb{M}_{\mathsf{chl}} \cdot \mathbb{M}_{\mathsf{aux}} \bmod 2^{e_1}\) as

\[
\begin{aligned}
\phi_{\mathsf{rsp}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) &= \phi_{\mathsf{rsp}} \circ \hat{\phi}_{\mathsf{aux}}(P_{\mathsf{aux}}, Q_{\mathsf{aux}}) \cdot \mathbb{M}_{\mathsf{aux}} \\
&= \phi_{\mathsf{rsp}} \circ \hat{\phi}_{\mathsf{aux}} \circ \phi_{\mathsf{aux}}(P_{\mathsf{com}}, Q_{\mathsf{com}})\mathbb{M}_{\mathsf{aux}} \\
&= \phi_{\mathsf{rsp}}([q_{\mathsf{aux}}]P_{\mathsf{com}}, [q_{\mathsf{aux}}]Q_{\mathsf{com}})\mathbb{M}_{\mathsf{aux}} \\
&= ([q_{\mathsf{aux}}]P_{\mathsf{rsp}}, [q_{\mathsf{aux}}]Q_{\mathsf{rsp}}) \cdot \mathbb{M}_{\mathsf{aux}} \\
&= ([q_{\mathsf{aux}}]\widetilde{P}_{\mathsf{chl}}, [q_{\mathsf{aux}}]\widetilde{Q}_{\mathsf{chl}}) \cdot \mathbb{M}_{\mathsf{chl}} \cdot \mathbb{M}_{\mathsf{aux}}.
\end{aligned}
\]

**Fig. 4:** The sketch of **Alg.** 26.

> **[Figure description]** Commutative diagram of isogenies with these nodes: \(E_0\) (top left), \(E_m\), \(E_{\mathsf{com}}\) (left column, top to bottom); \(E_m'\), \(E_{\mathsf{aux}}\) (second column); \(E_m''\) (third column, same row as \(E_m\)); \(E_0''\) (above \(E_m''\)); and, top right, \(F_0\), \(H_0\), \(E_0\) (rightmost). Arrows:
>
> | # | From | To | Label |
> | --- | --- | --- | --- |
> | 1 | \(E_0\) (top left) | \(E_0\) (rightmost), large curved arc over the top | \(\alpha_0\) |
> | 2 | \(E_0\) (top left) | \(E_m\) (down) | \(\phi_0\) |
> | 3 | \(E_m\) | \(E_{\mathsf{com}}\) (down) | \(\phi_m\) |
> | 4 | \(E_m\) | \(E_m'\) (right) | \(\varphi_m\) |
> | 5 | \(E_m'\) | \(E_m''\) (right) | \(\varphi_m'\) |
> | 6 | \(E_m'\) | \(E_{\mathsf{aux}}\) (down) | \(\phi_m'\) |
> | 7 | \(E_{\mathsf{com}}\) | \(E_{\mathsf{aux}}\) (right) | \(\phi_{\mathsf{aux}}\) |
> | 8 | \(E_0''\) | \(E_m''\) (down) | \(\phi_0''\) |
> | 9 | \(E_0\) (rightmost) | \(F_0\) (up-left) | unlabelled |
> | 10 | \(F_0\) | \(E_0''\) (down-left) | unlabelled |
> | 11 | \(E_0\) (rightmost) | \(H_0\) (down-left) | unlabelled |
> | 12 | \(H_0\) | \(E_0''\) (up-left) | unlabelled |

### 4.5 Verification

In the \(\mathsf{SQIsign2d\text{-}push}^{1/2}\).Verify algorithm, the verifier needs to checks that

(\(a\)) the kernel of \(\hat{\phi}_{\mathsf{rsp}} \circ \phi_{\mathsf{chl}}\) does not contain \(E_{\mathsf{pk}}[3]\);

(\(b\)) the output of the \(\mathsf{SQIsign2d\text{-}push}^{1/2}\).Sign algorithm is valid.

The condition (\(a\)) can guarantee the special soundness of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\)(See Section 6). Let \(K_3\) be a generator of \(E_{\mathsf{chl}}[3] \cap \mathsf{ker}(\hat{\phi}_{\mathsf{chl}})\). Then the condition (\(a\)) is equivalent to \(\hat{\phi}_{\mathsf{rsp}}(K_3) \neq O_{E_{\mathsf{com}}}\). The image \(\hat{\phi}_{\mathsf{rsp}}(K_3)\) can be obtained via a 2-dimensional evaluation.

In terms of the condition (\(b\)), the verifier first recovers the deterministic basis \((\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}})\) of \(E_{\mathsf{pk}}[3^{e_2}]\), followed by generating the challenge isogeny \(\phi_{\mathsf{chl}} : E_{\mathsf{pk}} \to E_{\mathsf{chl}}\) with kernel \(\langle \widetilde{U}_{\mathsf{pk}} + [\mathsf{chl}]\widetilde{V}_{\mathsf{pk}} \rangle\). Then, the verifier computes the deterministic basis \(\langle \widetilde{P}_{\mathsf{chl}}, \widetilde{Q}_{\mathsf{chl}} \rangle\) of \(E_{\mathsf{chl}}[2^{e_1}]\). To reconstruct the correct evaluation under the response isogeny, it is necessary to compute \((P_{\mathsf{chl}}, Q_{\mathsf{chl}}) = (\widetilde{P}_{\mathsf{chl}}, \widetilde{Q}_{\mathsf{chl}}) \cdot \mathbb{M}_{\mathsf{rsp}}\). On the other side, the verifier also requires recovering the the deterministic basis \(\langle \widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}} \rangle\) of \(E_{\mathsf{aux}}[2^{e_1}]\).

The response isogeny \(\phi_{\mathsf{rsp}}\) can be decomposed as \(\phi_{\mathsf{rsp}} = \phi_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}}^{\mathsf{odd}}\), where \(\deg(\phi_{\mathsf{rsp}}^{\mathsf{even}}) = 2^{n_{\mathsf{rsp}}}\) and \(\deg(\phi_{\mathsf{rsp}}^{\mathsf{odd}}) = q_{\mathsf{rsp}}\). If \(n_{\mathsf{rsp}} \neq 0\), then \(\deg(\phi_{\mathsf{rsp}})\) is even and we denote by \(E_{\mathsf{chl}}'\) the codomain of \(\phi_{\mathsf{rsp}}^{\mathsf{odd}}\). Thus, the kernel of the dual isogeny \(\hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}} : E_{\mathsf{chl}} \to E_{\mathsf{chl}}'\) is given as \(\langle [2^{e_{\mathsf{rsp}}'}]P_{\mathsf{chl}}, [2^{e_{\mathsf{rsp}}'}]Q_{\mathsf{chl}} \rangle\). Let \(\hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}}(P_{\mathsf{chl}}, Q_{\mathsf{chl}}) = (P_{\mathsf{chl}}', Q_{\mathsf{chl}}')\). The images of \(([2^{n_{\mathsf{rsp}}}]\widetilde{P}_{\mathsf{aux}}, [2^{n_{\mathsf{rsp}}}]\widetilde{Q}_{\mathsf{aux}})\)

<!-- PDF page 33 -->

under \(\phi_{\mathsf{rsp}}^{\mathsf{odd}} \circ \hat{\phi}_{\mathsf{aux}}\) can be represented as

\[
\begin{aligned}
\phi_{\mathsf{rsp}}^{\mathsf{odd}} \circ \hat{\phi}_{\mathsf{aux}}([2^{n_{\mathsf{rsp}}}]\widetilde{P}_{\mathsf{aux}}, [2^{n_{\mathsf{rsp}}}]\widetilde{Q}_{\mathsf{aux}})^{\top} &= \hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}}^{\mathsf{odd}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) \\
&= \hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) \\
&= \hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}}([q_{\mathsf{aux}}]\widetilde{P}_{\mathsf{chl}}, [q_{\mathsf{aux}}]\widetilde{Q}_{\mathsf{chl}})\mathbb{M}_{\mathsf{rsp}} \\
&= ([q_{\mathsf{aux}}]P_{\mathsf{chl}}', [q_{\mathsf{aux}}]Q_{\mathsf{chl}}').
\end{aligned}
\]

Let \((P_{\mathsf{aux}}', Q_{\mathsf{aux}}') = ([2^{(e_1 - e_{\mathsf{rsp}}' + n_{\mathsf{rsp}})}]\widetilde{P}_{\mathsf{aux}}, [2^{(e_1 - e_{\mathsf{rsp}}' + n_{\mathsf{rsp}})}]\widetilde{Q}_{\mathsf{aux}})\). The main computational cost of the verifier is to compute the following \((2^{e_{\mathsf{rsp}}' - n_{\mathsf{rsp}}}, 2^{e_{\mathsf{rsp}}' - n_{\mathsf{rsp}}})\)-isogeny :

\[
\Phi : E_{\mathsf{aux}} \times E_{\mathsf{chl}}' \to E_{\mathsf{com}}' \times F'
\]

with kernel \(\langle (\widetilde{P}_{\mathsf{aux}}', [q_{\mathsf{rsp}}]\phi_{\mathsf{rsp}}^{\mathsf{odd}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}')), (\widetilde{Q}_{\mathsf{aux}}', [2^{e_1 - e_{\mathsf{rsp}}'}]\widetilde{Q}_{\mathsf{chl}}') \rangle\) for some elliptic curve \(F'\), where

\[
\begin{aligned}
[q_{\mathsf{rsp}}^{-1}]\phi_{\mathsf{rsp}}^{\mathsf{odd}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}', \widetilde{Q}_{\mathsf{aux}}') &= [q_{\mathsf{rsp}}^{-1} \cdot 2^{e_1 - e_{\mathsf{rsp}}'}]\hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}}^{\mathsf{odd}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) \\
&= [q_{\mathsf{rsp}}^{-1} \cdot 2^{e_1 - e_{\mathsf{rsp}}'}]\hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}} \circ \phi_{\mathsf{rsp}} \circ \hat{\phi}_{\mathsf{aux}}(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}) \\
&= [q_{\mathsf{rsp}}^{-1} \cdot 2^{e_1 - e_{\mathsf{rsp}}'}]\hat{\phi}_{\mathsf{rsp}}^{\mathsf{even}}([q_{\mathsf{aux}}]\widetilde{P}_{\mathsf{chl}}, [q_{\mathsf{aux}}]\widetilde{Q}_{\mathsf{chl}})\mathbb{M}_{\mathsf{rsp}} \\
&= [-2^{e_1 - e_{\mathsf{rsp}}'}](P_{\mathsf{chl}}', Q_{\mathsf{chl}}').
\end{aligned}
\]

The final step of the verifier is to check that \(\mathsf{HASH}(\mathsf{pk} \Vert j(E_{\mathsf{com}}') \Vert \mathsf{msg})\) equals \(\mathsf{chl}\).

## 5 Parameters

In this section, we describe the parameter requirements and list the parameter sets for instantiations of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) across different security levels.

### 5.1 Parameter requirements

The selected parameters consist of the security parameter \(\lambda\), the prime \(p\), and the hash function \(\mathsf{HASH}\). They are selected according to the following principles:

(1) The prime \(p\) is of the form \(p = c \cdot 2^{e_1} \cdot 3^{e_2} - 1\), where \(2^{e_1} \approx 3^{e_2}\) and \(c\) is a positive integer chosen as small as possible.

(2) The integer \(p - 1\) has a smooth cofactor \(L\) satisfying that \(L \ge (\log_2(p))^2\).

(3) Given a classical security parameter \(\lambda\), the size of the prime \(p\) must be at least \(2\lambda\) bits, because the best known attacks on classical computers have complexity \(O(\sqrt{p})\). This parameter also provides approximately \(\lambda/2\)-bits post-quantum security level, since the best known attacks on quantum computers have complexity \(O(p^{1/4})\).

(4) The hash function \(\mathsf{HASH}\) is used to generate the challenge value \(\mathsf{chl}\) of size \(\log_2(3^{e_2})\) bits, where \(\log_2(3^{e_2})\) is always slightly smaller than \(\lambda\) in our setting. Following the method proposed in **SQIsign Version 2.0.1** [AAA<sup>+</sup>25b], we use the trick of *grinding*: to compensate for the \(\lambda - \lceil \log_2(3^{e_2}) \rceil\) missing bits, the hash function is constructed by iterating \(\lceil 2^{\lambda}/3^{e_2} \rceil\) times a standard cryptographic hash function.

<!-- PDF page 34 -->

**Algorithm 27:** \(\mathsf{SQIsign2d\text{-}push}^{1/2}\).Sign

**Input:** Secret signing key \(\mathsf{sk}\) and message \(\mathsf{msg}\) \
**Output:** Signature \(\mathsf{sig}\)

1 **do** \
2 &emsp; \(//\) Commitment \
3 &emsp; \((K_0, K_m, E_m, P_m, Q_m, P_{\mathsf{com}}, Q_{\mathsf{com}}, I_{\mathsf{com}}) \leftarrow \mathsf{DoublePath}(1)\) \
4 &emsp; \(//\) Challenge \
5 &emsp; \(\mathsf{chl} \leftarrow \mathsf{HASH}(\mathsf{pk} \vert\vert j(E_{\mathsf{com}}) \vert\vert \mathsf{msg})\) \
6 &emsp; \(//\) Response \
7 &emsp; \(I_{\mathsf{chl}}' \leftarrow \mathsf{KerToIdeal}(a_0, a_1)\) \
8 &emsp; \(I_{\mathsf{chl}} \leftarrow [I_{\mathsf{sk1}}]_{*} I_{\mathsf{chl}}'\) \
9 &emsp; \(I \leftarrow \overline{I_{\mathsf{com}}} \cdot I_{\mathsf{sk1}} \cdot I_{\mathsf{chl}} \cdot \bar{\gamma}/n(I_{\mathsf{sk1}})\) \
10 &emsp; \(\mathsf{found}, I_{\mathsf{rsp}} \leftarrow \mathsf{RandomEquivalentIdeal}_3(I)\) \
11 **while**(found=1) \
12 Compute a matrix \(\mathbb{M}_{\bar{\alpha}}\) such that \(\varepsilon(\bar{\alpha}_{\mathsf{rsp}})(P_0, Q_0) = (P_0, Q_0)\mathbb{M}_{\bar{\alpha}}\) \
13 \(d_{\mathsf{rsp}} \leftarrow n(I_{\mathsf{rsp}})\) \
14 \(n_{\mathsf{rsp}} \leftarrow \mathsf{adic}_2(d_{\mathsf{rsp}})\) \
15 \(q_{\mathsf{rsp}} \leftarrow d_{\mathsf{rsp}}/2^{n_{\mathsf{rsp}}}\) \
16 \(q_{\mathsf{aux}} \leftarrow 2^{e_{\mathsf{rsp}}} - q_{\mathsf{rsp}}\) \
17 \(v \leftarrow 0\) \
18 **if** \(q_{aux} \equiv 0 \bmod 3\) **then** \
19 &emsp; \(v \leftarrow 1\) \
20 \(e_{\mathsf{rsp}}' \leftarrow e_{\mathsf{rsp}} + v\) \
21 \(q_{\mathsf{aux}} \leftarrow 2^{e_{\mathsf{rsp}}'} - q_{\mathsf{rsp}}\) \
22 \(R \leftarrow U_{\mathsf{chl}} + [\mathsf{chl}]V_{\mathsf{chl}}\) \
23 \(E_{\mathsf{chl}}, P_{\mathsf{chl}}, Q_{\mathsf{chl}} \leftarrow \mathsf{ThreeIsogenyChain}(E_{\mathsf{pk}}, R, \{P_{\mathsf{pk}}, Q_{\mathsf{pk}}\})\) \
24 \(P_{\mathsf{rsp}}, Q_{\mathsf{rsp}} \leftarrow ([3^{-3e_2}]P_{\mathsf{chl}}, [3^{-3e_2}]Q_{\mathsf{chl}}) \cdot \mathbb{M}_{\bar{\alpha}}\) \
25 \(E_{\mathsf{aux}}, P_{\mathsf{aux}}, Q_{\mathsf{aux}} \leftarrow \mathsf{GenerateAuxiliaryIsogeny}(K_0, K_m, P_0, Q_0, E_m, P_m, Q_m, E_{\mathsf{com}}, q_{\mathsf{aux}}, e_{\mathsf{rsp}}')\) \
26 \(\tilde{P}_{\mathsf{aux}}, \tilde{Q}_{\mathsf{aux}} \leftarrow \mathsf{TorsionofBasis}(E_{\mathsf{aux}}, 2, e_1)\) \
27 \(\tilde{P}_{\mathsf{chl}}, \tilde{Q}_{\mathsf{chl}} \leftarrow \mathsf{TorsionofBasis}(E_{\mathsf{chl}}, 2, e_1)\) \
28 \(\mathbb{M}_{\mathsf{aux}} \leftarrow \mathsf{ChangeofBasis}(\tilde{P}_{\mathsf{aux}}, \tilde{Q}_{\mathsf{aux}}, P_{\mathsf{aux}}, Q_{\mathsf{aux}}, 2, e_1)\) \
29 \(\mathbb{M}_{\mathsf{chl}} \leftarrow \mathsf{ChangeofBasis}(P_{\mathsf{rsp}}, Q_{\mathsf{rsp}}, \tilde{P}_{\mathsf{chl}}, \tilde{Q}_{\mathsf{chl}}, 2, e_1)\) \
30 \(\mathbb{M}_{\mathsf{rsp}} \leftarrow \mathbb{M}_{\mathsf{chl}} \cdot \mathbb{M}_{\mathsf{aux}} \bmod 2^{e_1}\) \
31 **return** \(E_{\mathsf{aux}}, \mathbb{M}_{\mathsf{rsp}}, \mathsf{chl}, n_{\mathsf{rsp}}, v\);

<!-- PDF page 35 -->

**Algorithm 28:** \(\mathsf{SQIsign2d\text{-}push}^{1/2}\).Verify

**Input:** the signing \((E_{\mathsf{aux}}, \mathbb{M}_{\mathsf{rsp}}, \mathsf{chl}, n_{\mathsf{rsp}}, v)\) and message \(\mathsf{msg}\) \
**Output:** verified a boolean indicating whether the verification passed

1 \(e_{\mathsf{rsp}}' \leftarrow e_{\mathsf{rsp}} + v\) \
2 \(n_1 \to e_1 - e_{\mathsf{rsp}}'\) \
3 \(\widetilde{U}_{\mathsf{pk}}, \widetilde{V}_{\mathsf{pk}} \leftarrow \mathsf{TorsionofBasis}(E_{\mathsf{pk}}, 3, e_2)\) \
4 \(R \leftarrow \widetilde{U}_{\mathsf{pk}} + [\mathsf{chl}]\widetilde{V}_{\mathsf{pk}}\) \
5 \(E_{\mathsf{chl}} \leftarrow \mathsf{ThreeIsogenyChain}(E_{\mathsf{pk}}, R, \varnothing)\) \
6 \(\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}} \leftarrow \mathsf{TorsionofBasis}(E_{\mathsf{aux}}, 2, e_1)\) \
7 \(\widetilde{P}_{\mathsf{chl}}, \widetilde{Q}_{\mathsf{chl}} \leftarrow \mathsf{TorsionofBasis}(E_{\mathsf{chl}}, 2, e_1)\) \
8 \(P_{\mathsf{chl}}, Q_{\mathsf{chl}} \leftarrow (\widetilde{P}_{\mathsf{chl}}, \widetilde{Q}_{\mathsf{chl}}) \cdot \mathbb{M}_{\mathsf{rsp}}\) \
9 \(K_3 \leftarrow E_{\mathsf{chl}}[3] \cap \mathsf{ker}(\hat{\phi}_{\mathsf{chl}})\) \
10 **if** \(n_{rsp} \neq 0\) **then** \
11 &emsp; **if** \(\mathbb{M}_{rsp}[0][0] \bmod 2 \neq 1\) ***or*** \(\mathbb{M}_{rsp}[0][1] \bmod 2 \neq 1\) **then** \
12 &emsp;&emsp; \(R \leftarrow [2^{e_{\mathsf{rsp}} - n_{\mathsf{rsp}}}]P_{\mathsf{chl}}\) \
13 &emsp; **else** \
14 &emsp;&emsp; \(R \leftarrow [2^{e_{\mathsf{rsp}} - n_{\mathsf{rsp}}}]Q_{\mathsf{chl}}\) \
15 &emsp; \(E_{\mathsf{chl}}', \{K_3', P_{\mathsf{chl}}', Q_{\mathsf{chl}}'\} \leftarrow \mathsf{TwoIsogenyChainSmall}(E_{\mathsf{chl}}, R, \{K_3, P_{\mathsf{chl}}, Q_{\mathsf{chl}}\}, n_{\mathsf{rsp}})\) \
16 **else** \
17 &emsp; \(E_{\mathsf{chl}}' \leftarrow E_{\mathsf{chl}},\ K_3' \leftarrow K_3,\ P_{\mathsf{chl}}' \leftarrow P_{\mathsf{chl}},\ Q_{\mathsf{chl}}' \leftarrow Q_{\mathsf{chl}}\) \
18 \(\widetilde{P}_{\mathsf{aux}}' \leftarrow [2^{n_{\mathsf{rsp}} + n_1}]\widetilde{P}_{\mathsf{aux}}, \widetilde{Q}_{\mathsf{aux}}' \leftarrow [2^{n_{\mathsf{rsp}} + n_1}]\widetilde{Q}_{\mathsf{aux}}\) \
19 \(\widetilde{P}_{\mathsf{chl}}' \leftarrow [-2^{n_1}]\widetilde{P}_{\mathsf{chl}}', \widetilde{Q}_{\mathsf{chl}}' \leftarrow [-2^{n_1}]\widetilde{Q}_{\mathsf{chl}}'\) \
20 \(E_1, E_2, \{K_3'\} \leftarrow \mathsf{2X2IsogenyChain}\big((\widetilde{P}_{\mathsf{aux}}', P_{\mathsf{chl}}'), (\widetilde{Q}_{\mathsf{aux}}', Q_{\mathsf{chl}}'), e_{\mathsf{rsp}}' - n_{\mathsf{rsp}}, \{(K_3', O_{E_{\mathsf{chl}}})\}, \big)\) \
21 \(\mathsf{chl}' \leftarrow \mathsf{HASH}(\mathsf{pk} \vert\vert j(E_1) \vert\vert \mathsf{msg})\) \
22 **return** \((\mathsf{chl} = \mathsf{chl}'\) **and** \(K_3' \neq O_{E_{\mathsf{com}}})\)

### 5.2 Parameter sets

In this section, we list the parameter sets of SQIsign2d-push that achieve at least the 128-, 256-, and 512-bit classical security levels, as well as the 80-, 128-, and 256-bit post-quantum security levels.

**Level-1**:

\[
\begin{aligned}
\lambda &= 128, \\
p &= 2^{131} \cdot 3^{78} - 1, \\
&= \mathsf{0x62D7F37F9815E5FCA7ECC14EC3FA83C7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF} \\
L &= 5 \cdot 53 \cdot 173 \cdot 863.
\end{aligned}
\]

The parameter of Level-1 achieves the 128-bit classical security level.

**Level-2**:

\[
\begin{aligned}
\lambda &=160, \\
p &=2^{191} \cdot 3^{118} - 1 \\
&=\mathsf{0x412508A24FC64C3F96D653C9A6B76DF21D47FD4347F03CC7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF} \\
&\phantom{=}\ \mathsf{FFFFFFFFFFFFFFFFF}, \\
L &=5 \cdot 7 \cdot 59 \cdot 937.
\end{aligned}
\]

<!-- PDF page 36 -->

The parameter of Level-2 achieves the 80-bit quantum security level.

**Level-3**:

\[
\begin{aligned}
\lambda &=256, \\
p &=2^{263} \cdot 3^{156} - 1, \\
&=\mathsf{0x4C54193130BB665F234A5C454B6E0020B8D8A1C1C552969B4C46EF90ACEC987FFFFFFFFFFFFFFFF} \\
&\phantom{=}\ \mathsf{FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF}, \\
L &=11 \cdot 17 \cdot 59 \cdot 947.
\end{aligned}
\]

The parameter of Level-3 achieves both the 256-bit classical and the 128-bit quantum security levels.

**Level-4**:

\[
\begin{aligned}
\lambda &=512, \\
p &=2^{527} \cdot 3^{324} - 1, \\
&=\mathsf{0x1711870EF7F80BEEFB63DB18B7F78420F7F5F35DA2851D6F76A630B11240922C3DB0A77209271BE624} \\
&\phantom{=}\ \mathsf{BE3871C05D1E821F9F5307444D71F07E95920C8DF7D80A87FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF} \\
&\phantom{=}\ \mathsf{FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF} \\
&\phantom{=}\ \mathsf{FFFFFFFFFFFFFFFFF}, \\
L &=401 \cdot 691 \cdot 2153.
\end{aligned}
\]

The parameter of Level-4 achieves both the 512-bit classical and the 256-bit quantum security levels.

## 6 Security Reductions

We analyze the security of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) by following the security framework used for SQIsign2d-push. Note that the signing algorithm may fail to produce a response, that is, the response procedure may output \(\bot\) when no suitable response ideal of the required norm is found. Thus, as in SQIsign2d-push the Fiat–Shamir transform used for the signature scheme is a Fiat–Shamir transform with aborts [Lyu09]. At the same time, the zero-knowledge simulation is handled in the hint-assisted weak honest-verifier zero-knowledge framework. Consequently, the relevant proof framework combines Fiat–Shamir with aborts and Fiat–Shamir with hints.

### 6.1 Definitions for the FSwA and FSwH framework

We recall the definitions needed to combine Fiat–Shamir with aborts (FSwA) and Fiat–Shamir with hints (FSwH). These definitions follow the SQIsign2d-push, with notation adapted to \(\mathsf{SQIsign2d\text{-}push}^{1/2}\).

**Definition 3 (Commitment min-entropy).** The commitment min-entropy of \(\Sigma\) is

\[
\mathsf{MinEnt}(\Sigma) := \max_{(x,w) \in R} \max_{\mathsf{com}'} \Pr[\mathsf{com} = \mathsf{com}' \mid \mathsf{com} \leftarrow P_1(x, w)].
\]

<!-- PDF page 37 -->

**Definition 4 (Response failure probability).** The maximal response failure probability of \(\Sigma\) is

\[
P_{\Sigma}^{\bot} := \max_{(x,w) \in R} \Pr\left[ P_2(x, w, \mathsf{chl}) = \bot \;\middle\vert\; \mathsf{com} \leftarrow P_1(x, w),\ \mathsf{chl} \xleftarrow{\$} \mathcal{C} \right].
\]

In our protocol this probability is dominated by the probability that the response-ideal search fails to find a suitable equivalent cyclic ideal of the required norm.

**Definition 5 (Hint distribution).** Let \(\mathcal{R} \subseteq \mathcal{X} \times \mathcal{W}\) be a relation. A hint distribution \(\mathcal{H}\) for \(\mathcal{R}\) is a collection of distributions \(\mathcal{H} = \{\mathcal{H}_x\}_{x \in \mathcal{X}}\), where \(\mathcal{H}_x\) is a distribution over a set \(\mathsf{HintSet}_x\) of efficiently representable hints associated with \(x\).

**Definition 6 (Hard relation with hints).** Let \(\mathcal{H}\) be a hint distribution for \(\mathcal{R}\). We say that \((\mathcal{R}, \mathcal{H})\) is a hard relation with hints if, for every PPT algorithm \(\mathcal{A}\) and every \(q = \mathsf{poly}(\lambda)\),

\[
\mathsf{Adv}_{(R,H)}^{\mathsf{hint\text{-}rel}}(\mathcal{A}, q) := \Pr\left[ (x, w^*) \in R \;\middle\vert\; \begin{array}{l} (x, w) \leftarrow \mathsf{Gen}_{\mathcal{R}}(1^{\lambda}), \\ h_1, \ldots, h_q \leftarrow H_x, \\ w^* \leftarrow \mathcal{A}(x, h_1, \ldots, h_q) \end{array} \right].
\]

The relation \((\mathcal{R}, \mathcal{H})\) is hard with hints if this advantage is negligible in \(\lambda\).

**Definition 7 (\(\mathcal{H}\)-hint-IMP-PA).** Let \(\mathcal{H}\) be a hint distribution for \(\mathcal{R}\). We say that \(\Sigma\) is secure under \(\mathcal{H}\)-hint-assisted passive impersonation attacks, or \(\mathcal{H}\)-hint-IMP-PA, if for every \(q = \mathsf{poly}(\lambda)\) and every PPT two-stage algorithm \(\mathcal{A} = (\mathcal{A}_1, \mathcal{A}_2)\),

\[
\mathsf{Adv}_{\Sigma,\mathcal{H}}^{hint\text{-}IMP\text{-}PA}(\mathcal{A}, q) := \Pr\left[\mathcal{H}\text{-}hint\text{-}IMP\text{-}PA_{\Sigma}(\mathcal{A}, q) = 1\right]
\]

is negligible. The \(\mathcal{H}\)-hint-IMP-PA\(_{\Sigma}\) game is defined as follows.

***Game:*** \(H\)***-hint-IMP-PA***\(_{\Sigma}(\mathcal{A}, q)\)

1. \((x, w) \leftarrow \mathsf{Gen}_{\mathcal{R}}(1^{\lambda})\).
2. \(h_1, \ldots, h_q \leftarrow H_x\).
3. \((\mathsf{com}^*, \mathsf{st}^*) \leftarrow \mathcal{A}_1(x, h_1, \ldots, h_q)\).
4. \(\mathsf{chl}^* \xleftarrow{\$} \mathcal{C}\).
5. \(\mathsf{chl}^* \leftarrow \mathcal{A}_2(\mathsf{st}^*, \mathsf{chl}^*)\).
6. ***return*** \(V(x, \mathsf{com}^*, \mathsf{chl}^*, \mathsf{rsp}^*)\).

**Definition 8 (IMP-PA\(^{\bot}\)).** We say that \(\Sigma\) is secure under passive impersonation attacks with aborts, or IMP-PA\(^{\bot}\), if for every PPT two stage algorithm \(\mathcal{A} = (\mathcal{A}_1, \mathcal{A}_2)\),

\[
\mathsf{Adv}_{\Sigma}^{\mathsf{IMP\text{-}PA}^{\bot}}(\mathcal{A}) := \Pr[\mathsf{IMP\text{-}PA}_{\Sigma}^{\bot}(\mathcal{A}) = 1]
\]

is negligible. The IMP-PA\(_{\Sigma}^{\bot}\) game is defined as follows.

***Game:*** ***IMP-PA***\(_{\Sigma}^{\bot}(\mathcal{A})\)

1. \((x, w) \leftarrow \mathsf{Gen}_R(1^{\lambda})\).
2. \((\mathsf{com}^*, \mathsf{st}^*) \leftarrow \mathcal{A}_1^{\mathsf{OTrans}_{x,w}^{\bot}}(x)\).
3. \(\mathsf{chl}^* \xleftarrow{\$} \mathcal{C}\).
4. \(\mathsf{rsp}^* \leftarrow \mathcal{A}_2(\mathsf{st}^*, \mathsf{chl}^*)\).
5. ***return*** \(V(x, \mathsf{com}^*, \mathsf{chl}^*, \mathsf{rsp}^*)\).

***Oracle:*** \(\mathsf{OTrans}_{x,w}^{\bot}\)

1. \(\mathsf{rsp} \leftarrow \bot\).
2. ***while*** \(\mathsf{rsp} = \bot\) ***do***
    - 2.1. \((\mathsf{com}, \mathsf{st}) \leftarrow P_1(x, w)\).
    - 2.2. \(\mathsf{chl} \xleftarrow{\$} \mathcal{C}\).
    - 2.3. \(\mathsf{rsp} \leftarrow P_2(x, w, \mathsf{st}, \mathsf{chl})\).
3. ***return*** \((\mathsf{com}, \mathsf{chl}, \mathsf{rsp})\).

<!-- PDF page 38 -->

**Definition 9 (Hint-assisted wHVZK with aborts).** Let \(\mathcal{H}\) be a hint distribution for \(\mathcal{R}\). We say that \(\Sigma\) is \(\mathcal{H}\)-hint-assisted weak honest-verifier zero-knowledge with aborts, or \(\mathcal{H}\)-hint-assisted w-HVZK\(^{\bot}\), if there exists a PPT simulator \(\mathcal{S}\) such that, for every \(q = \mathsf{poly}(\lambda)\) and every PPT algorithms \(\mathcal{A}\), the following advantage is negligible:

\[
\begin{aligned}
\mathsf{Adv}_{\Sigma,\mathcal{H},\mathcal{S}}^{\mathsf{hint\text{-}wHVZK}^{\bot}}(\mathcal{A}, q) := \left\lvert \Pr\left[1 \leftarrow \mathcal{A}(x, \pi) \;\middle\vert\; (x, \pi) \leftarrow \mathsf{Real}_{\Sigma}^{\bot}(1^{\lambda}, q)\right] \right. \\
\left. - \Pr\left[1 \leftarrow \mathcal{A}(x, \pi) \;\middle\vert\; (x, \pi) \leftarrow \mathsf{HintSim}_{\Sigma}(1^{\lambda}, q, \mathcal{S})\right] \right\rvert,
\end{aligned}
\]

where the two distribution \(\mathsf{Real}_{\Sigma}^{\bot}(1^{\lambda}, q)\) and \(\mathsf{HintSim}_{\Sigma}(1^{\lambda}, q, \mathcal{S})\) are defined as below. The real distribution uses only successful transcripts, sampled by the oracle \(\mathsf{OTrans}_{x,w}^{\bot}\); equivalently, it repeatedly samples the commitment and challenge until the response algorithm does not return \(\bot\).

***Hint-assisted wHVZK***\(^{\bot}\)

\(\mathsf{Real}_{\Sigma}^{\bot}(1^{\lambda}, q)\):

1. \((x, w) \leftarrow \mathsf{Gen}_{\mathcal{R}}(1^{\lambda})\).
2. ***for*** \(i = 1\) ***to*** \(q\) ***do***
    - 2.1. \(\pi_i \leftarrow \mathsf{OTrans}_{x,w}^{\bot}\).
3. ***return*** \((x, \pi = (\pi_1, \ldots, \pi_q))\).

\(\mathsf{HintSim}_{\Sigma}(1^{\lambda}, q, \mathcal{S})\):

1. \((x, w) \leftarrow \mathsf{Gen}_{\mathcal{R}}(1^{\lambda})\).
2. ***for*** \(i = 1\) ***to*** \(q\) ***do***
    - 2.1. \(h_i \leftarrow \mathcal{H}_x\).
    - 2.2. \(\pi_i \leftarrow \mathcal{S}(x, h_i)\).
3. ***return*** \((x, \pi = (\pi_1, \ldots, \pi_q))\).

Now we have the following two lemmas used in SQIsign2DPush.

**Lemma 2.** Let \(\Sigma\) be a \(\Sigma\)-protocol. For any PPT adversary \(\mathcal{A}\) attacking the EUF-CMA security of \(\mathsf{SIG}^{\bot}[\Sigma]\) and any integer \(B \ge 1\), there exists a PPT two-stage algorithm \(\mathcal{B}\) such that

\[
\mathsf{Adv}_{\mathsf{SIG}^{\bot}[\Sigma]}^{\mathsf{EUF\text{-}CMA}}(\mathcal{A}) \le (1 + q)\mathsf{Adv}_{\Sigma}^{\mathsf{IMP\text{-}PA}^{\bot}}(\mathcal{B}) + (1 + q + Bs)Bs \cdot \mathsf{MinEnt}(\Sigma) + s(P_{\Sigma}^{\bot})^B,
\]

where \(q\) and \(s\) are upper bounds on the numbers of random-oracle and signing queries made by \(\mathcal{A}\), respectively. Moreover, \(\mathcal{B}\) makes at most \(s\) queries to \(\mathsf{OTrans}^{\bot}\).

**Lemma 3.** Let \((\mathcal{R}, \mathcal{H})\) be a hard relation with hints, and let \(\Sigma\) be a \(\Sigma\)-protocol for \(\mathcal{R}\). Let \(\mathcal{S}\) be a \(\mathcal{H}\)-assisted simulator for \(\Sigma\). For any PPT two-stage algorithm \(\mathcal{A}\) against IMP-PA\(^{\bot}\) of \(\Sigma\), there exist a PPT two-stage algorithm \(\mathcal{B}\) and a PPT distinguisher \(\mathcal{D}\) such that

\[
\mathsf{Adv}_{\Sigma}^{\mathsf{IMP\text{-}PA}^{\bot}}(\mathcal{A}) \le \mathsf{Adv}_{\Sigma,\mathcal{H}}^{\mathsf{hint\text{-}IMP\text{-}PA}}(\mathcal{B}, s) + \mathsf{Adv}_{\Sigma,\mathcal{H},\mathcal{S}}^{\mathsf{hint\text{-}wHVZK}^{\bot}}(\mathcal{D}, s),
\]

where \(s\) is an upper bound on the number of queries that \(\mathcal{A}\) makes to \(\mathsf{OTrans}^{\bot}\).

**Lemma 4.** Assume that \(\Sigma\) is special-sound with respect to \(\mathcal{R}\). Then, for any PPT two-stage algorithm \(\mathcal{A}\) against \(\mathcal{H}\)-hint-IMP-PA, there exists an expected polynomial-time algorithm \(\mathcal{B}\) such that

\[
\mathsf{Adv}_{\Sigma,\mathcal{H}}^{\mathsf{hint\text{-}IMP\text{-}PA}}(\mathcal{A}, s) \le \mathsf{Adv}_{(\mathcal{R},\mathcal{H})}^{\mathsf{hint\text{-}rel}}(\mathcal{B}, s) + \frac{1}{\#\mathcal{C}}.
\]

<!-- PDF page 39 -->

**Theorem 2.** Let \((\mathcal{R}, \mathcal{H})\) be a relation with hints. Let \(\Sigma\) be a \(\Sigma\)-protocol against \(\mathcal{R}\) with challenge space \(\mathcal{C}\), where the response algorithm may output \(\bot\). Suppose that \(\Sigma\) is special-sound with respect to \(\mathcal{R}\), and let \(\mathcal{S}\) be an \(\mathcal{H}\)-assisted simulator for \(\Sigma\). Let \(\mathsf{SIG}^{\bot}[\Sigma]\) be the signature scheme obtained from \(\Sigma\) by the Fiat–Shamir transform with aborts. Then for any PPT adversary \(\mathcal{A}\) attacking the EUF-CMA security of \(\mathsf{SIG}^{\bot}[\Sigma]\) and any integer \(B \ge 1\), there exist algorithms \(\mathcal{B}\) and \(\mathcal{D}\) such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{SIG}^{\bot}[\Sigma]}^{\mathsf{EUF\text{-}CMA}}(\mathcal{A}) \le (1 + q)\left(\mathsf{Adv}_{(\mathcal{R},\mathcal{H})}^{\mathsf{hint\text{-}rel}}(\mathcal{B}, s) + \mathsf{Adv}_{\Sigma,\mathcal{H},\mathcal{S}}^{\mathsf{hint\text{-}wHVZK}^{\bot}}(\mathcal{D}, s) + \frac{1}{\#\mathcal{C}}\right) \\
+ (1 + q + Bs)Bs \cdot \mathsf{MinEnt}(\Sigma) + s(\mathcal{P}_{\Sigma}^{\bot})^B,
\end{aligned}
\]

where \(q\) and \(s\) are upper bounds on the numbers of random-oracle and signing queries made by \(\mathcal{A}\), respectively.

*Proof.* Apply Lemma 2 to reduce EUF-CMA security of the Fiat–Shamir-with-aborts signature to IMP-PA\(^{\bot}\) security. Then apply Lemma 3 to replace the real non-aborting transcript oracle by the hint-assisted simulator. Finally, apply Lemma 4, which uses special soundness to reduce hinted passive impersonation to finding a witness for the relation in the presence of hints, up to the unavoidable challenge-guessing term \(1/\#\mathcal{C}\). \(\square\)

Thus, to prove the signature is EUF-CMA secure it is sufficient to prove the following for a hard relation with hints \((\mathcal{R}, \mathcal{H})\).

1. special soundness with respect to a hard relation with hints;
2. hint-assisted wHVZK\(^{\bot}\);
3. an exponentially large challenge space;
4. high commitment entropy;
5. a response-failure probability bounded by a constant strictly smaller than one.

### 6.2 Special Soundness

From now on, we denote our \(\Sigma\)-protocol by \(\Sigma_{\mathrm{Push}^{1/2}}\).We begin by establishing that \(\Sigma_{\mathrm{Push}^{1/2}}\) satisfies special soundness with respect to the relation defined as

\[
\mathcal{R}_{\mathrm{OneEnd}} = \{(E, \alpha) \mid E : \text{supersingular curve over } \mathbb{F}_{p^2},\ \alpha \in \mathrm{End}(E) \setminus \mathbb{Z}\}.
\]

**Theorem 3.** \(\Sigma_{Push^{1/2}}\) satisfies the special-soundness with respect to the relation \(\mathcal{R}_{OneEnd}\).

*Proof.* The proof of the soundness of our protocol is similar to that of SQIsign2DPush [NO25, Theorem 2]. For the sake of the completeness of the document, we provide a proof.

Consider two accepting transcripts of \(\Sigma_{\mathrm{Push}^{1/2}}\) for the statement \(E_{\mathrm{pk}}\), sharing the same commitment \(E_{\mathrm{com}}\) but with distinct challenges \(\mathrm{chl} \neq \mathrm{chl}'\):

\[
(E_{\mathrm{com}}, \mathrm{chl}, \mathrm{rsp} = (E_{\mathrm{aux}}, P_{\mathrm{chl}}, Q_{\mathrm{chl}}, n_1)) \text{ and } (E_{\mathrm{com}}, \mathrm{chl}', \mathrm{rsp}' = (E_{\mathrm{aux}}', P_{\mathrm{chl}}', Q_{\mathrm{chl}}', n_1')).
\]

From the challenges, one obtains the isogenies \(\varphi_{\mathrm{chl}} : E_{\mathrm{pk}} \to E_{\mathrm{chl}}\) and \(\varphi_{\mathrm{chl}}' : E_{\mathrm{pk}} \to E_{\mathrm{chl}}'\). Likewise, the responses yield efficient representations of \(\varphi_{\mathrm{rsp}} : E_{\mathrm{com}} \to E_{\mathrm{chl}}\) and \(\varphi_{\mathrm{rsp}}' : E_{\mathrm{com}} \to E_{\mathrm{chl}}'\). Consequently, we obtain an efficiently computable endomorphism

\[
\beta = \widehat{\varphi}_{\mathrm{chl}} \circ \varphi_{\mathrm{rsp}} \circ \widehat{\varphi'}_{\mathrm{rsp}} \circ \varphi_{\mathrm{chl}}' \in \mathrm{End}(E_{\mathrm{pk}}).
\]

We claim that \(\beta\) is not a scalar endomorphism. Suppose, to the contrary, that \(\beta = [\nu]\) for some integer \(\nu\). Then \(\nu^2 = \deg \beta = d\, d' \cdot 3^{2e_2}\), where \(d = \deg \varphi_{\mathrm{rsp}}\) and \(d' = \deg \varphi_{\mathrm{rsp}}'\).

<!-- PDF page 40 -->

Write \(d = 3^m \tilde{d}\) and \(d' = 3^n \tilde{d}'\) with \(\tilde{d}, \tilde{d}'\) coprime to 3. Without loss of generality, assume \(m \ge n\). Since \(\nu^2 = dd' \cdot 3^{2e_2} = \tilde{d}\tilde{d}' \cdot 3^{m+n+2e_2}\), it follows that \(\nu = \nu' \cdot 3^{(m+n)/2+e_2}\), where \(\nu' = \sqrt{\tilde{d}\tilde{d}'} \in \mathbb{Z}\). Note that \(\nu'\) is coprime to 3 because both \(\tilde{d}\) and \(\tilde{d}'\) are. From the above, we derive

\[
[\nu']\,\widehat{\varphi}_{\mathrm{rsp}} \circ \varphi_{\mathrm{chl}} = [3^{(m-n)/2}\tilde{d}]\,\widehat{\varphi'}_{\mathrm{rsp}} \circ \varphi_{\mathrm{chl}}'.
\]

Let \(K_{\mathrm{chl}}'\) generate \(\ker \varphi_{\mathrm{chl}}'\). Applying the previous equality to \(K_{\mathrm{chl}}'\), we get

\[
\widehat{\varphi}_{\mathrm{rsp}} \circ \varphi_{\mathrm{chl}}(K_{\mathrm{chl}}') = [(\nu')^{-1}3^{(m-n)/2}\tilde{d}]\,\widehat{\varphi'}_{\mathrm{rsp}} \circ \varphi_{\mathrm{chl}}'(\widetilde{K}_{\mathrm{chl}}) = O.
\]

Since \(\ker(\widehat{\varphi}_{\mathrm{rsp}})\) contains no 3-torsion point of \(E_{\mathrm{chl}}\) (i.e., it does not contain \(E_{\mathrm{chl}}[3]\)), it follows that \(\varphi_{\mathrm{chl}}(K_{\mathrm{chl}}') = O\). Thus \(\ker \varphi_{\mathrm{chl}} = \ker \varphi_{\mathrm{chl}}'\), which contradicts the fact that the challenges are distinct. Therefore, \(\beta\) must be non-scalar. \(\square\)

### 6.3 Hint-assist wHVZK\(^{\bot}\)

We now prove that the underlying \(\Sigma\)-protocol of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) is Hint-assist wHVZK\(^{\bot}\).

We first define the following auxiliary distributions. Let \(C = \mathbb{Z}/3^{e_2}\mathbb{Z}\) be the challenge space.

*The challenge distribution.* For a supersingular curve \(E/\mathbb{F}_{p^2}\), define \(\mathsf{DChl}(E)\) as follows.

1. Sample \(\mathrm{chl} \leftarrow C\).
2. Compute the deterministic basis \((\widetilde{U}, \widetilde{V})\) of \(E[3^{e_2}]\).
3. Compute the isogeny \(\phi_{\mathrm{chl}} : E \to E_{\mathrm{chl}}\) with kernel \(\langle \widetilde{U} + [\mathrm{chl}]\widetilde{V} \rangle\).
4. Return \((\mathrm{chl}, \phi_{\mathrm{chl}})\).

*The response-isogeny distribution.* For two supersingular curves \(E, E'\) over \(\mathbb{F}_{p^2}\), define \(\mathsf{DRspIsog}(E, E')\) to be the distribution obtained by sampling a isogeny \(\phi : E \to E'\) according to the same distribution as the response isogeny in an honest non-aborting execution of the response algorithm, conditioned on the pair \((E, E')\). In particular, if \(\deg(\phi) = 2^n q\) with \(q\) odd, then \(\deg(\phi) < 2^{e_{\mathrm{rsp}}}\), the cyclic component has no non-trivial scalar factor, and \(3 \nmid q\). If no such isogeny is sampled, the algorithm returns \(\bot\).

*The auxiliary-isogeny distribution.* Let \(E\) be the codomain of a commitment isogeny \(\psi : E_0 \to E\) generated by \(\mathsf{DoublePath}(1)\). Given integers \(q_{\mathrm{rsp}}\), \(n_{\mathrm{rsp}}\) and \(v \in \{0, 1\}\), define

\[
e_{\mathrm{rsp}}' = e_{\mathrm{rsp}} - n_{\mathrm{rsp}} + v, \qquad q_{\mathrm{aux}} = 2^{e_{\mathrm{rsp}}'} - q_{\mathrm{rsp}}.
\]

We choose \(v\) so that \(q_{\mathrm{aux}} > 0\) and \(3 \nmid q_{\mathrm{aux}}\). The distribution \(\mathsf{DAuxIsog}(E, \psi, q_{\mathrm{aux}}, q_{\mathrm{rsp}})\) is obtained by running the auxiliary-isogeny generation procedure of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\), namely the procedure based on the relation

\[
\mathrm{nrd}(\alpha) = q_{\mathrm{aux}}q_{\mathrm{rsp}}2^{e_1 - e_{\mathrm{rsp}}'}L,
\]

and on the push-forward of the resulting isogeny through the two halves of the commitment isogeny. It returns an isogeny \(\phi_{\mathrm{aux}} : E \to E_{\mathrm{aux}}\) of degree \(q_{\mathrm{aux}}\) together with an efficient representation sufficient to evaluate \(\phi_{\mathrm{aux}}\) and its dual on \(2^{e_1}\)-torsion points.

<!-- PDF page 41 -->

*The simulated hint distribution.* For a public curve \(E\), define \(H_{\mathrm{sim}}(E)\) as follows.

1. Sample \((\mathrm{chl}, \phi_{\mathrm{chl}} \leftarrow \mathsf{DChl}(E))\), and let \(E_{\mathrm{chl}}\) be the codomain of \(\phi_{\mathrm{chl}}\).
2. Run the commitment-generation algorithm \(\mathsf{DoublePath}(1)\) and obtain a commitment isogeny \(\psi = \phi_{\mathrm{com}} : E_0 \to E_{\mathrm{com}}\).
3. Sample \(\phi_{\mathrm{rsp}} \leftarrow \mathsf{DRspIsog}(E_{\mathrm{com}}, E_{\mathrm{chl}})\). If \(\phi_{\mathrm{rsp}} = \perp\), restart from Step 1.
4. Write \(\deg(\phi_{\mathrm{rsp}}) = 2^{n_{\mathrm{rsp}}} q_{\mathrm{rsp}}\) with \(q_{\mathrm{rsp}}\) odd. Choose \(v \in \{0, 1\}\) such that, for \(e'_{\mathrm{rsp}} = e_{\mathrm{rsp}} - n_{\mathrm{rsp}} + v\), the integer \(q_{\mathrm{aux}} = 2^{e'_{\mathrm{rsp}}} - q_{\mathrm{rsp}}\) is positive and prime to 3.
5. Sample \(\phi_{\mathrm{aux}} \leftarrow \mathsf{DAuxIsog}(E_{\mathrm{com}}, \psi, q_{\mathrm{aux}}, q_{\mathrm{rsp}})\).
6. Return \(h = (\mathrm{chl}, \phi_{\mathrm{rsp}}, \phi_{\mathrm{aux}}, v)\).

**Theorem 4.** The protocol \(\Sigma_{Push^{1/2}}\) is \(H_{\mathrm{sim}}\)-hint-assisted wHVZK\(^\perp\).

*Proof.* We construct a simulator \(\mathsf{S}(E_{\mathrm{pk}}, h) \to (E_{\mathrm{com}}, \mathrm{chl}, \mathrm{rsp})\) as follows. Let \(h = (\mathrm{chl}, \phi_{\mathrm{rsp}}, \phi_{\mathrm{aux}}, v) \leftarrow H_{\mathrm{sim}}(E_{\mathrm{pk}})\). Let \(E_{\mathrm{com}}\) be the domain of both \(\phi_{\mathrm{rsp}}\) and \(\phi_{\mathrm{aux}}\), let \(E_{\mathrm{chl}}\) be the codomain of \(\phi_{\mathrm{rsp}}\), and let \(E_{\mathrm{aux}}\) be the codomain of \(\phi_{\mathrm{aux}}\).

The simulator computes the degree of \(\phi_{\mathrm{rsp}}\). Since \(\deg(\phi_{\mathrm{rsp}}) < 2^{e_{\mathrm{rsp}}} \le 2^{e_1}\), this degree is determined by the action on the \(2^{e_1}\)-torsion, or equivalently by the \(2^{e_1}\)-Weil pairing. Write \(\deg(\phi_{\mathrm{rsp}}) = 2^{n_{\mathrm{rsp}}} q_{\mathrm{rsp}}\), where \(q_{\mathrm{rsp}}\) is odd. Set \(e'_{\mathrm{rsp}} = e_{\mathrm{rsp}} - n_{\mathrm{rsp}} + v\) and \(q_{\mathrm{aux}} = 2^{e'_{\mathrm{rsp}}} - q_{\mathrm{rsp}}\). Let \((\widetilde{P}_{\mathrm{aux}}, \widetilde{Q}_{\mathrm{aux}})\) and \((\widetilde{P}_{\mathrm{chl}}, \widetilde{Q}_{\mathrm{chl}})\) be the deterministic bases of \(E_{\mathrm{aux}}[2^{e_1}]\) and \(E_{\mathrm{chl}}[2^{e_1}]\), respectively. The simulator computes the matrix \(M_{\mathrm{rsp}} \in M_2(\mathbb{Z}/2^{e_1}\mathbb{Z})\) defined by \(\phi_{\mathrm{rsp}} \circ \widehat{\phi}_{\mathrm{aux}}(\widetilde{P}_{\mathrm{aux}}, \widetilde{Q}_{\mathrm{aux}}) = ([q_{\mathrm{aux}}]\widetilde{P}_{\mathrm{chl}}, [q_{\mathrm{aux}}]\widetilde{Q}_{\mathrm{chl}}) M_{\mathrm{rsp}}\). It then outputs \(\mathrm{rsp} = (E_{\mathrm{aux}}, M_{\mathrm{rsp}}, n_{\mathrm{rsp}}, v)\) and the transcript \((E_{\mathrm{com}}, \mathrm{chl}, \mathrm{rsp})\).

By the definition of \(H_{\mathrm{sim}}\), the curve \(E_{\mathrm{com}}\) is distributed exactly as an honest commitment curve, the challenge chl is distributed exactly as in an honest execution, the response isogeny \(\phi_{\mathrm{rsp}}\) is distributed as the response isogeny in a successful honest response, and the auxiliary isogeny \(\phi_{\mathrm{aux}}\) is generated by the same auxiliary-isogeny distribution as in the real protocol. The matrix \(M_{\mathrm{rsp}}\) is then a deterministic function of \((\phi_{\mathrm{rsp}}, \phi_{\mathrm{aux}}, v)\) and of the deterministic torsion bases. Therefore the simulated transcript distribution is identical to the real non-aborting transcript distribution. Hence, for every PPT distinguisher \(\mathcal{A}\), \(\mathrm{Adv}^{\text{hint-wHVZK}^\perp}_{\Sigma_{\mathrm{Push}^{1/2}}, H_{\mathrm{sim}}, \mathsf{S}}(\mathcal{A}) = 0\). \(\square\)

### 6.4 Resistance to known attacks

Recall that the parameters of SQIsign2d-push\(^{1/2}\) is restricted by the following conditions:

- The prime \(p = c \cdot 2^{e_1} \cdot 3^{e_2} - 1\) with \(2^{e_1} \approx 3^{e_2}\) and \(c\) is as small as possible.
- The degree of the commitment isogeny is \(D_{\mathsf{com}} = 3^{2e_2} \approx 2\lambda\).
- The degree of the challenge isogeny is \(D_{\mathsf{chl}} = 3^{e_2} \approx \lambda\).
- The degree of the respond isogeny is bouned by \(D_{\mathsf{rsp}} \le 2^{e_1} \approx \sqrt{p}\).

**6.4.1 The hard problem in isogeny-based cryptography** The security of isogeny-based cryptosystems relies on the hardness of *Problem 2* (the endomorphism ring problem). In the case of SQIsign2d-push\(^{1/2}\), if an adversary can break *Problem 2*, then they can find an isogeny between \(E_0\) and \(E_{\mathrm{pk}}\), which is equivalent to the two secret isogenies \(\phi_{\mathsf{sk1}}\) and \(\phi_{\mathsf{sk2}}\). Since *Problem 2* and the one-endomorphism problem are equivalent [PW24], an adversary can solve it by computing a single non-scalar endomorphism. Given a random supersingular elliptic curve \(E\) over \(\mathbb{F}_{p^2}\), the best known algorithm for computing one non-scalar endomorphism of \(E\) runs in time \(\widetilde{O}(p^{1/2})\) on a classical computer [EHL<sup>+</sup>18b].

<!-- PDF page 42 -->

Using a quantum computer and Grover's algorithm, the time complexity can be reduced to \(\widetilde{O}(p^{1/4})\). In SQIsign2d-push\(^{1/2}\), the prime \(p\) is chosen so that \(p \approx 2^{\lambda}\); therefore, the complexity of the best known attack on *Problem 2* is \(\widetilde{O}(p^{1/2})\) classically and \(\widetilde{O}(p^{1/4})\) quantumly.

**6.4.2 Key recovery** In SQIsign2d-push\(^{1/2}\), the two secret isogenies \(\phi_{\mathsf{sk1}} : E_0 \to E_{\mathsf{pk}}\) and \(\phi_{\mathsf{sk2}} : E_0 \to E_{\mathsf{pk}}\) have degrees \(\deg(\phi_{\mathsf{sk1}}) = 2^{2e_1} \approx 2^{2\lambda}\) and \(\deg(\phi_{\mathsf{sk2}}) = 3^{2e_2} \approx 2^{2\lambda}\), respectively. This means that the distribution of \(E_{\mathsf{pk}}\) is close to uniform over the supersingular curves. Hence, finding an isogeny between \(E_0\) and \(E_{\mathsf{pk}}\) is equivalent to *Problem 2*. Another way to recover an equivalent secret key is to find the commitment isogeny between \(E_0\) and \(E_{\mathsf{com}}\). In detail, given a valid signature, one can compute the commitment curve \(E_{\mathsf{com}}\) and the signature isogeny between \(E_{\mathsf{com}}\) and \(E_{\mathsf{chl}}\). Using the commitment isogeny, the challenge isogeny, and the signature isogeny, it is easy to construct an isogeny from \(E_0\) to \(E_{\mathsf{pk}}\). The commitment isogeny, however, has the same degree as \(\phi_{\mathsf{sk2}}\), so the distribution of \(E_{\mathsf{com}}\) is also close to uniform. Therefore, computing an isogeny between \(E_0\) and \(E_{\mathsf{com}}\) is again equivalent to *Problem 2*.

**6.4.3 Strong unforgeability** SQIsign2d-push\(^{1/2}\) can not provide strong unforgeability security. Given a valid signature on a message, one can efficiently produce a second distinct valid signature on the same message by manipulating the auxiliary isogeny. Replacing the auxiliary isogeny with any other isogeny of the same degree yields a valid signature. The role of the auxiliary isogeny in the signature is only to enable a two-dimensional representation of the response, but it does not contribute to the security of the protocol. In other words, two-dimensional representations are inherently not unique: given such a representation, in most instances it is easy to find a different representation of the same isogeny. For this reason, SQIsign2d-push\(^{1/2}\) cannot achieve strong unforgeability.

## 7 Computing a (2, 2)-isogeny chain between products of elliptic curves

For SQIsign2d-push\(^{1/2}\), we specialize to the case of \((2^e, 2^e)\)-isogenies \(\Phi : E_1 \times E_2 \to E_3 \times E_4\) between elliptic curve products \(E_1 \times E_2\) and \(E_3 \times E_4\) defined over \(\mathbb{F}_{p^2}\). Given generators \(P\) and \(Q\) of \(\ker(\Phi)\), we demonstrate the decomposition of \(\Phi\) into a chain of successive \((2, 2)\)-isogenies:

\[
E_1 \times E_2 \xrightarrow{\Phi_1} A_1 \xrightarrow{\Phi_2} A_2 \to \cdots \to A_{e-2} \xrightarrow{\Phi_{e-1}} A_{e-1} \xrightarrow{\Phi_e} E_3 \times E_4 .
\]

The evaluation of each intermediate isogeny in this chain fundamentally reduces to determining the theta null point of its respective codomain. For computational purposes, points on a principally polarized abelian surface (PPAS) are represented via level-2 theta coordinates [DMPR25], serving as a higher-dimensional analogue to the \(x\)-coordinate representation on Montgomery curves. A naïve method for computing a chain of \((2, 2)\)-isogenies proceeds as follows (see [AAA<sup>+</sup>25b, section 8.5]):

- Compute the gluing isogeny \(\Phi_1 : E_1 \times E_2 \to A_1\) using the 8-torsion points \([2^{e-3}]P\) and \([2^{e-3}]Q\) lying above \(\ker(\Phi_1) = \langle [2^{e-1}]P, [2^{e-1}]Q \rangle\) using GluingCodomain, and compute \(\Phi_1(P), \Phi_1(Q)\) using GluingEval.

<!-- PDF page 43 -->

- For all \(i \in \{2, \cdots, e-2\}\), compute the generic isogeny \(\Phi_i : A_{i-1} \to A_i\) using the 8-torsion points \([2^{e-i-2}](\Phi_{i-1} \circ \cdots \circ \Phi_1(P))\) and \([2^{e-i-2}](\Phi_{i-1} \circ \cdots \circ \Phi_1(Q))\) lying above \(\ker(\Phi_i)\) (see GenericCodomainWith8Torsion).
- Compute the generic isogeny \(\Phi_{e-1} : A_{e-2} \to A_{e-1}\) given the 4-torsion points \(\Phi_{e-2} \circ \cdots \circ \Phi_1(P)\) and \(\Phi_{e-2} \circ \cdots \circ \Phi_1(Q)\) lying above \(\ker(\Phi_{e-1})\) (see GenericCodomainWith4Torsion).
- Compute the generic isogeny \(\Phi_e : A_{e-1} \to E_3 \times E_4\) given the 2-torsion kernel points \(\Phi_{e-1} \circ \cdots \circ \Phi_1(P)\) and \(\Phi_{e-1} \circ \cdots \circ \Phi_1(Q)\) (see GenericCodomain).
- Compute the coordinate transformation from the theta structure on \(E_3 \times E_4\) (naturally induced by \(\Phi_e\)) to a product theta structure. This allows the image points to be explicitly expressed in \((X : Z)\)-Montgomery coordinates on the individual components \(E_3\) and \(E_4\) (see SplittingIsomorphism).

We highlight the following algorithms that are depicted:

- ThetaDBL: on input of a point \(P\) (in theta coordinates) and the constants consts, outputs \([2]P\) (in theta coordinates).
- GenericCodomainWith8Torsion: given theta coordinates of 8-torsion points \(T''_1\), \(T''_2\) on domain surface \(A\), this algorithm outputs the dual theta null point \((\alpha : \beta : \gamma : \delta)\), its inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), and the theta null point of the image \(B\) of the isogeny \(\Phi : A \to B\) with \(\ker(\Phi) = \langle [4]T''_1 \rangle \oplus \langle [4]T''_2 \rangle\).
- GenericCodomainWith4Torsion: given theta coordinates of a 4-torsion point \(T'_1\) on domain surface \(A\) satisfying \([2]T'_1 \in \ker(\Phi)\), and the theta null point of \(A\), this algorithm outputs the dual theta null point \((\alpha : \beta : \gamma : \delta)\), its inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), and the theta null point of the codomain \(B\) of \(\Phi : A \to B\).
- GenericCodomain: given the theta null point \(O_A\) of domain \(A\), computes the dual theta null point \((\alpha : \beta : \gamma : \delta)\), its inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), and the theta null point \(O_B\) of the codomain \(B\) of \((2, 2)\)-isogeny \(\Phi : A \to B\).
- GenericEval: given a point \(P\) (in theta coordinates) on domain surface \(A\) and the point \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), outputs the theta coordinates of \(\Phi(P)\).
- GluingCodomain: given theta coordinates of 8-torsion points \(T''_1, T''_2\) on domain product surface, this algorithm outputs the dual theta null point \((\alpha : \beta : \gamma : 0)\), its ”inverse” \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0)\), the theta null point of the image surface \(A\) of the isogeny \(\Phi : E_1 \times E_2 \to A\) with \(\ker(\Phi) = \langle [4]T''_1 \rangle \oplus \langle [4]T''_2 \rangle\), \(J\) the dual of the theta point \(\Phi(T''_1)\) and a change-of-basis matrix \(\mathbf{N}\) (re-used for evaluation).
- GluingEval: given a point \(P \in E_1 \times E_2\), \(T''_1\) a 8-torsion point such that \([4]T''_1 \in \ker(\Phi)\), \(J\) the dual of the theta point \(\Phi(T''_1)\) on \(A\), and the change-of-basis matrix \(\mathbf{N}\) computed during GluingCodomain, outputs the theta coordinates of \(\Phi(P)\).
- GluingEvalSpecial: given a point \(P \in E_1 \times E_2\) of the form \((P_1, 0)\) or \((0, P_2)\), \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0)\) the ”inverse” of the dual theta null point over \(A\), and the change-of-basis matrix \(\mathbf{N}\) computed during GluingCodomain, outputs the theta coordinates of \(\Phi(P)\).
- SplittingIsomorphism: given theta null point \(O_A\) on surface \(A \cong E_1 \times E_2\), computes the isomorphism whose action on \(O_A\) gives the theta null point associated with the product theta structure.

We consider a principally polarized abelian surface (PPAS) \(A\) endowed with a system of level-2 theta coordinates induced by the theta null point \((a : b : c : d)\). We introduce the Hadamard operator and the squaring operator acting on theta coordinates as follows:

\[
\begin{aligned}
\mathcal{H}(x, y, z, w) &:= (x + y + z + w,\ x - y + z - w,\ x + y - z - w,\ x - y - z + w), \\
\mathcal{S}(x, y, z, w) &:= (x^2, y^2, z^2, w^2).
\end{aligned}
\]

<!-- PDF page 44 -->

These operations cost 8 additions and 4 squarings, respectively (using recursive formulae for the Hadamard operator). The Hadamard operator maps theta coordinates to the *dual* theta coordinates. This dual system is determined by the dual theta null point \((a' : b' : c' : d')\), where \((a', b', c', d') \coloneqq \mathcal{H}(a, b, c, d)\). A level-2 theta null point encodes a canonical 2-isogeny \(A \to B\). We call the dual of the theta null point of \(B\) the *dual isogenous* theta null point and denote its coordinates by \((\alpha : \beta : \gamma : \delta)\). We have the relation

\[
(\alpha^2 : \beta^2 : \gamma^2 : \delta^2) = \mathcal{H}(a^2 : b^2 : c^2 : d^2).
\]

Given a point \(P = (x : y : z : w)\) expressed in theta coordinates, **Alg.** 29 (called ThetaDBL) describes how to compute \([2]P\), which requires certain auxiliary constants as input; these constants depend only on the theta null point and are precomputed by **Alg.** 30.

**Algorithm 29:** \(\mathsf{ThetaDBL}(P, \mathit{consts})\)

**Input:** The theta coordinates of \(P\) on \(A\) with theta null point \(O_A := (a : b : c : d)\), and the auxiliary constants \(\mathit{consts} := \text{ThetaPrecomp}(O_A)\). \
**Output:** The theta coordinates of the point \([2]P\).

1: \(x_P, y_P, z_P, w_P \leftarrow P\); \
2: \(c_1, c_2, c_3, c_4, c_5, c_6, c_7, c_8 \leftarrow \mathit{consts}\); \
3: \(X_{2P}, Y_{2P}, Z_{2P}, W_{2P} \leftarrow \mathcal{S} \circ \mathcal{H} \circ \mathcal{S}(x_P, y_P, z_P, w_P)\); \
4: \(X_{2P} \leftarrow X_{2P} \cdot c_8\); \
5: \(Y_{2P} \leftarrow Y_{2P} \cdot c_7\); \
6: \(Z_{2P} \leftarrow Z_{2P} \cdot c_6\); \
7: \(W_{2P} \leftarrow W_{2P} \cdot c_5\); \
8: \(X_{2P}, Y_{2P}, Z_{2P}, W_{2P} \leftarrow \mathcal{H}(X_{2P}, Y_{2P}, Z_{2P}, W_{2P})\); \
9: \(X_{2P} \leftarrow X_{2P} \cdot c_4\); \
10: \(Y_{2P} \leftarrow Y_{2P} \cdot c_3\); \
11: \(Z_{2P} \leftarrow Z_{2P} \cdot c_2\); \
12: \(W_{2P} \leftarrow W_{2P} \cdot c_1\); \
13: **return** \((X_{2P} : Y_{2P} : Z_{2P} : W_{2P})\) ; &emsp; // Total cost: \(8\mathbf{S} + 8\mathbf{M} + 16\mathbf{a}\)

**Algorithm 30:** \(\mathsf{ThetaPrecomp}(O_A)\)

**Input:** Theta null point \(O_A := (a : b : c : d)\). \
**Output:** Auxiliary constants \(\mathit{consts}\) used for arithmetic.

1: \((A, B, C, D) \leftarrow \mathcal{H} \circ \mathcal{S}(a, b, c, d)\); \
2: \(t_1 \leftarrow A \cdot B\); \
3: \(t_2 \leftarrow C \cdot D\); \
4: \(ABC \leftarrow t_1 \cdot C\); \
5: \(AB\delta^2 \leftarrow t_1 \cdot D\); \
6: \(ACD \leftarrow t_2 \cdot A\); \
7: \(BCD \leftarrow t_2 \cdot B\); \
8: \(t_1 \leftarrow a \cdot b\); \
9: \(t_2 \leftarrow c \cdot d\); \
10: \(abc \leftarrow t_1 \cdot c\); \
11: \(abd \leftarrow t_1 \cdot d\); \
12: \(acd \leftarrow t_2 \cdot a\); \
13: \(bcd \leftarrow t_2 \cdot b\); \
14: \(\mathit{consts} \leftarrow \{abc, abd, acd, bcd, ABC, ABD, ACD, BCD\}\); \
15: **return** \(\mathit{consts}\) ; &emsp; // Total cost: \(4\mathbf{S} + 12\mathbf{M}(+8\mathbf{a})\)

### 7.1 Generic (2, 2)-isogeny computation

We first describe the computation of a generic \((2, 2)\)-isogeny \(\Phi : A \to B\) given torsion points that lie above \(\ker(\Phi)\). For some \(k > 1\), two points \(T_1, T_2 \in A[2^k]\) are said to lie

<!-- PDF page 45 -->

above the kernel of a \((2, 2)\)-isogeny \(\Phi\) if \(\ker(\Phi) = \langle [2^{k-1}]T_1 \rangle \oplus \langle [2^{k-1}]T_2 \rangle\). Such points may be assumed to be accessible. For the formulas that follow to be valid, we require that \(\ker(\Phi)\) satisfies a compatibility condition with the system of theta coordinates on \(A\). When working with a chain of \((2, 2)\)-sogenies, it suffices to ensure that this compatibility condition holds at the beginning of the chain; it will then propagate throughout the chain automatically.

**7.1.1 With isotropic 8-torsion lying above the kernel** Assume we know the theta coordinates of two points \(T''_1, T''_2 \in A[8]\) of order 8 that are isotropic, i.e., \(e_8(T''_1, T''_2) = 1\), and such that \(\ker(\Phi) = \langle [4]T''_1 \rangle \oplus \langle [4]T''_2 \rangle\). Using the algorithm GenericCodomainWith8Torsion(see **Alg.** 31), we can compute the theta null point \((a_2 : b_2 : c_2 : d_2)\) of the codomain \(B\), along with its dual \((\alpha : \beta : \gamma : \delta)\) and the projective inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\). Note that in the generic case we expect \(\alpha\beta\gamma\delta \ne 0\); indeed, otherwise \(A\) would correspond to a product of elliptic curves. Accordingly, we assume this non-vanishing in GenericCodomainWith8Torsion.

**Algorithm 31:** \(\mathsf{GenericCodomainWith8Torsion}(T''_1, T''_2)\)

**Input:** Theta coordinates of \(T''_1\) and \(T''_2\) such that \(\ker(\Phi) = \langle [4]T''_1 \rangle \oplus \langle [4]T''_2 \rangle\). \
**Output:** Dual isogenous theta null point \((\alpha : \beta : \gamma : \delta)\), the projective inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), and the theta null point \(O_B\) on \(B\). ; &emsp; // Case \(\alpha\beta\gamma\delta \ne 0\)

1: \(x_{T''_1}, y_{T''_1}, z_{T''_1}, w_{T''_1} \leftarrow T''_1\); \
2: \(x_{T''_2}, y_{T''_2}, z_{T''_2}, w_{T''_2} \leftarrow T''_2\); \
3: \((x\alpha, x\beta, y\gamma, y\delta) \leftarrow \mathcal{H} \circ \mathcal{S}(x_{T''_1}, y_{T''_1}, z_{T''_1}, w_{T''_1})\); \
4: \((z\alpha, w\beta, z\gamma, w\delta) \leftarrow \mathcal{H} \circ \mathcal{S}(x_{T''_2}, y_{T''_2}, z_{T''_2}, w_{T''_2})\); \
5: **if** \(0 \in \{x\alpha, x\beta, z\alpha, w\beta, z\gamma, w\delta\}\) **then** \
&emsp; // Check only done in verification \
6: &emsp; **raise** Exception: “GenericCodomainWith8Torsion failed: unexpected splitting”; \
7: **end** \
8: \(x\alpha w\beta \leftarrow x\alpha \cdot w\beta\); \
9: \(z\alpha x\beta \leftarrow z\alpha \cdot x\beta\); \
10: \(\alpha \leftarrow z\alpha \cdot x\alpha w\beta\); \
11: \(\beta \leftarrow w\beta \cdot z\alpha x\beta\); \
12: \(\gamma \leftarrow z\gamma \cdot x\alpha w\beta\); \
13: \(\delta \leftarrow w\delta \cdot z\alpha x\beta\); \
14: \(z\gamma w\delta \leftarrow z\gamma \cdot w\delta\); \
15: \(\alpha^{-1} \leftarrow x\beta \cdot z\gamma w\delta\); \
16: \(\beta^{-1} \leftarrow x\alpha \cdot z\gamma w\delta\); \
17: \(\gamma^{-1} \leftarrow \delta\); \
18: \(\delta^{-1} \leftarrow \gamma\); \
19: \(P \leftarrow (x\alpha : x\beta : y\gamma : y\delta)\); \
20: \(Q \leftarrow (z\alpha : w\beta : z\gamma : w\delta)\); \
21: \(I \leftarrow (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\); \
22: **if** *not* \(\text{CheckIsotropic}(P, Q, I)\) **then** \
&emsp; // Check only done in verification \
23: &emsp; **raise** Exception: “GenericCodomainWith8Torsion failed: \(P, Q\) not isotropic”; \
24: **end** \
25: \((a_2, b_2, c_2, d_2) \leftarrow \mathcal{H}(\alpha, \beta, \gamma, \delta)\); \
26: \(0_B \leftarrow (a_2 : b_2 : c_2 : d_2)\); \
27: **return** \((\alpha : \beta : \gamma : \delta), (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1}), 0_B\) ; &emsp; // Total cost (without checks): \(8\mathbf{S} + 9\mathbf{M} + 24\mathbf{a}\)

**7.1.2 With isotropic 4-torsion lying above the kernel** When we cannot access 8-torsion points lying above \(\ker(\Phi)\) but only 4-torsion points \(T'_1, T'_2\) such that \(\ker(\Phi) = \langle [2]T'_1, [2]T'_2 \rangle\), we can still compute \(\Phi\) using the algorithm GenericCodomainWith4Torsion (see **Alg.** 32). It requires only \(T'_1\) and the theta null point of \(A\). However, this method

<!-- PDF page 46 -->

is considerably more expensive than GenericCodomainWith8Torsion, as it involves the extraction of two square roots.

**Algorithm 32:** \(\mathsf{GenericCodomainWith4Torsion}(T'_1, O_A)\)

**Input:** Theta coordinates of \(T'_1\) of order 4 such that \([2]T'_1 \in \ker(\Phi)\), and the theta null point \(O_A := (a : b : c : d)\) of \(A\). \
**Output:** Dual isogenous theta null point \((\alpha : \beta : \gamma : \delta)\), the projective inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), and the theta null point \(O_B\) on \(B\). ; &emsp; // Case \(\alpha\beta\gamma\delta \ne 0\)

1: \((x\alpha\beta, \_, x\gamma\delta, \_) \leftarrow \mathcal{H} \circ \mathcal{S}(x_{T'_1}, y_{T'_1}, z_{T'_1}, w_{T'_1})\) ; &emsp; // the underscores denote discarded coordinates \
2: \((\alpha^2, \beta^2, \gamma^2, \delta^2) \leftarrow \mathcal{H} \circ \mathcal{S}(a, b, c, d)\); \
3: \(\alpha\beta \leftarrow \text{SquareRoot}(\alpha^2 \cdot \beta^2)\); \
4: \(\alpha\gamma \leftarrow \text{SquareRoot}(\alpha^2 \cdot \gamma^2)\); \
5: \(\beta \leftarrow \alpha\beta \cdot \alpha\gamma\); \
6: \(\delta^{-1} \leftarrow \beta \cdot x\gamma\delta\); \
7: \(\beta \leftarrow \beta \cdot x\alpha\beta\); \
8: \(\delta \leftarrow x\gamma\delta \cdot \alpha\beta \cdot \alpha^2\); \
9: \(\alpha \leftarrow x\alpha\beta \cdot \alpha^2\); \
10: \(\gamma \leftarrow \alpha \cdot \gamma^2\); \
11: \(\alpha \leftarrow \alpha \cdot \alpha\gamma\); \
12: \(\alpha^{-1} \leftarrow x\alpha\beta \cdot \delta^2\); \
13: \(\gamma^{-1} \leftarrow \alpha^{-1} \cdot \beta^2\); \
14: \(\alpha^{-1} \leftarrow \alpha^{-1} \cdot \gamma^2\); \
15: \(\beta^{-1} \leftarrow \alpha^{-1} \cdot \alpha\beta\); \
16: \(\alpha^{-1} \leftarrow \alpha^{-1} \cdot \beta^2\); \
17: \(\gamma^{-1} \leftarrow \gamma^{-1} \cdot \alpha\gamma\); \
18: \(\delta^{-1} \leftarrow \delta^{-1} \cdot \beta^2\); \
19: \((a_2, b_2, c_2, d_2) \leftarrow \mathcal{H}(\alpha, \beta, \gamma, \delta)\); \
20: \(0_B \leftarrow (a_2 : b_2 : c_2 : d_2)\); \
21: **return** \((\alpha : \beta : \gamma : \delta), (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1}), 0_B\) ; &emsp; // Total cost: \(8\mathbf{S} + 17\mathbf{M} + 24\mathbf{a} + 2\mathbf{Sqrt}\)

**7.1.3 With kernel generators only** When we only know generators \(T_1, T_2\) of \(\ker(\Phi)\), we can still compute \(\Phi\) using GenericCodomain(see **Alg.** 33), given only the theta null point of \(A\), at the expense of three square root extractions. Interestingly, due to the compatibility condition between \(\ker(\Phi)\) and our system of theta coordinates, the points \(T_1\) and \(T_2\) are not actually needed for the computation.

**7.1.4 Generic (2, 2)-isogeny evaluation** Assume we have computed the codomain of a \((2, 2)\)-isogeny \(\Phi : A \to B\) via one of the algorithms GenericCodomainWith8Torsion, GenericCodomainWith4Torsion, or GenericCodomain. That is, we possess the theta null point \(O_B\) of \(B\), its dual \((\alpha : \beta : \gamma : \delta)\), and the dual projective inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\). We are then in a position to evaluate \(\Phi\) at a point \(P \in A\) using only the theta coordinates of \(P\) together with \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\) via GenericEval (see **Alg.** 34).

### 7.2 Gluing (2, 2)-isogeny computation

We now turn to the computation of a gluing \((2, 2)\)-isogeny \(\Phi : E_1 \times E_2 \to A\), where \(E_1, E_2\) are elliptic curves and \(A\) is a principally polarized abelian surface (PPAS). The first step is to apply a change-of-basis matrix in order to express points \(P = (P_1, P_2)\) on \(E_1 \times E_2\) where each \(P_i\) is given in theta coordinates via MontgomeryToTheta (see **Alg.** 35) in the (non-product) theta coordinates corresponding to our chosen theta structure. This transformation is provided by ProductToTheta (see **Alg.** 36).

<!-- PDF page 47 -->

**Algorithm 33:** \(\mathsf{GenericCodomain}(O_A)\)

**Input:** The theta constants \(O_A := (a : b : c : d)\) of \(A\). \
**Output:** Dual isogenous theta null point \((\alpha : \beta : \gamma : \delta)\), the projective inverse \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\), and the theta null point \(O_B\) on \(B\). ; &emsp; // Case \(\alpha\beta\gamma\delta \ne 0\)

1: \((\alpha^2, \beta^2, \gamma^2, \delta^2) \leftarrow \mathcal{H} \circ \mathcal{S}(a, b, c, d)\); \
2: \(\alpha \leftarrow \alpha^2\); \
3: \(\beta \leftarrow \alpha^2 \cdot \beta^2\); \
4: \(\gamma \leftarrow \alpha^2 \cdot \gamma^2\); \
5: \(\delta \leftarrow \alpha^2 \cdot \delta^2\); \
6: \(\beta \leftarrow \mathsf{SquareRoot}(\beta)\) ; &emsp; // compute \(\beta = \sqrt{\alpha^2 \beta^2}\) \
7: \(\gamma \leftarrow \mathsf{SquareRoot}(\gamma)\) ; &emsp; // compute \(\gamma = \sqrt{\alpha^2 \gamma^2}\) \
8: \(\delta \leftarrow \mathsf{SquareRoot}(\delta)\) ; &emsp; // compute \(\delta = \sqrt{\alpha^2 \delta^2}\) \
9: \(\alpha^{-1} \leftarrow \gamma^2 \cdot \delta^2\); \
10: \(\beta^{-1} \leftarrow \alpha^{-1} \cdot \beta\); \
11: \(\alpha^{-1} \leftarrow \alpha^{-1} \cdot \beta^2\); \
12: \(\gamma^{-1} \leftarrow \delta^2 \cdot \beta^2 \cdot \gamma\); \
13: \(\delta^{-1} \leftarrow \gamma^2 \cdot \beta^2 \cdot \delta\); \
14: \((a_2, b_2, c_2, d_2) \leftarrow \mathcal{H}(\alpha, \beta, \gamma, \delta)\); \
15: \(0_B \leftarrow (a_2 : b_2 : c_2 : d_2)\); \
16: **return** \((\alpha : \beta : \gamma : \delta), (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1}), 0_B\) ; &emsp; // Total cost: \(4\mathbf{S} + 10\mathbf{M} + 16\mathbf{a} + 3\mathbf{Sqrt}\)

**Algorithm 34:** \(\mathsf{GenericEval}(P, I)\)

**Input:** Theta coordinates of \(P\), and the inverse of the dual isogenous theta null point \(I := (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : \delta^{-1})\) on \(B\). \
**Output:** Theta coordinates of \(P' := \Phi(P)\). ; &emsp; // Case \(\beta\gamma\delta \ne 0\)

1: \(x_P, y_P, z_P, w_P \leftarrow P\); \
2: \(\alpha^{-1}, \beta^{-1}, \gamma^{-1}, \delta^{-1} \leftarrow I\); \
3: \((X_P, Y_P, Z_P, W_P) \leftarrow \mathcal{H} \circ \mathcal{S}(x_P, y_P, z_P, w_P)\); \
4: \(X' \leftarrow \alpha^{-1} \cdot X_P\); \
5: \(Y' \leftarrow \beta^{-1} \cdot Y_P\); \
6: \(Z' \leftarrow \gamma^{-1} \cdot Z_P\); \
7: \(W' \leftarrow \delta^{-1} \cdot W_P\); \
8: \((x_{P'}, y_{P'}, z_{P'}, w_{P'}) \leftarrow \mathcal{H}(X', Y', Z', W')\); \
9: \(P' \leftarrow (x_{P'} : y_{P'} : z_{P'} : w_{P'})\); \
10: **return** \(P'\) ; &emsp; // Total cost: \(4\mathbf{S} + 4\mathbf{M} + 16\mathbf{a}\)

**Algorithm 35:** \(\mathsf{MontgomeryToTheta}(P, O)\)

**Input:** A point \(P \coloneqq (X : Z)\) in Montgomery coordinates, and the theta null point \(O \coloneqq (a : b)\). \
**Output:** Point \(P\) in theta coordinates \((\theta_0 : \theta_1)\).

1: \(\theta_0 \leftarrow X - Z\); \
2: \(\theta_0 \leftarrow a \cdot \theta_0\); \
3: \(\theta_1 \leftarrow X + Z\); \
4: \(\theta_1 \leftarrow b \cdot \theta_1\); \
5: **return** \((\theta_0 : \theta_1)\) ; &emsp; // Total cost: \(2\mathbf{M} + 2\mathbf{a}\)

<!-- PDF page 48 -->

**Algorithm 36:** \(\mathsf{ProductToTheta}(\text{pts}, \mathbf{N})\)

**Input:** A list of points pts, where each \(P \in \text{pts}\) is given as \(P \coloneqq (P_1, P_2) \in E_1 \times E_2\), and \(\mathbf{N}\) is the change-of-basis matrix computed by ThetaChangeOfBasis. \
**Output:** The corresponding point \(P'\) in theta coordinates on \(A \cong E_1 \times E_2\).

1: \(\text{eval\_pts} \leftarrow [\,]\); \
2: \(L \leftarrow \#\text{pts}\); \
3: **for** \(j \leftarrow 1\) **to** \(L\) **do** \
4: &emsp; \(P = (P_1, P_2) \leftarrow \text{pts}[j]\); \
5: &emsp; Write \(P_i = (\theta_{0,i} : \theta_{1,i})\) for \(i = 1, 2\); \
6: &emsp; \(x \leftarrow \theta_{0,1} \cdot \theta_{0,2}\); \
7: &emsp; \(y \leftarrow \theta_{0,1} \cdot \theta_{1,2}\); \
8: &emsp; \(z \leftarrow \theta_{1,1} \cdot \theta_{0,2}\); \
9: &emsp; \(w \leftarrow \theta_{1,1} \cdot \theta_{1,2}\); \
10: &emsp; \(P' \leftarrow \mathbf{N} \cdot (x : y : z : w)\) ; &emsp; // Cost: at most \(20\mathbf{M} + 12\mathbf{a}\) \
11: &emsp; Append \(P'\) to \(\text{eval\_pts}\); \
12: **return** \(\mathit{eval\_pts}\) ; &emsp; // Total cost: \(20k\mathbf{M} + 12k\mathbf{a}\) with \(k = \#\text{pts}\)

**Algorithm 37:** \(\mathsf{ActionByTranslation}(P, Q)\)

**Input:** Four-torsion points \(P = (P_1, P_2)\) and \(Q = (Q_1, Q_2)\) on \(E_1 \times E_2\). \
**Output:** Array \(\mathtt{mats}\) containing \(2 \times 2\) matrices giving the action of translation by \(P_1, Q_1 \in E_1\) and \(P_2, Q_2 \in E_2\).

1: \(P' \coloneqq (P'_1, P'_2) \leftarrow [2]P\) ; &emsp; // Cost: \(4\mathbf{S} + 8\mathbf{M} + 8\mathbf{a}\) using xDBL \
2: \(Q' \coloneqq (Q'_1, Q'_2) \leftarrow [2]Q\) ; &emsp; // Cost: \(4\mathbf{S} + 8\mathbf{M} + 8\mathbf{a}\) using xDBL \
3: Write \(P_i = (X_i^{(P)} : Z_i^{(P)})\) and \(Q_i = (X_i^{(Q)} : Z_i^{(Q)})\) for \(i = 1, 2\); \
4: Write \(P'_i = (U_i^{(P)} : W_i^{(P)})\) and \(Q'_i = (U_i^{(Q)} : W_i^{(Q)})\) for \(i = 1, 2\); \
5: **for** \(i \leftarrow 1\) **to** \(2\) **do** \
6: &emsp; \(WX_i^{(P)}, UZ_i^{(P)} \leftarrow W_i^{(P)} \cdot X_i^{(P)}, U_i^{(P)} \cdot Z_i^{(P)}\); \
7: &emsp; \(\delta_i^{(P)} \leftarrow WX_i^{(P)} - UZ_i^{(P)}\); \
8: &emsp; \(WX_i^{(Q)}, UZ_i^{(Q)} \leftarrow W_i^{(Q)} \cdot X_i^{(Q)}, U_i^{(Q)} \cdot Z_i^{(Q)}\); \
9: &emsp; \(\delta_i^{(Q)} \leftarrow WX_i^{(Q)} - UZ_i^{(Q)}\); \
10: Compute the inverses of \(\delta_i^{(P)}, \delta_i^{(Q)}, Z_i^{(P)}, Z_i^{(Q)}\) using batched inversions ; &emsp; // Cost: \(21\mathbf{M} + 1\mathbf{I}\) \
11: Initialize array \(\mathtt{mats}\) to store matrices; \
12: \(\text{pts} \leftarrow [P, Q]\); \
13: **for** \(i \leftarrow 1\) **to** \(2\) **do** \
14: &emsp; **for** \(j \leftarrow 1\) **to** \(2\) **do** \
15: &emsp;&emsp; \(R \leftarrow \text{pts}[j]\); \
16: &emsp;&emsp; \(M_{0,0} \leftarrow -U_i^{(R)} Z_i^{(R)} \cdot (\delta_i^{(R)})^{-1}\); \
17: &emsp;&emsp; \(M_{0,1} \leftarrow -W_i^{(R)} Z_i^{(R)} \cdot (\delta_i^{(R)})^{-1}\); \
18: &emsp;&emsp; \(M_{1,0} \leftarrow U_i^{(R)} X_i^{(R)} \cdot (\delta_i^{(R)})^{-1} - X_i^{(R)} \cdot (Z_i^{(R)})^{-1}\); \
19: &emsp;&emsp; \(M_{1,1} \leftarrow -M_{0,0}\); \
20: &emsp;&emsp; \(\mathbf{M} \leftarrow (M_{k,\ell})_{0 \le k,\ell \le 1}\); \
21: &emsp;&emsp; Append \(\mathbf{M}\) to \(\mathtt{mats}\); \
22: **return** \(\mathit{mats}\) ; &emsp; // Total cost: \(8\mathbf{S} + 69\mathbf{M} + 1\mathbf{I} + 24\mathbf{a}\)

<!-- PDF page 49 -->

**Algorithm 38:** \(\mathsf{ThetaChangeOfBasis}(P, Q)\)

**Input:** The points \(P = (P_1, P_2)\) and \(Q = (Q_1, Q_2)\) in the 4-torsion of \(E_1 \times E_2\) such that the kernel for the gluing isogeny is \(\langle [2]P, [2]Q \rangle\). \
**Output:** The \(4 \times 4\) change-of-basis matrix \(\mathbf{N}\).

1: **if** \(P_1, P_2, Q_1, Q_2\) *do not have order* 4 *or* \([2]P_1 = [2]P_2\) *or* \([2]Q_1 = [2]Q_2\) **then** \
2: &emsp; **Error:** *“*\(\mathsf{ThetaChangeOfBasis}\) *failed: gluing kernel is diagonal or not isotropic.”*; \
3: \(\mathbf{G}, \mathbf{G}', \mathbf{H}, \mathbf{H}' \leftarrow \text{ActionByTranslation}(P, Q)\) ; &emsp; // Cost: \(4\mathbf{S} + 61\mathbf{M} + 1\mathbf{I} + 16\mathbf{a}\) \
4: \(t_1 \leftarrow \mathbf{G}_{0,0} \cdot \mathbf{H}_{0,0} + \mathbf{G}_{0,1} \cdot \mathbf{H}_{1,0}\); \
5: \(t_2 \leftarrow \mathbf{G}_{1,0} \cdot \mathbf{H}_{0,0} + \mathbf{G}_{1,1} \cdot \mathbf{H}_{1,0}\); \
6: \(t_3 \leftarrow \mathbf{G}'_{0,0} \cdot \mathbf{H}'_{0,0} + \mathbf{G}'_{0,1} \cdot \mathbf{H}'_{1,0}\); \
7: \(t_4 \leftarrow \mathbf{G}'_{1,0} \cdot \mathbf{H}'_{0,0} + \mathbf{G}'_{1,1} \cdot \mathbf{H}'_{1,0}\); \
8: \(N_{0,0} \leftarrow \mathbf{G}_{0,0} \cdot \mathbf{G}'_{0,0} + \mathbf{H}_{0,0} \cdot \mathbf{H}'_{0,0} + t_1 \cdot t_3 + 1\); \
9: \(N_{0,1} \leftarrow \mathbf{G}_{0,0} \cdot \mathbf{G}'_{1,0} + \mathbf{H}_{0,0} \cdot \mathbf{H}'_{1,0} + t_1 \cdot t_4\); \
10: \(N_{0,2} \leftarrow \mathbf{G}_{1,0} \cdot \mathbf{G}'_{0,0} + \mathbf{H}_{1,0} \cdot \mathbf{H}'_{0,0} + t_2 \cdot t_3\); \
11: \(N_{0,3} \leftarrow \mathbf{G}_{1,0} \cdot \mathbf{G}'_{1,0} + \mathbf{H}_{1,0} \cdot \mathbf{H}'_{1,0} + t_2 \cdot t_4\); \
12: \(N_{1,0} \leftarrow \mathbf{H}'_{0,0} \cdot N_{0,0} + \mathbf{H}'_{0,1} \cdot N_{0,1}\); \
13: \(N_{1,1} \leftarrow \mathbf{H}'_{1,0} \cdot N_{0,0} + \mathbf{H}'_{1,1} \cdot N_{0,1}\); \
14: \(N_{1,2} \leftarrow \mathbf{H}'_{0,0} \cdot N_{0,2} + \mathbf{H}'_{0,1} \cdot N_{0,3}\); \
15: \(N_{1,3} \leftarrow \mathbf{H}'_{1,0} \cdot N_{0,2} + \mathbf{H}'_{1,1} \cdot N_{0,3}\); \
16: \(N_{2,0} \leftarrow \mathbf{G}_{0,0} \cdot N_{0,0} + \mathbf{G}_{0,1} \cdot N_{0,2}\); \
17: \(N_{2,1} \leftarrow \mathbf{G}_{0,0} \cdot N_{0,1} + \mathbf{G}_{0,1} \cdot N_{0,3}\); \
18: \(N_{2,2} \leftarrow \mathbf{G}_{1,0} \cdot N_{0,0} + \mathbf{G}_{1,1} \cdot N_{0,2}\); \
19: \(N_{2,3} \leftarrow \mathbf{G}_{1,0} \cdot N_{0,1} + \mathbf{G}_{1,1} \cdot N_{0,3}\); \
20: \(N_{3,0} \leftarrow \mathbf{G}_{0,0} \cdot N_{1,0} + \mathbf{G}_{0,1} \cdot N_{1,2}\); \
21: \(N_{3,1} \leftarrow \mathbf{G}_{0,0} \cdot N_{1,1} + \mathbf{G}_{0,1} \cdot N_{1,3}\); \
22: \(N_{3,2} \leftarrow \mathbf{G}_{1,0} \cdot N_{1,0} + \mathbf{G}_{1,1} \cdot N_{1,2}\); \
23: \(N_{3,3} \leftarrow \mathbf{G}_{1,0} \cdot N_{1,1} + \mathbf{G}_{1,1} \cdot N_{1,3}\); \
24: \(\mathbf{N} \leftarrow (N_{i,j})_{0 \le i,j \le 3}\); \
25: **return** \(\mathbf{N}\) ; &emsp; // Total cost: \(8\mathbf{S} + 113\mathbf{M} + 1\mathbf{I} + 49\mathbf{a}\)

In GluingCodomain we present the procedure for computing the codomain \(A\) of the gluing \((2, 2)\)-isogeny \(\Phi : E_1 \times E_2 \to A\). Explicitly, due to the manner in which the theta structure is initialized in ThetaChangeOfBasis (see **Alg.** 38), we will always have \(\delta = 0\); otherwise, gluing has failed (for instance, because \(A\) degenerates to a product of elliptic curves), and the algorithm aborts. Given 8-torsion points \(T''_1, T''_2\) lying above the kernel generators as input, GluingCodomain (see **Alg.** 39) outputs the dual isogenous theta point \((\alpha : \beta : \gamma : 0)\), the “inverse” of the dual isogenous theta null point \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0)\), and the theta null point \((a_2 : b_2 : c_2 : d_2)\) on \(A\).

As in the generic case, two types of failure may occur during the gluing process. First, the algorithm assumes that for points on the dual surface (i.e., after applying \(\mathcal{H} \circ \mathcal{S}\)) the final coordinate vanishes; this condition is checked in Line 9 of GluingCodomain. Second, it is necessary to ensure that the remaining projective coordinates of such points are non-zero, as verified in Line 12. Furthermore, analogously to the generic setting, we must confirm that the input points \(T''_1, T''_2\) are isotropic and compatible with the theta structure. This final verification is carried out in Line 24 of GluingCodomain.

<!-- PDF page 50 -->

Assume that we have computed the codomain \(A\) of a gluing \((2, 2)\)-isogeny \(\Phi : E_1 \times E_2 \to A\) via GluingCodomain. We are now in a position to evaluate \(\Phi\) at a point \(P \in E_1 \times E_2\) using the GluingEval method (see **Alg.**40). In addition, a faster variant, GluingEvalSpecial (see **Alg.** 41), is available for the special cases where \(P = (P_1, 0)\) or \(P = (0, P_2)\).

GluingEval takes as input the point \(P \in E_1 \times E_2\), the 8-torsion point \(T''_1\) lying above a generator of \(\ker(\Phi)\), the point \(J = (x : x : y : y)\) representing the dual of \(\Phi(T''_1)\), and the change-of-basis matrix computed during GluingCodomain, and returns the theta point \(\Phi(P)\).

GluingEvalSpecial takes as input a point \(P \in E_1 \times E_2\) of the form \((P_1, 0)\) or \((0, P_2)\), together with the point \(I = (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0)\), the “inverse” of the dual isogenous theta null point over \(A\), and returns the theta point \(\Phi(P)\).

**Algorithm 39:** \(\mathsf{GluingCodomain}(T''_1, T''_2)\)

**Input:** 8-torsion points \(T''_1, T''_2 \in E_1 \times E_2\), with \(\ker(\Phi) = \langle [4]T''_1 \rangle \oplus \langle [4]T''_2 \rangle\). \
**Output:** Dual isogenous theta null point \((\alpha : \beta : \gamma : 0)\), the “inverse” of the dual isogenous theta null point \((\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0)\), the theta null point \(O_A\) on \(A\), the dual isogenous theta point \(\Phi(T''_1)\) on \(A\), and the change-of-basis matrix \(\mathbf{N}\) (re-used for point evaluation). ; &emsp; // Case \(\delta = 0\)

1: \(T''_1 \leftarrow [2](T''_1)\) ; &emsp; // Cost: \(2\mathbf{S} + 4\mathbf{M} + 4\mathbf{a}\) using xDBL \
2: \(T''_2 \leftarrow [2](T''_2)\) ; &emsp; // Cost: \(2\mathbf{S} + 4\mathbf{M} + 4\mathbf{a}\) using xDBL \
3: \(\mathbf{N} \leftarrow \mathsf{ThetaChangeOfBasis}(T''_1, T''_2)\) ; &emsp; // Total cost: \(8\mathbf{S} + 113\mathbf{M} + 11\mathbf{I} + 49\mathbf{a}\) \
4: \([P_1, P_2] \leftarrow \mathsf{ProductToTheta}([T''_1, T''_2], \mathbf{N})\) ; &emsp; // Total cost: \(40\mathbf{M} + 24\mathbf{a}\) \
5: \(x_1, y_1, z_1, w_1 \leftarrow P_1\); \
6: \(x_2, y_2, z_2, w_2 \leftarrow P_2\); \
7: \((X_1, Y_1, Z_1, W_1) \leftarrow \mathcal{H} \circ \mathcal{S}(x_1, y_1, z_1, w_1)\); \
8: \((X_2, Y_2, Z_2, W_2) \leftarrow \mathcal{H} \circ \mathcal{S}(x_2, y_2, z_2, w_2)\); \
9: **if** \(W_1 \ne 0\) ***or*** \(W_2 \ne 0\) **then** \
10: &emsp; **raise** Exception: “GluingCodomain failed: last coordinate is non-zero”; \
11: **end** \
12: **if** \(X_1 = 0\) ***or*** \(X_2 = 0\) ***or*** \(Y_1 = 0\) ***or*** \(Z_2 = 0\) **then** \
13: &emsp; **raise** Exception: “GluingCodomain failed: projective factors are zero”; \
14: **end** \
15: \(\alpha \leftarrow X_1 \cdot X_2\); \
16: \(\beta \leftarrow Y_1 \cdot X_2\); \
17: \(\gamma \leftarrow X_1 \cdot Z_2\); \
18: \(\alpha^{-1} \leftarrow Y_1 \cdot Z_2\); \
19: \(\beta^{-1} \leftarrow \gamma\); \
20: \(\gamma^{-1} \leftarrow \beta\); \
21: \(x \leftarrow X_1 \cdot \alpha^{-1}\); \
22: \(y \leftarrow Z_1 \cdot \gamma^{-1}\); \
23: \(J \leftarrow (x : x : y : y)\); \
24: **if** \((Y_1 \cdot \beta^{-1} \ne x)\) ***or*** \((X_2 \cdot \alpha^{-1} \ne Y_2 \cdot \beta^{-1})\) **then** \
&emsp; // Check only done in verification \
25: &emsp; **raise** Exception: “GluingCodomain failed: \([2]T''_1, [2]T''_2\) not isotropic”; \
26: **end** \
27: \((a_2, b_2, c_2, d_2) \leftarrow \mathcal{H}(\alpha, \beta, \gamma, 0)\); \
28: \(O_A \leftarrow (a_2 : b_2 : c_2 : d_2)\); \
29: **return** \((\alpha : \beta : \gamma : 0), (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0), O_A, J, \mathbf{N}\) ; &emsp; // Total cost (without checks): \(12\mathbf{S} + 159\mathbf{M} + 11\mathbf{I} + 105\mathbf{a}\)

### 7.3 Splitting Change of Coordinates

We now describe how to compute a splitting \((2, 2)\)-isogeny \(\Phi : A \to E_1 \times E_2\), where \(E_1, E_2\) are elliptic curves and \(A\) is a principally polarized abelian surface (PPAS). Such an isogeny is computed in two steps:

(1) Compute a “generic” \((2, 2)\)-isogeny using GenericCodomainWith8Torsion, GenericCodomainWith4Torsion, or GenericCodomain to obtain an isogeny \(\Phi : A \to B\) where \(B \cong E_1 \times E_2\).

<!-- PDF page 51 -->

**Algorithm 40** \(\mathsf{GluingEval}(P, T_1'', J, \mathbf{N})\)

**Input:** The point \(P \in E_1 \times E_2\) and \(T_1''\) an 8-torsion point such that \([4]T_1'' \in \ker(\Phi)\), both in Jacobian coordinates; the point \(J = (x : x : y : y)\), the dual of \(\Phi(T_1'')\) on \(A\); and the change-of-basis matrix \(\mathbf{N}\) computed during GluingCodomain.

**Output:** Theta coordinates of \(\Phi(P)\).

1: \(P_1, P_2 \leftarrow P\); \
2: \(T_1, T_2 \leftarrow T_1''\); \
3: \(x, y \leftarrow J\); \
4: \(u_1, v_1, z_1 \leftarrow \mathsf{ADDComponents}(P_1, T_1, E_1)\) ; // Cost: \(11\mathbf{M} + 5\mathbf{S} + 7\mathbf{a}\) \
5: \(u_2, v_2, z_2 \leftarrow \mathsf{ADDComponents}(P_2, T_2, E_2)\) ; // Cost: \(11\mathbf{M} + 5\mathbf{S} + 7\mathbf{a}\) \
6: \(U \leftarrow (u_1 \cdot u_2 + v_1 \cdot v_2,\ u_1 \cdot w_1,\ w_1 \cdot u_2,\ w_1 \cdot w_2)\); \
7: \(V \leftarrow (v_1 \cdot u_2 + u_1 \cdot v_2,\ v_1 \cdot w_1,\ w_1 \cdot v_2,\ 0)\); \
8: \(U \leftarrow \mathbf{N} \cdot U\); \
9: \(V \leftarrow \mathbf{N} \cdot V\); \
10: \(U \leftarrow \mathcal{S}(U)\); \
11: \(V \leftarrow \mathcal{S}(V)\); \
12: \((X_\pm, Y_\pm, Z_\pm, W_\pm) \leftarrow \mathcal{H}(U - V)\); \
13: \((X_{\Phi(P)}, Y_{\Phi(P)}, Z_{\Phi(P)}, W_{\Phi(P)}) \leftarrow X_\pm \cdot y,\ Y_\pm \cdot y,\ Z_\pm \cdot x,\ W_\pm \cdot x\); \
14: \((x_{\Phi(P)}, y_{\Phi(P)}, z_{\Phi(P)}, w_{\Phi(P)}) \leftarrow \mathcal{H}(X_{\Phi(P)}, Y_{\Phi(P)}, Z_{\Phi(P)}, W_{\Phi(P)})\); \
15: **return** \((x_{\Phi(P)} : y_{\Phi(P)} : z_{\Phi(P)} : w_{\Phi(P)})\) ; // Total cost: \(62\mathbf{M} + 18\mathbf{S} + 50\mathbf{a}\)

**Algorithm 41** \(\mathsf{GluingEvalSpecial}(P, I, \mathbf{N})\)

**Input:** The point \(P \in E_1 \times E_2\) of the form \((P_1, 0)\) or \((0, P_2)\), the “inverse” of the dual isogenous theta null point \(I \coloneqq (\alpha^{-1} : \beta^{-1} : \gamma^{-1} : 0)\) on \(A\), and the change-of-basis matrix \(\mathbf{N}\) computed during GluingCodomain.

**Output:** Theta coordinates of \(\Phi(P)\).

1: \(P \leftarrow \mathsf{ProductToTheta}(P, \mathbf{N})\) ; // Cost: \(20\mathbf{M} + 12\mathbf{a}\) \
2: \(x_P, y_P, z_P, w_P \leftarrow P\); \
3: \(\alpha^{-1}, \beta^{-1}, \gamma^{-1}, \_ \leftarrow I\); \
4: \((X_P, Y_P, Z_P, 0) \leftarrow \mathcal{H} \circ \mathcal{S}(x_P, y_P, z_P, w_P)\); \
5: \((X_{\Phi(P)}, Y_{\Phi(P)}, Z_{\Phi(P)}) \leftarrow (X_P \cdot \alpha^{-1},\ Y_P \cdot \beta^{-1},\ Z_P \cdot \gamma^{-1})\); \
6: \((x_{\Phi(P)}, y_{\Phi(P)}, z_{\Phi(P)}, w_{\Phi(P)}) \leftarrow \mathcal{H}(X_{\Phi(P)}, Y_{\Phi(P)}, Z_{\Phi(P)}, 0)\); \
7: **return** \((x_{\Phi(P)} : y_{\Phi(P)} : z_{\Phi(P)} : w_{\Phi(P)})\) ; // Total cost: \(4\mathbf{S} + 23\mathbf{M}\)

<!-- PDF page 52 -->

(2) Compute the isomorphism whose action on the theta null point \(O_B\) recovers the product theta structure of \(E_1 \times E_2\).

Alg. 43 (called SplittingIsomorphism) performs the latter step. It invokes a sub-algorithm GetIndexSplitting (see Alg. 44) to determine an index \((i, j)\) such that \(U_{i,j}(0) = 0\), where \(U_{i,j}\) are the level-4 theta coordinates. To evaluate \(U_{i,j}\), we refer the reader to [DMPR25].

After computing a splitting \((2, 2)\)-isogeny \(\Phi : A \to B\) with \(B \cong E_1 \times E_2\), we wish to recover the Montgomery coefficients of \(E_1\) and \(E_2\) from the theta null point \(O_B\) of \(B\). This procedure is detailed in ThetaToProduct (see Alg. 45). Additionally, points must be converted from theta product coordinates back to Montgomery coordinates; this is handled by ThetaProductPointToMontgomery (see Alg. 42).

Finally, note that the Montgomery coordinates obtained after the entire \((2, 2)\)-isogeny chain may still leak information about the underlying one-dimensional isogenies. To prevent any potential leakage during signing, the matrix output by SplittingIsomorphism (see Alg. 43) is randomized using the following strategy.

For every Montgomery curve \(E\), there exist exactly six isomorphic Montgomery curves. Given a theta-null point associated with \(E\), the theta-null points of the five other isomorphic curves can be obtained via a suitable change of variables. For efficiency, we apply this change of variables to both codomain curves resulting from SplittingIsomorphism. Concretely, this operation reduces to left-multiplying the matrix returned by SplittingIsomorphism by one of six precomputed change-of-basis matrices. This procedure is summarized in RandomizedProduct (see Alg. 46).

**Algorithm 42** \(\mathsf{ThetaProductPointToMontgomery}(P, O_A)\)

**Input:** A theta point \(P := (x : y : z : t)\) and the theta null point \(O_A := (a : b : c : d)\) of PPAS \(A\) with theta product structure.

**Output:** The Montgomery coordinates \((X(P_1) : Z(P_1))\) and \((X(P_2) : Z(P_2))\) of \(P = (P_1, P_2) \in E_1 \times E_2\).

1: \((a, b, c, d) \leftarrow O_A\); \
2: \((x, y, z, w) \leftarrow P\); \
3: \(X_1 \leftarrow a \cdot z + c \cdot x\); \
4: \(Z_1 \leftarrow a \cdot z - c \cdot x\); \
5: \(X_2 \leftarrow a \cdot y + b \cdot x\); \
6: \(Z_2 \leftarrow a \cdot y - b \cdot x\); \
7: **return** \((X_1 : Z_1), (X_2 : Z_2)\);

### 7.4 Computing a (2, 2)-isogeny chain between products of elliptic curves

Alg. 47 (called 2X2IsogenyChain) outlines the procedure for evaluating a \((2, 2)\)-isogeny chain \(\Phi : E_1 \times E_2 \to E_3 \times E_4\) between products of elliptic curves. Given two input points \(P, Q \in E_1 \times E_2\) of order \(2^e\), the algorithm employs a balanced strategy to efficiently compute the isogeny while simultaneously evaluating the image \(\Phi(P')\) of some point \(P' \in E_1 \times E_2\). This routing strategy is specifically tailored to mitigate the significant computational overhead associated with the initial gluing step.

<!-- PDF page 53 -->

**Algorithm 43** \(\mathsf{SplittingIsomorphism}(O_A)\)

**Input:** Theta null point \(O_A\) of \(A \cong E_1 \times E_2\).

**Output:** Isomorphism given by matrix \(\mathbf{M}\), whose action on \(O_A\) recovers the theta null point associated with the product theta structure.

1: \((i, j) \leftarrow \mathsf{GetIndexSplitting}(O_A)\); \
2: **if** \((i, j) = (0,0)\) **then** \
3: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & \sqrt{-1} & 1 & \sqrt{-1} \\ 1 & -\sqrt{-1} & -1 & \sqrt{-1} \\ 1 & \sqrt{-1} & -1 & -\sqrt{-1} \\ -1 & \sqrt{-1} & -1 & \sqrt{-1} \end{pmatrix}\); \
4: **else if** \((i, j) = (1,0)\) **then** \
5: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 1 & 1 & 1 \\ 1 & -1 & -1 & 1 \\ 1 & 1 & -1 & -1 \\ -1 & 1 & -1 & 1 \end{pmatrix}\); \
6: **else if** \((i, j) = (2,0)\) **then** \
7: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 1 & 1 & 1 \\ 1 & -1 & 1 & -1 \\ 1 & -1 & -1 & 1 \\ -1 & -1 & 1 & 1 \end{pmatrix}\); \
8: **else if** \((i, j) = (3,0)\) **then** \
9: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 1 & 1 & 1 \\ 1 & -1 & 1 & -1 \\ 1 & 1 & -1 & -1 \\ -1 & 1 & 1 & -1 \end{pmatrix}\); \
10: **else if** \((i, j) = (0,1)\) **then** \
11: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 0 & 0 & 0 \\ 0 & 0 & 0 & 1 \\ 0 & 0 & 1 & 0 \\ 0 & -1 & 0 & 0 \end{pmatrix}\); \
12: **else if** \((i, j) = (2,1)\) **then** \
13: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 1 & 1 & 1 \\ 1 & -1 & 1 & -1 \\ 1 & -1 & -1 & 1 \\ 1 & 1 & -1 & -1 \end{pmatrix}\); \
14: **else if** \((i, j) = (0,2)\) **then** \
15: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 0 & 0 & 0 \\ 0 & 1 & 0 & 0 \\ 0 & 0 & 0 & 1 \\ 0 & 0 & -1 & 0 \end{pmatrix}\); \
16: **else if** \((i, j) = (1,2)\) **then** \
17: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 0 & 0 & 0 \\ 0 & 1 & 0 & 0 \\ 0 & 0 & 0 & 1 \\ 0 & 0 & 1 & 0 \end{pmatrix}\); \
18: **else if** \((i, j) = (0,3)\) **then** \
19: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 0 & 0 & 0 \\ 0 & 1 & 0 & 0 \\ 0 & 0 & 1 & 0 \\ 0 & 0 & 0 & -1 \end{pmatrix}\); \
20: **else if** \((i, j) = (3,3)\) **then** \
21: &emsp;\(\mathbf{M} \leftarrow \begin{pmatrix} 1 & 0 & 0 & 0 \\ 0 & 1 & 0 & 0 \\ 0 & 0 & 1 & 0 \\ 0 & 0 & 0 & 1 \end{pmatrix}\); \
22: \(\mathbf{M} \leftarrow \mathsf{RandomizedProduct}(\mathbf{M})\) ; // Only performed during signing \
23: **return** \(\mathbf{M}\)

<!-- PDF page 54 -->

**Algorithm 44** \(\mathsf{GetIndexSplitting}(O_A)\)

**Input:** Theta null point \(O_A\) of a theta structure \(A \cong E_1 \times E_2\).

**Output:** Index \((i, j)\) such that \(U_{i,j}(0) = 0\).

1: \(\mathrm{inds} \leftarrow \{(0, 0), (0, 1), (0, 2), (0, 3), (1, 0), (1, 2), (2, 0), (2, 1), (3, 0), (3, 3)\}\); \
2: \(\mathrm{count} \leftarrow 0\); \
3: \(\mathrm{got\_index} \leftarrow \mathrm{false}\); \
4: **for** \(k \leftarrow 1\) **to** \(\#\mathit{inds}\) **do** \
5: &emsp;\((i, j) \leftarrow \mathrm{inds}[k]\); \
6: &emsp;\(U \leftarrow \sum_{t=0}^{3} \chi(i, t) \cdot 0_A[t] \cdot 0_A[j \oplus t]\) ; // Here, \(\oplus\) denotes bitwise XOR \
7: &emsp;**if** \(U = 0\) **then** \
8: &emsp;&emsp;\(\mathrm{count} \leftarrow \mathrm{count} + 1\); \
9: &emsp;&emsp;\((\mathrm{idx}_i, \mathrm{idx}_j) \leftarrow (i, j)\); \
10: &emsp;&emsp;\(\mathrm{got\_index} \leftarrow \mathrm{true}\); \
11: **if** \(\mathit{count} \neq 1\) ***or*** \(\mathit{not}\) \(\mathit{got\_index}\) **then** \
12: &emsp;**Error:** “GetIndexSplitting failed: zero or multiple zero indices found”; \
13: &emsp;**return** \(\bot\); \
14: **return** \(i, j\)

**Algorithm 45** \(\mathsf{ThetaToProduct}(O_A)\)

**Input:** The theta null point \(O_A := (a : b : c : d)\) of PPAS \(A\) with theta product structure.

**Output:** The Montgomery coefficients of \(E_1, E_2\), namely \((A_1 : C_1)\) and \((A_2 : C_2)\), respectively, such that \(A \cong E_1 \times E_2\).

1: \((a, b, c, d) \leftarrow 0_A\); \
2: \(t_1 \leftarrow ad\); \
3: \(t_2 \leftarrow bc\); \
4: **if** \(t_1 \neq t_2\) **then** \
5: &emsp;**Raise** ”ThetaToProduct failed: \(O_A\) does not come from a product theta structure” \
6: \(x \leftarrow a^4\); \
7: \(y \leftarrow b^4\); \
8: \(A_2 \leftarrow x + y\); \
9: \(C_2 \leftarrow x - y\); \
10: \(A_2 \leftarrow -2A_2\); \
11: \(z \leftarrow c^4\); \
12: \(A_1 \leftarrow x + z\); \
13: \(C_1 \leftarrow x - z\); \
14: \(A_1 \leftarrow -2A_1\); \
15: **if** \(C_1 = 0\) *or* \(C_2 = 0\) **then** \
16: &emsp;**Raise** ”ThetaToProduct failed” \
17: **return** \((A_1 : C_1), (A_2 : C_2)\)

**Algorithm 46** \(\mathsf{RandomizedProduct}(\mathrm{M})\)

**Input:** The splitting matrix M

**Output:** The randomized matrix N

1: \(\mathcal{M} \leftarrow \left\{ \begin{pmatrix} 1 & 0 & 0 & 0 \\ 0 & 1 & 0 & 0 \\ 0 & 0 & 1 & 0 \\ 0 & 0 & 0 & 1 \end{pmatrix}, \begin{pmatrix} 0 & 0 & 0 & 1 \\ 0 & 0 & 1 & 0 \\ 0 & 1 & 0 & 0 \\ 1 & 0 & 0 & 0 \end{pmatrix}, \begin{pmatrix} 1 & 1 & 1 & 1 \\ 1 & -1 & 1 & -1 \\ 1 & 1 & -1 & -1 \\ 1 & -1 & -1 & 1 \end{pmatrix}, \begin{pmatrix} 1 & -1 & -1 & 1 \\ -1 & -1 & 1 & 1 \\ -1 & 1 & -1 & 1 \\ 1 & 1 & 1 & 1 \end{pmatrix}, \begin{pmatrix} -1 & \sqrt{-1} & \sqrt{-1} & 1 \\ \sqrt{-1} & -1 & 1 & \sqrt{-1} \\ \sqrt{-1} & 1 & -1 & \sqrt{-1} \\ 1 & \sqrt{-1} & \sqrt{-1} & -1 \end{pmatrix}, \begin{pmatrix} 1 & \sqrt{-1} & \sqrt{-1} & -1 \\ \sqrt{-1} & 1 & -1 & \sqrt{-1} \\ \sqrt{-1} & -1 & 1 & \sqrt{-1} \\ -1 & \sqrt{-1} & \sqrt{-1} & 1 \end{pmatrix} \right\}\); \
2: Sample a random \(\mathbf{N}\) in \(\mathcal{M}\); \
3: \(\mathbf{N} \leftarrow \mathbf{N} \cdot \mathbf{M}\); \
4: **return** \(\mathbf{N}\);

<!-- PDF page 55 -->

**Algorithm 47** \(\mathsf{2X2IsogenyChain}(P, Q, e, \mathtt{pts})\)

**Input:** Points \(P, Q \in E_1 \times E_2\) of order \(2^e\), a positive integer \(e\), and an array \(\mathtt{pts}\) containing points on \(E_1 \times E_2\).

**Output:** The codomain \(E_3 \times E_4\) of the \((2, 2)\)-isogeny chain \(\Phi = \Phi_e \circ \cdots \circ \Phi_1\) such that \(\ker(\Phi) = \langle P, Q \rangle\) with \(\deg(\Phi_k) = 2\) for all \(k = 1, \ldots, e\), and the evaluated points \([\Phi(P) \mid P \in \mathtt{pts}]\).

1: Initialize a list \(\mathtt{strat\_pts} \leftarrow [\,(P, Q)\,]\); \
2: Initialize a list \(\mathtt{orders} \leftarrow [\,e - 2\,]\); \
3: \(k \leftarrow 0\); \
4: **while** \(\mathit{orders}[k] \neq 1\) **do** \
5: &emsp;\(k \leftarrow k + 1\); \
6: &emsp;**if** \(\mathit{orders}[k - 1] \geq 16\) **then** \
7: &emsp;&emsp;\(n \leftarrow \lfloor \mathtt{orders}[k - 1]/2 \rfloor\); \
8: &emsp;**else** \
9: &emsp;&emsp;\(n \leftarrow \mathtt{orders}[k - 1] - 1\); \
10: &emsp;\((R, S) \leftarrow \mathtt{strat\_pts}[k - 1]\); \
11: &emsp;**for** \(i \leftarrow 0\) **to** \(n - 1\) **do** \
12: &emsp;&emsp;\(R \leftarrow \mathsf{DBL}(R, A_1)\); \
13: &emsp;&emsp;\(S \leftarrow \mathsf{DBL}(S, A_2)\); \
14: &emsp;\(\mathtt{strat\_pts}[k] \leftarrow (R, S)\); \
15: &emsp;\(\mathtt{orders}[k] \leftarrow \mathtt{orders}[k - 1] - n\); \
16: \(\_, I, O_A, J, N \leftarrow \mathsf{GluingCodomain}(\mathtt{strat\_pts}[k])\) ; // Computing \(\Phi_1 : E_1 \times E_2 \to A_1\) \
17: \(\mathtt{pts} \leftarrow [\,\mathsf{GluingEvalSpecial}(P, I, N) \mid P \in \mathtt{pts}\,]\); \
18: **for** \(i \leftarrow 0\) **to** \(k - 1\) **do** \
19: &emsp;\(\mathtt{strat\_pts}[i] \leftarrow \mathsf{GluingEval}(\mathtt{strat\_pts}[i], I, J, N)\); \
20: &emsp;\(\mathtt{orders}[i] \leftarrow \mathtt{orders}[i] - 1\); \
21: \(k \leftarrow k - 1\); \
22: \(\mathtt{consts} \leftarrow \mathsf{ThetaPrecomp}(O_A)\); \
23: \(j \leftarrow 0\); \
24: **while** \(k \geq 0\) \(\mathit{and}\) \(\mathit{orders}[k] \neq 0\) **do** \
25: &emsp;\(j \leftarrow j + 1\); \
26: &emsp;**while** \(\mathit{orders}[k] \neq 1\) **do** \
27: &emsp;&emsp;\(k \leftarrow k + 1\); \
28: &emsp;&emsp;\(n \leftarrow \lfloor \mathtt{orders}[k - 1]/2 \rfloor\); \
29: &emsp;&emsp;**for** \(i \leftarrow 0\) **to** \(n - 1\) **do** \
30: &emsp;&emsp;&emsp;\(\mathtt{strat\_pts}[k] \leftarrow \mathsf{ThetaDBL}(\mathtt{strat\_pts}[k - 1], \mathtt{consts})\); \
31: &emsp;&emsp;\(\mathtt{orders}[k] \leftarrow \mathtt{orders}[k - 1] - n\); \
32: &emsp;\(O_A', I, O_A \leftarrow \mathsf{GenericCodomainWith8Torsion}(\mathtt{strat\_pts}[k])\) ; // Computing \(\Phi_k : A_{k-1} \to A_k\) \
33: &emsp;\(\mathtt{pts} \leftarrow [\,\mathsf{GenericEval}(P, I) \mid P \in \mathtt{pts}\,]\); \
34: &emsp;\(\mathtt{consts} \leftarrow \mathsf{ThetaPrecomp}(O_A)\); \
35: &emsp;**for** \(i \leftarrow 0\) **to** \(k - 1\) **do** \
36: &emsp;&emsp;\(\mathtt{strat\_pts}[i] \leftarrow \mathsf{GenericEval}(\mathtt{strat\_pts}[i], I)\); \
37: &emsp;&emsp;\(\mathtt{orders}[i] \leftarrow \mathtt{orders}[i] - 1\); \
38: &emsp;\(k \leftarrow k - 1\); \
39: **if** \(e \geq 3\) **then** \
40: &emsp;\(\mathtt{strat\_pts}[0] \leftarrow \mathsf{GenericEval}(\mathtt{strat\_pts}[0], I)\); \
41: &emsp;\(\_, I, O_A \leftarrow \mathsf{GenericCodomainWith4Torsion}(\mathtt{strat\_pts}[0], O_A)\) ; // Computing \(\Phi_{e-1} : A_{e-2} \to A_{e-1}\) \
42: &emsp;\(\mathtt{pts} \leftarrow [\,\mathsf{GenericEval}(P, I) \mid P \in \mathtt{pts}\,]\); \
43: \(\_, I, O_A \leftarrow \mathsf{GenericCodomain}(O_A)\) ; // Computing \(\Phi_e : A_{e-1} \to A_e\) \
44: \(\mathtt{pts} \leftarrow [\,\mathsf{GenericEval}(P, I) \mid P \in \mathtt{pts}\,]\); \
45: \(M \leftarrow \mathsf{SplittingIsomorphism}(O_A)\); \
46: \(O_A \leftarrow M \cdot O_A\); \
47: \(\mathtt{pts} \leftarrow [\,M \cdot P \mid P \in \mathtt{eval\_pts}\,]\); \
48: \((A_3 : C_3), (A_4 : C_4) \leftarrow \mathsf{ThetaToProduct}(O_A)\); \
49: \(\mathtt{pts} \leftarrow [\,\mathsf{ThetaProductPointToMontgomery}(P, O_A) \mid P \in \mathtt{pts}\,]\); \
50: Let \(E_3, E_4\) be the elliptic curves defined by Montgomery coefficients \((A_3 : C_3), (A_4 : C_4)\); \
51: **return** \(E_3 \times E_4, \mathtt{pts}\);

<!-- PDF page 56 -->

## 8 Performance Analysis

The submission package includes a reference implementation written in portable C language, which is actually based on the library provided in SQIsign Verison 2.0.1. It consists of the following important sub-modules

- signature: implementing the signature key-generation and signing protocols.
- verification: implementing the signature verification protocol.
- ec: module for the elliptic curve and isogeny computations.
- quaternion: module for quaternion computation. This module employs arbitrary precision arithmetic based on GMP, and floating-point arithmetic using DPE.
- precomp: module to pre-compute constants for the code package.
- gf: implementation of the finite field arithmetic over \(\mathbb{F}_p\) and \(\mathbb{F}_{p^2}\).
- hd: computations with \((2, 2)\)-isogenies in the theta model.
- mp: routines for arbitrary precision arithmetic of integers with no dependency of GMP.
- common: common dependencies and symmetric primitive implementations.

In detail, we retain the original code in the ec, quaternion, hd, mp, and common sub-modules. The signature and verification sub-modules are newly created. In the gf sub-module, we include prime field arithmetic generated using the fiat-crypto library [FIA25].

### 8.1 Key and signature sizes

In Table 1, we list the key and signature sizes of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) across different security levels.

**Table 1:** The key and signature sizes in bytes of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\).

| Parameter set | Public key | Secret key | Signature |
| --- | --- | --- | --- |
| Level-1 | 64 | 518 | 150 |
| Level-2 | 96 | 768 | 218 |
| Level-3 | 128 | 1024 | 293 |
| Level-4 | 262 | 2096 | 593 |

### 8.2 Computational cost

In this subsection, we compare the computational costs of SQIsign2DEast, SQIsign2DWest, \(\mathsf{SQIsign2D}^{2}\), SQIsign2Dpush and \(\mathsf{SQIsign2d\text{-}push}^{1/2}\). As shown in Table 2, \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) requires the fewest \((2, 2)\)-isogeny computations among the existing schemes during the signing process.

### 8.3 Reference implementation

For benchmarking, the reference implementation is built with two configurations: (1) usig the GMP system installation on Ubuntu 22.04 LTS and (2) using a custom built version with disabled assembly code. The CMake build options were:

```text
(1) -DSQISIGN_BUILD_TYPE=ref -DCMAKE_BUILD_TYPE=Release
(2) -DSQISIGN_BUILD_TYPE=ref -DCMAKE_BUILD_TYPE=Release
    -DGMP_LIBRARY:STRING=BUILD -DGMP_BUILD_CONFIG_ARGS:STRING="-disable-assembly"
```

<!-- PDF page 57 -->

**Table 2:** The number of isogeny computations cross different isogeny-based digital signature schemes. The parameters \(L\) for our scheme are given in **Sect** 5.2.

| Protocol |  | 2 | 3 | \((2, 2)\) | \(L\) |
| --- | --- | --- | --- | --- | --- |
| SQIsign-West[BDF<sup>+</sup>25] | Gen | - | - | \(2 \log p\) | - |
| SQIsign-West[BDF<sup>+</sup>25] | Sign | \(\log p\) | - | \(4 \log p\) | - |
| SQIsign-West[BDF<sup>+</sup>25] | Verf | \(\log p\) | - | \(\frac{1}{2} \log p\) | - |
| SQIsign2D-East[NOC<sup>+</sup>25] | Gen | - | - | \(\log p\) | - |
| SQIsign2D-East[NOC<sup>+</sup>25] | Sign | \(\frac{1}{2} \log p\) | 2 | \(3 \log p\) | - |
| SQIsign2D-East[NOC<sup>+</sup>25] | Verf | \(\frac{1}{2} \log p\) | 2 | \(\frac{1}{2} \log p\) | - |
| \(\mathsf{SQIsign2D}^{2}\)[XLZO26] | Gen | \(\frac{1}{4} \log p\) | \(\frac{1}{2} \log_3 p\) | \(\frac{1}{4} \log p\) | - |
| \(\mathsf{SQIsign2D}^{2}\)[XLZO26] | Sign | - | \(\frac{5}{2} \log_3 p\) | \(\log p\) | - |
| \(\mathsf{SQIsign2D}^{2}\)[XLZO26] | Verf | - | \(\frac{1}{2} \log_3 p\) | \(\frac{1}{2} \log p\) | - |
| SQIsign2DPush[NO25] | Gen | \(\frac{3}{2} \log p\) | \(\frac{3}{2} \log_3 p\) | - | - |
| SQIsign2DPush[NO25] | Sign | \(\log p\) | \(3 \log_3 p\) | \(\log p\) | - |
| SQIsign2DPush[NO25] | Verf | - | \(\frac{1}{2} \log_3 p\) | \(\frac{1}{2} \log p\) | - |
| \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) | Gen | \(\frac{3}{2} \log p\) | \(\frac{3}{2} \log_3 p\) | - | - |
| \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) | Sign | \(\log p\) | \(\frac{5}{2} \log_3 p\) | \(\frac{1}{2} \log p\) | 1 |
| \(\mathsf{SQIsign2d\text{-}push}^{1/2}\) | Verf | - | \(\frac{1}{2} \log_3 p\) | \(\frac{1}{2} \log p\) | - |

### 8.4 Performance evaluation

Table 3 shows the computational times of the implementation. The computational times are measured on a computer with an Intel(R) Core(TM) i7-1360P CPU@2.60Hz without Turbo Boost.

It should be noted that the norm of the response ideal constructed during the signing process must be coprime to 3. If this condition is not satisfied, resampling is required, which results in a comparatively higher signing time for Level-2.

**Table 3:** Computational times (ms) of \(\mathsf{SQIsign2d\text{-}push}^{1/2}\)

| Parameter set | `KeyGen` | `Sign` | `Verify` |
| --- | --- | --- | --- |
| Level-1 | 45.16 | 64.04 | 12.54 |
| Level-2 | 162.52 | 437.22 | 46.12 |
| Level-3 | 386.17 | 466.88 | 96.01 |
| Level-4 | 5097.91 | 5557.96 | 1110.14 |

<!-- PDF page 58 -->

## References

[AAA<sup>+</sup>25a] Marius A Aardal, Gora Adj, Arwa Alblooshi, Diego F Aranha, Isaac A Canales-Martínez, Jorge Chávez-Saab, Décio Luiz Gazzoni Filho, Krijn Reijnders, and Francisco Rodríguez-Henríquez. Optimized one-dimensional sqisign verification on intel and cortex-m4. *IACR Transactions on Cryptographic Hardware and Embedded Systems*, 2025(1):497–522, 2025.

[AAA<sup>+</sup>25b] Marius A. Aardal, Gora Adj, Diego F. Aranha, Andrea Basso, Isaac Andrés Canales Martínez, Jorge Chávez-Saab, Maria Corte-Real Santos, Pierrick Dartois, Luca De Feo, Max Duparc, Jonathan Komada Eriksen, Tako Boris Fouotsa, Décio Luiz Gazzoni Filho, Basil Hess, David Kohel, Antonin Leroux, Patrick Longa, Luciano Maino, Michael Meyer, Kohei Nakagawa, Hiroshi Onuki, Lorenz Panny, Sikhar Patranabis, Christophe Petit, Giacomo Pope, Krijn Reijnders, Damien Robert, Francisco Rodríguez-Henríquez, Sina Schaeffler, and Benjamin Wesolowski. SQIsign. Technical report, National Institute of Standards and Technology, 2025.

[BDF<sup>+</sup>25] Andrea Basso, Pierrick Dartois, Luca De Feo, Antonin Leroux, Luciano Maino, Giacomo Pope, Damien Robert, and Benjamin Wesolowski. SQIsign2D–West: The Fast, the Small, and the Safer. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024*, pages 339–370, Singapore, 2025. Springer Nature Singapore.

[BFLS20] Daniel Bernstein, Luca De Feo, Antonin Leroux, and Benjamin Smith. Faster computation of isogenies of large prime degree. *Open Book Series*, 4(1):39–55, 2020.

[Can87] David Geoffrey Cantor. Computing in the jacobian of a hyperelliptic curve. *Mathematics of Computation*, 48:95–101, 1987.

[CCH<sup>+</sup>19] Matthew Campagna, Craig Costello, Basil Hess, Amir Jalali, Brian Koziel, Brian LaMacchia, Patrick Longa, Michael Naehrig, Joost Renes, David Urbanik, et al. Supersingular isogeny key encapsulation, 2019.

[Coh93] Henri Cohen. *A course in computational algebraic number theory*, volume 138 of *Graduate Texts in Mathematics*. Springer-Verlag, Berlin, 1993.

[CS18] Craig Costello and Benjamin Smith. Montgomery curves and their arithmetic: The case of large characteristic fields. *Journal of Cryptographic Engineering*, 8(3):227–240, 2018.

[Deu41] Max Deuring. Die Typen der Multiplikatorenringe elliptischer Funktionenkörper. *Abh. Math. Sem. Hansischen Univ.*, 14:197–272, 1941.

[DF25] Max Duparc and Tako Boris Fouotsa. Sqiprime: A dimension 2 variant of sqisignhd with non-smooth challenge isogenies. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024*, pages 396–429, Singapore, 2025. Springer Nature Singapore.

[DFKL<sup>+</sup>20] Luca De Feo, David Kohel, Antonin Leroux, Christophe Petit, and Benjamin Wesolowski. Sqisign: Compact post-quantum signatures from quaternions and isogenies. In Shiho Moriai and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2020*, pages 64–93, Cham, 2020. Springer International Publishing.

[DLRW24] Pierrick Dartois, Antonin Leroux, Damien Robert, and Benjamin Wesolowski. Sqisignhd: new dimensions in cryptography. In *Annual International Conference on the Theory and Applications of Cryptographic Techniques*, pages 3–32. Springer, 2024.

[DMPR25] Pierrick Dartois, Luciano Maino, Giacomo Pope, and Damien Robert. An algorithmic approach to (2, 2)-isogenies in the theta model and applications to isogeny-based cryptography. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024*, pages 304–338, Singapore, 2025. Springer Nature Singapore.

[EHL<sup>+</sup>18a] Kirsten Eisenträger, Sean Hallgren, Kristin Lauter, Travis Morrison, and Christophe Petit. Supersingular isogeny graphs and endomorphism rings: reductions and solutions. In *Advances in cryptology—EUROCRYPT 2018. Part III*, volume 10822 of *Lecture Notes in Comput. Sci.*, pages 329–368. Springer, Cham, 2018.

[EHL<sup>+</sup>18b] Kirsten Eisenträger, Sean Hallgren, Kristin Lauter, Travis Morrison, and Christophe Petit. Supersingular isogeny graphs and endomorphism rings: Reductions and solutions. In Jesper Buus Nielsen and Vincent Rijmen, editors, *Advances in Cryptology – EUROCRYPT 2018*, pages 329–368, Cham, 2018. Springer International Publishing.

[FIA25] Fiat-crypto: Synthesizing correct-by-construction code for cryptographic primitives, 2025.

[Kan97] Ernst Kani. The number of curves of genus two with elliptic differentials. *Journal fürdie reine und angewandte Mathematik*, 485:93–122, 1997.

[Koh96] David Russell Kohel. *Endomorphism rings of elliptic curves over finite fields*. ProQuest LLC, Ann Arbor, MI, 1996. Thesis (Ph.D.)–University of California, Berkeley.

[Lyu09] Vadim Lyubashevsky. Fiat-shamir with aborts: Applications to lattice and factoring-based signatures. In Mitsuru Matsui, editor, *Advances in Cryptology – ASIACRYPT 2009*, pages 598–616, Berlin, Heidelberg, 2009. Springer Berlin Heidelberg.

[Mil86] J. S. Milne. *Jacobian Varieties*, pages 167–212. Springer New York, New York, NY, 1986.

[NO25] Kohei Nakagawa and Hiroshi Onuki. SQIsign2DPush: Faster signature scheme using 2-dimensional isogenies. Cryptology ePrint Archive, Paper 2025/897, 2025.

<!-- PDF page 59 -->

[NOC<sup>+</sup>25] Kohei Nakagawa, Hiroshi Onuki, Wouter Castryck, Mingjie Chen, Riccardo Invernizzi, Gioella Lorenzon, and Frederik Vercauteren. Sqisign2d-east: A new signature scheme using 2-dimensional isogenies. In Kai-Min Chung and Yu Sasaki, editors, *Advances in Cryptology – ASIACRYPT 2024*, pages 272–303, Singapore, 2025. Springer Nature Singapore.

[NS09] Phong Q. Nguyen and Damien Stehlé. An lll algorithm with quadratic complexity. *SIAM Journal on Computing*, 39(3):874–903, 2009.

[OU73] Frans Oort and Kenji Ueno. Principally polarized abelian variaties dimension two or three are jacobian varieties. (38), 1973.

[PW24] Aurel Page and Benjamin Wesolowski. The supersingular endomorphism ring and one endomorphism problems are equivalent. In Marc Joye and Gregor Leander, editors, *Advances in Cryptology – EUROCRYPT 2024*, pages 388–417, Cham, 2024. Springer Nature Switzerland.

[Tat62] John Tate. Duality theorems in galois cohomology over number fields. In *Proc. Internat. Congr. Mathematicians (Stockholm, 1962)*, pages 288–295, 1962.

[Vél71] Jacques Vélu. Isogénies entre courbes elliptiques. *Comptes-Rendus de l’Académie des Sciences*, 273:238–241, 1971.

[Voi21] John Voight. *Quaternion algebras*, volume 288 of *Graduate Texts in Mathematics*. Springer, Cham, 2021.

[Wat69] William C. Waterhouse. Abelian varieties over finite fields. *Annales scientifiques de l’École Normale Supérieure*, 2(4):521–560, 1969.

[Wei40] André Weil. Sur les fonctions algébriquesa corps de constantes fini. *CR Acad. Sci. Paris*, 210(592-594):149, 1940.

[Wes22] Benjamin Wesolowski. The supersingular isogeny path and endomorphism ring problems are equivalent. In *2021 IEEE 62nd Annual Symposium on Foundations of Computer Science (FOCS)*, pages 1100–1111, 2022.

[XLZO26] Zheng Xu, Kaizhan Lin, Chang-An Zhao, and Yi Ouyang. Sqisign2d<sup>2</sup>: New sqisign2d variant by leveraging power smooth isogenies in dimension one. In Goichiro Hanaoka and Bo-Yin Yang, editors, *Advances in Cryptology – ASIACRYPT 2025*, pages 341–371, Singapore, 2026. Springer Nature Singapore.
