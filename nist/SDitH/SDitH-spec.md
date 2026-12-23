<!-- PDF page 1 -->

# The Syndrome Decoding in the Head (SD-in-the-Head) Signature Scheme

**Algorithm Specifications and Supporting Documentation – Version 3.0**

Carlos Aguilar Melchor &emsp; Slim Bettaieb &emsp; Loïc Bidoux \
Thibauld Feneuil &emsp; Philippe Gaborit &emsp; Nicolas Gama \
Shay Gueron &emsp; James Howe &emsp; Andreas Hülsing &emsp; David Joseph \
Antoine Joux &emsp; Mukul Kulkarni &emsp; Edoardo Persichetti \
Tovohery H. Randrianarisoa &emsp; Matthieu Rivain &emsp; Dongze Yue

August 31, 2026

CISPA \
CryptoExperts \
Eindhoven University of Technology \
Florida Atlantic University \
Meta \
SandboxAQ \
Sapienza University \
Technology Innovation Institute \
University of Haifa \
University of Limoges

<!-- PDF page 2 -->

## Contents

**1 Introduction** **2**

**2 High-level description** **3** \
&emsp;2.1 VOLEitH in the PIOP formalism 3 \
&emsp;2.2 Overview of SD-in-the-Head 7

**3 Detailed algorithmic description** **11** \
&emsp;3.1 Main algorithms 11 \
&emsp;&emsp;3.1.1 Key generation 11 \
&emsp;&emsp;3.1.2 Signing 12 \
&emsp;&emsp;3.1.3 Verification 13 \
&emsp;3.2 Subroutines 15 \
&emsp;&emsp;3.2.1 Symmetric cryptography primitives 15 \
&emsp;&emsp;3.2.2 Pseudo-randomness generation 17 \
&emsp;&emsp;3.2.3 Hashing and commitments 21 \
&emsp;&emsp;3.2.4 All-but-one vector commitments 22 \
&emsp;&emsp;3.2.5 Batch line commitment 25 \
&emsp;&emsp;3.2.6 PIOP protocol 31

**4 Parameters and performances** **38** \
&emsp;4.1 Selection of parameters 38 \
&emsp;4.2 Keys and signature sizes 39 \
&emsp;4.3 Selected parameters 40 \
&emsp;4.4 Benchmarks 40

**5 Security** **42** \
&emsp;5.1 SD to RSD security reduction 42 \
&emsp;5.2 Attacks against the SD problem 43 \
&emsp;5.3 Unforgeability 44

**6 Variants** **45** \
&emsp;6.1 The \(\mathbb{F}_{256}\) variant 45 \
&emsp;6.2 The TCitH variant 46 \
&emsp;6.3 The simple variant 47

**7 Advantages and limitations** **49** \
&emsp;7.1 Advantages of SD-in-the-Head 49 \
&emsp;7.2 Limitations of SD-in-the-Head 49

<!-- PDF page 3 -->

## Changelog

### 2026-08-31: Version 2.0 \(\rightarrow\) Version 3.0

We have fixed the inconsistencies between the specification and the reference implementations identified by [HHH<sup>+</sup>26]. We have also addressed the lack of salt in the leaf-seed expansion identified by [Del26]. In addition, we have shortened the secret key by removing the unused underlying seed and reduced the signature size by removing the redundant coefficient \(\alpha_1\).

We have updated the proof-system parameters to achieve better trade-offs between running time and signature size. The syndrome-decoding parameters remain unchanged.

We have added instances based on AES-based grinding, in addition to the existing instances based on hash-based grinding. We also introduce a new variant in the corresponding section, designed to favor simplicity and constant signing time at the cost of larger signatures.

*We became aware of the preprint [GZL<sup>+</sup>26], which claims to improve SDitH signature sizes by optimizing the modeling of the syndrome decoding problem. Since the preprint was released only ten days before the Round-3 submission deadline, the team did not have sufficient time to evaluate these results and assess their implications. We plan to investigate this work in greater detail in the coming months.*

### 2025-02-05: Version 1.1 \(\rightarrow\) Version 2.0

We have updated the SDitH signature scheme to align it with the current literature. The first version of the scheme utilized the MPCitH framework using linear multiparty computation, optimized through hypercube [AGH<sup>+</sup>23] and threshold approaches [FR23b]. In the second version, we have adopted the VOLEitH framework [BBD<sup>+</sup>23], which allows us to reduce the signature size by more than half.

Additionally, we have modified the syndrome decoding field. Previously, we focused on \(\mathbb{F}_{256}\) and \(\mathbb{F}_{251}\); now, we are using the binary field \(\mathbb{F}_2\), which offers a more conservative security assumption.

Finally, we have redesigned the seed trees to incorporate AES-128 and Rijndael-256-256 as symmetric primitives, moving away from Keccak-based hashes to enhance the speed of the scheme.

<!-- PDF page 4 -->

## 1 Introduction

This specification presents the Syndrome-Decoding-in-the-Head (SD-in-the-Head) digital signature scheme. The scheme is based on the hardness of the syndrome decoding (SD) problem for random linear codes on a finite field. It consists in a zero-knowledge proof of knowledge of a low-weight vector \(x\) solution of a syndrome decoding instance \(y = Hx\), which is made non-interactive using the Fiat-Shamir transform. This zero-knowledge proof relies on the principle of “multiparty computation in the head” (MPCitH) originally introduced in [IKO<sup>+</sup>07] and notably used by the Picnic signature scheme [ZCD<sup>+</sup>20], candidate to the previous NIST call for post-quantum algorithms. The first version of SD-in-the-Head was based on the initial scheme published in [FJR22] with further improvements from [AGH<sup>+</sup>22; FR22]. The second version relies on a different proof system. This proof system is based on the VOLE-in-the-Head framework [BBD<sup>+</sup>23] and its efficient application to the SD problem [OTX24; BBG<sup>+</sup>24]. The third version retains the same proof system and overall design as the second version, with only minor patches and parameter updates providing new performance trade-offs.

For most applications of signatures, specially the ones that require certificates such as TLS, the “public key + signature size” is thus a critical metric. The SD-in-the-Head signature scheme presented in this specification achieves 3.7 KB for this metric in Category I, which is similar to ML-DSA and less than halved compared to SLH-DSA (7.8 KB).

### Organization of this specification

Section 2 gives a high-level description of the SD-in-the-Head-3 scheme. Section 3 provides a detailed description of the key generation, signature and verification algorithms. This description intends to allow a non-ambiguous implementation of the scheme. The selection of the parameters is explained in Section 4 which also exhibits our proposed instances for the three considered security levels. Section 4.4 provides performance figures for our different instances. The security of the SD-in-the-Head signature scheme is analyzed in Section 5 while Section 5.2 further evaluates the complexity of known attacks. We finally list some advantages and limitations of the scheme in Section 7.

We welcome enquiries, comments, and corrections at

consortium@sdith.org

Implementations and material related to the SD-in-the-Head signature scheme will be uploaded and maintained on:

`https://github.com/sdith`

<!-- PDF page 5 -->

## 2 High-level description

The third version of the SD-in-the-Head signature scheme, namely SD-in-the-Head-3, relies on the VOLE-in-the-Head framework [BBD<sup>+</sup>23] to build a 7-round zero-knowledge proof of knowledge for the syndrome decoding problem, which is then transformed into a signature scheme using the Fiat-Shamir heuristic [FS87]. The modeling used to handle the syndrome decoding problem in the VOLEitH framework has been proposed independently into the two articles [OTX24] and [BBG<sup>+</sup>24].

The following sections present the VOLE-in-the-Head framework using the PIOP formalism and describe how SD-in-the-Head-3 is built from this framework and the modeling of [OTX24; BBG<sup>+</sup>24].

### 2.1 VOLEitH in the PIOP formalism

The MPCitH paradigm [IKO<sup>+</sup>07] is a versatile method introduced in 2007 to build zero-knowledge proof systems using techniques from secure multi-party computation (MPC). This paradigm has been drastically improved in recent years and is particularly efficient to build zero-knowledge proofs for small circuits such as those involved in (post-quantum) signature schemes. The more recent MPCitH-based frameworks are the VOLE-in-the-Head (VOLEitH) framework from [BBD<sup>+</sup>23] and the Threshold-Computation-in-the-Head (TCitH) framework from [FR23b; FR23a].

In this subsection, we will describe the general proof system which SD-in-the-Head-3 relies on. In what follows, we present this proof system using the formalism of the Polynomial Interactive Oracle Proofs (PIOP), as presented in [Fen24]. Indeed, while the TCitH and VOLEitH frameworks were originally introduced using sharing-based and VOLE-based formalisms, respectively, we present them within the PIOP formalism, which provides a unified and comprehensive ground for these techniques.<sup>1</sup>

Let us assume that we want to build an interactive zero-knowledge proof with a prover convincing a verifier that they know a witness \(w \in \mathbb{F}_2^n\) which satisfies some public polynomial relations:

\[
f_j(w) = 0,\ \forall 1 \le j \le m
\]

where \(f_1, \ldots, f_m\) are polynomials over \(\mathbb{F}_2\) of total degree at most \(d\). Let us consider a public subset \(S \subset \mathbb{F}_{2^\lambda}\). The proof system we consider is the following:

1. For \(1 \le j \le n\), the prover samples a random degree-1 polynomials \(P_j\) such that \(P_j(0) = w_j\). They also sample a random degree-\((d-1)\) polynomial \(P_0 \in \mathbb{F}_{2^\lambda}[X]\). They commit to those polynomials.

2. The verifier chooses random coefficients \(\gamma_1, \ldots, \gamma_m\) from \(\mathbb{F}_{2^\lambda}\) and sends them to the prover. The latter then reveals the degree-\(d\) polynomial \(P_\alpha(X)\) defined such that

\[
P_\alpha(X) = P_0(X) \cdot X + \sum_{j=1}^{m} \gamma_j \cdot f_j(P_1(X), \ldots, P_n(X))\ . \tag{1}
\]

<sup>1</sup>In the TCitH framework, instead of performing operations over Shamir’s secret sharings, we can directly work over their underlying polynomials. In the VOLEitH framework, instead of performing operations over VOLE gadgets, we can directly work over their underlying degree-1 polynomials.

<!-- PDF page 6 -->

3. The verifier samples a random evaluation point \(\Delta\) from the public set \(S \subset \mathbb{F}_{2^\lambda}\) and sends it to the prover. The latter then reveals the evaluations \(v_i := P_i(\Delta)\), together with a proof \(\pi\) that the evaluations are consistent with the commitment.

4. The verifier checks that the revealed evaluations are consistent with the commitment using \(\pi\) and checks that we have

\[
\begin{cases}
P_\alpha(0) = 0\ , \\
P_\alpha(\Delta) \cdot \Delta = v_0 \cdot \Delta + \sum_{j=1}^{m} \gamma_j \cdot f_j(v_1, \ldots, v_n)\ .
\end{cases} \tag{2}
\]

The above protocol assumes that the prover has a way to commit polynomials and to provably open some evaluations later (while keeping hidden the other evaluations).

**Security analysis.** We can observe that the coefficient in front of the degree-0 monomial (*i.e.* the constant term) in the right term of Equation (1) is

\[
\sum_{j=1}^{m} \gamma_j \cdot f_j(w_1, \ldots, w_n)\ , \tag{3}
\]

so the constant term \(P_\alpha(0)\) of the polynomial \(P_\alpha\) is indeed zero because this quantity is zero when the witness \(w\) is valid. Let us assume that the prover is malicious, meaning that they do not know a valid witness. It implies that there exists \(j^*\) such that \(f_{j^*}(w) \neq 0\). In that case, the probability that there exists some \(P_\alpha\) with \(P_\alpha(0) = 0\) such that Equation (1) holds is at most \(1/2^\lambda\) over the randomness of \(\gamma_1, \ldots, \gamma_m\), because the coefficient (3) is zero only with probability \(1/2^\lambda\). If Equation (1) does not hold, the probability that the check in Equation (2) passes is at most \(d/\lvert S \rvert\), since the degree-\(d\) polynomial relation

\[
P_\alpha(X) - \left( P_0 + \sum_{j=1}^{m} \gamma_j \cdot f_j^{[h]}(X, P_1(X), \ldots, P_m(X)) \right) \neq 0
\]

would have at most \(d\) roots (and so the random challenge \(\Delta\) should be among those roots). So, the proof system is *sound*, with a soundness error of \(\frac{1}{2^\lambda} + \left(1 - \frac{1}{2^\lambda}\right) \cdot \frac{d}{\lvert S \rvert}\). Moreover, assuming that the commitment scheme is hiding, we can observe that the interactive proof is zero-knowledge since

- revealing \(P_\alpha(X)\) leaks no information about the secret thanks to the random polynomial \(P_0\), and

- revealing one evaluation of the polynomials \(P_1, \ldots, P_n\) leaks no information about the leading term thanks to the randomness used to build those polynomials.

In what follows, we describe how to commit polynomials such that we can later open some evaluations.

**The TCitH-GGM approach.** Thanks to ideas from [ISN89; CDI05], the TCitH framework [FR23a] shows that we can commit \(\bar{n}\) random polynomials using seed trees in such a way that the committer can later open one evaluation among a set of \(N\) while keeping the others hidden. Here is the commitment process for degree-1 polynomials:

<!-- PDF page 7 -->

1. One uses an all-but-one vector commitment (AVC) to sample and commit \(N\) seeds \(\mathsf{seed}_1, \ldots, \mathsf{seed}_N\).

2. One expands each \(\mathsf{seed}_i\) as \(w_{\mathsf{rnd},i} := \mathsf{PRG}(\mathsf{seed}_i) \in \mathbb{F}_q^{\bar{n}}\) for \(i \in \{1, \ldots, N\}\), where \(\mathsf{PRG}\) is a pseudorandom generator.

3. One computes

    \[
    \begin{aligned}
    w_{\mathsf{acc}} &\leftarrow \sum_{i=1}^{N} w_{\mathsf{rnd},i} \in \mathbb{F}_2^{\bar{n}} \\
    w_{\mathsf{base}} &\leftarrow - \sum_{i=1}^{N} \phi(i) \cdot w_{\mathsf{rnd},i} \in \mathbb{F}_{2^\kappa}^{\bar{n}}
    \end{aligned}
    \]

    where \(\phi : \{1, \ldots, N\} \to \mathbb{F}_{2^\kappa}\) is a public one-to-one function.

4. One defines \(P_j\) as

    \[
    P_j(X) = (w_{\mathsf{acc}})_j \cdot X + (w_{\mathsf{base}})_j
    \]

    for all \(j\).

This commitment procedure has the main advantage to enable the prover to reveal one evaluation \(\{P_j(\phi(i^*))\}_j\) for \(i^* \in [1 : N]\) while keeping *secret* the coefficients \(w_{\mathsf{acc}}\) and \(w_{\mathsf{base}}\): they just need to reveal all the \(\{\mathsf{seed}_i\}_i\) except \(\mathsf{seed}_{i^*}\) (by opening the AVC scheme) and the verifier will be able to compute \(P_j(\phi(i^*))\) as

\[
\sum_{i=1, i \neq i^*}^{N} (\phi(i^*) - \phi(i)) \cdot (w_{\mathsf{rnd},i})_j \quad \text{with} \quad w_{\mathsf{rnd},i} := \mathsf{PRG}(\mathsf{seed}_i).
\]

Indeed, we have that

\[
\begin{aligned}
\sum_{i=1, i \neq i^*}^{N} (\phi(i^*) - \phi(i)) \cdot (w_{\mathsf{rnd},i})_j &= \phi(i^*) \cdot \sum_{i=1}^{N} (w_{\mathsf{rnd},i})_j - \sum_{i=1}^{N} \phi(i) \cdot (w_{\mathsf{rnd},i})_j \\
&= \phi(i^*) \cdot (w_{\mathsf{acc}})_j + (w_{\mathsf{base}})_j = P_j(\phi(i^*)).
\end{aligned}
\]

We can use this commitment procedure to commit to the polynomials in Step 1 of the proof system. We just need to rely on auxiliary values to enforce some coefficients of \(P_j\). Because the public set would be of size \(N\) (\(S := \{\phi(1), \ldots, \phi(N)\}\)), the resulting 5-round zero-knowledge proof system has a soundness error of

\[
\frac{1}{2^\lambda} + \left(1 - \frac{1}{2^\lambda}\right) \cdot \frac{d}{N}\ ,
\]

and one needs to rely on protocol repetitions to achieve the desired security. Indeed, the computational complexity is linear in \(N\) and so we can not take \(N\) exponentially large. To have a \(\lambda\)-bit security we need to repeat the protocol \(\tau\) times in parallel, such that \((d/N)^\tau \le 2^{-\lambda}\).

<!-- PDF page 8 -->

**The VOLEitH approach.** In the VOLEitH framework, the commitment scheme enables the opening of an evaluation from an exponentially-large set \(S\), thus avoiding parallel repetitions of the PIOP. As the TCitH framework, the VOLEitH approach starts by committing \(\tau\) sets of polynomials \(\{P_i^{(1)}\}_i, \ldots, \{P_i^{(\tau)}\}_i\) in parallel (exactly using the same commitment procedure). However, instead of considering those sets of polynomials individually as in the TCitH framework, the VOLEitH approach consists in “merging them” into a polynomial over an extension field of size greater that \(N^\tau\).

This merge works as follows. Consider \(\tau\) polynomials \(P^{(1)}, \ldots, P^{(\tau)}\) encoding a witness coefficient in their leading terms: \(P^{(e)} = w \cdot X + w_{\mathsf{base}}^{(e)}\), where \(w \in \mathbb{F}_2\) and \(w_{\mathsf{base}}^{(e)} \in \mathbb{F}_{2^\kappa}\) for every \(e\). These can be merged into the polynomial:

\[
P(X) = w \cdot X + \underbrace{\psi(w_{\mathsf{base}}^{(1)}, \ldots, w_{\mathsf{base}}^{(\tau)})}_{\in \mathbb{F}_{2^\lambda}}
\]

where \(\tau \cdot \kappa \le \lambda\) and \(\psi\) is an \(\mathbb{F}_2\)-morphism from \((\mathbb{F}_{2^\kappa})^\tau\) to \(\mathbb{F}_{2^\lambda}\). The key observation is that we can open an evaluation \(P(X)\) into any point of

\[
E := \big\{ \psi(v_1, \ldots, v_\tau) \mid (v_1, \ldots, v_\tau) \in \{\phi(1), \ldots, \phi(N)\}^\tau \big\} \subset \mathbb{F}_{2^\lambda}
\]

by opening evaluations of \(P^{(1)}, \ldots, P^{(\tau)}\) on the small domain. Specifically, we compute \(P(\Delta)\) where \(\Delta = \psi\, \big(\phi(i^{(1)}), \ldots, \phi(i^{(\tau)})\big)\) for some \((i^{(1)}, \ldots, i^{(\tau)}) \in \{1, \ldots, N\}^\tau\) as

\[
\psi\big(P^{(1)}(\phi(i^{(1)})),\, \ldots,\, P^{(\tau)}(\phi(i^{(\tau)}))\big)\ .
\]

Indeed, we have

\[
\begin{aligned}
\psi\big(P^{(1)}(\phi(i^{(1)})),\, \ldots,\, P^{(\tau)}(\phi(i^{(\tau)}))\big) &= \psi\big(w \cdot \phi(i^{(1)}) + w_{\mathsf{base}}^{(1)}, \ldots, w \cdot \phi(i^{(\tau)}) + w_{\mathsf{base}}^{(\tau)}\big) \\
&= w \cdot \psi\big(\phi(i^{(1)}), \ldots, \phi(i^{(\tau)})\big) + \psi\big(w_{\mathsf{base}}^{(1)}, \ldots, w_{\mathsf{base}}^{(\tau)}\big) \\
&= w \cdot \Delta + \psi\big(w_{\mathsf{base}}^{(1)}, \ldots, w_{\mathsf{base}}^{(\tau)}\big) = P(\Delta)\ .
\end{aligned}
\]

So, instead of running the proof system \(\tau\) times in parallel over the polynomials \(P^{(1)}, \ldots, P^{(\tau)}\), one runs it once over the polynomial \(P\). Since the evaluation set \(S\) is now of size \(N^\tau\), the resulting soundness error is thus

\[
\frac{1}{2^\lambda} + \left(1 - \frac{1}{2^\lambda}\right) \cdot \frac{d}{N^\tau}\ .
\]

Let us remark that the merge requires the polynomials \(P^{(1)}, \ldots, P^{(\tau)}\) to have the same leading term. Therefore, the prover should convince the verifier that those \(\tau\) polynomials have the same leading term. Let us assume that we work with vector polynomials, *i.e.* \(P^{(e)}\) is of the form \(P^{(e)} = w \cdot X + w_{\mathsf{base}}^{(e)}\) for some \(w \in \mathbb{F}_2^{\bar{n}}\) and \(w_{\mathsf{base}}^{(e)} \in \mathbb{F}_{2^\lambda}^{\bar{n}}\). To convince the verifier, the prover will run the following *consistency check*. After committing to the \(\tau\) polynomials, the prover gets a random matrix \(\boldsymbol{M} \in \mathbb{F}_2^{(\lambda+B) \times \bar{n}}\) from the verifier and then reveals the polynomial

\[
R^{(e)}(X) \leftarrow \boldsymbol{M} \cdot P^{(e)}(X)
\]

for all \(e \in \{1, \ldots, \tau\}\). The verifier can then check that the leading terms of \(R^{(1)}(X), \ldots, R^{(\tau)}(X)\) are indeed the same, and, after the opening of the evaluations, they can check that

\[
R^{(e)}(\phi(i^{(e)})) = \boldsymbol{M} \cdot P^{(e)}(\phi(i^{(e)}))
\]

<!-- PDF page 9 -->

for all \( e \).

The probability that there exists \( e_1 \) and \( e_2 \) such that the leading terms of \( R^{(e_1)}(X) \) and \( R^{(e_2)}(X) \) are the same, while those of \( P^{(e_1)}(X) \) and \( P^{(e_2)}(X) \) are different is at most \( \binom{\tau}{2} \cdot \varepsilon_{\mathrm{check}} \) where \( \varepsilon_{\mathrm{check}} := \max_{v \neq u} \Pr_{\boldsymbol{M} \leftarrow \$}[\boldsymbol{M}v = \boldsymbol{M}u] \). The parameter \( B \) is chosen such that \( \binom{\tau}{2} \cdot \varepsilon_{\mathrm{check}} \le 2^{-\lambda} \). Let us note that this check leaks information about the leading term \( w \). To prevent leakage about secret values, the \( \lambda + B \) last coefficients of \( w \) can be chosen at random and \( \boldsymbol{M} \) can be defined in the form \( \boldsymbol{M} = [\boldsymbol{M'} \mid \boldsymbol{I}_{\lambda+B}] \). Because of this consistency check which relies on a random challenge from the verifier, the resulting zero-knowledge protocol has 7 rounds.

**Witness as constant term.** In the proof system described at the beginning of this section, we use some polynomials \( P_1, \ldots, P_n \) such that \( P_j(0) = w_j \) for all \( j \), meaning the witness is encoded as the *constant term* of those polynomials. On the other hand, the VOLEitH commitment procedure merges those polynomials assuming that the witness is encoded as their *leading term*. In its original description, the TCitH framework relies on the former encoding (as for original Shamir’s secret sharing) but it can easily support the latter encoding. On the other hand, the VOLEitH approach is constrained to use the leading-term encoding because \( \psi \) is \( \mathbb{F}_2 \)-linear and so the merging strategy requires that the leading term lives in \( \mathbb{F}_2 \) (and not in \( \mathbb{F}_{2^\lambda} \)).

One advantage of the constant-term encoding is to be less expensive in terms of field multiplications. Because of the relative heaviness of the considered modelling for SD-in-the-Head-3 we propose the following tweak to support VOLEitH merging procedure while still encoding the witness in the constant term. We use the VOLEitH approach to commit to \( \hat{P}(X) := X \cdot P(1/X) \). If the witness is encoded as the constant term of \( P \), then it is encoded as the leading term of \( \hat{P} \). To open the evaluation \( P(\Delta) \), the prover simply opens the evaluation \( \hat{P}(\Delta_{\mathrm{inv}}) \) with \( \Delta_{\mathrm{inv}} := \Delta^{-1} \), which allows the verifier to retrieve \( P(\Delta) \) as \( P(\Delta) = \Delta \cdot \hat{P}(\Delta_{\mathrm{inv}}) \).

### 2.2 Overview of SD-in-the-Head

The SD-in-the-Head-3 scheme relies on the proof system described in Section 2.1, using the VOLE-in-the-Head approach, which enables proving knowledge of a witness satisfying a set of degree-\( d \) polynomial constraints. In what follows, we explain how we express a syndrome decoding instance as such a system of degree-\( d \) constraints, in a way that aims for small witness size (and hence small signature size). We then describe the optimlized all-but-one vector commitment our scheme relies on. We finally address the transformation of the obtained 7-round interactive proof into a signature scheme using the standard Fiat-Shamir transformation.

**SD modeling.** We need to express a syndrome decoding instance as a system of degree-\( d \) constraints. To proceed, we will rely on the syndrome decoding modeling proposed by [OTX24; BBG<sup>+</sup>24]. The high-level idea is to consider a *structured* syndrome decoding problem, more precisely the *regular syndrome decoding problem* (RSD). However, as suggested in [BBG<sup>+</sup>24], *we use RSD parameters for which we have a provable security reduction to a secure unstructured syndrome decoding instance*, using the reduction from [FJR22]. Therefore, the security of SD-in-the-Head-3 still inherits from the conservative security of the oldest hard problem of code-based cryptography, namely the syndrome decoding problem for (unstructured) random linear codes.

Given a matrix \( \boldsymbol{H} \in \mathbb{F}_2^{(n-k) \times n} \) and a syndrome vector \( \boldsymbol{y} \in \mathbb{F}_2^{n-k} \), the RSD problem consists in finding a vector \( \boldsymbol{x} \in \mathbb{F}_2^n \) such that

- \( \boldsymbol{x} \) satisfies the linear relation \( \boldsymbol{y} = \boldsymbol{Hx} \), and

<!-- PDF page 10 -->

- \( \boldsymbol{x} \) is regular, meaning that it is the concatenation of \( w \) elementary vectors \( e_1, \ldots, e_w \) of size \( \frac{n}{w} \) (*i.e.* vector with \( \frac{n}{w} - 1 \) coefficients 0 and one coefficient 1).

To express an RSD instance as a contraint system, [OTX24; BBG<sup>+</sup>24] proposes to rely on a compression version of \( x := (e_1 \parallel \ldots \parallel e_w) \): their idea consists in deriving each vector \( e_i \) as a tensor product of \( \log_2 \left( \frac{n}{w} \right) \) elementary vectors of size 2:

\[
e_i \leftarrow \begin{pmatrix} b_{i,1} \\ 1 - b_{i,1} \end{pmatrix} \otimes \begin{pmatrix} b_{i,2} \\ 1 - b_{i,2} \end{pmatrix} \otimes \ldots \otimes \begin{pmatrix} b_{i,\log_2(n/w)} \\ 1 - b_{i,\log_2(n/w)} \end{pmatrix} \in \mathbb{F}^{n/w} \ ,
\]

where \( b_{i,1}, \ldots, b_{i,\log_2(n/w)} \) is the binary decomposition of the non-zero positions of \( e_i \). In that case, the \( j^{\mathrm{th}} \) coordinate of \( e_i \) is derived as

\[
(e_i)_j \leftarrow \prod_{k=1}^{\log_2(n/w)} (b_{i,k} \oplus \overline{\mathsf{bit}_k(j)}) \ ,
\]

where \( \mathsf{bit}_k(j) \) is the \( k^{\mathrm{th}} \) bit of the integer \( j \) and \( \overline{\,\cdot\,} \) is the negation function. By doing this, we do not need to check that the \( e_i \)’s are elementary since this property is guarantee by design (*i.e.* a vector \( e_i \) satisfying the above equation is always an elementary vector, whatever are the values \( b_{i,1}, \ldots, b_{i,\log_2(n/w)} \)). This construction leads to a witness of \( w \cdot \log_2 \left( \frac{n}{w} \right) \) bits which is verified using a system of degree-\( d \) constraints, with \( d = \log_2 \left( \frac{n}{w} \right) \). We thus obtain a small witness, but constraints of relatively high degree. We can relax [OTX24; BBG<sup>+</sup>24]’s idea with the following tweak. We build each elementary vector \( e_i \) as a tensor product of \( d \) elementary vectors of size \( \mu_1, \ldots, \mu_d \) (with \( \mu_1 \cdot \mu_2 \cdot \ldots \cdot \mu_d = n/w \)). We obtain a witness of bit-size

\[
\sum_{i=1}^{d} (\mu_i - 1) \ ,
\]

and a system of degree-\( d \) constraints. By taking \( \mu_i \) a bit larger than 2 (for example, 4), we only slightly increase the witness size, but significantly we reduce the constraints’ degree. On the other hand, by using elementary vectors of size \( \mu_i > 2 \), we need to add further (degree-2) constraints to prove that the \( e_i \)’s are elementary vectors.

Specifically, the signer shall prove that they know bits \( \{b_{i,j,k}\}_{1 \le i \le w, 1 \le j \le d, 1 \le k \le \mu_j - 1} \) such that

- we have \( \boldsymbol{y} = \boldsymbol{Hx} \) with \( x := (e_1 \parallel \ldots \parallel e_w) \), where \( e_i \) is defined as

  \[
  e_i \leftarrow \begin{pmatrix} b_{i,1,1} \\ b_{i,1,2} \\ \vdots \\ b_{i,1,\mu_1 - 1} \\ 1 - \sum_k b_{i,1,k} \end{pmatrix} \otimes \begin{pmatrix} b_{i,2,1} \\ b_{i,2,2} \\ \vdots \\ b_{i,2,\mu_2 - 1} \\ 1 - \sum_k b_{i,2,k} \end{pmatrix} \otimes \ldots \otimes \begin{pmatrix} b_{i,d,1} \\ b_{i,d,2} \\ \vdots \\ b_{i,d,\mu_d - 1} \\ 1 - \sum_k b_{i,d,k} \end{pmatrix} \in \mathbb{F}^{n/w}
  \]

  for all \( 1 \le i \le w \);

- for all pairs \( (i, j) \), \( (b_{i,j,1}, \ldots, b_{i,j,\mu_1}) \) has at most one non-zero coordinate, implying that

  \[
  \begin{pmatrix} b_{i,j,1} \\ b_{i,j,2} \\ \vdots \\ b_{i,j,\mu_j - 1} \\ 1 - \sum_k b_{i,j,k} \end{pmatrix}
  \]

<!-- PDF page 11 -->

is an elementary vector.

**AVC Optimizations.** As explained in Section 2.1, the proof system starts by committing independently to \( \tau \) vector polynomials \( P^{(1)}, \ldots, P^{(\tau)} \). It implies that we use \( \tau \) all-but-one vector commitments, where each of them uses of GGM tree of \( N \) leaves. Therefore, we can optimize those all-but-one vector commitments by using a so-called batched all-but-one vector commitment (BAVC) scheme, which aims to be more efficient than \( \tau \) independent AVC schemes. In SD-in-the-Head-3, we use the “one-tree” BAVC scheme described in [BBM<sup>+</sup>24]. Instead of considering \( \tau \) independent GGM trees of \( N \) leaves in parallel, this scheme relies on a unique large GGM tree of \( \tau \cdot N \) leaves where the \( i^{\mathrm{th}} \) seed of the \( e^{\mathrm{th}} \) parallel repetition is associated to the \( (e \cdot N + i)^{\mathrm{th}} \) leaf of the large GGM tree. As explained in [BBM<sup>+</sup>24], “opening all but \( \tau \) leaves of the big tree is more efficient than opening all but one leaf in each of the \( \tau \) smaller trees, because with high probability some of the active paths in the tree will merge relatively close to the leaves, which reduces the number of internal nodes that need to be revealed.” Moreover, the authors of [BBM<sup>+</sup>24] suggest improving the previous approach by rejecting certain bad challenges for which the paths did not sufficiently merged. When the BAVC opening is such that the number of revealed nodes in the sibling paths exceeds a fixed threshold \( T_{\mathrm{open}} \), the opening is considered as a failure (*i.e.* it returns \( \bot \)), forcing the prover/signer to recompute another opening challenge by re-hashing with an incremented counter. This process is done until the number of revealed nodes is less than \( T_{\mathrm{open}} \). For example, if we consider \( N = 256 \) and \( \tau = 16 \), the number of revealed nodes is smaller than (or equal to) \( T_{\mathrm{open}} := 110 \) with probability \( \approx 0.2 \) (which is to be compared to \( \tau \cdot \log_2(N) = 128 \) nodes for the sibling paths of separated trees). The selected value of \( T_{\mathrm{open}} \) induces a rejection probability \( p_{\mathrm{rej}} = 1 - 1/\theta \), for some \( \theta \in (0, \infty) \), hence the signer needs to perform an average of \( \theta \) hash computations for the opening challenge (instead of 1). While this strategy decreases the challenge space by a factor \( \theta \), it does not change the average number of hashes that must be computed in a forgery attempt against the signature scheme (since the latter is multiplied by \( \theta \)). As noticed by the authors of [BBM<sup>+</sup>24], this strategy can be thought of as loosing \( \log_2 \theta \) bit of security (because of a smaller challenge space) which are regained thanks to the implicit proof-of-work for finding a good challenge.

**Fiat-Shamir transformation & grinding.** To obtain the SD-in-the-Head-3 signature scheme from the SD-in-the-Head-3 zero-knowledge proof of knowledge, we rely on the Fiat-Shamir transformation [FS87] to remove the prover-verifier interactions. We further proceed with adding a random salt to enforce domain separation between signatures (and avoid seed collision issues). Each verifier challenge is computed as the output of an extendable-output function (XOF) which takes as input the data that the prover would send before receiving that challenge in an interactive protocol. The SD-in-the-Head-3 protocol is a 7-round proof system, so there are three challenges: the random matrix \( \boldsymbol{M} \) of the consistency check, the random coefficients \( \gamma_1, \ldots, \gamma_m \) to batch the polynomial constraints, and the evaluation point \( \Delta \) for the opened evaluations. In SD-in-the-Head-3 scheme, we use a *grinding* proof-of-work in the Fiat-Shamir hash computation of the last challenge, as proposed in [BBM<sup>+</sup>24]. Together with the opening challenge, the signer samples a \( w_{\mathrm{pow}} \)-bit value \( v_{\mathrm{pow}} \) and keeps the opening challenge only if this additional value is zero, with \( w_{\mathrm{pow}} \) a parameter of the scheme. If this additional value is non-zero, then the signer increments a counter and recompute another opening challenge with another \( w_{\mathrm{pow}} \)-bit value. This process is repeated until obtaining a grinding value equal to zero. Let us remark that we can use the same counter for this grinding process and the rejection process due to the fact that the [BBM<sup>+</sup>24]’s BAVC scheme might return \( \bot \) when the number of revealed nodes is larger than the chosen threshold \( T_{\mathrm{open}} \). This grinding tweak increases the cost of hashing the last

<!-- PDF page 12 -->

challenge by a factor \( 2^{w_{\mathrm{pow}}} \) and hence increases the soundness security of \( w_{\mathrm{pow}} \) bits. As a result, we can take smaller parameters \( (N, \tau) \) for the large tree, namely parameters achieving \( \lambda - w_{\mathrm{pow}} \) bits of security instead of \( \lambda \). More precisely, the parameters \( N \), \( \tau \) and \( w_{\mathrm{pow}} \) must be chosen such that \( (d/N^\tau) \cdot 2^{-w_{\mathrm{pow}}} \le 2^{-\lambda} \) to achieve a \( \lambda \)-bit security. While our main instances rely on hash-based grinding, we also provide alternative instances based on the cipher-based grinding technique proposed by [Riv26].

<!-- PDF page 13 -->

## 3 Detailed algorithmic description

### 3.1 Main algorithms

#### 3.1.1 Key generation

The key generation consists in sampling a regular syndrome decoding instance. The public key is the instance \( (\boldsymbol{H}, \boldsymbol{y}) \) while the secret key is composed of the instance and the associated solution \( (\boldsymbol{H}, \boldsymbol{y}, \boldsymbol{x}) \). Moreover, we consider that \( H \) is in standard form, *i.e.* \( \boldsymbol{H} := (\boldsymbol{H'} \mid \boldsymbol{I}_{n-k}) \).

We describe in Algorithm 1 the subroutine ExpandWitness which expands a \( \lambda \)-bit seed into a regular syndrome decoding solution \( \boldsymbol{x} \) and builds the SD-in-the-Head-3 witness \( \mathsf{wit} \), where \( \mathsf{wit} \) encodes the positions of the non-zero coefficients. To proceed, we first sample the position of the non-zero coefficients in each solution chunk of size \( m \) (Line 2) from which we derive the regular SD solution \( \boldsymbol{x} \). Then we build the witness by encoding the positions. As explained in Section 2.2, we write each chunk as the tensor product of \( d \) elementary vectors of size \( \mu_1, \ldots, \mu_d \). We omit the last coordinate of all the subvectors (Line 11), since it can be deduced from the others.

**Algorithm 1** \( \mathsf{ExpandWitness} \)

**Input:** a seed \( \mathsf{seed} \)

&emsp; \(\triangleright\) Expand the RSD solution \
1: \( \mathsf{prg} \leftarrow \mathsf{PRG.Init}(\mathsf{seed}) \) \
2: \( \mathsf{pos} \leftarrow \mathsf{SampleIntegers}(\mathsf{prg}, \{0, \ldots, m-1\}, w) \) \(\triangleright\) \( \mathsf{pos} \in \{0, \ldots, m-1\}^w \) \
3: **for** \( i \) from 0 to \( w-1 \) **do** \
4: &emsp; \( \mathsf{chunk}\mathtt{[}i\mathtt{]} := \mathsf{ElementaryVector}(m, \mathsf{pos}\mathtt{[}i\mathtt{]}) \) \
5: \( \boldsymbol{x} \leftarrow (\mathsf{chunk}\mathtt{[}0\mathtt{]} \parallel \ldots \parallel \mathsf{chunk}\mathtt{[}w-1\mathtt{]}) \) \(\triangleright\) \( x \in \mathbb{F}_q^n \) \
&emsp; \(\triangleright\) Build the witness \
6: \( \mathsf{wit} \leftarrow \emptyset \) \
7: **for** \( i \) from 0 to \( w-1 \) **do** \
8: &emsp; **for** \( j \) from 0 to \( d-1 \) **do** \
9: &emsp;&emsp; \( (\mathsf{pos}\mathtt{[}i\mathtt{]}, p) \leftarrow (\mathsf{pos}\mathtt{[}i\mathtt{]} \ \mathtt{//} \ \mu_j, \mathsf{pos}\mathtt{[}i\mathtt{]} \ \mathtt{\%} \ \mu_j) \) \
10: &emsp;&emsp; \( \boldsymbol{e} := (e_0, \ldots, e_{\mu_j - 1}) \leftarrow \mathsf{ElementaryVector}(\mu_j, p) \) \
11: &emsp;&emsp; \( \mathsf{wit} \leftarrow \mathsf{wit} \parallel (e_0, \ldots, e_{\mu_j - 2}) \) \
12: **return** \( (\boldsymbol{x}, \mathsf{wit}) \)

The key generation is described in Algorithm 2. It first samples two seeds \( \mathsf{seed}_{\mathsf{sk}} \) and \( \mathsf{seed}_{\mathsf{pk}} \). The first seed \( \mathsf{seed}_{\mathsf{sk}} \) is used to expand the syndrome decoding solution \( \boldsymbol{x} \) and the SD-in-the-Head witness \( \mathsf{wit} \) through the subroutine ExpandWitness. The second seed \( \mathsf{seed}_{\mathsf{pk}} \) is used to generate the matrix \( \boldsymbol{H'} \) which defines the parity check matrix \( \boldsymbol{H} := (\boldsymbol{H'} \mid \boldsymbol{I}_{n-k}) \). The algorithm then builds the public key by packing the seed \( \mathsf{seed}_{\mathsf{pk}} \) which encodes \( \boldsymbol{H} \) and the vector \( \boldsymbol{y} := \boldsymbol{Hx} \). It also builds the secret key by packing the seed \( \mathsf{seed}_{\mathsf{pk}} \), the vector \( \boldsymbol{y} \) and the SD-in-the-Head-3 witness wit.

<!-- PDF page 14 -->

**Algorithm 2** SD-in-the-Head-3 – Key Generation

1: \( \mathsf{seed}_{\mathsf{sk}} \leftarrow \{0,1\}^\lambda \) \
2: \( \mathsf{seed}_{\mathsf{pk}} \leftarrow \{0,1\}^\lambda \) \
3: \( (\boldsymbol{x}, \mathsf{wit}) \leftarrow \mathsf{ExpandWitness}(\mathsf{seed}_{\mathsf{sk}}) \) \(\triangleright\) \( x \in \mathbb{F}_q^n \), \( \lvert \mathsf{wit} \rvert_2 = w \cdot ((\mu_1 - 1) + \ldots + (\mu_d - 1)) \) \
4: \( \boldsymbol{H'} \leftarrow \mathsf{ExpandH}(\mathsf{seed}_{\mathsf{pk}}) \) \(\triangleright\) \( \boldsymbol{H'} \in \mathbb{F}_q^{(n-k) \times k} \) \
5: \( \boldsymbol{y} = [\boldsymbol{I}_{n-k} \mid \boldsymbol{H'}] \cdot \boldsymbol{x_A} \) \(\triangleright\) \( \boldsymbol{y} \in \mathbb{F}_q^{n-k} \) \
6: \( \mathsf{pk} = \mathsf{Serialize}(\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}) \) \
7: \( \mathsf{sk} = \mathsf{Serialize}(\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}, \mathsf{wit}) \) \
8: **return** \( (\mathsf{pk}, \mathsf{sk}) \)

#### 3.1.2 Signing

The signing algorithm is described in Algorithm 3. After expanding the secret key as \( (\boldsymbol{H'}, \boldsymbol{y}, \mathsf{wit}) \), it samples a \( \lambda \)-bit salt which provides domain separation between signatures and a \( \lambda \)-bit root seed from which all the pseudo-randomness of the scheme will be derived. Then, using the routine BLC.Commit, it commits to random degree-1 vector polynomials \( \boldsymbol{P}_{\mathsf{wit}}(X) \in (\mathbb{F}_{2^\lambda}[X])^{\lvert \mathsf{wit} \rvert} \) and \( \boldsymbol{P}_{\mathsf{rnd}}(X) \in (\mathbb{F}_{2^\lambda}[X])^{(d-1)\lambda} \) such that \( \boldsymbol{P}_{\mathsf{wit}}(0) = \mathsf{wit} \) and \( \boldsymbol{P}_{\mathsf{rnd}}(0) \) is uniformly sampled from \( \mathbb{F}_2^{(d-1)\lambda} \). While \( \boldsymbol{P}_{\mathsf{wit}} \) encodes the witness in the PIOP protocol, \( \boldsymbol{P}_{\mathsf{rnd}} \) aims to prevent witness leakage in the protocol. The hash digest \( h_{\mathrm{lines}} \) is the BLC commitment to these polynomials. After the commitment phase, it runs the PIOP protocol using the routine PIOP.Prover.Run, namely it computes the degree-\( d \) polynomial \( P_\alpha \) such that

\[
P_\alpha(X) = P_0(X) \cdot X + \sum_{j=1}^{m} \gamma_j \cdot f_j(P_1(X), \ldots, P_{\lvert \mathsf{wit} \rvert}(X)).
\]

where

- \( P_1, \ldots, P_{\lvert \mathsf{wit} \rvert} \) are the witness polynomial, *i.e.* \( \boldsymbol{P}_{\mathsf{wit}} := \big( P_1, \ldots, P_{\lvert \mathsf{wit} \rvert} \big) \);
- \( P_0 \) is the degree-\( (d-1) \) masking polynomial built as

  \[
  P_0(X) := \sum_{i=0}^{d-2} \left( \sum_{j=0}^{\lambda-1} \delta^j \cdot P_{\mathsf{rnd},i,j}(X) \right) \cdot X^{d-2-i}
  \]

  with \( \boldsymbol{P}_{\mathsf{rnd}} := (P_{\mathsf{rnd},0,0}, \ldots, P_{\mathsf{rnd},0,\lambda-1}, \ldots, P_{\mathsf{rnd},d-2,0}, \ldots, P_{\mathsf{rnd},d-2,\lambda-1}) \) and \( (1, \delta, \delta^2 \ldots) \) is a \( \mathbb{F}_2 \)-basis of \( \mathbb{F}_{2^\lambda} \);

- \( \{f_j\}_j \) are the degree-\( d \) polynomial contraints that the SD-in-the-Head-3 witness \( \mathsf{wit} \) should satisfy (*c.f.* Section 2.2).

By design, \( P_\alpha \) satisfies \( P_\alpha(0) = 0 \), so we can write \( P_\alpha \) as \( \sum_{i=1}^{d} \alpha_i \cdot X^i \) (*i.e.* without constant term). Then, the signing algorithm hashes \( P_\alpha \) (by hashing its coefficients), samples a random evaluation point \( \Delta \in \mathbb{F}_{2^\lambda} \) and opens the polynomial evaluations \( \boldsymbol{P}_{\mathsf{wit}}(\Delta) \) and \( \boldsymbol{P}_{\mathsf{rnd}}(\Delta) \) using the routine BLC.OpenRandomEvaluation. By “opening”, we mean that the signer provides an opening data \( \mathsf{pdecom} \) that enables the verifier to recover \( \boldsymbol{p}_{\mathsf{wit}} := \boldsymbol{P}_{\mathsf{wit}}(\Delta) \) and \( \boldsymbol{p}_{\mathsf{rnd}} := \boldsymbol{P}_{\mathsf{rnd}}(\Delta) \). The verifier can then check that those evaluations are consistent with the BLC commitment \( h_{\mathrm{lines}} \).

<!-- PDF page 15 -->

**Algorithm 3** SD-in-the-Head-3 – Signing Algorithm

**Input:** a secret key \( \mathsf{sk} \) and a message \( \mathsf{msg} \in \{0,1\}^* \)

&emsp; \(\triangleright\) Phase 0: Initialization. \
1: \( (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}, \mathsf{wit}) \leftarrow \mathsf{Deserialize}(\mathsf{sk}, \{0,1\}^\lambda, \mathbb{F}_q^{n-k}, \mathbb{F}_2^{\lvert \mathsf{wit} \rvert}) \) \
2: \( \boldsymbol{H'} \leftarrow \mathsf{ExpandH}(\mathsf{seed}_{\mathsf{pk}}) \) \(\triangleright\) \( \boldsymbol{H'} \in \mathbb{F}_q^{(n-k) \times k} \) \
3: \( \mathsf{salt} \leftarrow \{0,1\}^\lambda \) \
4: \( \mathsf{rseed} \leftarrow \{0,1\}^\lambda \) \
&emsp; \(\triangleright\) Phase 1: Build & Commit Witness/Masking Polynomials. \
5: \( (\boldsymbol{P}_{\mathsf{wit}}, \boldsymbol{P}_{\mathsf{rnd}}, h_{\mathrm{lines}}, \mathsf{key}, \mathsf{aux}) \leftarrow \mathsf{BLC.Commit}(\mathsf{salt}, \mathsf{rseed}, \mathsf{wit}) \) \(\triangleright\) \( \boldsymbol{P}_{\mathsf{wit}}(0) = \mathsf{wit} \) \
&emsp; \(\triangleright\) Phase 2: PIOP Protocol (prover side). \
6: \( P_\alpha \leftarrow \mathsf{PIOP.Prover.Run}(\boldsymbol{P}_{\mathsf{wit}}, \boldsymbol{P}_{\mathsf{rnd}}, h_{\mathrm{lines}}, (\boldsymbol{H'}, \boldsymbol{y})) \) \(\triangleright\) \( P_\alpha(X) \in \mathbb{F}_{2^\lambda}^{(\le d)}[X] \) \
7: \( h_{\mathrm{piop}} = \mathsf{Hash}_{\mathrm{piop}}(\mathsf{pk}, h_{\mathrm{lines}}, \alpha_1, \ldots, \alpha_d, \mathsf{msg}) \) \(\triangleright\) \( P_\alpha(X) = \sum_{0 < i \le d} \alpha_i \cdot X^i \) \
&emsp; \(\triangleright\) Phase 3: Open random evaluations. \
8: \( \mathsf{pdecom} \leftarrow \mathsf{BLC.OpenRandomEvaluation}(\mathsf{key}, h_{\mathrm{piop}}) \) \
9: \( \sigma = \mathsf{Serialize} \, (\mathsf{salt} \parallel h_{\mathrm{piop}} \parallel \mathsf{aux} \parallel \mathsf{pdecom} \parallel (\alpha_2, \ldots, \alpha_d)) \) \
10: **return** \( \sigma \)

#### 3.1.3 Verification

The verification algorithm is described in Algorithm 4. After expanding the public key as \( (\boldsymbol{H'}, \boldsymbol{y}) \) and parsing the signature, it recovers the evaluations \( \boldsymbol{p}_{\mathsf{wit}} := \boldsymbol{P}_{\mathsf{wit}}(\Delta) \) and \( \boldsymbol{p}_{\mathsf{rnd}} := \boldsymbol{P}_{\mathsf{rnd}}(\Delta) \) from \( \mathsf{pdecom} \) as well as \( h_{\mathrm{hlines}} \) using the routine BLC.RecomputeEvaluation. If the recovered \( h_{\mathrm{hlines}} \) does not match the value of the signing algorithm, the later verification \( h_{\mathrm{piop}} {=} h'_{\mathrm{piop}} \) will fail with overwhelming probability, since \( h_{\mathrm{hlines}} \) is input of the hash computation of \( h'_{\mathrm{piop}} \). At the same time, BLC.RecomputeEvaluation outputs the random evaluation point \( \Delta \). The verification algorithm then deduces the evaluation \( p_\alpha = P_\alpha(\Delta) \) using the routine PIOP.ComputeOutput and check that it is consistent with the polynomial \( P_\alpha \) included in the signature. Finally, it checks that the polynomial \( P_\alpha \) is the same as in the signing algorithm by comparing the hash digests.

<!-- PDF page 16 -->

**Algorithm 4** SD-in-the-Head-3 – Verification Algorithm

**Input:** a public key \( \mathsf{pk} \), a signature \( \sigma \) and a message \( \mathsf{msg} \in \{0,1\}^* \)

&emsp; \(\triangleright\) Phase 0: Initialization. \
1: \( (\mathsf{salt} \parallel h_{\mathrm{piop}} \parallel \mathsf{aux} \parallel \mathsf{pdecom} \parallel (\alpha_2, \ldots, \alpha_d)) \leftarrow \mathsf{Deserialize}(\sigma) \) \
2: \( (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}) \leftarrow \mathsf{Deserialize}(\mathsf{pk}) \) \
3: \( \boldsymbol{H'} \leftarrow \mathsf{ExpandH}(\mathsf{seed}_{\mathsf{pk}}) \) \(\triangleright\) \( \boldsymbol{H'} \in \mathbb{F}_q^{(n-k) \times k} \) \
&emsp; \(\triangleright\) Phase 1: Recomputing Evaluation. \
4: \( (\Delta, \boldsymbol{p}_{\mathsf{wit}}, \boldsymbol{p}_{\mathsf{rnd}}, h_{\mathrm{lines}}) \leftarrow \mathsf{BLC.RecomputeEvaluation}(\mathsf{aux}, \mathsf{pdecom}, \mathsf{salt}, h_{\mathrm{piop}}) \) \
5: \(\triangleright\) \( \boldsymbol{p}_{\mathsf{wit}} := \boldsymbol{P}_{\mathsf{wit}}(\Delta), \boldsymbol{p}_{\mathsf{rnd}} := \boldsymbol{P}_{\mathsf{rnd}}(\Delta) \) \
6: **if** \( \Delta = \bot \) **then** \
7: &emsp; **return** \( \text{Reject} \) \
&emsp; \(\triangleright\) Phase 2: PIOP Protocol (verifier side). \
8: \( p_\alpha \leftarrow \mathsf{PIOP.Verifier.Run}(\Delta, \boldsymbol{p}_{\mathsf{wit}}, \boldsymbol{p}_{\mathsf{rnd}}, h_{\mathrm{lines}}, (\boldsymbol{H'}, \boldsymbol{y})) \) \(\triangleright\) \( p_\alpha := P_\alpha(\Delta) \) \
9: \( \alpha_1 = \Delta^{-1} \cdot \Big( p_\alpha - \sum_{i=2}^{d} \alpha_i \cdot \Delta^i \Big) \) \(\triangleright\) \( P_\alpha(X) = \sum_{i=1}^{d} \alpha_i \cdot X^i \) \
10: \( h'_{\mathrm{piop}} = \mathsf{Hash}_{\mathrm{piop}}(\mathsf{pk}, h_{\mathrm{lines}}, \alpha_1, \ldots, \alpha_d, \mathsf{msg}) \) \
&emsp; \(\triangleright\) Phase 3: Verification. \
11: **if** \( h_{\mathrm{piop}} \neq h'_{\mathrm{piop}} \) **then** \
12: &emsp; **return** \( \text{Reject} \) \
13: **return** \( \text{Accept} \)

<!-- PDF page 17 -->

### 3.2 Subroutines

#### 3.2.1 Symmetric cryptography primitives

The SD-in-the-Head-3 signature scheme relies on three types of symmetric cryptographic primitives: a hash function (\(\mathsf{Hash}\)), an extendable-output function (\(\mathsf{XOF}\)), and a block cipher (\(\mathsf{Enc}\)). Their concrete instantiations are summarized in Table 1.

**Table 1:** Symmetric cryptography primitives for NIST Security Categories I, III, and V.

|  | Category I | Category III | Category V |
| --- | --- | --- | --- |
| \(\mathsf{Enc}\) | AES-128 | Rijndael-256-256 (full) | Rijndael-256-256 |
| \(\mathsf{Enc}^*\) | AES-128 | Rijndael-256-256 (truncated) | Rijndael-256-256 |
| \(\mathsf{Hash}\) | SHAKE-128 | SHAKE-256 | SHAKE-256 |
| \(\mathsf{XOF}\) | SHAKE-128 | SHAKE-256 | SHAKE-256 |

**Block ciphers.** We use two block-cipher primitives, denoted \(\mathsf{Enc}\) and \(\mathsf{Enc}^*\). Their concrete instantiations coincide for Categories I and V, but differ for Category III because the 256-bit key and block sizes of Rijndael-256-256 do not match \(\lambda = 192\). For Category III, we instantiate \(\mathsf{Enc}\) from Rijndael-256-256 as

\[
\mathsf{Enc}(\mathsf{key}, \mathsf{ptx}) := \mathsf{Rijndael\text{-}256\text{-}256}((\mathsf{key} \parallel 0^{64}), (\mathsf{ptx} \parallel 0^{64})) \ ,
\]

whereas \(\mathsf{Enc}^*\) is instantiated as

\[
\mathsf{Enc}^*(\mathsf{key}, \mathsf{ptx}) := \mathsf{LSB}_{192}\big(\mathsf{Rijndael\text{-}256\text{-}256}((\mathsf{key} \parallel 0^{64}), (\mathsf{ptx} \parallel 0^{64}))\big) \ ,
\]

where \(\mathsf{LSB}_{192}\) returns the 192 least significant bits. Consequently, the key and plaintext sizes of both \(\mathsf{Enc}\) and \(\mathsf{Enc}^*\) are always \(\lambda\) bits, and the ciphertext size of \(\mathsf{Enc}^*\) is also always \(\lambda\) bits. In contrast, the ciphertext size of \(\mathsf{Enc}\) may be larger than \(\lambda\). We denote this size by \(n_{\text{ctx-bitsize}}\), with

\[
n_{\text{ctx-bitsize}} := \begin{cases} 128 & \text{for Category I,} \\ 256 & \text{for Categories III and V.} \end{cases}
\]

The distinction between \(\mathsf{Enc}\) and \(\mathsf{Enc}^*\) allows us, in contexts where a \(\lambda\)-bit block is not required, to take full advantage of the larger block size of Rijndael-256-256 for Category III.

**Domain separation.** To provide domain separation between cipher calls, we define a routine TweakSalt that takes a salt as input and returns a tweaked version of it. Its 24 least significant bits are set using the given tweak value, while its most significant bits encode the given input bit and the instance variant.

<!-- PDF page 18 -->

**Algorithm 5** \(\mathsf{TweakSalt}(\mathsf{salt}, \mathtt{twk}, b)\)

**Input:** a salt \(\mathsf{salt} \in \{0,1\}^{\lambda}\), a tweak value \(\mathtt{twk} \in \{0, \ldots, 2^{24} - 1\}\), a bit \(b \in \{0,1\}\) \
**Output:** a tweaked salt \(\mathtt{tweaked\_salt} \in \{0,1\}^{\lambda}\) \
1: \(\mathtt{tweaked\_salt} = \mathsf{salt}\) \
2: \(\mathtt{tweaked\_salt[}0 : 24\mathtt{]} = \mathsf{LittleEndian}(\mathtt{twk})\) \(\triangleright\) The three first bytes are set using \(\mathtt{twk}\). \
3: **if** relying on the hash-based grinding **then** \
4: &emsp;\(\mathtt{tweaked\_salt[}\lambda - 1\mathtt{]} = b\) \
5: **else** \(\triangleright\) when relying on cipher-based grinding \
6: &emsp;\(\mathtt{tweaked\_salt[}\lambda - 1\mathtt{]} = 0\) \
7: &emsp;\(\mathtt{tweaked\_salt[}\lambda - 2\mathtt{]} = b\) \
8: **return** \(\mathtt{tweaked\_salt}\)

<!-- PDF page 19 -->

#### 3.2.2 Pseudo-randomness generation

Several subroutines used in the SD-in-the-Head-3 signature schemes involve pseudorandomness generation from a seed. Several seeds are expanded from a master seed in the key generation and in the signature algorithm (to generate the lines). One also needs to sample sequences of field elements from a seed in the key generation, the signature and verification algorithms. Finally pseudorandomness generation is also involved to derive the challenges (consistency challenge, batching challenge, and evaluation challenge) from the Fiat-Shamir hashes \(h_{\mathrm{aux}}\), \(h_{\mathrm{lines}}\) and \(h_{\mathrm{piop}}\).

**Pseudo-random generator.** Most the pseudorandomness (everything except the Fiat-Shamir challenges) in SD-in-the-Head-3 is generated through a pseudo-random generator (PRG). Such a function takes a \(\lambda\)-bit seed \(\mathsf{seed} \in \{0,1\}^{\lambda}\) and produces an arbitrary-long output bit-string \(y \in \{0,1\}^{*}\) whose length is tailored to the requirements of the application. Formally, a PRG is equipped with two routines: \(\mathsf{PRG}.\mathsf{Init}(\mathsf{seed})\) initializes the PRG state with the input \(\mathsf{seed} \in \{0,1\}^{\lambda}\). Once initialized, the PRG can be queried with the routine \(\mathsf{PRG}.\mathsf{GetByte}()\) to generate the next byte of the output \(y\) associated to \(x\). In our context, we use a block cipher \(\mathsf{Enc}\) in counter mode as a secure pseudorandom generator (PRG). The concrete instance of the block cipher we use in the SD-in-the-Head-3 scheme is given in Section 3.2.1. We consider also a tweakable version of the pseudo-random generator. In that case, the initialization function \(\mathsf{PRG}.\mathsf{Init}(\mathsf{seed}, \mathsf{salt}, \mathtt{twk})\) might take two additional inputs, \(\mathsf{salt}\) and \(\mathtt{twk}\). We describe in Algorithm 6 how concretely pseudo-random bytes are generated from a seed (and potentially a salt and a tweak value).

**Algorithm 6** \(\mathsf{PRG}(\mathsf{seed}, \mathsf{salt}, \mathtt{twk}, n_{\mathrm{bytes}})\)

**Input:** a seed \(\mathsf{seed} \in \{0,1\}^{\lambda}\), an optional \(\mathsf{salt} \in \{0,1\}^{\lambda}\), an optional tweak value \(\mathtt{twk} \in \{0, \ldots, 255\}\), a number of bytes \(n_{\mathrm{bytes}} \in \mathbb{N}\) \
**Output:** a pseudorandom byte string \(\mathtt{out} \in \{0,1\}^{8 \cdot n_{\mathrm{bytes}}}\) \
1: \(n_{\mathrm{blocks}} \leftarrow \lceil 8 \cdot n_{\mathrm{bytes}} / n_{\text{block-bitsize}} \rceil\) \
2: \(\mathtt{twk\_salt} \leftarrow \mathsf{TweakSalt}(\mathsf{salt}, 2^{16} \cdot \mathtt{twk}, 0)\) \(\triangleright\) Is set to \(0^{\lambda}\) if no salt is provided \
3: **for** \(i = 0\) **to** \(n_{\mathrm{blocks}} - 1\) **do** \
4: &emsp;\(\mathtt{block[}i\mathtt{]} \leftarrow \mathsf{Enc}(\mathsf{key} := \mathsf{seed}, \mathtt{ptx} := \mathtt{twk\_salt} \oplus \mathsf{LittleEndian}_{\lambda}(i))\) \
5: \((\mathtt{byte[}0\mathtt{]} \parallel \ldots \parallel \mathtt{byte[}n_{\mathrm{blocks}} \cdot (\lambda/8) - 1\mathtt{]}) \leftarrow \mathrm{Parse}(\mathtt{block[}0\mathtt{]} \parallel \ldots \parallel \mathtt{block[}n_{\mathrm{blocks}} - 1\mathtt{]})\) \
6: \(\mathtt{out} \leftarrow \mathtt{byte[}0\mathtt{]} \parallel \ldots \parallel \mathtt{byte[}n_{\mathrm{bytes}} - 1\mathtt{]}\) \
7: **return** \(\mathtt{out}\)

**Extendable output function.** The pseudorandomness in SD-in-the-Head-3 for Fiat-Shamir challenges is generated through an extendable output hash function (XOF). Such a function takes an arbitrary-long input bit-string \(x \in \{0,1\}^{*}\) and produces an arbitrary-long output bit-string \(y \in \{0,1\}^{*}\) whose length is tailored to the requirements of the application. Formally, a XOF is equipped with two routines: \(\mathsf{XOF}.\mathsf{Init}(x)\) initializes the XOF state with the input \(x \in \{0,1\}^{*}\). Once initialized, the XOF can be queried with the routine \(\mathsf{XOF}.\mathsf{GetByte}()\) to generate the next byte of the output \(y\) associated to \(x\). The concrete instance of the XOF we use in the SD-in-the-Head-3 scheme is given in Section 4.3. In our context, we use the XOF as a secure pseudorandom generator (PRG) which tolerates input seeds of variable lengths.

**Sampling (a vector of) field elements.** The subroutine \(\mathsf{SampleFieldElements}(\mathsf{src}, \mathbb{F}, n)\) samples \(n\) pseudorandom elements from \(\mathbb{F}\) using the PRG/XOF \(\mathsf{src}\). It assumes that the XOF/PRG has been previously initialized. The implementation of the SampleFieldElements routine use

<!-- PDF page 20 -->

the following process. It first generates from \(\mathsf{src}\) a stream of bytes \(B_1, \ldots, B_{n'}\) for some \(n' \ge (n \cdot \log_2 \lvert \mathbb{F} \rvert)/8\). Those bytes are converted into \(n\) field elements as follows:

- For \(\mathbb{F}_q = \mathbb{F}_2\): The byte \(B_i\) is interpreted as 8 field elements \(b_{i,0}, \ldots, b_{i,7}\), such that \(B_i = \sum_j 2^j \cdot b_{i,j}\). Interpreted all the bytes leads to a vector \((b_{1,0}, \ldots, b_{1,7}, \ldots, b_{n',0}, \ldots, b_{n',7})\) and the procedure returned the \(n\) first coordinates as the sampled field elements.
- For \(\mathbb{F}_q = \mathbb{F}_{2^{\lambda}}\): The \(i^{\text{th}}\) pack of \(\frac{\lambda}{8}\) consecutive bytes is returned as the \(i\)th sampled field element.

**Sampling integers.** The subroutine \(\mathsf{SampleIntegers}(\mathsf{src}, \{0, \ldots, m-1\}, n)\) samples \(n\) pseudo-random integers from \(\{0, \ldots, m-1\}\) using the XOF/PRG \(\mathsf{src}\), where \(m \le 2^{32}\). It assumes that the XOF/PRG has been previously initialized. The implementation of the SampleIntegers routine uses the principle of rejection sampling. While denoting \(t_{max}\) as the largest multiple of \(m\) smaller then (or equal to) \(2^{32}\), the procedure goes as follows:

1: \(i = 1\) \
2: **while** \(i \le n\) **do** \
3: &emsp;**for** \(0 \le j < 4\) **do** \
4: &emsp;&emsp;\(B_j \leftarrow \mathsf{src}.\mathrm{GetByte}()\) \
5: &emsp;\(\mathsf{v} \leftarrow B_0 + 256 \cdot B_1 + 256^2 \cdot B_2 + 256^3 \cdot B_3\) \
6: &emsp;**if** \(\mathsf{v} \in \{0, 1, \ldots, t_{max} - 1\}\) **then** \
7: &emsp;&emsp;\(f_i = B \mathbin{\mathtt{\%}} m\); \(i\) \(\mathtt{++}\) \
8: **return** \((f_1, \ldots, f_n)\)

The number of generated bytes which are necessary to complete the process is non-determinisitic.

**Expansion of the parity-check matrix.** The subroutine ExpandH takes as input \(\lambda\)-bit seed \(\mathsf{seed}_H\) and returns an \((n-k) \times k\) matrix of elements of \(\mathbb{F}_q\). This generated matrix is the random part \(\boldsymbol{H'}\) of the parity-check matrix in standard form \(\boldsymbol{H} = (\boldsymbol{H'} \vert \boldsymbol{I}_{n-k})\). A call to \(\mathsf{ExpandH}(\mathsf{seed}_H)\) generates \(\boldsymbol{H'}\) row-wise as follows:

1: \(\mathsf{prg} \leftarrow \mathsf{PRG}.\mathsf{Init}(\mathsf{seed}_H)\) \
2: **for** \(i\) from 0 to \(k-1\) **do** \
3: &emsp;\(\mathsf{cols}_{\boldsymbol{H'}}\mathtt{[}i\mathtt{]} \leftarrow \mathsf{SampleFieldElements}(\mathsf{prg}, \mathbb{F}_q, n-k)\) \
4: \(\boldsymbol{H'} \leftarrow [\mathsf{cols}_{\boldsymbol{H'}}\mathtt{[}0\mathtt{]} \mid \ldots \mid \mathsf{cols}_{\boldsymbol{H'}}\mathtt{[}k-1\mathtt{]}]\) \(\triangleright\) \(\boldsymbol{H'} \in \mathbb{F}_2^{(n-k) \times k}\) \
5: **return** \(\boldsymbol{H'}\)

**Seed expansion (GGM tree).** The subroutine ExpandSeed expands a salt, a parent seed and an index into two seeds. It is used to expand GGM trees. Specifically, a call to \(\mathsf{ExpandSeed}(\mathsf{salt}, \mathsf{seed}, \mathsf{idx})\) runs the following procedure for Categories I and V:

1: \(\mathsf{ptx\_left} \leftarrow \mathsf{TweakSalt}(\mathsf{salt}, 2 \cdot \mathsf{idx} + 0, 1)\) \
2: \(\mathsf{ptx\_right} \leftarrow \mathsf{TweakSalt}(\mathsf{salt}, 2 \cdot \mathsf{idx} + 1, 1)\) \
3: \(\mathsf{left} \leftarrow \mathsf{Enc}^*(\mathsf{key} = \mathsf{seed}, \mathsf{ptx} = \mathsf{ptx\_left})\) \
4: \(\mathsf{right} \leftarrow \mathsf{Enc}^*(\mathsf{key} = \mathsf{seed}, \mathsf{ptx} = \mathsf{ptx\_right})\) \
5: **return** \((\mathsf{left}, \mathsf{right})\)

<!-- PDF page 21 -->

**Expansion of consistency check challenge.** The subroutine ExpandConsistencyChallenge expands the first Fiat-Shamir hash \(h_{\mathrm{aux}}\) into the matrix \(\boldsymbol{M}\) used for the consistency check. It consists of the following steps:

1: \(\mathsf{xof} \leftarrow \mathsf{XOF}.\mathsf{Init}(h_{\mathrm{aux}})\) \
2: **for** \(i\) from 0 to \(\lambda + B - 1\) **do** \
3: &emsp;\(\mathsf{rows}_{\boldsymbol{M}}\mathtt{[}i\mathtt{]} \leftarrow \mathsf{SampleFieldElements}(\mathsf{xof}, \mathbb{F}_2, \ell)\) \
4: \(\boldsymbol{M} \leftarrow [\mathsf{rows}_{\boldsymbol{M}}\mathtt{[}0\mathtt{]} \mid \ldots \mid \mathsf{rows}_{\boldsymbol{M}}\mathtt{[}\lambda + B - 1\mathtt{]}]^{\top}\) \(\triangleright\) \(\boldsymbol{M} \in \mathbb{F}_2^{(\lambda+B) \times \ell}\) \
5: **return** \(\boldsymbol{M}\)

**Expansion of batching challenge.** The subroutine ExpandBatchingChallenge expands the second Fiat-Shamir hash \(h_{\mathrm{lines}}\) into the batching challenges \((\boldsymbol{\gamma'}, \boldsymbol{\gamma})\). It consists of the following steps:

1: \(\mathsf{xof} \leftarrow \mathsf{XOF}.\mathsf{Init}(h_{\mathrm{lines}})\) \
2: \(\boldsymbol{\gamma} \leftarrow \mathsf{SampleFieldElements}(\mathsf{xof}, \mathbb{F}_{2^{\lambda}}, \lceil \frac{n-k}{\lambda} \rceil)\) \
3: \(\boldsymbol{\gamma'} \leftarrow \mathsf{SampleFieldElements}(\mathsf{xof}, \mathbb{F}_{2^{\lambda}}, w)\) \
4: **return** \((\boldsymbol{\gamma}, \boldsymbol{\gamma'})\)

**Expansion of evaluation-opening challenge.** The subroutine ExpandEvaluationChallenge expands the third Fiat-Shamir hash \(h_{\mathrm{piop}}\) into the evaluation-opening challenges \(i^*\mathtt{[}1\mathtt{]}, \ldots, i^*\mathtt{[}\tau\mathtt{]}\), where \(i^*\mathtt{[}e\mathtt{]}\) is the hidden seed which should remain hidden for execution \(e\). It also expands a \(w_{\mathrm{pow}}\)-bit grinding digest \(v_{\mathrm{pow}}\), which will lead to a challenge rejection when it is non-zero. This subroutine takes as input the hash \(h_{\mathrm{piop}}\) and a 32-bit counter \(\mathsf{ctr}\).

The expansion procedure depends on the considered instance variant. The variant based on hash-based grinding consists of the following steps:

1: \(\mathsf{xof} \leftarrow \mathsf{XOF}.\mathsf{Init}(h_{\mathrm{piop}}, \mathsf{ctr})\) \
2: \(\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau} \leftarrow \mathsf{SampleIntegers}(\mathsf{xof}, \{0, \ldots, 2^{\kappa} - 1\}, \tau)\) \
3: \(v_{\mathrm{pow}} \leftarrow \mathsf{SampleFieldElements}(\mathsf{xof}, \mathbb{F}_2, w_{\mathrm{pow}})\) \
4: **return** \((\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}, v_{\mathrm{pow}})\)

The variant based on cipher-based grinding consists of the following steps:

1: \(\mathsf{xof} \leftarrow \mathsf{XOF}.\mathsf{Init}(h_{\mathrm{piop}}, \mathsf{ctr})\) \
2: \((p_0 \parallel p_1 \parallel k_0 \parallel k_1) \leftarrow \mathsf{xof}.\mathsf{GetBytes}(4 \cdot \lambda)\) \
3: \(k'_0 \leftarrow 0 \parallel \mathsf{Extract}_{1 \to \lambda}(k_0)\) \
4: \(k'_1 \leftarrow 1 \parallel \mathsf{Extract}_{1 \to \lambda}(k_1)\) \
5: \(\mathsf{ctr\_bytes} \leftarrow \mathsf{MapToBits}(\mathsf{ctr})\) \
6: \(p'_0 \leftarrow \mathsf{ctr\_bytes} \parallel \mathsf{Extract}_{32 \to \lambda - 1}(p_0) \parallel 1\) \
7: \(p'_1 \leftarrow \mathsf{ctr\_bytes} \parallel \mathsf{Extract}_{32 \to \lambda - 1}(p_1) \parallel 1\) \
8: \(c_0 \leftarrow \mathsf{Enc}^*(\mathsf{key} = k'_0, \mathsf{ptx} = p'_0)\) \
9: \(c_1 \leftarrow \mathsf{Enc}^*(\mathsf{key} = k'_1, \mathsf{ptx} = p'_1)\) \
10: \(v_{\mathrm{pow}} \leftarrow \mathsf{Extract}_{w_{\mathrm{pow}} - 1}(c_0 \oplus c_1)\) \
11: \(\mathsf{xof} \leftarrow \mathsf{XOF}.\mathsf{Init}(h_{\mathrm{piop}}, \mathsf{ctr}, c_0, c_1)\) \
12: \(\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau} \leftarrow \mathsf{SampleIntegers}(\mathsf{xof}, \{0, \ldots, 2^{\kappa} - 1\}, \tau)\) \
13: **return** \((\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}, v_{\mathrm{pow}})\)

<!-- PDF page 22 -->

where \(\mathsf{Extract}_{m \to n}(\mathtt{bitstring})\) takes as input a bitstring \(\mathtt{bitstring} := (b_0, b_1, \ldots)\) and returns the substring \((b_m, \ldots, b_{n-1})\). Let us stress that Lines 1–4 and the key schedule of the encryption call can be factorized, as they do not depend on the counter. Moreover, Lines 11–12 can be omitted when \(v_{\mathrm{pow}}\) is the all-zero bitstring. The given pseudo-code is intended to provide a simple specification of the routine, but implementations are encouraged to take these observations into account for performance reasons.

<!-- PDF page 23 -->

#### 3.2.3 Hashing and commitments

Several subroutines used in the SD-in-the-Head signature scheme involve cryptographic hashing. This is the case of the subroutines computing the Fiat-Shamir hashes and the commitments. We also use a cryptographic a hash function for the seed trees (hypercube variant) and the Merkle trees (threshold variant).

**Cryptographic hash function.** The different hash and commitment subroutines are all derived from a common cryptographic hash function

\[
\mathsf{Hash} : \{0,1\}^{*} \to \{0,1\}^{2\lambda} \ .
\]

The concrete instance of the hash function we use in the SD-in-the-Head scheme is given in Section 4.3.

We use domain separation for the different usages of the hash function. This is simply done by prepending a fixed byte value to the data to be hashed, as specified below for the different cases.

**Seed commitments.** The subroutine CommitSeed takes as input a \(\lambda\)-bit salt, an index \(\mathsf{idx}\) and a \(\lambda\)-bit seed, and it outputs a commitment digest for this seed. For performance reason, while we used hashing to commit to seeds in the first version of SD-in-the-Head, we use a block cipher in the second version. For Categories I and V, we build the commitment digest \(\mathsf{com}\) for the seed \(\mathsf{seed}\) as follows:

1: \(\mathsf{tweak} \leftarrow \tau \cdot N + \mathsf{idx}\) \
2: \(\mathsf{ptx\_left} \leftarrow \mathsf{TweakSalt}(\mathsf{salt}, 2 \cdot \mathsf{tweak} + 0, 1)\) \
3: \(\mathsf{ptx\_right} \leftarrow \mathsf{TweakSalt}(\mathsf{salt}, 2 \cdot \mathsf{tweak} + 1, 1)\) \
4: \(\mathsf{left} \leftarrow \mathsf{Enc}^*(\mathsf{key} = \mathsf{seed}, \mathsf{ptx} = \mathsf{ptx\_left})\) \
5: \(\mathsf{right} \leftarrow \mathsf{Enc}^*(\mathsf{key} = \mathsf{seed}, \mathsf{ptx} = \mathsf{ptx\_right})\) \
6: \(\mathsf{com} \leftarrow (\mathsf{left} \parallel \mathsf{right})\) \(\triangleright\) \(\mathsf{com} \in \{0,1\}^{2\lambda}\) \
7: **return** \(\mathsf{com}\)

**Fiat-Shamir hashes.** The hash functions used to derive the Fiat-Shamir hashes are defined as:

\[
\begin{aligned}
\mathsf{Hash}_{\mathrm{bavc}}(\mathsf{data}) &:= \mathsf{Hash}(1 \parallel \mathsf{data}) \\
\mathsf{Hash}_{\mathrm{aux}}(\mathsf{data}) &:= \mathsf{Hash}(2 \parallel \mathsf{data}) \\
\mathsf{Hash}_{\mathrm{lines}}(\mathsf{data}) &:= \mathsf{Hash}(3 \parallel \mathsf{data}) \\
\mathsf{Hash}_{\mathrm{piop}}(\mathsf{data}) &:= \mathsf{Hash}(4 \parallel \mathsf{data})
\end{aligned}
\]

where the prefixes 1, 2, 3 and 4 are encoded on one byte.

<!-- PDF page 24 -->

#### 3.2.4 All-but-one vector commitments

SD-in-the-Head-3 relies on an *all-but-one vector commitment* (AVC). This primitive commits \(N\) random \(\lambda\)-bit seeds and later opens/reveals all of them except one. In practice, since we need \(\tau\) such sets of \(N\) seeds, we will rely on the *batched* variant leveraging the one-tree optimisation from [BBM<sup>+</sup>24].

**Commitment routine.** The commitment routine of the batched all-but-one vector commitment (BAVC) scheme is described in Algorithm 7. After expanding a large GGM tree of \(\tau \cdot N\) leaves using the routine ExpandSeed, it commits each seed using the routine CommitSeed where the \((j+1)^{\text{th}}\) seed of the \((i+1)^{\text{th}}\) repetition is the \((i \cdot \tau + e + 1)^{\text{th}}\) leaf of the big tree. Then it hashes all the seed commitments and the resulting digest \(h_{\mathrm{com}}\) forms the global commitment of all the seeds. It outputs the tree and the seed commitments as the opening key.

**Algorithm 7** \(\mathsf{BAVC.Commit}\)

**Input:** a salt \(\mathsf{salt} \in \{0,1\}^{\lambda}\) and a root seed \(\mathsf{rseed} \in \{0,1\}^{\lambda}\) \
&emsp;\(\triangleright\) Expand the GGM tree \
1: \(\mathsf{tree}\mathtt{[}1\mathtt{]} \leftarrow \mathsf{rseed}\) \
2: **for** \(i\) from 1 to \((\tau \cdot N - 1)\) **do** \
3: &emsp;\((\mathsf{tree}\mathtt{[}2i\mathtt{]}, \mathsf{tree}\mathtt{[}2i+1\mathtt{]}) \leftarrow \mathsf{ExpandSeed}(\mathsf{salt}, \mathsf{tree}\mathtt{[}i\mathtt{]}, i)\) \
&emsp;\(\triangleright\) Commit the seeds \
4: **for** \(e\) from 0 to \((\tau - 1)\) **do** \
5: &emsp;**for** \(i\) from 0 to \((N - 1)\) **do** \
6: &emsp;&emsp;\(\mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]} \leftarrow \mathsf{tree}\mathtt{[}\tau \cdot N + (i \cdot \tau + e)\mathtt{]}\) \
7: &emsp;&emsp;\(\mathsf{commit}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]} \leftarrow \mathsf{CommitSeed}(\mathsf{salt}, \mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]}, i \cdot \tau + e)\) \
8: &emsp;\(\mathsf{hash\_com}\mathtt{[}e\mathtt{]} \leftarrow \mathsf{Hash}_{\mathrm{bavc}}(\mathsf{commit}\mathtt{[}e\mathtt{]}\mathtt{[}0\mathtt{]}, \ldots, \mathsf{commit}\mathtt{[}e\mathtt{]}\mathtt{[}N-1\mathtt{]})\) \
&emsp;\(\triangleright\) Set commitment and key \
9: \(h_{\mathrm{com}} \leftarrow \mathsf{Hash}_{\mathrm{bavc}}(\mathsf{salt}, \mathsf{hash\_com}\mathtt{[}0\mathtt{]}, \ldots, \mathsf{hash\_com}\mathtt{[}\tau - 1\mathtt{]})\) \
10: \(\mathsf{key} \leftarrow \mathsf{tree} \parallel \mathsf{commit}\) \
11: **return** \((\mathsf{seeds}, h_{\mathrm{com}}, \mathsf{key})\)

**Opening routine.** The opening routine of the BAVC scheme is described in Algorithm 8. It takes as input the opening key (the tree nodes and the seed commitments) and the list of the seeds to remain hidden. It outputs the opening BAVC proof \(\pi_{\mathsf{BAVC}}\), which will enable the verifier to recompute all the revealed leaves while checking their consistency with the BAVC commitment \(h_{\mathrm{com}}\). To proceed, the routine first searches the smallest set of tree nodes that enables to recompute all the leaves excluding those in the input list. This search algorithm involves a queue structure which comes with four dedicated subroutines:

- \(\mathsf{Queue}.\mathsf{Init}()\) returns a empty queue,
- \(\mathsf{Queue}.\mathsf{Enqueue}(v)\) pushes a value \(v\) at the end of the queue,
- \(\mathsf{Queue}.\mathsf{Dequeue}()\) pops the value which is at the top of the queue, and

<!-- PDF page 25 -->

- \(\mathsf{Queue}.\mathsf{Head}()\) returns the value which is at the top of the queue *without removing it*.

This routine follows the paths between the hidden leaves and the tree root, and at each intermediary node, decides whetever the sibling node should be in the output set. If the number of revealed nodes is larger than \(T_{\mathrm{open}}\), the routine aborts. At the end of the search algorithm, it pads the computed sibling paths with zeroes such that the result is always of \(T_{\mathrm{open}} \cdot \lambda\) bits. Finally, it outputs the opening BAVC proof \(\pi_{\mathsf{BAVC}}\) made of the sibling paths and the commitments of all the hidden leaves.

**Algorithm 8** \(\mathsf{BAVC.Open}\)

**Input:** a BAVC key \(\mathsf{key}\) and a set \(\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}\) of \(\tau\) indexes in \(\{0, \ldots, N - 1\}\)

1: \((\mathsf{tree}, \mathsf{commit}) \leftarrow \mathsf{key}\) \
2: \(\mathsf{queue} \leftarrow \mathsf{Queue}.\mathsf{Init}()\) \
3: **for** \(\mathsf{idx} \in \{i^*\mathtt{[}e\mathtt{]} \cdot \tau + e : e \in \{0, \ldots, \tau - 1\}\}\) in the *decreasing* order **do** \
4: &emsp;\(\mathsf{queue}.\mathsf{Enqueue}(\tau \cdot N + \mathsf{idx})\) \
5: \(\mathsf{path} \leftarrow \emptyset\) \
6: **while** \(\mathsf{queue}.\mathsf{Head}() \ne 1\) **do** \(\triangleright\) While the queue head is not the root \
7: &emsp;\(\mathsf{node\_idx} \leftarrow \mathsf{queue}.\mathsf{Dequeue}()\) \
8: &emsp;**if** \(\lvert\mathsf{queue}\rvert \ge 2\) **then** \
9: &emsp;&emsp;\(\mathsf{sibling\_idx} = \mathsf{node\_idx} \oplus 1\) \
10: &emsp;&emsp;**if** \(\mathsf{queue}.\mathsf{Head}() = \mathsf{sibling\_idx}\) **then** \(\triangleright\) Check if the queue head is the sibling node \
11: &emsp;&emsp;&emsp;\(\mathsf{queue}.\mathsf{Dequeue}()\) \
12: &emsp;&emsp;**else if** \(\lvert\mathsf{path}\rvert < T_{\mathrm{open}} \cdot \lambda\) **then** \(\triangleright\) Check if the sibling path is not too long \
13: &emsp;&emsp;&emsp;\(\mathsf{path} \leftarrow \mathsf{path} \parallel \mathsf{tree}\mathtt{[}\mathsf{sibling\_idx}\mathtt{]}\) \(\triangleright\) Append the sibling node to the path \
14: &emsp;&emsp;**else** \
15: &emsp;&emsp;&emsp;**return** \(\bot\) \(\triangleright\) Return failure since the sibling path is too long \
16: &emsp;\(\mathsf{queue}.\mathsf{Enqueue}(\lfloor \mathsf{node\_idx}/2 \rfloor)\) \
17: \(\mathsf{path} \leftarrow \mathsf{PadWithZero}(\mathsf{path}, T_{\mathrm{open}} \cdot \lambda)\) \(\triangleright\) \(\mathsf{path} \in \{0,1\}^{T_{\mathrm{open}} \cdot \lambda}\) \
18: \(\mathsf{commit}_{i^*} \leftarrow (\mathsf{commit}\mathtt{[}0\mathtt{]}\mathtt{[}i^*\mathtt{[}0\mathtt{]}\mathtt{]}, \ldots, \mathsf{commit}\mathtt{[}\tau - 1\mathtt{]}\mathtt{[}i^*\mathtt{[}\tau - 1\mathtt{]}\mathtt{]})\) \(\triangleright\) \(\mathsf{commit}_{i^*} \in \{0,1\}^{\tau \cdot (2\lambda)}\) \
19: \(\pi_{\mathsf{BAVC}} \leftarrow (\mathsf{path}, \mathsf{commit}_{i^*})\) \
20: **return** \(\pi_{\mathsf{BAVC}}\)

**Reconstruction routine.** The reconstruction routine of the BAVC scheme is described in Algorithm 9. It takes as input the list of hidden seeds, the BAVC opening proof \(\pi_{\mathsf{BAVC}}\) (containing the sibling paths and the commitments of the hidden seeds) and the salt. Using the same search algorithm as in the opening routine, it prefills the tree with the nodes in the sibling paths. It checks whetever the used padding is valid (*i.e.* the padded bits are only zeroes). The routine then expands the GGM tree using the prefilled nodes and recomputes the commitments of all the revealed seeds. Finally, it recomputes the BAVC commitment \(h_{\mathrm{com}}\) and returns it together with the revealed seeds.

<!-- PDF page 26 -->

**Algorithm 9** \(\mathsf{BAVC.Reconstruct}\)

**Input:** a set \(\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}\) of \(\tau\) indexes in \(\{0, \ldots, N - 1\}\), a BAVC opening \(\pi_{\mathsf{BAVC}}\) and a salt \(\mathsf{salt} \in \{0,1\}^{\lambda}\)

\(\triangleright\) Prefill the partial GGM tree \
1: \((\mathsf{path}, \mathsf{commit}_{i^*}) \leftarrow \pi_{\mathsf{BAVC}}\) \
2: \(\mathsf{queue} \leftarrow \mathsf{Queue}.\mathsf{Init}()\) \
3: **for** \(\mathsf{idx} \in \{i^*\mathtt{[}e\mathtt{]} \cdot \tau + e : e \in \{0, \ldots, \tau - 1\}\}\) in the *decreasing* order **do** \
4: &emsp;\(\mathsf{queue}.\mathsf{Enqueue}(\tau \cdot N + \mathsf{idx})\) \
5: \(\mathsf{tree}\mathtt{[}1\mathtt{]}, \ldots, \mathsf{tree}\mathtt{[}2 \cdot \tau \cdot N - 1\mathtt{]} \leftarrow \emptyset, \ldots, \emptyset\) \
6: **while** \(\mathsf{queue}.\mathsf{Head}() \ne 1\) **do** \(\triangleright\) While the queue head is not the root \
7: &emsp;\(\mathsf{node\_idx} \leftarrow \mathsf{queue}.\mathsf{Dequeue}()\) \
8: &emsp;**if** \(\lvert\mathsf{queue}\rvert \ge 2\) **then** \
9: &emsp;&emsp;\(\mathsf{sibling\_idx} = \mathsf{node\_idx} \oplus 1\) \
10: &emsp;&emsp;**if** \(\mathsf{queue}.\mathsf{Head}() = \mathsf{sibling\_idx}\) **then** \(\triangleright\) Check if the queue head is the sibling node \
11: &emsp;&emsp;&emsp;\(\mathsf{queue}.\mathsf{Dequeue}()\) \
12: &emsp;&emsp;**else if** \(\lvert\mathsf{path}\rvert < T_{\mathrm{open}} \cdot \lambda\) **then** \(\triangleright\) Check if the sibling path is not too long \
13: &emsp;&emsp;&emsp;\((\mathsf{tree}\mathtt{[}\mathsf{sibling\_idx}\mathtt{]}, \mathsf{path}) \leftarrow \mathsf{path}\) \(\triangleright\) Extract the \(\lambda\) first bits of \(\mathsf{path}\) \
14: &emsp;&emsp;**else** \
15: &emsp;&emsp;&emsp;**return** \(\bot\) \(\triangleright\) Return failure since the sibling path is too long \
16: &emsp;\(\mathsf{queue}.\mathsf{Enqueue}(\lfloor \mathsf{node\_idx}/2 \rfloor)\) \
17: **if** \(\lvert\mathsf{path}\rvert > 0\) and \(\mathsf{path} \ne 0\) **then** \(\triangleright\) Check that the padding is correct \
18: &emsp;**return** \(\bot\)

\(\triangleright\) Expand the partial GGM tree \
19: **for** \(i\) from 1 to \((\tau \cdot N - 1)\) **do** \
20: &emsp;**if** \(\mathsf{tree}\mathtt{[}i\mathtt{]} \ne \emptyset\) **then** \
21: &emsp;&emsp;\((\mathsf{nodes}\mathtt{[}2i\mathtt{]}, \mathsf{nodes}\mathtt{[}2i + 1\mathtt{]}) \leftarrow \mathsf{ExpandSeed}(\mathsf{salt}, \mathsf{nodes}\mathtt{[}i\mathtt{]}, i)\)

\(\triangleright\) Recompute commitment \
22: **for** \(e\) from 0 to \((\tau - 1)\) **do** \
23: &emsp;**for** \(i\) from 0 to \((N - 1)\) **do** \
24: &emsp;&emsp;**if** \(i \ne i^*\mathtt{[}e\mathtt{]}\) **then** \
25: &emsp;&emsp;&emsp;\(\mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]} \leftarrow \mathsf{nodes}\mathtt{[}\tau \cdot N + (i \cdot \tau + e)\mathtt{]}\) \
26: &emsp;&emsp;&emsp;\(\mathsf{com}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]} \leftarrow \mathsf{CommitSeed}(\mathsf{salt}, \mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]}, i \cdot \tau + e)\) \
27: &emsp;&emsp;**else** \
28: &emsp;&emsp;&emsp;\(\mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]} \leftarrow \emptyset\) \
29: &emsp;&emsp;&emsp;\((\mathsf{com}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]} \parallel \mathsf{commit}_{i^*}) \leftarrow \mathsf{commit}_{i^*}\) \
30: &emsp;\(\mathsf{hash\_com}\mathtt{[}e\mathtt{]} \leftarrow \mathsf{Hash}_{\mathrm{bavc}}(\mathsf{com}\mathtt{[}e\mathtt{]}\mathtt{[}0\mathtt{]}, \ldots, \mathsf{com}\mathtt{[}e\mathtt{]}\mathtt{[}N - 1\mathtt{]})\) \
31: \(h_{\mathrm{com}} \leftarrow \mathsf{Hash}_{\mathrm{bavc}}(\mathsf{salt}, \mathsf{hash\_com}\mathtt{[}0\mathtt{]}, \ldots, \mathsf{hash\_com}\mathtt{[}\tau - 1\mathtt{]})\) \
32: **return** \((h_{\mathrm{com}}, \mathsf{seeds})\)

<!-- PDF page 27 -->

#### 3.2.5 Batch line commitment

As explained in Section 2.1, the prover in the PIOP protocol of \(\mathsf{SD\text{-}in\text{-}the\text{-}Head\text{-}3}\) needs to commit degree-1 vector polynomials \(\boldsymbol{P}_{\mathsf{wit}} := (P_1, \ldots, P_{\lvert\mathsf{wit}\rvert}) \in \big(\mathbb{F}_{2^\lambda}[X]\big)^{\lvert\mathsf{wit}\rvert}\) such that \(\boldsymbol{P}_{\mathsf{wit}}(0) = \mathsf{wit} \in \mathbb{F}_2^{\lvert\mathsf{wit}\rvert}\), and \(\boldsymbol{P}_{\mathsf{rnd}} := (P_{\mathsf{rnd},1,1}, \ldots, P_{\mathsf{rnd},1,\lambda}, \ldots, P_{\mathsf{rnd},d-1,1}, \ldots, P_{\mathsf{rnd},d-1,\lambda}) \in \big(\mathbb{F}_{2^\lambda}[X]\big)(d-1)\lambda\) such that \(\boldsymbol{P}_{\mathsf{rnd}}(0) \in \mathbb{F}_2^{(d-1)\lambda}\). Therefore, we propose a primitive named *batch line commitment* following the VOLEitH approach which is dedicated to commit (and later open evaluations of) these polynomials.

**Gray code** \(\phi_{\textsf{\textbf{Gray}}}\)**.** The batch line commitment depends on a public one-to-one function \(\phi : \{1, \ldots, N\} \to \mathbb{F}_2^{1\times\kappa}\). This function is used in the commitment procedure to commit polynomials while enabling the later opening of one evaluation on a point from \(S := \{\phi(0), \ldots, \phi(N-1)\}\). While the definition of \(\phi\) has no importance in the correctness and the soundness of the scheme, it might impact the performance. In the \(\mathsf{SD\text{-}in\text{-}the\text{-}Head\text{-}3}\) signature scheme, we use the Gray code for \(\phi\), namely we use

\[
\phi_{\mathrm{Gray}} : i \in \{0, \ldots, N-1\} \mapsto \mathsf{bin}_\kappa(i) \oplus (\mathsf{bin}_\kappa(i)\mathtt{>>}1)\ ,
\]

where

\[
\begin{aligned}
\mathsf{bin}_\kappa(i) &:= (b_{\kappa-1}, \ldots, b_0) \in \mathbb{F}_2^{1\times\kappa}, \\
\mathsf{bin}_\kappa(i)\mathtt{>>}1 &:= (0, b_{\kappa-1}, \ldots, b_1) \in \mathbb{F}_2^{1\times\kappa},
\end{aligned}
\]

with \(i = \sum_{j=0}^{\kappa-1} b_j \cdot 2^j\). This code has the nice property that two consecutive values \(\phi_{\mathrm{Gray}}(i)\) and \(\phi_{\mathrm{Gray}}(i+1)\) differ on only one position.

In Algorithm 10 and Algorithm 12, \(\phi_{\mathrm{Gray}}\) is used to compute

\[
\begin{aligned}
\boldsymbol{r}_{\mathsf{acc}} &\leftarrow \sum_{i=0}^{N-1} \boldsymbol{r}_{\mathsf{rnd},i}\ , \\
\boldsymbol{r}_{\mathsf{base}} &\leftarrow \sum_{i=0}^{N-1} \phi_{\mathrm{Gray}}(i) \cdot \boldsymbol{r}_{\mathsf{rnd},i}\ .
\end{aligned}
\]

Thanks to the structure of \(\phi_{\mathrm{Gray}}\), we can compute \(\boldsymbol{r}_{\mathsf{acc}}\) and \(\boldsymbol{r}_{\mathsf{base}}\) with only \(2N\) bit operations, while it would be in \(O(N \cdot \kappa)\) if we would use a natural bit-representation for \(\phi\). Indeed, we can compute

\[
\begin{align}
\boldsymbol{r}_{\mathsf{acc},j} &\leftarrow \sum_{i=0}^{j} \boldsymbol{r}_{\mathsf{rnd},i} \tag{4} \\
\boldsymbol{r}_{\mathsf{base},j} &\leftarrow \sum_{i=0}^{j} \boldsymbol{r}_{\mathsf{acc},i} \cdot (\phi_{\mathrm{Gray}}(i) - \phi_{\mathrm{Gray}}(i+1)) \tag{5}
\end{align}
\]

for all \(0 \le j \le N-1\), assuming \(\phi_{\mathrm{Gray}}(N) = 0\). Then, we can set \(\boldsymbol{r}_{\mathsf{acc}}\) and \(\boldsymbol{r}_{\mathsf{base}}\) respectively as

<!-- PDF page 28 -->

\(\boldsymbol{r}_{\mathsf{acc},N-1}\) and \(\boldsymbol{r}_{\mathsf{base},j}\). Indeed, it comes from

\[
\begin{aligned}
\boldsymbol{r}_{\mathsf{base}} &= \sum_{j=0}^{N-1} \boldsymbol{r}_{\mathsf{acc},j} \cdot (\phi_{\mathrm{Gray}}(j) - \phi_{\mathrm{Gray}}(j+1)) \\
&= \sum_{j=0}^{N-1} \left( \sum_{i=0}^{j} \boldsymbol{r}_{\mathsf{rnd},i} \right) \cdot (\phi_{\mathrm{Gray}}(j) - \phi_{\mathrm{Gray}}(j+1)) \\
&= \sum_{i=0}^{N-1} \boldsymbol{r}_{\mathsf{rnd},i} \cdot \sum_{j=i}^{N-1} (\phi_{\mathrm{Gray}}(j) - \phi_{\mathrm{Gray}}(j+1)) \\
&= \sum_{i=0}^{N-1} \boldsymbol{r}_{\mathsf{rnd},i} \cdot \phi_{\mathrm{Gray}}(i)\ .
\end{aligned}
\]

To sum up, we can compute \(\boldsymbol{r}_{\mathsf{acc}}\) using \(N\) bit operations using Equation (4), then we can compute \(\boldsymbol{r}_{\mathsf{base}}\) using just \(N\) additional bit operations using Equation (5) since \(\phi_{\mathrm{Gray}}(i) - \phi_{\mathrm{Gray}}(i+1)\) has only one non-zero bit at a public position.

**The function** \(\psi\)**.** The batch line commitment depends on a public one-to-one function \(\psi : \mathbb{F}_2^{\tau\cdot\kappa} \to \mathbb{F}_{2^\lambda}\). In practice, we define \(\psi\) as

\[
\psi : \boldsymbol{v} \in \mathbb{F}_2^{\tau\cdot\kappa} \mapsto \sum_{i=0}^{\tau\cdot\kappa-1} v_i \cdot \xi^i,
\]

where \(\xi\) is defined in Table 2.

**Commitment routine.** The commitment routine of the batched line commitment (BLC) scheme is described in Algorithm 10. After expanding \(\tau\) sets of \(N\) seeds using the BAVC scheme, it computes the polynomials \(\boldsymbol{P}^{(0)}, \ldots, \boldsymbol{P}^{(\tau-1)}\) as

\[
\boldsymbol{P}^{(e)} = \boldsymbol{r}^{(e)}_{\mathsf{acc}} \cdot X + \boldsymbol{r}^{(e)}_{\mathsf{base}}
\]

for all \(0 \le e < \tau\), where

\[
\begin{aligned}
\boldsymbol{r}^{(e)}_{\mathsf{acc}} &\leftarrow \sum_{i=1}^{N} \boldsymbol{r}^{(e)}_{\mathsf{rnd},i} \in \mathbb{F}_2^{\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)} \\
\boldsymbol{r}^{(e)}_{\mathsf{base}} &\leftarrow -\sum_{i=1}^{N} \phi_{\mathrm{Gray}}(i) \cdot \boldsymbol{r}^{(e)}_{\mathsf{rnd},i} \in \mathbb{F}_{2^\kappa}^{\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)}
\end{aligned}
\]

with \(\boldsymbol{r}^{(e)}_{\mathsf{rnd},i} := \mathsf{PRG.Init}(\mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]})\). As explained in Section 2.1, the signer can reveal one evaluation of those polynomials among \(N\), while keeping the others hidden. We want to merge those \(\tau\) vector polynomials into a single polynomial for which the signer will be able to reveal one evaluation among \(N^\tau\). To proceed, we use the merging strategy of the VOLEitH framework.

However, since the merging strategy of the VOLEitH approach requires that \(\boldsymbol{P}^{(0)}, \ldots, \boldsymbol{P}^{(\tau-1)}\) encodes the same values (*i.e.* the leading terms should be the same), the routine computes an auxiliary value \(\Delta\boldsymbol{r}^{(e)} := \boldsymbol{r}^{(0)}_{\mathsf{acc}} - \boldsymbol{r}^{(e)}_{\mathsf{acc}}\) for all \(e > 0\) to define the polynomials \(\boldsymbol{P'}^{(0)}, \ldots, \boldsymbol{P'}^{(\tau-1)}\) as

\[
\boldsymbol{P'}^{(e)} = \begin{cases} \boldsymbol{P}^{(e)} & \text{if } e = 0 \\ \boldsymbol{P}^{(e)} + (\Delta\boldsymbol{r}^{(e)}) \cdot X = \boldsymbol{r}^{(0)}_{\mathsf{acc}} \cdot X + \boldsymbol{r}^{(e)}_{\mathsf{base}} & \text{otherwise.} \end{cases}
\]

<!-- PDF page 29 -->

From now, the signer has committed \(\tau\) vector polynomials \(\{\boldsymbol{P'}^{(e)}\}_{e<\tau}\) with the same leading term, but should convince the verifier that they really have the same leading term. To proceed, it runs the consistency check which consists in computing \(\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}} \in (\mathbb{F}_{2^\kappa})^{\lambda+B}\) as \([\boldsymbol{M} \mid \boldsymbol{I}_{\lambda+B}] \cdot \boldsymbol{P'}^{(e)}\) for all \(e\). More precisely, it expands the consistency challenge \(\boldsymbol{M}\) and computes

\[
\boldsymbol{\alpha'}_{\mathsf{plain}} := [\boldsymbol{M} \mid \boldsymbol{I}_{\lambda+B}] \cdot \boldsymbol{r}^{(0)}_{\mathsf{acc}} \ \in \mathbb{F}_2^{\lambda+B}
\]

(leading term of all \(\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}\)’s) and

\[
\boldsymbol{\alpha'}^{(e)}_{\mathsf{base}} := [\boldsymbol{M} \mid \boldsymbol{I}_{\lambda+B}] \cdot \boldsymbol{r}^{(e)}_{\mathsf{base}} \ \in \mathbb{F}_{2^\kappa}^{\lambda+B}
\]

(constant term of \(\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}\)) for all \(e\).

After hashing the consistency check output \(\{\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}\}_{e<\tau}\), the signer merges the \(\tau\) vector polynomials \(\boldsymbol{P'}^{(0)}, \ldots, \boldsymbol{P'}^{(\tau-1)}\). The routine computes \(\boldsymbol{\hat{P}} = \psi(\boldsymbol{P'}^{(0)}, \ldots, \boldsymbol{P'}^{(\tau-1)})\) as:

\[
\boldsymbol{\hat{P}}(X) = \boldsymbol{r}^{(0)}_{\mathsf{acc}} \cdot X + \psi(\boldsymbol{r}^{(0)}_{\mathsf{base}}, \ldots, \boldsymbol{r}^{(1)}_{\mathsf{base}}) \ \in (\mathbb{F}_{2^\lambda}[X])^{\lvert\mathsf{wit}\rvert+(d-1)\cdot\lambda+(\lambda+B)}\ .
\]

We then define \(\boldsymbol{\hat{P}}_{\mathsf{wit}}\) as the \(\lvert\mathsf{wit}\rvert\) first coordinates of \(\boldsymbol{\hat{P}}\) and \(\boldsymbol{\hat{P}}_{\mathsf{rnd}}\) as the \(\lambda\cdot(d-1)\) next coordinates. Then, the routine builds \(\boldsymbol{P}_{\mathsf{rnd}}\) as \(X \cdot \boldsymbol{\hat{P}}_{\mathsf{rnd}}(1/X)\) (*i.e.* it swaps the leading and the constant terms). For the witness polynomials, we need to enfore the constant term to be the input \(\mathsf{wit}\), so the routine computes \(\Delta\mathsf{wit}\) as \(\mathsf{wit} - \boldsymbol{\hat{P}}(\infty)\) where \(\boldsymbol{\hat{P}}(\infty)\) is the leading term of \(\boldsymbol{\hat{P}}\) and build \(\boldsymbol{P}_{\mathsf{wit}}\) as \(X \cdot \boldsymbol{\hat{P}}_{\mathsf{wit}}(1/X) + \Delta\mathsf{wit}\).

The commitment routine outputs the committed degree-1 polynomials \(\boldsymbol{P}_{\mathsf{wit}}\) and \(\boldsymbol{P}_{\mathsf{rnd}}\), together with their BLC commitment \(h_{\mathrm{lines}}\), the BAVC key and the public auxiliary values.

**Opening routine.** The opening routine of the BLC scheme is described in Algorithm 11. It takes as input a BAVC opening key and a hash digest. Using the routine \(\mathsf{ExpandEvaluationChallenge}\), it expands a pseudo-random evaluation point \(\Delta_{\mathrm{inv}}\) defined as

\[
\Delta_{\mathrm{inv}} \leftarrow \psi([{i^*}^{(0)}, \ldots, {i^*}^{(\tau-1)}])\ ,
\]

where \({i^*}^{(e)}\)’s are pseudo-random values from \(\{0, \ldots, N-1\}\). At the same time, it expands a random \(w_{\mathrm{pow}}\)-bit grinding value \(v_{\mathrm{pow}}\). If the BAVC opening fails, the grinding value \(v_{\mathrm{pow}}\) is not zero or if \(\Delta_{\mathrm{inv}} = 0\) (and hence fails to be invertible), the routine increments a counter and re-expands an other challenge until the three conditions are satisfied. It outputs the counter and the BAVC opening proof.

**Recomputation routine.** The recomputation routine ot the BLC scheme is described in Algorithm 12. It first re-expands the evaluation challenge using \(\mathsf{ExpandEvaluationChallenge}\) and checks \(v_{\mathrm{pow}} = 0\) and \(\Delta_{\mathrm{inv}} \ne 0\). After the check, it deduces the evaluation point \(\Delta := (\Delta_{\mathrm{inv}})^{-1}\). It gets all the opened seeds using \(\mathsf{BAVC.Reconstruct}\), *i.e.* all the seeds except those in \(\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}\). It computes \(\boldsymbol{P}^{(0)}(\phi_{\mathrm{Gray}}({i^*}^{(0)})), \ldots, \boldsymbol{P}^{(\tau-1)}(\phi_{\mathrm{Gray}}({i^*}^{(\tau-1)}))\) using the relation

\[
\forall e,\ \boldsymbol{P}^{(e)}(\phi_{\mathrm{Gray}}({i^*}^{(e)})) = \sum_{i=1, i \ne {i^*}^{(e)}}^{N} \Big( \phi_{\mathrm{Gray}}({i^*}^{(e)}) - \phi_{\mathrm{Gray}}(i) \Big) \cdot \boldsymbol{r}^{(e)}_{\mathsf{rnd},i}\ ,
\]

with \(\boldsymbol{r}^{(e)}_{\mathsf{rnd},i} := \mathsf{PRG.Init}(\mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]})\). It then deduces \(\boldsymbol{P'}^{(e)}(\phi_{\mathrm{Gray}}({i^*}^{(e)}))\) for all \(e\), using the relation

\[
\forall e,\ \boldsymbol{P'}^{(e)}(\phi_{\mathrm{Gray}}({i^*}^{(e)})) = \begin{cases} \boldsymbol{P}^{(e)}(\phi_{\mathrm{Gray}}({i^*}^{(e)})) & \text{if } e = 0 \\ \boldsymbol{P}^{(e)}(\phi_{\mathrm{Gray}}({i^*}^{(e)})) + (\Delta\boldsymbol{r}^{(e)}) \cdot \phi_{\mathrm{Gray}}({i^*}^{(e)}) & \text{otherwise.} \end{cases}
\]

<!-- PDF page 30 -->

**Algorithm 10** \(\mathsf{BLC.Commit}\)

**Input:** a salt \(\mathsf{salt} \in \{0,1\}^{\lambda}\), a root seed \(\mathsf{rseed} \in \{0,1\}^{\lambda}\), and a witness \(\mathsf{wit} \in \mathbb{F}_2^{\lvert\mathsf{wit}\rvert}\)

\(\triangleright\) Phase 1: Expand seeds. \
1: \((\mathsf{seeds}, h_{\mathrm{com}}, \mathsf{key}) \leftarrow \mathsf{BAVC.Commit}(\mathsf{salt}, \mathsf{rseed})\)

\(\triangleright\) Phase 2: Folding. \
2: **for** \(e\) from 0 to \((\tau - 1)\) **do** \
3: &emsp;\(\boldsymbol{r}_{\mathsf{acc}}\mathtt{[}e\mathtt{]} = 0\) \(\triangleright\) \(\boldsymbol{r}_{\mathsf{acc}}\mathtt{[}e\mathtt{]} \in \mathbb{F}_2^{[\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)]\times 1}\) \
4: &emsp;\(\boldsymbol{r}_{\mathsf{base}}\mathtt{[}e\mathtt{]} = 0\) \(\triangleright\) \(\boldsymbol{r}_{\mathsf{base}}\mathtt{[}e\mathtt{]} \in \mathbb{F}_{2^\kappa}^{[\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)]\times 1}\) \
5: &emsp;**for** \(i\) from 0 to \((N - 1)\) **do** \
6: &emsp;&emsp;\(\mathsf{prg} \leftarrow \mathsf{PRG.Init}(\mathsf{seeds}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]}, \mathsf{salt}, e)\) \
7: &emsp;&emsp;\(\boldsymbol{r}_{\mathsf{rnd}} \leftarrow \mathsf{PRG.SampleFieldElements}(\mathsf{prg}, \mathbb{F}_2, \lvert\mathsf{wit}\rvert + (d-1)\lambda + (\lambda + B))\) \
8: &emsp;&emsp;\(\boldsymbol{r}_{\mathsf{acc}}\mathtt{[}e\mathtt{]} \mathrel{\mathtt{+=}} \boldsymbol{r}_{\mathsf{rnd}}\) \
9: &emsp;&emsp;\(\boldsymbol{r}_{\mathsf{base}}\mathtt{[}e\mathtt{]} \mathrel{\mathtt{+=}} \boldsymbol{r}_{\mathsf{rnd}} \cdot \phi_{\mathrm{Gray}}(i)\) \(\triangleright\) \(\phi_{\mathrm{Gray}} : \{0, \ldots, 2^\kappa - 1\} \to \mathbb{F}_2^{1\times\kappa}\) \
10: &emsp;**if** \(e > 0\) **then** \
11: &emsp;&emsp;\(\mathsf{aux}\mathtt{[}e\mathtt{]} \leftarrow \boldsymbol{r}_{\mathsf{acc}}\mathtt{[}0\mathtt{]} - \boldsymbol{r}_{\mathsf{acc}}\mathtt{[}e\mathtt{]}\) \
12: \(\boldsymbol{u} \leftarrow \boldsymbol{r}_{\mathsf{acc}}\mathtt{[}0\mathtt{]}\) \(\triangleright\) \(\boldsymbol{u} \in \mathbb{F}_2^{[\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)]\times 1}\) \
13: \(\boldsymbol{V} \leftarrow [\boldsymbol{r}_{\mathsf{base}}\mathtt{[}0\mathtt{]}, \ldots, \boldsymbol{r}_{\mathsf{base}}\mathtt{[}\tau - 1\mathtt{]}]\) \(\triangleright\) \(\boldsymbol{V} \in \mathbb{F}_2^{[\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)]\times [\tau\cdot\kappa]}\) \
14: \(h_{\mathrm{aux}} = \mathsf{Hash}_{\mathrm{aux}}(h_{\mathrm{com}}, \mathsf{aux}\mathtt{[}1\mathtt{]}, \ldots, \mathsf{aux}\mathtt{[}\tau - 1\mathtt{]})\)

\(\triangleright\) Phase 3: Run consistency check. \
15: \(\boldsymbol{M} \leftarrow \mathsf{ExpandConsistencyChallenge}(h_{\mathrm{aux}})\) \(\triangleright\) \(\boldsymbol{M} \in \mathbb{F}_2^{(\lambda+B)\times(\lvert\mathsf{wit}\rvert+(d-1)\lambda)}\) \
16: \(\boldsymbol{\alpha}'_{\mathsf{plain}} = [\boldsymbol{I}_{\lambda+B} \mid \boldsymbol{M}] \cdot \boldsymbol{u}\) \(\triangleright\) \(\boldsymbol{\alpha}'_{\mathsf{plain}} \in \mathbb{F}_2^{[\lambda+B]\times 1}\) \
17: \(\boldsymbol{\alpha}'_{\mathsf{base}} = [\boldsymbol{I}_{\lambda+B} \mid \boldsymbol{M}] \cdot \boldsymbol{V}\) \(\triangleright\) \(\boldsymbol{\alpha}'_{\mathsf{base}} \in \mathbb{F}_2^{(\lambda+B)\times(\tau\cdot\kappa)}\)

\(\triangleright\) Phase 4: Build lines. \
18: \((\ldots \parallel \boldsymbol{r}_{\mathsf{wit}} \parallel \boldsymbol{r}_{\mathsf{rnd}}) = \boldsymbol{u}\) where \(\lvert\boldsymbol{r}_{\mathsf{wit}}\rvert = \lvert\mathsf{wit}\rvert\) and \(\lvert\boldsymbol{r}_{\mathsf{rnd}}\rvert = \lambda \cdot (d-1)\) \
19: \((\boldsymbol{r}_{\mathsf{base},\mathsf{wit}} \parallel \boldsymbol{r}_{\mathsf{base},\mathsf{rnd}}) = (\psi(\boldsymbol{V}_{(\lambda+B)+1}) \parallel \ldots \parallel \psi(\boldsymbol{V}_{(\lambda+B)+\lvert\mathsf{wit}\rvert+(d-1)\lambda}))\) \
20: \(\triangleright\) \(\psi : \mathbb{F}_2^{\tau\cdot\kappa} \to \mathbb{F}_{2^\lambda}\), \(\boldsymbol{V}_i\)’s are rows of \(\boldsymbol{V}\) \
21: \(\Delta\mathsf{wit} = \mathsf{wit} - \boldsymbol{r}_{\mathsf{wit}}\) \
22: \(P_{\mathsf{wit}}(X) \leftarrow \mathsf{wit} + \boldsymbol{r}_{\mathsf{base},\mathsf{wit}} \cdot X\) \
23: \(P_{\mathsf{rnd}}(X) \leftarrow \boldsymbol{r}_{\mathsf{rnd}} + \boldsymbol{r}_{\mathsf{base},\mathsf{rnd}} \cdot X\)

24: \(h_{\mathrm{lines}} = \mathsf{Hash}_{\mathrm{lines}}(h_{\mathrm{aux}}, \boldsymbol{\alpha}'_{\mathsf{plain}}, \boldsymbol{\alpha}'_{\mathsf{base}}, \Delta\mathsf{wit})\) \
25: \(\mathsf{aux}' \leftarrow (\mathsf{aux} \parallel \boldsymbol{\alpha}'_{\mathsf{plain}} \parallel \Delta\mathsf{wit})\) \
26: **return** \((P_{\mathsf{wit}}, P_{\mathsf{rnd}}, h_{\mathrm{lines}}, \mathsf{key}, \mathsf{aux}')\)

Now, the verifier needs to check the consistency test. After expanding the consistency challenge \(\boldsymbol{M}\) using \(\mathsf{ExpandConsistencyChallenge}\), it computes \(\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}(\phi_{\mathrm{Gray}}({i^*}^{(e)}))\) as \([\boldsymbol{M} \mid \boldsymbol{I}_{\lambda+B}]\boldsymbol{P'}^{(e)}(\phi_{\mathrm{Gray}}({i^*}^{(e)}))\) and deduces the constant term \(\boldsymbol{\alpha'}^{(e)}_{\mathsf{base}}\) of \(\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}\) as \(\boldsymbol{\alpha'}^{(e)}_{\mathsf{base}} := \boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}(\phi_{\mathrm{Gray}}({i^*}^{(e)})) - \boldsymbol{\alpha'}^{(e)}_{\mathsf{plain}} \cdot \phi_{\mathrm{Gray}}({i^*}^{(e)})\).

After hashing the consistency check output \(\{\boldsymbol{P}^{(e)}_{\boldsymbol{\alpha'}}\}_{e<\tau}\), the verifier computes \(\boldsymbol{\hat{P}}(\Delta_{\mathrm{inv}})\) by

<!-- PDF page 31 -->

**Algorithm 11** \(\mathsf{BLC.OpenRandomEvaluation}\)

**Input:** a BAVC opening key \(\mathsf{key}\) and a hash digest \(h_{\mathrm{piop}} \in \{0,1\}^{2\lambda}\)

1: \(\mathsf{ctr} \leftarrow 0\) \(\triangleright\) 32-bit counter \
2: `retry:` \
3: \((\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}, v_{\mathrm{pow}}) \leftarrow \mathsf{ExpandEvaluationChallenge}(h_{\mathrm{piop}}, \mathsf{ctr})\) \
4: \(\Delta_{\mathrm{inv}} \leftarrow \psi([i^*\mathtt{[}0\mathtt{]}, \ldots, i^*\mathtt{[}\tau - 1\mathtt{]}])\) \(\triangleright\) \(\Delta_{\mathrm{inv}} \in \mathbb{F}_{2^\lambda}\) \
5: \(\pi_{\mathsf{BAVC}} \leftarrow \mathsf{BAVC.Open}(\mathsf{key}, \{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau})\) \
6: **if** \(\pi_{\mathsf{BAVC}} = \bot\) or \(v_{\mathrm{pow}} \ne 0\) or \(\Delta_{\mathrm{inv}} = 0\) **then** \
7: &emsp;\(\mathsf{ctr} \leftarrow \mathsf{ctr} + 1\) \
8: &emsp;**goto** `retry` \
9: \(\mathsf{pdecom} = (\mathsf{ctr}, \pi_{\mathsf{BAVC}})\) \
10: **return** \(\mathsf{pdecom}\)

merging the \(\tau\) evaluations \(\boldsymbol{P'}^{(0)}(\phi_{\mathrm{Gray}}({i^*}^{(0)})), \ldots, \boldsymbol{P'}^{(\tau-1)}(\phi_{\mathrm{Gray}}({i^*}^{(\tau-1)}))\) as:

\[
\boldsymbol{\hat{P}}(\Delta_{\mathrm{inv}}) := \psi\Big( \boldsymbol{P'}^{(0)}(\phi_{\mathrm{Gray}}({i^*}^{(0)})), \ldots, \boldsymbol{P'}^{(\tau-1)}(\phi_{\mathrm{Gray}}({i^*}^{(\tau-1)})) \Big) \in \mathbb{F}_{2^\lambda}^{\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)}.
\]

They get \(\boldsymbol{\hat{P}}_{\mathsf{wit}}(\Delta_{\mathrm{inv}})\) as the \(\lvert\mathsf{wit}\rvert\) first coordinates of \(\boldsymbol{\hat{P}}(\Delta_{\mathrm{inv}})\) and \(\boldsymbol{\hat{P}}_{\mathsf{rnd}}(\Delta_{\mathrm{inv}})\) as the \(\lambda\cdot(d-1)\) next coordinates. Then the routine computes \(\boldsymbol{p}_{\mathsf{rnd}} := \boldsymbol{P}_{\mathsf{rnd}}(\Delta)\) as \(\Delta \cdot \boldsymbol{\hat{P}}_{\mathsf{rnd}}(\Delta_{\mathrm{inv}})\) and \(\boldsymbol{p}_{\mathsf{wit}} := \boldsymbol{P}_{\mathsf{wit}}(\Delta)\) as \(\Delta \cdot \boldsymbol{\hat{P}}_{\mathsf{rnd}}(\Delta_{\mathrm{inv}}) + \Delta\mathsf{wit}\).

The reconstruction routine outputs the evaluations \(\boldsymbol{p}_{\mathsf{wit}}\) and \(\boldsymbol{p}_{\mathsf{rnd}}\), together with the evaluation point \(\Delta\) and the BLC commitment \(h_{\mathrm{lines}}\).

<!-- PDF page 32 -->

**Algorithm 12** \(\mathsf{BLC.RecomputeEvaluation}\)

**Input:** a BLC auxiliary value \(\mathsf{aux}'\), a BLC opening \(\mathsf{pdecom}\), a salt \(\mathsf{salt} \in \{0,1\}^{\lambda}\) and a hash digest \(h_{\mathrm{piop}} \in \{0,1\}^{2\lambda}\)

\(\triangleright\) Phase 1: Get evaluation point \
1: \((\mathsf{ctr}, \pi_{\mathsf{BAVC}}) = \mathsf{pdecom}\) \
2: \((\mathsf{aux} \parallel \boldsymbol{\alpha}'_{\mathsf{plain}} \parallel \Delta\mathsf{wit}) \leftarrow \mathsf{aux}'\) \
3: \((\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}, v_{\mathrm{pow}}) \leftarrow \mathsf{ExpandEvaluationChallenge}(h_{\mathrm{piop}}, \mathsf{ctr})\) \
4: \(\Delta_{\mathrm{inv}} \leftarrow \psi([i^*\mathtt{[}0\mathtt{]}, \ldots, i^*\mathtt{[}\tau - 1\mathtt{]}])\) \(\triangleright\) \(\Delta_{\mathrm{inv}} \in \mathbb{F}_{2^\lambda}\) \
5: **if** \(v_{\mathrm{pow}} \ne 0\) or \(\Delta_{\mathrm{inv}} = 0\) **then** \
6: &emsp;**return** \((\bot, \bot, \bot, \bot)\) \
7: \(\Delta \leftarrow (\Delta_{\mathrm{inv}})^{-1}\)

\(\triangleright\) Phase 2: Expand seeds. \
8: \(h_{\mathrm{com}}, \mathsf{seeds} \leftarrow \mathsf{BAVC.Reconstruct}(\{i^*\mathtt{[}e\mathtt{]}\}_{e<\tau}, \pi_{\mathsf{BAVC}}, \mathsf{salt})\)

\(\triangleright\) Phase 3: Folding. \
9: **for** \(e\) from 0 to \((\tau - 1)\) **do** \
10: &emsp;\(\boldsymbol{r}_{\mathsf{eval}}\mathtt{[}e\mathtt{]} = 0\) \(\triangleright\) \(\boldsymbol{r}_{\mathsf{eval}}\mathtt{[}e\mathtt{]} \in \mathbb{F}_{2^\kappa}^{[\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)]\times 1}\) \
11: &emsp;**for** \(i \in \{0, \ldots, (N - 1)\}\backslash i^*\mathtt{[}e\mathtt{]}\) **do** \
12: &emsp;&emsp;\(\mathsf{prg} \leftarrow \mathsf{PRG.Init}(\mathsf{seed}\mathtt{[}e\mathtt{]}\mathtt{[}i\mathtt{]}, \mathsf{salt}, e)\) \
13: &emsp;&emsp;\(\boldsymbol{r}_{\mathsf{rnd}} \leftarrow \mathsf{PRG.SampleFieldElements}(\mathsf{prg}, \mathbb{F}_2, \lvert\mathsf{wit}\rvert + (d-1)\lambda + (\lambda + B))\) \
14: &emsp;&emsp;\(\boldsymbol{r}_{\mathsf{share}}\mathtt{[}e\mathtt{]} \mathrel{\mathtt{+=}} \boldsymbol{r}_{\mathsf{rnd}} \cdot (\phi_{\mathrm{Gray}}(i^*\mathtt{[}e\mathtt{]}) - \phi_{\mathrm{Gray}}(i))\) \(\triangleright\) \(\phi_{\mathrm{Gray}} : \{0, \ldots, 2^\kappa - 1\} \to \mathbb{F}_2^{1\times[\kappa]}\) \
15: &emsp;**if** \(e > 0\) **then** \
16: &emsp;&emsp;\(\boldsymbol{r}_{\mathsf{share}}\mathtt{[}e\mathtt{]} \mathrel{\mathtt{+=}} \mathsf{aux}\mathtt{[}e\mathtt{]} \cdot \phi_{\mu_e}(i^*\mathtt{[}e\mathtt{]})\) \
17: \(\boldsymbol{Q} \leftarrow [\boldsymbol{r}_{\mathsf{share}}\mathtt{[}0\mathtt{]}, \ldots, \boldsymbol{r}_{\mathsf{share}}\mathtt{[}\tau - 1\mathtt{]}]\) \(\triangleright\) \(\boldsymbol{Q} \in \mathbb{F}_2^{[\lvert\mathsf{wit}\rvert+(d-1)\lambda+(\lambda+B)]\times [\tau\cdot\kappa]}\) \
18: \(h_{\mathrm{aux}} = \mathsf{Hash}_{\mathrm{aux}}(h_{\mathrm{com}}, \mathsf{aux}\mathtt{[}1\mathtt{]}, \ldots, \mathsf{aux}\mathtt{[}\tau - 1\mathtt{]})\)

\(\triangleright\) Phase 4: Run consistency check. \
19: \(\boldsymbol{M} \leftarrow \mathsf{ExpandConsistencyChallenge}(h_{\mathrm{aux}})\) \(\triangleright\) \(\boldsymbol{M} \in \mathbb{F}_2^{(\lambda+B)\times(\lvert\mathsf{wit}\rvert+(d-1)\lambda)}\) \
20: \(\boldsymbol{\alpha}'_{\mathsf{eval}} \leftarrow [\boldsymbol{I}_{\lambda+B} \mid \boldsymbol{M}] \cdot \boldsymbol{Q}\) \(\triangleright\) \(\boldsymbol{\alpha}'_{\mathsf{eval}} \in \mathbb{F}_2^{[\lambda+B]\times[\tau\cdot\kappa]}\) \
21: \(\boldsymbol{\alpha}'_{\mathsf{base}} \leftarrow \boldsymbol{\alpha}'_{\mathsf{eval}} - \boldsymbol{\alpha}'_{\mathsf{plain}} \cdot \Delta_{\mathrm{inv}}\) \(\triangleright\) \(\boldsymbol{\alpha}'_{\mathsf{base}} \in \mathbb{F}_2^{[\lambda+B]\times[\tau\cdot\kappa]}\)

\(\triangleright\) Phase 5: Build line evaluation. \
22: \((\boldsymbol{r}_{\mathsf{eval},\mathsf{wit}} \parallel \boldsymbol{r}_{\mathsf{eval},\mathsf{rnd}}) = (\psi(\boldsymbol{Q}_{\lambda+B+1}) \parallel \ldots \parallel \psi(\boldsymbol{Q}_{(\lambda+B)+\lvert\mathsf{wit}\rvert+(d-1)\lambda}))\) \
23: \(\triangleright\) \(\psi : \mathbb{F}_2^{\tau\cdot\kappa} \to \mathbb{F}_{2^\lambda}\), \(\boldsymbol{Q}_i\)’s are rows of \(\boldsymbol{Q}\) \
24: \(\boldsymbol{p}_{\mathsf{wit}} \leftarrow \Delta\mathsf{wit} + (\Delta \cdot \boldsymbol{r}_{\mathsf{eval},\mathsf{wit}})\) \
25: \(\boldsymbol{p}_{\mathsf{rnd}} \leftarrow \Delta \cdot \boldsymbol{r}_{\mathsf{eval},\mathsf{rnd}}\)

26: \(h_{\mathrm{lines}} = \mathsf{Hash}_{\mathrm{lines}}(h_{\mathrm{aux}}, \boldsymbol{\alpha}'_{\mathsf{plain}}, \boldsymbol{\alpha}'_{\mathsf{base}})\) \
27: **return** \((\Delta, \boldsymbol{p}_{\mathsf{wit}}, \boldsymbol{p}_{\mathsf{rnd}}, h_{\mathrm{lines}})\)

<!-- PDF page 33 -->

#### 3.2.6 PIOP protocol

As explained in Section 2.1 and Section 3.1, the PIOP protocol aims to compute the degree-\(d\) polynomial \(P_\alpha\) such that

\[
P_\alpha(X) = P_0(X) \cdot X + \sum_{j=1}^{m} \gamma_j \cdot f_j(P_1(X), \ldots, P_{\lvert\mathsf{wit}\rvert}(X)).
\]

where

- \(P_1, \ldots, P_{\lvert\mathsf{wit}\rvert}\) are the witness polynomials, *i.e.* \(\boldsymbol{P}_{\mathsf{wit}} := \big(P_1, \ldots, P_{\lvert\mathsf{wit}\rvert}\big)\);
- \(P_0\) is the degree-\((d-1)\) masking polynomial built as

  \[
  P_0(X) := \sum_{i=0}^{d-2} \left( \sum_{j=0}^{\lambda-1} \xi^j \cdot P_{\mathsf{rnd},i,j}(X) \right) \cdot X^{d-2-i}
  \]

  with \(\boldsymbol{P}_{\mathsf{rnd}} := (P_{\mathsf{rnd},0,0}, \ldots, P_{\mathsf{rnd},0,\lambda-1}, \ldots, P_{\mathsf{rnd},d-2,0}, \ldots, P_{\mathsf{rnd},d-2,\lambda-1})\) and \((1, \xi, \xi^2 \ldots)\) is a \(\mathbb{F}_2\)-basis of \(\mathbb{F}_{2^\lambda}\);

- \(\{f_j\}_j\) are the degree-\(d\) polynomial contraints that the \(\mathsf{SD\text{-}in\text{-}the\text{-}Head\text{-}3}\) witness \(\mathsf{wit}\) should satisfy (see Section 2.2).

We have two types of polynomial constraints:

1. The first constraints consist of checking that the elementary vectors used to build the chunks of \(\boldsymbol{x}\) by tensor products have exactly one non-zero coordinate. Since the last coordinates of those vectors is discarded from the witness (and then recovered as 1 minus the sum of the other coordinates), we actually need to check that there is at most one non-zero coordinate.
2. The other constraints consist of checking that the vector \(\boldsymbol{x}\) obtained by concatenating the tensor products of the elementary vectors satisfies the linear relation \(\boldsymbol{y} = \boldsymbol{H}\boldsymbol{x}\).

**Parsing the input polynomials.** The PIOP protocol takes the input vector polynomials \(\boldsymbol{P}_{\mathsf{wit}}\) and \(\boldsymbol{P}_{\mathsf{rnd}}\). The vector polynomial \(\boldsymbol{P}_{\mathsf{wit}} := \big(P_1, \ldots, P_{\lvert\mathsf{wit}\rvert}\big)\) encodes the RSD witness \(\mathsf{wit}\), a bit-string made of the decomposition of the RSD solution \(\boldsymbol{x}\) as elementary vectors (input of tensor products). The RSD witness \(\mathsf{wit}\) can be parsed as bits \(\{w_{i,j,k}\}_{i,j,k}\), where \(w_{i,j,k}\) is the \(k^{\mathrm{th}}\) coordinates of the \(j^{\mathrm{th}}\) elementary vector in the tensor product of the \(i^{\mathrm{th}}\) chunk of the RSD solution \(\boldsymbol{x}\). By parsing \(\boldsymbol{P}_{\mathsf{wit}}\) in the same way, we can get the degree-1 polynomials \(\{P_{w_{i,j,k}}\}_{i,j,k}\) that encode the bits \(\{w_{i,j,k}\}_{i,j,k}\).

The vector \(\boldsymbol{P}_{\mathsf{rnd}} := (P_{\mathsf{rnd},1,1}, \ldots, P_{\mathsf{rnd},1,\lambda}, \ldots, P_{\mathsf{rnd},d-1,1}, \ldots, P_{\mathsf{rnd},d-1,\lambda})\) contains \(\lambda \cdot (d-1)\) degree-1 polynomials with leading term from \(\mathbb{F}_{2^\lambda}\) and constant term from \(\mathbb{F}_2\). These polynomials are used to build a degree-\((d-1)\) random polynomial \(P_0 \in \mathbb{F}_{2^\lambda}[X]\) as:

\[
P_0(X) := \sum_{i=0}^{d-2} \left( \sum_{j=0}^{\lambda-1} \xi^j \cdot P_{\mathsf{rnd},i,j}(X) \right) \cdot X^i .
\]

We describe in Algorithm 13 the routine that takes as inputs the vector polynomials \(\boldsymbol{P}_{\mathsf{wit}}\) and \(\boldsymbol{P}_{\mathsf{rnd}}\) and outputs the set of degree-1 polynomials \(\{P_{w_{i,j,k}}\}_{i,j,k}\) that encode the bits \(\{w_{i,j,k}\}_{i,j,k}\)

<!-- PDF page 34 -->

of the decomposition of the RSD solution and the degree-\((d-1)\) polynomial \(P_0\). We then describe in Algorithm 14 the routine that takes as inputs the vectors \(p_{\mathsf{wit}} := \boldsymbol{P}_{\mathsf{wit}}(\Delta) \in \mathbb{F}_{2^\lambda}^{\lvert\mathsf{wit}\rvert}\) and \(p_{\mathsf{rnd}} := \boldsymbol{P}_{\mathsf{rnd}}(\Delta) \in \mathbb{F}_{2^\lambda}^{\lvert\mathsf{rnd}\rvert}\) and outputs the set \(\{P_{w_{i,j,k}}(\Delta)\}_{i,j,k}\) and the value \(P_0(\Delta)\), for some field element \(\Delta \in \mathbb{F}_{2^\lambda}\).

**Algorithm 13** \(\mathsf{PIOP.Prover.Format}\)

**Input:** two degree-1 vector polynomials \(\boldsymbol{P}_{\mathsf{wit}}\) and \(\boldsymbol{P}_{\mathsf{rnd}}\).

1: \(\mathsf{ind} \leftarrow 0\) \
2: **for** \(i\) from \(0\) to \(w-1\) **do** \
3: &emsp; **for** \(j\) from \(0\) to \(d-1\) **do** \
4: &emsp;&emsp; **for** \(k\) from \(0\) to \(\mu_j - 2\) **do** \
5: &emsp;&emsp;&emsp; \(P_{w_{i,j,k}} \leftarrow (P_{\mathsf{wit}})_{\mathsf{ind}}\) &emsp; \(\triangleright\) Degree-1 polynomial \
6: &emsp;&emsp;&emsp; \(\mathsf{ind} \leftarrow \mathsf{ind} + 1\) \
7: \(P_0(X) \leftarrow \sum_{i=0}^{d-2} \Big( \sum_{j=0}^{\lambda-1} \xi^j \cdot (P_{\mathsf{rnd}}(X))_{i\lambda+j} \Big) \cdot X^{d-2-i}\) &emsp; \(\triangleright\) Degree-\((d-1)\) polynomial \
8: **return** \(\{P_{w_{i,j,k}}\}_{i,j,k}\), \(P_0\)

**Algorithm 14** \(\mathsf{PIOP.Verifier.Format}\)

**Input:** a field element \(\Delta \in \mathbb{F}_{2^\lambda}\), two vectors \(p_{\mathsf{wit}}\) and \(p_{\mathsf{rnd}}\) &emsp; \(\triangleright\) \(p_{\mathsf{wit}} := \boldsymbol{P}_{\mathsf{wit}}(\Delta)\), \(p_{\mathsf{rnd}} := \boldsymbol{P}_{\mathsf{rnd}}(\Delta)\)

1: \(\mathsf{ind} \leftarrow 0\) \
2: **for** \(i\) from \(0\) to \(w-1\) **do** \
3: &emsp; **for** \(j\) from \(0\) to \(d-1\) **do** \
4: &emsp;&emsp; **for** \(k\) from \(0\) to \(\mu_j - 2\) **do** \
5: &emsp;&emsp;&emsp; \(p_{w_{i,j,k}} \leftarrow (p_{\mathsf{wit}})_{\mathsf{ind}}\) \
6: &emsp;&emsp;&emsp; \(\mathsf{ind} \leftarrow \mathsf{ind} + 1\) \
7: \(p_0 \leftarrow \sum_{i=0}^{d-2} \Big( \sum_{j=0}^{\lambda-1} \xi^j \cdot (p_{\mathsf{rnd}})_{i\lambda+j} \Big) \cdot \Delta^{d-2-i}\) \
8: **return** \(\{p_{w_{i,j,k}}\}_{i,j,k}\), \(p_0\)

**Checking elementary vectors.** To check that a binary vector \((w_{i,j,0}, \ldots, w_{i,j,\mu_j-2}) \in \mathbb{F}_2^{\mu_j-1}\) has at most one non-zero coordinate, we check that for all \(k \neq k'\), we have \(w_{i,j,k} \cdot w_{i,j,k'} = 0\). However, to avoid performing \(O(\mu_j^2)\) multiplications, we instead check that the polynomial \(D_{i,j} \in \mathbb{F}_2[Y]\) defined as:

\[
D_{i,j}(Y) := \left( \sum_{k=0}^{\mu_j-2} Y^k \cdot w_{i,j,k} \right) \cdot \left( \sum_{k=0}^{\mu_j-3} Y^{(\mu_j-1)k} \cdot w_{i,j,k} \right) - \left( \sum_{k=0}^{\mu_j-3} Y^{\mu_j \cdot k} \cdot w_{i,j,k} \right)
\]

equals \(0 \in \mathbb{F}_2[Y]\) for all \(1 \le i \le w\) and \(1 \le j \le d\). For our considered parameters, the degree of these polynomials always satisfies

\[
\deg(D_{i,j}) = (\mu_j - 3) \cdot \mu_j + 1 < 32 \ .
\]

Moreover, we always have \(d \le 4\). Those two upper bounds imply:

\[
\forall\, 1 \le j \le d,\ D_{i,j}(Y) = 0 \in \mathbb{F}_2[Y] \;\;\Leftrightarrow\;\; \sum_{j=1}^{d} \xi^{32(j-1)} \cdot D_{i,j}(\xi) = 0 \in \mathbb{F}_{2^\lambda} \ .
\]

<!-- PDF page 35 -->

The check of the elementary vectors hence reduces to checking the right-hand side of the above equivalence.

Looking ahead, these relations will be batched using random coefficients for the definition of the polynomial \(P_\alpha\). Let \(\boldsymbol{v}' = (v'_1, \ldots, v'_w) \in \mathbb{F}_{2^\lambda}^w\) the vector with coordinates defined as

\[
v'_i = \sum_{j=1}^{d} \xi^{32(j-1)} \cdot D_{i,j}(\xi) \ , \tag{6}
\]

and let \(\boldsymbol{\gamma}' \in \mathbb{F}_{2^\lambda}^w\) be the challenge from the verifier. Checking the elementary vectors shall consist in checking \(\boldsymbol{\gamma}'^{\top} \cdot \boldsymbol{v}' = 0\) which implies \(\boldsymbol{v}' = 0\) with overwhelming probability over the randomness of \(\boldsymbol{\gamma}'\).

The routine \(\mathsf{PIOP.Prover.UnitaryCheck}\) performs the computation of \(D_{i,j}(\xi)\) from a prover standpoint, where each witness bit \(w_{i,j,k}\) is encoded through a degree-1 polynomial \(P_{w_{i,j,k}}(X)\). The routine \(\mathsf{PIOP.Verifier.UnitaryCheck}\) performs the computation of \(D_{i,j}(\xi)\) from a verifier standpoint, where each witness bit \(w_{i,j,k}\) is encoded through a polynomial evaluation \(p_{w_{i,j,k}} := P_{w_{i,j,k}}(\Delta)\).

**Algorithm 15** \(\mathsf{PIOP.Prover.UnitaryCheck}\)

**Input:** arity \(\mu_j\), degree-1 polynomials \(P_{w_{i,j,0}}(X), \ldots, P_{w_{i,j,\mu_j-2}}(X) \in \mathbb{F}_{2^\lambda}[X]\) for which the constant terms are \(w_{i,j,0}, \ldots, w_{i,j,\mu_j-2} \in \mathbb{F}_2\).

1: \(\mathsf{sum}_1 \leftarrow \sum_{k=0}^{\mu_j-2} \xi^k \cdot P_{w_{i,j,k}}(X)\) \
2: \(\mathsf{sum}_2 \leftarrow \sum_{k=0}^{\mu_j-3} \xi^{(\mu_j-1)k} \cdot P_{w_{i,j,k}}(X)\) \
3: \(\mathsf{sum}_3 \leftarrow \sum_{k=0}^{\mu_j-3} \xi^{\mu_j \cdot k} \cdot P_{w_{i,j,k}}(X)\) \
4: **return** \(\mathsf{sum}_1 \cdot \mathsf{sum}_2 - \mathsf{sum}_3\) &emsp; \(\triangleright\) Degree-1 polynomial (since the witness is well-built)

**Algorithm 16** \(\mathsf{PIOP.Verifier.UnitaryCheck}\)

**Input:** arity \(\mu_j\), evaluations \(p_{w_{i,j,0}}, \ldots, p_{w_{i,j,\mu_j-2}} \in \mathbb{F}_{2^\lambda}\) &emsp; \(\triangleright\) \(\forall k,\ p_{w_{i,j,k}} := P_{w_{i,j,k}}(\Delta)\)

1: \(\mathsf{sum}_1 \leftarrow \sum_{k=0}^{\mu_j-2} \xi^k \cdot p_{w_{i,j,k}}\) \
2: \(\mathsf{sum}_2 \leftarrow \sum_{k=0}^{\mu_j-3} \xi^{(\mu_j-1)k} \cdot p_{w_{i,j,k}}\) \
3: \(\mathsf{sum}_3 \leftarrow \sum_{k=0}^{\mu_j-3} \xi^{\mu_j \cdot k} \cdot p_{w_{i,j,k}}\) \
4: **return** \(\mathsf{sum}_1 \cdot \mathsf{sum}_2 - \mathsf{sum}_3\)

**Checking RSD linear constraints.** We need to check the relation \(\boldsymbol{H}\boldsymbol{x} = \boldsymbol{y}\) where \(\boldsymbol{x} = (e_0 \parallel \ldots \parallel e_{w-1})\) is built as the concatenation of the elementary vectors \(e_i\) resulting from the tensor products. Namely, we need to check

\[
\boldsymbol{v} := \sum_{i=0}^{w-1} \sum_{j=0}^{m-1} (e_i)_j \cdot \boldsymbol{h}_{i \cdot m + j} - \boldsymbol{y} = (0, \ldots, 0) \in \mathbb{F}_2^{n-k} \ ,
\]

where \([\boldsymbol{h}_0 \mid \boldsymbol{h}_1 \mid \ldots \mid \boldsymbol{h}_{n-1}] = \boldsymbol{H}\).

Looking ahead, the coordinates of this vector (encoded as polynomials) will be batched using random coefficients in the computation of \(P_\alpha\). To make this batching more efficient, we embed

<!-- PDF page 36 -->

blocks from \(\mathbb{F}_2^\lambda\) into elements of \(\mathbb{F}_{2^\lambda}\). Let \(\phi\) be the linear \(\mathbb{F}_2\)-linear field-embedding isomorphism:

\[
\phi : (v_1, \ldots, v_\lambda) \in \mathbb{F}_2^\lambda \mapsto \sum_{i=1}^{\lambda} v_i \cdot \xi^{i-1} \ ,
\]

and let \(\Phi\) be its block-wise variant:

\[
\Phi : \boldsymbol{v} \in \mathbb{F}_2^{n-k} \mapsto \big( \phi(v_1, \ldots, v_\lambda), \ldots, \phi(\ldots, v_{n-k}, 0, \ldots, 0) \big) \ \in \mathbb{F}_{2^\lambda}^{\left\lceil \frac{n-k}{\lambda} \right\rceil} \ , \tag{7}
\]

where the last block is padded with \(\lambda \cdot \left\lceil \frac{n-k}{\lambda} \right\rceil - (n-k)\) zeros. We have

\[
\boldsymbol{v} = 0 \in \mathbb{F}_2^{n-k} \;\;\Leftrightarrow\;\; \Phi(\boldsymbol{v}) = 0 \in \mathbb{F}_{2^\lambda}^{\left\lceil \frac{n-k}{\lambda} \right\rceil} \ .
\]

Now let \(\boldsymbol{\gamma} \in \mathbb{F}_{2^\lambda}^{\left\lceil \frac{n-k}{\lambda} \right\rceil}\) be the challenge from the verifier. Checking the RSD linear constraints shall consist in checking \(\boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{v}) = 0\) which implies \(\Phi(\boldsymbol{v}) = 0\) (and hence \(\boldsymbol{v} = 0\)) with overwhelming probability over the randomness of \(\boldsymbol{\gamma}\). Then we observe that \(\boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{v})\) can be written as:

\[
\boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{v}) = \sum_{i=0}^{w-1} \sum_{j=0}^{m-1} (e_i)_j \cdot h_{i \cdot m + j}^{[\gamma]} - y^{[\gamma]} \ , \tag{8}
\]

where

\[
h_j^{[\gamma]} := \boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{h}_j) \;\; \forall\, 0 \le j \le n-1 \quad \text{and} \quad y_j^{[\gamma]} := \boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{y}) \ . \tag{9}
\]

**Mux tree for efficient evaluation.** To compute \(\boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{v})\), either as polynomial encoding on the prover side (i.e., in the computation of \(P_\alpha\)) or as evaluation encoding on the verifier side (i.e., in the computation of \(P_\alpha(\Delta)\)), a natural option would be to expand each elementary vector \(e_i\) from the witness bits \(\{w_{i,j,k}\}_{j,k}\) and evaluate Equation 8. However, this approach would involve many field multiplications. We instead rely on a multiplexer tree (or “mux tree” for short).

For a vector \(\boldsymbol{b} = (b_0, \ldots, b_{\mu_j-2}) \in \{0,1\}^{\mu_j-1}\) such that \(w_H(\boldsymbol{b}) \le 1\), and a vector \(\boldsymbol{u} = (u_0, \ldots, u_{\mu_j}) \in \mathbb{F}_{2^\lambda}^{\mu_j}\), we define the \(\mu_j\)-to-1 multiplexer gate as follows:

\[
\mathsf{Mux}_{\mu_j} : (\boldsymbol{b}, \boldsymbol{u}) \longmapsto \begin{cases} u_0 & \text{if } \boldsymbol{b} = 0 \\ u_1 & \text{if } b_0 = 1 \\ & \quad \vdots \\ u_{\mu_j-1} & \text{if } b_{\mu_j-2} = 1 \end{cases}
\]

This gate can be efficiently implemented using \(\mu_j - 1\) multiplications:

\[
\mathsf{Mux}_{\mu_j}(\boldsymbol{b}, \boldsymbol{u}) = u_0 + \sum_{j=1}^{\mu_j-1} b_{j-1} \cdot (u_j - u_0).
\]

As explained in Section 2.2, the elementary vectors \(e_i\)’s composing the RSD solution \(\boldsymbol{x} = (e_0 \parallel \ldots \parallel e_{m-1})\) are defined as:

\[
e_i \leftarrow \begin{pmatrix} b_{i,1,1} \\ b_{i,1,2} \\ \vdots \\ b_{i,1,\mu_1-1} \\ 1 - \sum_k b_{i,1,k} \end{pmatrix} \otimes \begin{pmatrix} b_{i,2,1} \\ b_{i,2,2} \\ \vdots \\ b_{i,2,\mu_2-1} \\ 1 - \sum_k b_{i,2,k} \end{pmatrix} \otimes \ldots \otimes \begin{pmatrix} b_{i,d,1} \\ b_{i,d,2} \\ \vdots \\ b_{i,d,\mu_d-1} \\ 1 - \sum_k b_{i,d,k} \end{pmatrix} \in \mathbb{F}^{n/w}.
\]

<!-- PDF page 37 -->

For all \(i\), we can observe that computing \(\sum_{j=0}^{m} (e_i)_j \cdot h_{i \cdot m+j}^{[\gamma]}\) is equivalent to computing the root \(\mathsf{node}_{d,0}\) of a mux tree with arities \((\mu_1, \ldots, \mu_d)\). Formally, for all \(0 \le j \le d\) and \(0 \le \ell < \mu_{j+1} \cdot \ldots \cdot \mu_d\), let

\[
\mathsf{node}_{j,\ell} = \begin{cases} h_{i \cdot m+\ell}^{[\gamma]} & \text{if } j = 0 \text{ (the tree leaves)} \\ \mathsf{Mux}_{\mu_j} \Big( \boldsymbol{b}_{i,j}, (\mathsf{node}_{j-1,\mu_j \cdot h}, \ldots, \mathsf{node}_{j-1,\mu_j \cdot (\ell+1)-1}) \Big) & \text{if } j > 0 \text{ (the tree nodes)} \end{cases}
\]

where \(\boldsymbol{b}_{i,j} := (b_{i,j,1}, \ldots, b_{i,j,\mu_j-1})\). We denote \(\mathsf{MuxTree}((h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}), \{\boldsymbol{b}_{i,j}\}_j)\) the root of the mux tree. Equation 8 now rewrites as:

\[
\boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{v}) = \sum_{i=0}^{w-1} \mathsf{MuxTree}((h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}), \{\boldsymbol{b}_{i,j}\}_j) \ .
\]

We describe in Algorithm 17 the computation of the mux-tree root from the prover standpoint, where each witness bit \(w_{i,j,k}\) is encoded through a degree-1 polynomial \(P_{w_{i,j,k}}(X)\). We then describe in Algorithm 18 the computation of the mux-tree root from the verifier standpoint, where each witness bit \(w_{i,j,k}\) is encoded through a polynomial evaluation.

**Algorithm 17** \(\mathsf{PIOP.Prover.MuxTree}\)

**Input:** coefficients \((h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}) \in \mathbb{F}_{2^\lambda}^m\), \
&emsp;&emsp; degree-1 polynomials \(\{(P_{w_{i,j,0}}(X), \ldots, P_{w_{i,j,\mu_j-2}}(X))\}_j\) of \(\mathbb{F}_{2^\lambda}[X]\)

1: \((\mathsf{node}_{0,0}, \ldots, \mathsf{node}_{0,m-1}) \leftarrow (h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]})\) &emsp; \(\triangleright\) degree-0 polynomials \
2: **for** \(j\) from \(1\) to \(d\) **do** \
3: &emsp; **for** \(h\) from \(0\) to \(\mu_{j+1} \cdot \ldots \cdot \mu_d - 1\) **do** \
4: &emsp;&emsp; \(\mathsf{node}_{j,\ell} \leftarrow \mathsf{node}_{j-1,\mu_j \cdot h} + \sum_{k=0}^{\mu_j-2} P_{w_{i,j,k}}(X) \cdot \Big( \mathsf{node}_{j-1,\mu_j \cdot h+(1+k)} - \mathsf{node}_{j-1,\mu_j \cdot h} \Big)\) &emsp; \(\triangleright\) degree-\(j\) polynomials \
5: **return** \(\mathsf{node}_{d,0}\) &emsp; \(\triangleright\) degree-\(d\) polynomial

**Algorithm 18** \(\mathsf{PIOP.Verifier.MuxTree}\)

**Input:** coefficients \((h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}) \in \mathbb{F}_{2^\lambda}^m\), \
&emsp;&emsp; evaluations \(\{(p_{w_{i,j,0}}, \ldots, p_{w_{i,j,\mu_j-2}})\}_j \in \mathbb{F}_{2^\lambda}^{\mu_1-1} \times \ldots \times \mathbb{F}_{2^\lambda}^{\mu_d-1}\) &emsp; \(\triangleright\) \(p_{w_{i,j,k}} := P_{w_{i,j,k}}(\Delta)\)

1: \((\mathsf{node}_{0,0}, \ldots, \mathsf{node}_{0,m-1}) \leftarrow (h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]})\) \
2: **for** \(j\) from \(1\) to \(d\) **do** \
3: &emsp; **for** \(h\) from \(0\) to \(\mu_{j+1} \cdot \ldots \cdot \mu_d - 1\) **do** \
4: &emsp;&emsp; \(\mathsf{node}_{j,h} \leftarrow \mathsf{node}_{j-1,\mu_j \cdot h} + \sum_{k=0}^{\mu_j-2} p_{w_{i,j,k}} \cdot \Big( \mathsf{node}_{j-1,\mu_j \cdot h+(1+k)} - \mathsf{node}_{j-1,\mu_j \cdot h} \Big)\) \
5: **return** \(\mathsf{node}_{d,0}\)

**PIOP Prototocol.** We describe in Algorithm 19 the prover’s computation in the PIOP protocol, namely how the prover compute the polynomial \(P_\alpha\) from the masking polynomial \(P_0\) and the witness \(\boldsymbol{P}_{\mathsf{wit}} := \big(P_1, \ldots, P_{\lvert\mathsf{wit}\rvert}\big)\). The first step consists in formatting the input polynomials

<!-- PDF page 38 -->

using the routine \(\mathsf{PIOP.Prover.Format}\): it parses the vector polynomial \(\boldsymbol{P}_{\mathsf{wit}}\) as \(\{P_{w_{i,j,k}}\}_{i,j,k}\) and builds the degree-\((d-1)\) masking polynomial \(P_0\) from the degree-1 vector polynomial \(P_{\mathsf{rnd}}\). Next, the verifier challenge \((\boldsymbol{\gamma'}, \boldsymbol{\gamma})\), i.e., the randomness for batching the relations, is generated by hashing the BLC commitment \(h_{\mathrm{lines}}\). Then the batched field-embedded elements \(\{h_j^{[\gamma]}\}\) and \(y^{[\gamma]}\) are computed (see Equation 9). Finally, the polynomial \(P_\alpha\) is computed as:

\[
\begin{aligned}
P_\alpha(X) &= P_0(X) \cdot X + \sum_{j} \gamma_j \cdot f_j(P_1(X), \ldots, P_{\lvert\mathsf{wit}\rvert}(X)). \\
&= P_0(X) \cdot X \\
&\quad + \underbrace{\sum_{i=0}^{w-1} \mathsf{PIOP.Prover.MuxTree} \Big( (h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}), \{P_{w_{i,j,k}}(X)\}_{j,k} \Big)}_{\text{polynomial encoding } \boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{v})} \\
&\quad + \underbrace{\sum_{i=0}^{w-1} \gamma'_i \cdot \sum_{j=0}^{d-1} \xi^{32(j-1)} \cdot \mathsf{PIOP.Prover.UnitaryCheck}(\mu_j, \{P_{w_{i,j,k}}(X)\}_k)}_{\text{polynomial encoding } \boldsymbol{\gamma'}^{\top} \cdot \boldsymbol{v'}}
\end{aligned}
\]

**Algorithm 19** \(\mathsf{PIOP.Prover.Run}\)

**Input:** two vector polynomials \(P_{\mathsf{wit}} \in (\mathbb{F}_{2^\lambda}[X])^{\lvert\mathsf{wit}\rvert}\) and \(P_{\mathsf{rnd}} \in (\mathbb{F}_{2^\lambda}[X])^{\lvert\mathsf{rnd}\rvert}\), a hash digest \(h_{\mathrm{lines}} \in \{0,1\}^{2\lambda}\) and the regular syndrome instance \((\boldsymbol{H'}, \boldsymbol{y})\). \
**Output:** a degree-\(d\) polynomial \(P_\alpha\) of \(\mathbb{F}_{2^\lambda}[X]\)

1: \(\big( \{P_{w_{i,j,k}}\}_{i,j,k}, P_0 \big) \leftarrow \mathsf{PIOP.Prover.Format}(P_{\mathsf{wit}}, P_{\mathsf{rnd}})\) \
2: \((\boldsymbol{\gamma}, \boldsymbol{\gamma'}) \leftarrow \mathsf{ExpandBatchingChallenge}(h_{\mathrm{lines}})\) &emsp; \(\triangleright\) \(\boldsymbol{\gamma} \in \mathbb{F}_{2^\lambda}^{\left\lceil \frac{n-k}{\lambda} \right\rceil}, \boldsymbol{\gamma'} \in \mathbb{F}_{2^\lambda}^w\) \
3: \(\Big( \{h_j^{[\gamma]}\}_j, y^{[\gamma]} \Big) \leftarrow \mathsf{BatchLinearEquations}(\boldsymbol{\gamma}, \boldsymbol{H'}, \boldsymbol{y})\) \
&emsp; \(\triangleright\) Compute the degree-\(\alpha\) output polynomial \(P_\alpha(X)\). \
4: \(P_\alpha(X) \leftarrow P_0(X) \cdot X - y^{[\gamma]}\) \
5: **for** \(i\) from \(0\) to \(w-1\) **do** \
6: &emsp; \(P_\alpha(X) \leftarrow P_\alpha(X) + \mathsf{PIOP.Prover.MuxTree} \Big( (h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}), \{P_{w_{i,j,k}}(X)\}_{j,k} \Big)\) \
7: &emsp; \(P_\alpha(X) \leftarrow P_\alpha(X) + \gamma'_i \cdot \sum_{j=1}^{d} \xi^{32(j-1)} \cdot \mathsf{PIOP.Prover.UnitaryCheck}(\mu_j, \{P_{w_{i,j,k}}(X)\}_k)\) \
8: **return** \(P_\alpha(X)\)

**Remark 1.** Let us emphasize that, by design, the constant term of \(P_\alpha(X)\) is zero. Consequently, the PIOP implementation can omit its computation, in which case the batched syndrome \(y^{[\gamma]}\) does not need to be computed, as it is no longer used.

Algorithm 20 describes the verifier’s computation in the PIOP protocol, namely how the verifier computes the evaluation \(p_\alpha = P_\alpha(\Delta)\) from the evaluations \(P_0(\Delta)\) and \(\boldsymbol{P}_{\mathsf{wit}}(\Delta)\). The first step consists in formatting the input evaluations using the routine \(\mathsf{PIOP.Verifier.Format}\): it parses the evaluation vector \(\boldsymbol{p}_{\mathsf{wit}} = \boldsymbol{P}_{\mathsf{wit}}(\Delta)\) as \(\{p_{w_{i,j,k}}\}_{i,j,k} = \{P_{w_{i,j,k}}(\Delta)\}_{i,j,k}\) and builds the evaluation \(p_0 = P_0(\Delta)\) from the evaluation vector \(p_{\mathsf{rnd}} = P_{\mathsf{rnd}}(\Delta)\). Next, the verifier challenge \((\boldsymbol{\gamma'}, \boldsymbol{\gamma})\), i.e., the randomness for batching the relations, is generated by hashing the BLC commitment \(h_{\mathrm{lines}}\). Then the batched field-embedded elements \(\{h_j^{[\gamma]}\}\) and \(y^{[\gamma]}\) are computed (see Equation 9).

<!-- PDF page 39 -->

Finally, the evaluation \(p_\alpha = P_\alpha(\Delta)\) is computed in the same way as the polynomial \(P_\alpha\) on the prover side (see above equation).

**Algorithm 20** \(\mathsf{PIOP.Verifier.Run}\)

**Input:** a field element \(\Delta \in \mathbb{F}_{2^\lambda}\), two vectors \(p_{\mathsf{wit}} \in \mathbb{F}_{2^\lambda}^{\lvert\mathsf{wit}\rvert}\) and \(p_{\mathsf{rnd}} \in \mathbb{F}_{2^\lambda}^{\lvert\mathsf{rnd}\rvert}\), a hash digest \(h_{\mathrm{lines}} \in \{0,1\}^{2\lambda}\) and the regular syndrome instance \((\boldsymbol{H'}, \boldsymbol{y})\). \
**Output:** a field element \(p_\alpha \in \mathbb{F}_{2^\lambda}\)

1: \(\big( \{p_{w_{i,j,k}}\}_{i,j,k}, p_0 \big) \leftarrow \mathsf{PIOP.Verifier.Format}(p_{\mathsf{wit}}, p_{\mathsf{rnd}})\) \
2: \((\boldsymbol{\gamma}, \boldsymbol{\gamma'}) \leftarrow \mathsf{ExpandBatchingChallenge}(h_{\mathrm{lines}})\) &emsp; \(\triangleright\) \(\boldsymbol{\gamma} \in \mathbb{F}_{2^\lambda}^{\left\lceil \frac{n-k}{\lambda} \right\rceil}, \boldsymbol{\gamma'} \in \mathbb{F}_{2^\lambda}^w\) \
3: \(\Big( \{h_j^{[\gamma]}\}_j, y^{[\gamma]} \Big) \leftarrow \mathsf{BatchLinearEquations}(\boldsymbol{\gamma}, \boldsymbol{H'}, \boldsymbol{y})\) \
&emsp; \(\triangleright\) Compute the evaluation \(p_\alpha := P_\alpha(\Delta)\). \
4: \(p_\alpha \leftarrow p_0 \cdot \Delta - y^{[\gamma]}\) \
5: **for** \(i\) from \(0\) to \(w-1\) **do** \
6: &emsp; \(p_\alpha \leftarrow p_\alpha + \mathsf{PIOP.Verifier.MuxTree} \Big( (h_{i \cdot m}^{[\gamma]}, \ldots, h_{(i+1) \cdot m-1}^{[\gamma]}), \{p_{w_{i,j,k}}\}_{j,k} \Big)\) \
7: &emsp; \(p_\alpha \leftarrow p_\alpha + \gamma'_i \cdot \sum_{j=1}^{d} \xi^{32(j-1)} \cdot \mathsf{PIOP.Verifier.UnitaryCheck}(\mu_j, \{p_{w_{i,j,k}}\}_k)\) \
8: **return** \(p_\alpha\)

**Algorithm 21** \(\mathsf{BatchLinearEquations}\)

**Input:** \(\boldsymbol{\gamma}\), \(\boldsymbol{H'}\), \(\boldsymbol{y}\)

1: **for** \(j\) from \(0\) to \(n-1\) **do** \
2: &emsp; \(h_j^{[\gamma]} \leftarrow \boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{h}_j)\) &emsp; \(\triangleright\) \(h_j^{[\gamma]} \in \mathbb{F}_{2^\lambda}\), \(\boldsymbol{h}_j\) is the \(j^{\mathrm{th}}\) column of \(\boldsymbol{H} = [\boldsymbol{I}_{n-k} \mid \boldsymbol{H'}]\) \
3: \(y^{[\gamma]} \leftarrow \boldsymbol{\gamma}^{\top} \cdot \Phi(\boldsymbol{y})\) &emsp; \(\triangleright\) \(y^{[\gamma]} \in \mathbb{F}_{2^\lambda}\) \
4: **return** \(\{h_j^{[\gamma]}\}, y^{[\gamma]}\)

<!-- PDF page 40 -->

## 4 Parameters and performances

In this section, we propose several parameter sets for the \(\mathsf{SD\text{-}in\text{-}the\text{-}Head}\) signature scheme. As explained hereafter, those parameters have been selected to meet the security categories I, III and V defined by the NIST while targeting good performances (signature size and running times).

### 4.1 Selection of parameters

**RSD parameters.** The RSD parameters include three values: \(n\) the length of the code, \(k_{\scriptscriptstyle\mathrm{RSD}}\) the dimension of the code and \(w\) the weight of the secret vector. We recall that in an RSD instance, the secret vector is made of \(w\) blocks of size \(\frac{n}{w}\) and weight 1.

For \(\theta \in [1, \infty)\), we define \(k_{\scriptscriptstyle\mathrm{RSD}}^{\max}\), the largest RSD dimension leading to RSD density \(\le 1/\theta\):

\[
k_{\scriptscriptstyle\mathrm{RSD}}^{\max} := n - \left\lfloor w \cdot \log_2 \left( \frac{n}{w} \right) - \log_2 \theta \right\rfloor \ .
\]

We further define \(k_{\scriptscriptstyle\mathrm{SD}}\) as the largest SD dimension leading to SD density \(\le 1\) (for non-regular SD with parameters \(n\) and \(w\)):

\[
k_{\scriptscriptstyle\mathrm{SD}} := n - \left\lfloor \log_2 \binom{n}{w} \right\rfloor \ .
\]

According to the security reduction provided in Section 5.1, for any \(k_{\scriptscriptstyle\mathrm{RSD}}\) such that

\[
k_{\scriptscriptstyle\mathrm{SD}} \le k_{\scriptscriptstyle\mathrm{RSD}} \le k_{\scriptscriptstyle\mathrm{RSD}}^{\max}
\]

an algorithm solving an \((n, k_{\scriptscriptstyle\mathrm{RSD}}, w)\)-RSD instance in complexity \(\lambda'\) bits implies an algorithm solving an \((n, k_{\scriptscriptstyle\mathrm{SD}}, w)\)-SD instance with complexity

\[
\lambda' + \log_2 \left( \frac{\binom{n}{w}}{(\frac{n}{w})^w} \right) + \frac{1}{\theta \ln 2} \ . \tag{10}
\]

Parameters are chosen such that for \(\lambda' \in \{143, 207, 272\}\) (corresponding to NIST Categories I, III and V), the best binary SD attacks for an \((n, k_{\scriptscriptstyle\mathrm{SD}}, w)\)-instance have a complexity greater than (10). Thanks to our reduction (Theorem 5.1), finding an attack with complexity less than \(\lambda'\) for an \((n, k_{\scriptscriptstyle\mathrm{RSD}}, w)\)-RSD instance would mean improving over the best known attacks for \((n, k_{\scriptscriptstyle\mathrm{SD}}, w)\)-SD instances, the currently hardest type of SD instances (as being on the Gilbert-Varshamov bound). In practice for implementation reasons \(k_{\scriptscriptstyle\mathrm{RSD}}\) is chosen as the greatest value such that \(n - k_{\scriptscriptstyle\mathrm{RSD}}\) is a multiple of 8 and \(k_{\scriptscriptstyle\mathrm{SD}} \le k_{\scriptscriptstyle\mathrm{RSD}} \le k_{\scriptscriptstyle\mathrm{RSD}}^{\max}\).

Concretely, for our parameter selection, we proceeded as follows. For each \(w\), we find the smallest \(n\) that is a multiple of \(w\) so that the \((n, k_{\scriptscriptstyle\mathrm{SD}}, w)\)-SD instance achieve security (10). We then set \(k_{\scriptscriptstyle\mathrm{RSD}}\) as the largest number \(\le k_{\scriptscriptstyle\mathrm{RSD}}^{\max}\) such that the codimension \(n - k_{\scriptscriptstyle\mathrm{RSD}}\) is an exact multiple of 8. Then for each degree \(d\) (we test them all), we consider the mux arities \(\mu = (\mu_1, \ldots, \mu_d)\) that minimizes the witness size \(w\) (the greedy algorithm that selects \(\mu_1 = \lceil n/w \rceil^{1/d}\) and continues recursively for \((\mu_2, \ldots, \mu_d)\) on \(\lceil n/w/\mu_1 \rceil\) yields the optimum). We finally set the degree \(d\) as the one that minimizes \(w + \lambda.(d-1)\), and thus, the total signature size. The results are provided in Table 3 hereafter. The best parameters are obtained for arities \(\mu = (4, 4, 4, 4)\) or \(\mu = (4, 4, 4, 3)\), inducing block sizes of either 256 or 192, with rather large values of \(n\).

<!-- PDF page 41 -->

**Proof system parameters.** For each security level, we consider two variants: a “short” variant with larger GGM trees (decreasing the number of repetitions \(\tau\) and hence the signature size), and a “fast” variant with smaller GGM trees (making the computation faster). For the “short” variant, we use \(N = 2^{11}\) for Category I and \(N = 2^{12}\) for Categories III and V. For the “fast” variant, we use \(N = 2^8\) for all three categories. To achieve a soundness of \(\lambda\) bits, with \(\lambda \in \{128, 192, 256\}\) (for Categories I, III and V), we must select the number of repetitions \(\tau\), and the grinding parameter \(w_{\mathrm{pow}}\), to satisfy:

\[
\tau \cdot \kappa - \log_2(d) + w_{\mathrm{pow}} \ge \lambda \ ,
\]

where \(\kappa = \log_2(N)\). Concretely, we choose \(\tau\) such that \(w_{\mathrm{pow}} := \lambda + \log_2(d) - \tau \cdot \kappa\) is a small integer, typically lower than 5 for the “fast” variants, and up to 10 for the “short” variants. This strategy yields \(w_{\mathrm{pow}} = 2\) for the “fast” variants at each security level while we get \(w_{\mathrm{pow}} \in \{2, 6, 9\}\) for the “short” variant. Finally, we fix the value of \(T_{open}\) based on experiments to obtain good trade-offs between sizes and performances.

The proof system relies on the field on a \(\lambda\)-bit field, namely \(\mathbb{F}_{2^{128}}\), \(\mathbb{F}_{2^{192}}\) and \(\mathbb{F}_{2^{256}}\) depending on the security level. Table 2 summarizes the field extensions that we use in our instances.

Table 2: Definition of field extensions.

| Field (\(\mathbb{F}_{2^\lambda}\)) | Field extension |
| --- | --- |
| \(\mathbb{F}_{2^{128}}\) | \(\mathbb{F}_2[\xi]/\langle \xi^{128} + \xi^7 + \xi^2 + \xi^1 + 1 \rangle\) |
| \(\mathbb{F}_{2^{192}}\) | \(\mathbb{F}_2[\xi]/\langle \xi^{192} + \xi^7 + \xi^2 + \xi^1 + 1 \rangle\) |
| \(\mathbb{F}_{2^{256}}\) | \(\mathbb{F}_2[\xi]/\langle \xi^{256} + \xi^{10} + \xi^5 + \xi^2 + 1 \rangle\) |

### 4.2 Keys and signature sizes

**Public key.** The public key has format \(pk := (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y})\); consisting of a \(\lambda\)-bit seed \(\mathsf{seed}_{\mathsf{pk}}\) used to generate the matrix \(\boldsymbol{H'}\), and a serialized vector \(\boldsymbol{y} := \boldsymbol{H}\boldsymbol{x} \in \mathbb{F}_2^{n-k}\) corresponding to the syndrome. The public key has a total size (in bytes) of

\[
\lvert \mathsf{pk} \rvert = \frac{1}{8}(\lambda + n - k) \ .
\]

**Secret key.** The secret key has format \(sk := (\mathsf{seed}_{\mathsf{pk}}, \boldsymbol{y}, \mathsf{wit})\); consisting of the same \(\mathsf{seed}_{\mathsf{pk}}\) and \(\boldsymbol{y}\) as the public key, as well as the serialized witness \(\mathsf{wit}\). The latter is made of \(w\) sets of \(d\) truncated elementary vectors of size \(\mu_1 - 1\), …, \(\mu_d - 1\). Thus, the size of the secret key (in bytes) is

\[
\lvert \mathsf{sk} \rvert = \Big\lceil \frac{1}{8}\big(\lambda + (n-k) + w \cdot \sum_{i=1}^{d}(\mu_i - 1)\big) \Big\rceil \ .
\]

<!-- PDF page 42 -->

**Signature size.** The size (in bits) of a signature is:

\[
\begin{aligned}
\lvert\sigma\rvert &= 3\lambda && \to \mathsf{salt}, h_{\mathrm{piop}} \\
&\quad + (\tau - 1) \cdot (\lvert\mathsf{wit}\rvert_2 + (d-1)\lambda + (\lambda + B)) && \to \mathsf{aux} \\
&\quad + (\lambda + B) && \to \boldsymbol{\alpha'}_{\mathsf{plain}} \\
&\quad + \lvert\mathsf{wit}\rvert_2 && \to \Delta\mathsf{wit} \\
&\quad + (d-1) \cdot \lambda && \to (\alpha_2, \ldots, \alpha_d) \\
&\quad + \lambda \cdot T_{\mathrm{open}} + \tau \cdot (2\lambda) + 32 && \to \mathsf{pdecom}
\end{aligned}
\]

with \(\lvert\mathsf{wit}\rvert_2 := \mathsf{ceil}_8(w \cdot \sum_{i=1}^{d}(\mu_i - 1))\), where \(\mathsf{ceil}_8(x) = 8 \cdot \lceil x/8 \rceil\).

### 4.3 Selected parameters

The signature parameters of our proposed instances are summarized in Table 3 and in Table 4 for the different security categories. Table 3 gives the syndrome decoding parameters which are common to both trade-offs while Table 4 gives the proof system parameters and associated sizes for the main instances based on hash-based grinding. Finally, Table 5 gives the proof-system parameters and associated sizes for the alternative instances based on cipher-based grinding.

Table 3: RSD parameters of \(\mathsf{SD\text{-}in\text{-}the\text{-}Head\text{-}3}\).

| Parameter Sets | NIST Security / Category | NIST Security / Bits | RSD Parameters / \(q\) | RSD Parameters / \(n\) | RSD Parameters / \((n - k_{\text{RSD}})\) | RSD Parameters / \(k_{\text{RSD}}\) | RSD Parameters / \(w\) | Modeling / \(\mu\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SDitH3-L1-gf2 | I | 143 | 2 | 10 360 | 432 | 9 928 | 56 | [4,4,4,3] |
| SDitH3-L3-gf2 | III | 207 | 2 | 18 396 | 592 | 17 804 | 73 | [4,4,4,4] |
| SDitH3-L5-gf2 | V | 272 | 2 | 19 864 | 800 | 19 064 | 104 | [4,4,4,3] |

Table 4: Proof system parameters, key sizes and signature sizes, when using the hash-based grinding.

| Parameter Set | Proof System Parameters / \(\kappa\) | Proof System Parameters / \(\tau\) | Proof System Parameters / \(w_{\mathrm{pow}}\) | Proof System Parameters / \(T_{\mathrm{open}}\) | Proof System Parameters / \(B\) | Sizes (Bytes) / \(pk\) | Sizes (Bytes) / \(sk\) | Sizes (Bytes) / Sig. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SDitH3-L1-gf2-short | 11 | 11 | 9 | 109 | 16 | 70 | 147 | 3 721 |
| SDitH3-L1-gf2-fast | 7 | 18 | 4 | 107 | 16 | 70 | 147 | 4 914 |
| SDitH3-L3-gf2-short | 11 | 17 | 7 | 169 | 16 | 98 | 208 | 8 484 |
| SDitH3-L3-gf2-fast | 7 | 27 | 5 | 161 | 16 | 98 | 208 | 10 852 |
| SDitH3-L5-gf2-short | 11 | 23 | 5 | 228 | 16 | 132 | 275 | 15 147 |
| SDitH3-L5-gf2-fast | 7 | 36 | 6 | 216 | 16 | 132 | 275 | 19 144 |

### 4.4 Benchmarks

Table 6 provides benchmarks for the key-generation, signing, and verification algorithms of SD-in-the-Head-3 on a cloud server. The reported timings are the medians over 10 000 runs. The

<!-- PDF page 43 -->

Table 5: Proof system parameters, key sizes and signature sizes, when using the cipher-based grinding.

| Parameter Set | Proof System Parameters / \(\kappa\) | Proof System Parameters / \(\tau\) | Proof System Parameters / \(w_{\mathrm{pow}}\) | Proof System Parameters / \(T_{\mathrm{open}}\) | Proof System Parameters / \(B\) | Sizes (Bytes) / \(pk\) | Sizes (Bytes) / \(sk\) | Sizes (Bytes) / Sig. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SDitH3-L1-gf2-short-cipherpow | 11 | 11 | 9 | 109 | 16 | 70 | 147 | 3 721 |
| SDitH3-L1-gf2-fast-cipherpow | 7 | 17 | 11 | 101 | 16 | 70 | 147 | 4 643 |
| SDitH3-L3-gf2-short-cipherpow | 11 | 17 | 7 | 169 | 16 | 98 | 208 | 8 484 |
| SDitH3-L3-gf2-fast-cipherpow | 7 | 26 | 12 | 155 | 16 | 98 | 208 | 10 452 |
| SDitH3-L5-gf2-short-cipherpow | 11 | 23 | 5 | 228 | 16 | 132 | 275 | 15 147 |
| SDitH3-L5-gf2-fast-cipherpow | 7 | 36 | 6 | 216 | 16 | 132 | 275 | 19 144 |

timings for the alternative instances using cipher-based grinding correspond to the parameter sets reported in Table 5.

Table 6: Timings on a cloud server with Intel Xeon Platinum 8259CL CPU @ 2.50GHz (median after 10 000 runs).

|  | Hash-based grinding / \(\mathsf{KeyGen}\) | Hash-based grinding / \(\mathsf{Sign}\) | Hash-based grinding / \(\mathsf{Verif}\) | Cipher-based grinding / \(\mathsf{KeyGen}\) | Cipher-based grinding / \(\mathsf{Sign}\) | Cipher-based grinding / \(\mathsf{Verif}\) |
| --- | --- | --- | --- | --- | --- | --- |
| SDitH3-L1-gf2-short | 0.066 Mc | 10.14 Mc | 9.04 Mc | 0.067 Mc | 9.21 Mc | 9.01 Mc |
| SDitH3-L1-gf2-fast | 0.066 Mc | 2.11 Mc | 1.86 Mc | 0.066 Mc | 2.08 Mc | 1.78 Mc |
| SDitH3-L3-gf2-short | 0.096 Mc | 36.93 Mc | 36.11 Mc | 0.096 Mc | 37.05 Mc | 36.67 Mc |
| SDitH3-L3-gf2-fast | 0.096 Mc | 8.04 Mc | 7.39 Mc | 0.097 Mc | 8.49 Mc | 7.27 Mc |
| SDitH3-L5-gf2-short | 0.148 Mc | 55.94 Mc | 55.21 Mc | 0.148 Mc | 57.05 Mc | 56.27 Mc |
| SDitH3-L5-gf2-fast | 0.148 Mc | 12.21 Mc | 11.33 Mc | 0.148 Mc | 12.43 Mc | 11.61 Mc |

<!-- PDF page 44 -->

## 5 Security

### 5.1 SD to RSD security reduction

We provide hereafter a security reduction from SD to RSD. Namely, any SD instance can be solved using an RSD solver. The latter must be called a certain number of times which implies a security gap between the two instances. This gap must be compensated by increasing the RSD parameters. As explained in Section 4.1, this is precisely the approach we followed to select the RSD parameters of SD-in-the-Head-3.

**Theorem 5.1.** Let \(\mathbb{F}\) be a finite field. Let \(\theta \in [1, \infty)\). Let \(n\), \(k_{\text{SD}}\), \(k_{\text{RSD}}\), \(w\) be positive integers such that \(k_{\text{SD}} \le k_{\text{RSD}} \le n\), \(w < n\), \(w \mid n\), and

\[
k_{\text{RSD}} \le n - w \cdot \log_2\left(\frac{n}{w}\right) - \log_2 \theta \ .
\]

Let \(\mathcal{A}_{\text{RSD}}\) be an algorithm solving a random \((\mathbb{F}, n, k_{\text{RSD}}, w)\)-instance of the regular syndrome decoding problem in time \(t\) with success probability \(\varepsilon_{\text{RSD}}\). Then there exists an algorithm \(\mathcal{A}_{\text{SD}}\) solving a random \((\mathbb{F}, n, k_{\text{SD}}, w)\)-instance of the standard syndrome decoding problem in time \(t\) with probability \(\varepsilon_{\text{SD}}\), where

\[
\varepsilon_{\text{SD}} \ge e^{-1/\theta} \cdot \frac{\left(\frac{n}{w}\right)^w}{\binom{n}{w}} \cdot \varepsilon_{\text{RSD}} \ .
\]

**Remark 2.** In the above theorem, for \(\theta = 1\), the constraint \(k_{\text{RSD}} \le n - w \cdot \log_2\left(\frac{n}{w}\right)\) implies that the regular SD instance \((\mathbb{F}, n, k_{\text{RSD}}, w)\) has density at most 1. Taking a greater \(\theta\) implies a lower density.

*Proof.* We adapt the proof of [FJR22] to our context. To prove the theorem, we build an algorithm \(\mathcal{A}_{\text{SD}}\) to solve the traditional SD problem of parameters \((n, k, w)\) using an algorithm \(\mathcal{A}_{\text{RSD}}\) which solves the regular SD problem with the same parameters.

<u>Algorithm \(\mathcal{A}_{\text{SD}}\) (on input an SD instance \((\boldsymbol{H}, \boldsymbol{y})\))</u>:

1\. Sample a permutation \(\sigma\) of \(\{1, \ldots, n\}\). \
2\. Permute the columns of \(\boldsymbol{H}\) using \(\sigma\) to get \(\boldsymbol{\hat{H}}\). \
3\. Remove the \(k_{\text{RSD}} - k_{\text{SD}}\) last rows of \(\boldsymbol{\hat{H}}\) and the last \
&emsp;&emsp;\(k_{\text{RSD}} - k_{\text{SD}}\) coordinates of \(\boldsymbol{y}\) to obtain \(\boldsymbol{\hat{H}}_{\mathrm{tr}}\) and \(\boldsymbol{y}_{\mathrm{tr}}\). \
3\. Run \(\mathcal{A}_{\text{RSD}}\) on input \((\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}})\) to get \(\boldsymbol{\hat{x}}\). \
4\. If \(\boldsymbol{\hat{x}} = \bot\), return \(\bot\). \
5\. If \(\boldsymbol{\hat{H}}\boldsymbol{\hat{x}} \ne \boldsymbol{y}\), return \(\bot\). \
6\. Permute the coordinates of \(\boldsymbol{\hat{x}}\) using \(\sigma^{-1}\) to get \(\boldsymbol{x}\). \
7\. Return \(\boldsymbol{x}\).

The probability to transform an SD instance into a regular SD instance in Step 2 is \(\left(\frac{n}{d}\right)^w / \binom{n}{w}\).

<!-- PDF page 45 -->

Thus we have

\[
\begin{aligned}
\varepsilon_{\text{SD}} &:= \Pr[\mathcal{A}_{\text{SD}}(\boldsymbol{H}, \boldsymbol{y}) \ne \bot] \\
&\ge \Pr[\mathcal{A}_{\text{SD}}(\boldsymbol{H}, \boldsymbol{y}) \ne \bot \cap (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}] \\
&= \frac{\left(\frac{n}{w}\right)^w}{\binom{n}{w}} \cdot \Pr[\mathcal{A}_{\text{SD}}(\boldsymbol{H}, \boldsymbol{y}) \ne \bot \mid (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}] \\
&= \frac{\left(\frac{n}{w}\right)^w}{\binom{n}{w}} \cdot \Pr[\mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot \text{ and } \boldsymbol{\hat{H}}\boldsymbol{\hat{x}} = \boldsymbol{y} \mid (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}] \\
&= \frac{\left(\frac{n}{w}\right)^w}{\binom{n}{w}} \cdot \Pr[\mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot \mid (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}] \\
&\qquad\qquad\qquad\qquad \cdot \Pr[\boldsymbol{\hat{H}}\boldsymbol{\hat{x}} = \boldsymbol{y} \mid (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}, \mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot]
\end{aligned}
\]

By definition we have:

\[
\Pr[\mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot \mid (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}] = \varepsilon_{\text{RSD}} \ .
\]

On the other hand,

\[
\begin{aligned}
\Pr[\boldsymbol{\hat{H}}\boldsymbol{\hat{x}} = \boldsymbol{y} \mid (\boldsymbol{\hat{H}}, \boldsymbol{y}) \text{ is an RSD instance}&, \mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot] \\
&\ge \Pr[(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \text{ has a single RSD solution} \mid \mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot] \ .
\end{aligned}
\]

Indeed, if \((\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}})\) has a single RSD solution, then given that \((\boldsymbol{\hat{H}}, \boldsymbol{y})\) is an RSD instance, we have that the right solution is returned by \(\mathcal{A}_{\text{RSD}}\). Now, we heuristically have:

\[
\Pr[(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \text{ has a single RSD solution} \mid \mathcal{A}_{\text{RSD}}(\boldsymbol{\hat{H}}_{\mathrm{tr}}, \boldsymbol{y}_{\mathrm{tr}}) \ne \bot] \approx \left(1 - \frac{1}{nb_y}\right)^{nb_x} \ ,
\]

which is the probability that no other \(\boldsymbol{\hat{x}}\) lead to the same \(\boldsymbol{y}_{\mathrm{tr}}\), with \(nb_x = \left(\frac{n}{w}\right)^w - 1\) and \(nb_y = 2^{n - k_{\text{RSD}}} \le \theta \cdot \left(\frac{n}{w}\right)^w\), implying

\[
\left(1 - \frac{1}{nb_y}\right)^{nb_x} \approx e^{-1/\theta} \ .
\]

\(\square\)

Informally, the above result holds because an instance of the standard SD problem is an instance of the regular syndrome decoding problem with probability \(\left(\frac{n}{w}\right)^w / \binom{n}{w}\). Moreover, a standard syndrome decoding instance can be “randomized” and input to the regular adversary as much as desired.

All the regular SD instances used in \(\mathsf{SD\text{-}in\text{-}the\text{-}Head}\) are chosen such that the corresponding standard SD instance achieves a security level which compensates the degradation. We stress that this might be overly conservative.

### 5.2 Attacks against the SD problem

The binary SD problem has been studied for many years: the first attack was proposed by Prange in the 60’s. Later further attacks were proposed by Stern and Dumer at the turning of the 80’s and the 90’s. Many new attacks came out since 2010: Becker, Joux, May and

<!-- PDF page 46 -->

Meurer [BJM<sup>+</sup>12] in 2012, then May and Ozerov [MO15] in 2015 and Both and May [BM18] in 2018. Eventually a cryptographic estimator was proposed by Esser and Bellini in 2022 [EB22].

While original attacks did not use much memory, recent attacks make extensive use of memory. In this context, the cost of memory accesses (as a function of the memory size) is an essential parameter [EB22]. This cost can be considered to be constant, logarithmic, cubic root or square root. While a constant-time memory-access cost might seem very optimistic from the attacker standpoint (and hence over conservative), a square root access might seem too pessimistic (hence risky in terms of security). Unfortunately, there is no wide consensus on which cost is the most practically relevant.<sup>2</sup> It is interesting to notice that considering a cubic or square root memory-access cost (which is theoretically meaningful) significantly limit the impact of recent attacks whose efficiency relies on the availability of a large memory.

For our SD security estimates, we made the conservative choices of considering a logarithmic memory-access cost and a memory size limited to \(2^{143}\) for Category I, and \(2^{160}\) for Categories III and V (which roughly corresponds to the number of atoms on earth). To derive our concrete parameters, we used the “Syndrome Decoding Estimator”, an open-source tool available at: `https://github.com/Crypto-TII/syndrome_decoding_estimator`.

### 5.3 Unforgeability

The SD-in-the-Head signature scheme aims at providing *unforgeability against chosen message attacks* (EUF-CMA). In this setting, the adversary is given a public key \(\mathsf{pk}\) and they can ask an oracle (called the *signature oracle*) to sign messages \((\mathsf{msg}_1, \ldots, \mathsf{msg}_r)\) that they can select at will. The goal of the adversary is to generate a pair \((\mathsf{msg}, \sigma)\) such that \(\mathsf{msg}\) is not one of requests to the signature oracle and such that \(\sigma\) is a valid signature of \(\mathsf{msg}\) with respect to \(\mathsf{pk}\).

Our security statement is based on the following assumptions:

- **SD hardness.** Solving the considered SD instance is \((\epsilon_{\text{SD}}, t)\)-*hard* for some \((\epsilon_{\text{SD}}, t)\) which are implicit functions of the security parameter \(\lambda\). Formally, any adversary \(\mathcal{A}\) on input a random SD instance and running in time at most \(t\) has probability at most \(\epsilon_{\text{SD}}\) to output the solution of the input instance.
- **Random Oracle Modem (ROM).** Our security statement holds in the ROM where the (extendable-output) hash function \(\mathsf{Hash}\) is modelled as a random oracle.
- **Ideal Cipher Model (ICM).** Our security statement holds in the ICM where the block cipher \(\mathsf{Enc}\) is modelled as an ideal cipher.

In the ROM and the ICM, the EUF-CMA security of SD-in-the-Head follows from the soundness and zero-knowledge properties of the underlying ZK-PoK (overviewed in Section 2). A formal proof of the EUF-CMA security of SD-in-the-Head will be included in a future version of the specification. This proof will largely rely on standard techniques developed for MPC-in-the-Head signature schemes based on GGM trees. We refer the reader to the following works for the relevant security techniques [BBM<sup>+</sup>24; BBB<sup>+</sup>25; KX26b; KX25; FR26; Riv26; KX26a].

<sup>2</sup>See, e.g., `https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/EiwxGnfQgec/m/xBky_FKFDgAJ`

<!-- PDF page 47 -->

## 6 Variants

In this section, we outline three possible variants of SD-in-the-Head-3, namely a variant using the base field \(\mathbb{F}_{256}\), a variant using the Threshold-Computation-in-the-Head framework, and a simple variant without optimizations. We might consider including these variants as formal instances of the scheme in the future. In the following, we implicitly assume the use of hash-based grinding, although all three variants can naturally be instantiated with cipher-based grinding instead.

### 6.1 The \(\mathbb{F}_{256}\) variant

In the previous sections, we focused on the RSD problem over the binary field \(\mathbb{F}_2\). We might consider larger fields \(\mathbb{F}_q\), with \(q > 2\). Given a matrix \(\boldsymbol{H} \in \mathbb{F}_q^{(n-k) \times n}\) and a syndrome vector \(\boldsymbol{y} \in \mathbb{F}_q^{n-k}\), the RSD problem over \(\mathbb{F}_q\) consists in finding a vector \(\boldsymbol{x} \in \mathbb{F}_q^n\) such that

- \(\boldsymbol{x}\) satisfies the linear relation \(\boldsymbol{y} = \boldsymbol{H}\boldsymbol{x}\), and
- \(\boldsymbol{x}\) is regular, meaning that it is the concatenation of \(w\) scaled elementary vectors \(e_1, \ldots, e_w\) of size \(\frac{n}{w}\) (*i.e.* vector with \(\frac{n}{w} - 1\) coefficients 0 and one non-zero random coefficient).

The main difference when working on a larger field is that the non-zero coordinates of the solution \(\boldsymbol{x}\) are not necessary 1, they can be other non-zero values. In this context, the witness \(\mathsf{wit}\) should contain the value of those coordinates, together with their positions. To be able to embed the tensor-product decomposition of the RSD solution over \(\mathbb{F}_2\) while working over \(\mathbb{F}_q\), we need to consider fields of characteristic 2, *i.e.* binary field extensions. The size of the secret key (in bytes) is then

\[
\lvert \mathsf{sk} \rvert = \Big\lceil \frac{1}{8}\big(\lambda + (n-k) \cdot \log_2(q) + w \cdot \sum_{i=1}^{d}(\mu_i - 1) + \underbrace{w \cdot \log_2(q)}_{\substack{\text{Values of the} \\ \text{non-zero coordinates}}}\big) \Big\rceil \ ,
\]

while the public key has a total size (in bytes) of

\[
\lvert \mathsf{pk} \rvert = \Big\lceil \frac{1}{8}(\lambda + (n-k) \cdot \log_2(q)) \Big\rceil \ .
\]

The polynomial constraints that the witness should satisfy are very similar to those of the \(\mathbb{F}_2\) case. The only difference comes from the fact that we need to scale each chunk \(e_i\) by the non-zero value. In practice, this can be done just after applying the mux tree at each chunk. The size (in bits) of a signature is:

\[
\begin{aligned}
\lvert\sigma\rvert &= 3\lambda && \to \mathsf{salt}, h_{\mathrm{piop}} \\
&\quad + (\tau - 1) \cdot (\lvert\mathsf{wit}\rvert_2 + (d-1)\lambda + (\lambda + B)) && \to \mathsf{aux} \\
&\quad + (\lambda + B) && \to \boldsymbol{\alpha'}_{\mathsf{plain}} \\
&\quad + \lvert\mathsf{wit}\rvert_2 && \to \Delta\mathsf{wit} \\
&\quad + (d-1) \cdot \lambda && \to (\alpha_2, \ldots, \alpha_d) \\
&\quad + \lambda \cdot T_{\mathrm{open}} + \tau \cdot (2\lambda) + 32 && \to \mathsf{pdecom}
\end{aligned}
\]

with \(\lvert\mathsf{wit}\rvert_2 := \mathsf{ceil}_8(w \cdot \log_2(q) + w \cdot \sum_{i=1}^{d}(\mu_i - 1))\), where \(\mathsf{ceil}_8(x) = 8 \cdot \lceil x/8 \rceil\).

<!-- PDF page 48 -->

We exhibit some instances over \(\mathbb{F}_{256}\) in Table 3 and in Table 4 for the different security categories. Table 3 gives the syndrome decoding parameters which were obtained following the approach described in Section 4.1 adapted to \(\mathbb{F}_{256}\). Table 4 gives the proof system parameters (which are the same as for the \(\mathbb{F}_2\) instances) and the associated sizes. We observe that we get similar sizes than over \(\mathbb{F}_2\).

While working on \(\mathbb{F}_2\) can be considered as a more conservative choice than working on \(\mathbb{F}_{256}\), the latter has the main advantage to lead to a lighter scheme. In particular, the PIOP computation is expected to be significantly faster over \(\mathbb{F}_{256}\) as requiring much fewer large-field multiplications. This is because the manipulated vectors are shorter while, on the other hand, the large field remains the same (i.e. \(\mathbb{F}_{2^\lambda}\)). Moreover, the uncompressed matrix \(\boldsymbol{H'}\) is smaller over \(\mathbb{F}_{256}\). For instance, for Category I, we have 560 KB for \(\boldsymbol{H'}\) on \(\mathbb{F}_2\) versus 140 KB on \(\mathbb{F}_{256}\).

Table 7: RSD parameters of SD-in-the-Head-3 for \(\mathbb{F}_{256}\).

| Parameter Sets | NIST Security / Category | NIST Security / Bits | RSD Parameters / \(q\) | RSD Parameters / \(n\) | RSD Parameters / \((n - k_{\text{RSD}})\) | RSD Parameters / \(k_{\text{RSD}}\) | RSD Parameters / \(w\) | Modeling / \(\mu\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SDitH3-L1-gf256 | I | 143 | 256 | 2 176 | 64 | 2 112 | 34 | [4,4,4] |
| SDitH3-L3-gf256 | III | 207 | 256 | 3 200 | 96 | 3 104 | 50 | [4,4,4] |
| SDitH3-L5-gf256 | V | 272 | 256 | 4 224 | 120 | 4 104 | 66 | [4,4,4] |

Table 8: Proof system parameters of SD-in-the-Head-3 over \(\mathbb{F}_{256}\), with key and signature sizes.

| Parameter Set | Proof System Parameters / \(\kappa\) | Proof System Parameters / \(\tau\) | Proof System Parameters / \(w_{\mathrm{pow}}\) | Proof System Parameters / \(T_{\mathrm{open}}\) | Proof System Parameters / \(B\) | Sizes (Bytes) / \(pk\) | Sizes (Bytes) / \(sk\) | Sizes (Bytes) / Sig. | Sizes (Bytes) / Baseline (\(\mathbb{F}_2\)) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SDitH3-L1-gf256-short | 11 | 11 | 9 | 109 | 16 | 80 | 153 | 3 677 | 3 721 |
| SDitH3-L1-gf256-fast | 7 | 18 | 4 | 107 | 16 | 80 | 153 | 4 842 | 4 914 |
| SDitH3-L3-gf256-short | 11 | 17 | 7 | 169 | 16 | 120 | 227 | 8 433 | 8 484 |
| SDitH3-L3-gf256-fast | 7 | 27 | 5 | 161 | 16 | 120 | 227 | 10 771 | 10 852 |
| SDitH3-L5-gf256-short | 11 | 23 | 5 | 228 | 16 | 152 | 293 | 15 101 | 15 147 |
| SDitH3-L5-gf256-fast | 7 | 36 | 6 | 216 | 16 | 152 | 293 | 19 072 | 19 144 |

### 6.2 The TCitH variant

As explained in Section 2.1, an alternative choice to the VOLE-in-the-Head framework [BBD<sup>+</sup>23] is the Threshold-Computation-in-the-Head (TCitH) framework [FR23a]. The TCitH-based commitment scheme enables the prover/signer to open one evaluation among only \(N\), while the computational complexity of the commitment procedure is linear in \(N\). While the PIOP soundness error is \(d/N^\tau\) for VOLEitH, it is \((d/N)^\tau\) for TCitH with \(\tau\) parallel repetitions, which means that we must ensure \((d/N)^\tau \cdot 2^{-w_{\mathrm{pow}}} \le 2^{-\lambda}\) to achieve a \(\lambda\)-bit security. The size (in bits)

<!-- PDF page 49 -->

of a TCitH-based \(\mathsf{SD\text{-}in\text{-}the\text{-}Head\text{-}3}\) signature is:

\[
\begin{aligned}
\lvert\sigma\rvert &= 3\lambda && \to \mathsf{salt}, h_{\mathrm{piop}} \\
&\quad + \tau \cdot \lvert\mathsf{wit}\rvert_2 && \to \Delta\mathsf{wit} \\
&\quad + \tau \cdot (d-1) \cdot \mathsf{ceil}_\kappa(\lambda) && \to (\alpha_2, \ldots, \alpha_d) \\
&\quad + \lambda \cdot T_{\mathrm{open}} + \tau \cdot (2\lambda) + 32 && \to \mathsf{pdecom}
\end{aligned}
\]

with \(\lvert\mathsf{wit}\rvert_2 := \mathsf{ceil}_8(w \cdot \sum_{i=1}^{d}(\mu_i - 1))\), where \(\mathsf{ceil}_n(x) = n \cdot \lceil x/n \rceil\).

Table 9 gives the TCitH-based proof system parameters and the associated signature sizes. Let us stress that the key generation is the same in both approaches and so the key sizes are those in Table 4. We can observe that the signature sizes are larger when using the TCitH framework. This comes from the required increase of \(\tau\) to maintain an equivalent security. This is particularly true for SD-in-the-Head-3, for which the RSD modeling leads to degree-4 (*i.e.* \(d = 4\)) constraints, while most of the schemes in the literature consider only degree-2. This size increasing is partly compensated by the fact that TCitH does not include the communication cost induced by the VOLEitH consistency check.

While it leads to larger signatures, the main advantage of the TCitH variant is to be structurally simpler: it does not have consistency check, it is derived from a 5-round interactive protocol (while the VOLEitH framework gives 7-round protocol), and it does not require to work in a large field extension.

Table 9: Proof system parameters of the TCitH-based variant of SD-in-the-Head-3, with signature sizes. Key sizes are similar to our main VOLEitH-based instances.

| **Parameter Set** | **Proof System Parameters** / \(\kappa\) | **Proof System Parameters** / \(\tau\) | **Proof System Parameters** / \(w_{\mathrm{pow}}\) | **Proof System Parameters** / \(T_{\mathrm{open}}\) | **Signature Size (Bytes)** / TCitH | **Signature Size (Bytes)** / Baseline (VOLEitH) |
| --- | --- | --- | --- | --- | --- | --- |
| SDitH3-TCitH-L1-gf2-short | 11 | 14 | 2 | 127 | 4 303 | 3 721 (-14%) |
| SDitH3-TCitH-L1-gf2-fast | 7 | 24 | 8 | 144 | 6 169 | 4 914 (-20%) |
| SDitH3-TCitH-L3-gf2-short | 11 | 21 | 3 | 198 | 9 706 | 8 484 (-13%) |
| SDitH3-TCitH-L3-gf2-fast | 7 | 37 | 7 | 219 | 13 898 | 10 852 (-22%) |
| SDitH3-TCitH-L5-gf2-short | 11 | 28 | 4 | 268 | 17 244 | 15 147 (-12%) |
| SDitH3-TCitH-L5-gf2-fast | 7 | 50 | 6 | 294 | 24 715 | 19 144 (-23%) |

### 6.3 The simple variant

The SDitH scheme described in Section 3 results from the combination of several optimizations. While these optimizations reduce the signature size, they also make the scheme more difficult to understand and implement. In settings where signature size is not the primary concern, one may therefore prefer a simpler variant.

Let us consider the case where neither the one-tree optimization nor grinding is used. When

<!-- PDF page 50 -->

working over the field \(\mathbb{F}_2\), the signature size (in bits) of this simplified variant is:

\[
\begin{aligned}
\lvert\sigma\rvert &= 3\lambda && \to \mathsf{salt}, h_{\mathrm{piop}} \\
&\quad + (\tau - 1) \cdot (\lvert\mathsf{wit}\rvert_2 + (d-1)\lambda + (\lambda + B)) && \to \mathsf{aux} \\
&\quad + (\lambda + B) && \to \boldsymbol{\alpha}'_{\mathsf{plain}} \\
&\quad + \lvert\mathsf{wit}\rvert_2 && \to \Delta\mathsf{wit} \\
&\quad + (d-1) \cdot \lambda && \to (\alpha_2, \ldots, \alpha_d) \\
&\quad + \lambda \cdot \tau \cdot \kappa + \tau \cdot (2\lambda) + 32 && \to \mathsf{pdecom}
\end{aligned}
\]

with \(\lvert\mathsf{wit}\rvert_2 := \mathsf{ceil}_8(w \cdot \sum_{i=1}^{d}(\mu_i - 1))\), where \(\mathsf{ceil}_8(x) = 8 \cdot \lceil x/8 \rceil\).

We report in Table 10 the corresponding proof-system parameters and signature sizes. As expected, the resulting signatures are larger. In return, the scheme is simpler to implement, easier to parallelize and stream, and its worst-case execution time coincides with its average-case execution time.

This simplification could be pushed further by combining it with the TCitH framework, yielding an even simpler construction at the cost of further increasing the signature size.

Table 10: Proof system parameters of the simple variant of SD-in-the-Head-3, with signature sizes.

| **Parameter Set** | **Parameters** / \(\kappa\) | **Parameters** / \(\tau\) | **Signature Size (Bytes)** / Simple variant | **Signature Size (Bytes)** / Baseline (with optim.) |
| --- | --- | --- | --- | --- |
| SDitH3-noopt-L1-gf2-short | 11 | 12 | 4 264 | 3 721 (-13%) |
| SDitH3-noopt-L1-gf2-fast | 7 | 19 | 5 505 | 4 914 (-11%) |
| SDitH3-noopt-L3-gf2-short | 11 | 18 | 9 436 | 8 484 (-10%) |
| SDitH3-noopt-L3-gf2-fast | 7 | 28 | 11 948 | 10 852 (-9%) |
| SDitH3-noopt-L5-gf2-short | 11 | 24 | 16 636 | 15 147 (-9%) |
| SDitH3-noopt-L5-gf2-fast | 7 | 37 | 20 857 | 19 144 (-8%) |

<!-- PDF page 51 -->

## 7 Advantages and limitations

In this section we describe some advantages and limitations of the SD-in-the-Head signature scheme. The bottom line is that it provides both conservative security *and* relatively small signatures compared to current PQC standards.

### 7.1 Advantages of SD-in-the-Head

**Conservative hardness assumption.** Our signature scheme is based on the presumably hardest problem in code-based cryptography: the *unstructured* binary Syndrome Decoding (SD) problem for random linear codes. This problem is known to be NP-hard and the cryptanalysis state-of-the-art has been stable and well-established for decades.

**Adaptive and tunable parameters.** MPCitH enables us to tailor parameters, in particular the size of GGM trees (i.e., the size of the small evaluation domain), meaning that we can provide a variety of parameter sets tailored to different use cases similarly to SPHINCS<sup>+</sup>. This is illustrated by our “fast” and “short” parameter sets that provide two different signature sizes/performance trade-offs. In addition, the size of the signature is composed of two parts: a part related to GGM trees and a part related to the SD instance. The latter part is not the bottleneck so that increasing the size of the SD parameters (and hence the associated SD security) only has a moderate impact on the global signature size.

**Small code-based signatures.** The SD-in-the-Head signature scheme achieves among the smallest code-based signatures to-date, which does not come at the cost of a large public key.

**Small key sizes.** Both the secret key and public key sizes are much smaller in comparison to the lattice-based signature standards, and compete with SHL-DSA. In particular, the public key, which is often transported with the signature (e.g., certificates in TLS), is between 120-240 bytes across all security levels for both variants.

**Size of public key and signature.** SD-in-the-Head offers competitive signature sizes along with very small public keys, which yields a competitive signature + public key size. For NIST security level I, the sum of the signature and public key sizes of SD-in-the-Head gives 3.8 kB, which is comparable or smaller than the post-quantum NIST standards ML-DSA (Dillitium) and SLH-DSA (SPHINCS+) with 3.7 kB and 7.8 kB respectively.

### 7.2 Limitations of SD-in-the-Head

**Quadratic growth w.r.t. the security level.** As other MPCitH schemes, or, more generally, as other schemes applying the Fiat-Shamir transform to a parallelly repeated ZK-PoK with non-negligible soundness error, SD-in-the-Head suffers a quadratic growth of its signature size.

**Efficiency.** MPCitH-like schemes require the generation of lots of pseudorandom objects, which makes them slow in comparison to other schemes such as the NIST post-quantum standard ML-DSA. Nonetheless, the efficiency of SD-in-the-Head is competitive when compared with many other post-quantum signature schemes.

<!-- PDF page 52 -->

**Low-cost devices and embedded systems.** SD-in-the-Head might be particularly heavy for low-cost devices such as smart cards or embedded systems, although it has the potential to perform well on hardware as being highly parallelizable.

<!-- PDF page 53 -->

## References

[AGH<sup>+</sup>22] C. Aguilar-Melchor, N. Gama, J. Howe, A. Hülsing, D. Joseph, and D. Yue. The return of the SDitH. Cryptology ePrint Archive, Report 2022/1645, 2022 (cited on page 2).

[AGH<sup>+</sup>23] C. Aguilar-Melchor, N. Gama, J. Howe, A. Hülsing, D. Joseph, and D. Yue. The return of the SDitH. In C. Hazay and M. Stam, editors, *EUROCRYPT 2023, Part V*, pages 564–596. Springer, Cham, 2023 (cited on page 1).

[BBB<sup>+</sup>25] C. Baum, W. Beullens, L. Braun, C. Delpech de Saint Guilhem, M. Klooß, C. Majenz, S. Mukherjee, E. Orsini, S. Ramacher, C. Rechberger, L. Roy, and P. Scholl. Shorter, tighter, FAESTer: optimizations and improved (QROM) analysis for VOLE-in-the-head signatures. In Y. T. Kalai and S. F. Kamara, editors, *CRYPTO 2025, Part VI*, pages 124–156. Springer, Cham, 2025 (cited on page 44).

[BBD<sup>+</sup>23] C. Baum, L. Braun, C. Delpech de Saint Guilhem, M. Klooß, E. Orsini, L. Roy, and P. Scholl. Publicly verifiable zero-knowledge and post-quantum signatures from VOLE-in-the-head. In H. Handschuh and A. Lysyanskaya, editors, *CRYPTO 2023, Part V*, pages 581–615. Springer, Cham, 2023 (cited on pages 1–3, 46).

[BBG<sup>+</sup>24] S. Bettaieb, L. Bidoux, P. Gaborit, and M. Kulkarni. Modelings for generic PoK and applications: shorter SD and PKP based signatures. Cryptology ePrint Archive, Report 2024/1668, 2024 (cited on pages 2, 3, 7, 8).

[BBM<sup>+</sup>24] C. Baum, W. Beullens, S. Mukherjee, E. Orsini, S. Ramacher, C. Rechberger, L. Roy, and P. Scholl. One tree to rule them all: optimizing GGM trees and OWFs for post-quantum signatures. In K.-M. Chung and Y. Sasaki, editors, *ASIACRYPT 2024, Part I*, pages 463–493. Springer, Singapore, 2024 (cited on pages 9, 22, 44).

[BJM<sup>+</sup>12] A. Becker, A. Joux, A. May, and A. Meurer. Decoding random binary linear codes in \(2^{n/20}\): how \(1 + 1 = 0\) improves information set decoding. In D. Pointcheval and T. Johansson, editors, *EUROCRYPT 2012*, pages 520–536. Springer, Berlin, Heidelberg, 2012 (cited on page 44).

[BM18] L. Both and A. May. Decoding linear codes with high error rate and its impact for LPN security. In T. Lange and R. Steinwandt, editors, *PQCrypto 2018*, pages 25–46. Springer, Cham, 2018 (cited on page 44).

[CDI05] R. Cramer, I. Damgård, and Y. Ishai. Share conversion, pseudorandom secret-sharing and applications to secure computation. In J. Kilian, editor, *TCC 2005*, pages 342–362. Springer, Berlin, Heidelberg, 2005 (cited on page 4).

[Del26] J. L. Delgado. Cross-signature signing-key recovery and domain-separation repair for SDitH v2. Cryptology ePrint Archive, Paper 2026/1808, 2026 (cited on page 1).

[EB22] A. Esser and E. Bellini. Syndrome decoding estimator. In G. Hanaoka, J. Shikata, and Y. Watanabe, editors, *PKC 2022, Part I*, pages 112–141. Springer, Cham, 2022 (cited on page 44).

[Fen24] T. Feneuil. The Polynomial-IOP Vision of the Latest MPCitH Frameworks for Signature Schemes. Post-Quantum Algebraic Cryptography - Workshop 2, Institut Henri Poincaré, Paris, France, 2024 (cited on page 3).

<!-- PDF page 54 -->

[FJR22] T. Feneuil, A. Joux, and M. Rivain. Syndrome decoding in the head: shorter signatures from zero-knowledge proofs. In Y. Dodis and T. Shrimpton, editors, *CRYPTO 2022, Part II*, pages 541–572. Springer, Cham, 2022 (cited on pages 2, 7, 42).

[FR22] T. Feneuil and M. Rivain. Threshold linear secret sharing to the rescue of MPC-in-the-head. Cryptology ePrint Archive, Report 2022/1407, 2022 (cited on page 2).

[FR23a] T. Feneuil and M. Rivain. Threshold computation in the head: improved framework for post-quantum signatures and zero-knowledge arguments. Cryptology ePrint Archive, Report 2023/1573, 2023 (cited on pages 3, 4, 46).

[FR23b] T. Feneuil and M. Rivain. Threshold linear secret sharing to the rescue of MPC-in-the-head. In J. Guo and R. Steinfeld, editors, *ASIACRYPT 2023, Part I*, pages 441–473. Springer, Singapore, 2023 (cited on pages 1, 3).

[FR26] T. Feneuil and M. Rivain. On the security of MPC-in-the-head signatures with correlated GGM trees. Cryptology ePrint Archive, Paper 2026/615, 2026 (cited on page 44).

[FS87] A. Fiat and A. Shamir. How to prove yourself: Practical solutions to identification and signature problems. In A. M. Odlyzko, editor, *CRYPTO’86*, pages 186–194. Springer, Berlin, Heidelberg, 1987 (cited on pages 3, 9).

[GZL<sup>+</sup>26] B. Gao, Z. Zhang, W. Li, J. Liu, and J. Ning. Elementary-vector modeling for shorter VOLE-based signatures from SD and PKP. Cryptology ePrint Archive, Paper 2026/1722, 2026 (cited on page 1).

[HHH<sup>+</sup>26] S. Halmans, N. Höher, D. Hesse, S. Deshpande, J. Szefer, and T. Güneysu. Storing less in-the-head: an area-efficient hardware architecture for SDitH-v2. Cryptology ePrint Archive, Paper 2026/938, 2026 (cited on page 1).

[IKO<sup>+</sup>07] Y. Ishai, E. Kushilevitz, R. Ostrovsky, and A. Sahai. Zero-knowledge from secure multiparty computation. In D. S. Johnson and U. Feige, editors, *39th ACM STOC*, pages 21–30. ACM Press, 2007 (cited on pages 2, 3).

[ISN89] M. Ito, A. Saito, and T. Nishizeki. Secret sharing scheme realizing general access structure. *Electronics and Communications in Japan (Part III: Fundamental Electronic Science)*, (9):56–64, 1989. eprint: `https://onlinelibrary.wiley.com/doi/pdf/10.1002/ecjc.4430720906` (cited on page 4).

[KX25] H. Kosuge and K. Xagawa. New security proofs of MPC-in-the-head signatures in the quantum random oracle model. Cryptology ePrint Archive, Report 2025/1999, 2025 (cited on page 44).

[KX26a] H. Kosuge and K. Xagawa. Towards formal security proofs of MQOM. Cryptology ePrint Archive, Paper 2026/629, 2026 (cited on page 44).

[KX26b] M. Kulkarni and K. Xagawa. Strong existential unforgeability and buff securities of mpc-in-the-head signatures: strong existential unforgeabilitym. kulkarni, k. xagawa. *Designs, Codes and Cryptography*, 2026 (cited on page 44).

[MO15] A. May and I. Ozerov. On computing nearest neighbors with applications to decoding of binary linear codes. In E. Oswald and M. Fischlin, editors, *EUROCRYPT 2015, Part I*, pages 203–228. Springer, Berlin, Heidelberg, 2015 (cited on page 44).

<!-- PDF page 55 -->

[OTX24] Y. Ouyang, D. Tang, and Y. Xu. Code-based zero-knowledge from VOLE-in-the-head and their applications: simpler, faster, and smaller. In K.-M. Chung and Y. Sasaki, editors, *ASIACRYPT 2024, Part V*, pages 436–470. Springer, Singapore, 2024 (cited on pages 2, 3, 7, 8).

[Riv26] M. Rivain. AES-based grinding for MPC-in-the-head signatures. Cryptology ePrint Archive, Paper 2026/1625, 2026 (cited on pages 10, 44).

[ZCD<sup>+</sup>20] G. Zaverucha, M. Chase, D. Derler, S. Goldfeder, C. Orlandi, S. Ramacher, C. Rechberger, D. Slamanig, J. Katz, X. Wang, V. Kolesnikov, and D. Kales. Picnic. Technical report, National Institute of Standards and Technology, 2020. available at `https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions` (cited on page 2).
